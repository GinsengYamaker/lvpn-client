//! Идентификаторы серверов и скрытие из списка.
//!
//! Идентификатор — HMAC-SHA256 от нормализованных параметров соединения
//! (без имени и позиции в подписке). Поэтому скрытие серверов переживает
//! переименование и перестановку записей в подписке, а одна и та же запись
//! всегда получает один и тот же идентификатор.

use hmac::{Hmac, Mac};
use serde_json::{json, Map, Value};
use sha2::Sha256;

use crate::servers::RawServer;
use crate::store;

type HmacSha256 = Hmac<Sha256>;

/// Прочитанный ключ сторон: и `identity_key()`, и импорт обращаются к одному
/// и тому же хранилищу. Храним только найденный ключ: отсутствие не кэшируем.
static CACHED_KEY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();

/// Ключ HMAC из DPAPI-контейнера `identity-key.bin`.
///
/// Кэшируется только НАЙДЕННЫЙ ключ. Отсутствие ключа не кэшируется: на
/// свежей установке первый импорт создаёт файл, и без перезапуска процесса
/// скрытие серверов должно начать работать сразу. Раньше `OnceLock<Option<_>>`
/// запоминал `None` навсегда, и до перезапуска клиент считал, что ключа нет.
pub fn identity_key() -> Option<Vec<u8>> {
    if let Some(key) = CACHED_KEY.get() {
        return Some(key.clone());
    }
    let path = crate::servers::data_dir().join("identity-key.bin");
    // Ключ — СЫРЫЕ байты, а не JSON: load_json здесь не подходит
    // (это была причина, по которой скрытие молча не работало).
    let key = crate::secret::load_bytes(&path).ok()?;
    if key.len() < 32 {
        return None;
    }
    let _ = CACHED_KEY.set(key.clone());
    Some(key)
}

/// Запомнить только что созданный ключ, чтобы он стал виден интерфейсу.
///
/// Импорт создаёт `identity-key.bin` и раньше не сообщал об этом кэшу: GUI
/// продолжал работать без ключа до перезапуска.
pub fn cache_key(key: &[u8]) {
    let _ = CACHED_KEY.set(key.to_vec());
}

/// Привести адрес к каноническому виду: IP как есть,
/// имя — в нижнем регистре без завершающей точки.
fn normalize_address(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return trimmed.to_string();
    }
    trimmed.trim_end_matches('.').to_lowercase()
}

/// Адрес соединения: ровно то поле, что в подписке.
///
/// В подписке поле `address` лежит как есть — его и берём. Если вычислять
/// адрес из host/sni, идентификаторы расходятся с базой, и скрытие серверов
/// молча не находит записи (проверено: 0 из 3 совпадений).
fn address(server: &RawServer) -> String {
    if !server.address.trim().is_empty() {
        return normalize_address(&server.address);
    }
    let host = server
        .host
        .iter()
        .find(|h| !h.trim().is_empty())
        .cloned()
        .unwrap_or_default();
    if host.is_empty() {
        normalize_address(&server.sni)
    } else {
        normalize_address(&host)
    }
}

/// Параметры соединения — ровно в том порядке и виде, что приходят из подписки.
///
/// `serde_json::Map` по умолчанию сохраняет порядок вставки, а сортировка
/// сортирует ключи. Чтобы HMAC совпал, ключи добавляются уже отсортированными.
fn identity_payload(server: &RawServer) -> Value {
    let params: Vec<Value> = server.params.iter().map(|(k, v)| json!([k, v])).collect();

    let mut map = Map::new();
    // Порядок ключей фиксированный (как sort_keys): address, alpn, encryption,
    // fingerprint, flow, host, network, packet_encoding, params, path,
    // port, protocol, public_key, security, service_name, short_id,
    // sni, spider_x, uuid.
    map.insert("address".into(), json!(address(server)));
    map.insert("alpn".into(), json!(server.alpn));
    map.insert(
        "encryption".into(),
        json!(if server.encryption.is_empty() {
            "none"
        } else {
            &server.encryption
        }),
    );
    map.insert("fingerprint".into(), json!(server.fingerprint));
    map.insert("flow".into(), json!(server.flow));
    map.insert("host".into(), json!(server.host));
    map.insert("network".into(), json!(server.network));
    map.insert("packet_encoding".into(), json!(server.packet_encoding));
    map.insert("params".into(), Value::Array(params));
    map.insert("path".into(), json!(server.path));
    map.insert("port".into(), json!(server.port));
    map.insert("protocol".into(), json!(server.protocol));
    map.insert("public_key".into(), json!(server.public_key));
    map.insert("security".into(), json!(server.security));
    map.insert("service_name".into(), json!(server.service_name));
    map.insert("short_id".into(), json!(server.short_id));
    map.insert("sni".into(), json!(server.sni));
    map.insert("spider_x".into(), json!(server.spider_x));
    map.insert("uuid".into(), json!(server.uuid));
    Value::Object(map)
}

/// Идентификатор сервера: HMAC-SHA256 от нормализованных параметров.
///
/// Результат не кэшируется по серверу: HMAC считается за микросекунды,
/// а ключ уже кэширован. Кэшировать хеши пришлось бы по адресу структуры,
/// что ненадёжно.
pub fn identity(server: &RawServer, key: &[u8]) -> Option<String> {
    let payload = serde_json::to_vec(&identity_payload(server)).ok()?;
    let mut mac = HmacSha256::new_from_slice(key).ok()?;
    mac.update(&payload);
    Some(
        mac.finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// Состояние скрытия по идентификаторам.
pub fn hidden_set() -> std::collections::HashSet<String> {
    store::hidden_identities().unwrap_or_default()
}

/// Скрыть или показать сервер.
pub fn set_hidden(identity: &str, hidden: bool) -> Result<(), String> {
    store::set_server_hidden(identity, hidden)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> RawServer {
        RawServer {
            name: "\u{1F1E9}\u{1F1EA} Тест".into(),
            host: vec![],
            port: 443,
            protocol: "vless".into(),
            network: "tcp".into(),
            security: "reality".into(),
            sni: "Example.Example.NET.".into(),
            flow: "xtls-rprx-vision".into(),
            source_index: 0,
            uuid: "11111111-1111-1111-1111-111111111111".into(),
            public_key: "KEY".into(),
            short_id: "ab".into(),
            fingerprint: "chrome".into(),
            spider_x: "/".into(),
            encryption: "none".into(),
            packet_encoding: String::new(),
            path: String::new(),
            service_name: String::new(),
            alpn: vec![],
            params: vec![("fp".into(), vec!["firefox".into()])],
            address: String::new(),
        }
    }

    #[test]
    fn address_is_normalized() {
        let mut s = sample();
        assert_eq!(address(&s), "example.example.net");
        s.sni = "1.2.3.4".into();
        assert_eq!(address(&s), "1.2.3.4");
    }

    #[test]
    fn identity_is_stable_across_name_changes() {
        let key = vec![7u8; 32];
        let mut a = sample();
        let first = identity(&a, &key).unwrap();
        // Имя и позиция не должны влиять на идентификатор.
        a.name = "Другое имя".into();
        a.source_index = 17;
        assert_eq!(identity(&a, &key).unwrap(), first);
    }

    #[test]
    fn identity_changes_with_connection_params() {
        let key = vec![7u8; 32];
        let a = sample();
        let mut b = sample();
        b.port = 8443;
        assert_ne!(identity(&a, &key).unwrap(), identity(&b, &key).unwrap());
    }

    /// Требует живого профиля: ключ, подписку и сохранённые идентификаторы.
    /// Помечен `ignore`: без данных он молча проходил бы, ничего не проверяя.
    #[test]
    #[ignore = "нужны identity-key.bin и сохранённая подписка в профиле"]
    fn real_key_matches_stored_identities() {
        // Живая проверка: если ключ и подписка на месте, вычисленный
        // идентификатор должен совпасть с сохранённым в
        // subscription-identities.json.
        let Some(key) = identity_key() else {
            panic!("ключ идентификаторов не найден в профиле");
        };
        let raw = crate::servers::load_raw().expect("каталог серверов не прочитан");
        let ids_path = crate::servers::data_dir().join("subscription-identities.json");
        let stored: Vec<String> =
            crate::secret::load_json(&ids_path).expect("сохранённые идентификаторы не прочитаны");
        let computed: Vec<String> = raw.iter().filter_map(|s| identity(s, &key)).collect();
        let matched = computed.iter().filter(|id| stored.contains(id)).count();
        assert!(
            matched > 0,
            "ни один идентификатор не совпал с сохранённым: формат разошёлся"
        );
    }
}
