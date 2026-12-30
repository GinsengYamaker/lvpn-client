//! Настройки, исключения и состояние из базы `ui.sqlite3`.
//!
//! Схема базы задана снаружи (файл общий с другим клиентом того же проекта),
//! поэтому своей схемы не заводим: иначе настройки пришлось бы переносить
//! вручную и оба клиента перестали бы видеть одно и то же.

use std::collections::HashMap;

use rusqlite::{Connection, OpenFlags};

use crate::servers;

#[derive(Debug)]
pub enum StoreError {
    Open(String),
    Query(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Open(m) => write!(f, "база настроек недоступна: {m}"),
            StoreError::Query(m) => write!(f, "ошибка чтения настроек: {m}"),
        }
    }
}

pub fn db_path() -> std::path::PathBuf {
    servers::data_dir().join("ui.sqlite3")
}

/// Открыть базу на запись: нужно для скрытия серверов и настроек.
fn open_rw() -> Result<Connection, StoreError> {
    let path = db_path();
    if !path.exists() {
        return Err(StoreError::Open("файл ui.sqlite3 не найден".to_string()));
    }
    Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(|e| StoreError::Open(e.to_string()))
}

fn open() -> Result<Connection, StoreError> {
    let path = db_path();
    if !path.exists() {
        return Err(StoreError::Open("файл ui.sqlite3 не найден".to_string()));
    }
    // Только чтение: базу может держать открытой другой процесс, портить её нельзя.
    Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|e| StoreError::Open(e.to_string()))
}

/// Все пары «ключ-значение» из таблицы settings.
pub fn settings() -> Result<HashMap<String, String>, StoreError> {
    let conn = open()?;
    let mut stmt = conn
        .prepare("SELECT key, value FROM settings")
        .map_err(|e| StoreError::Query(e.to_string()))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|e| StoreError::Query(e.to_string()))?;

    let mut map = HashMap::new();
    for row in rows {
        let (k, v) = row.map_err(|e| StoreError::Query(e.to_string()))?;
        map.insert(k, v);
    }
    Ok(map)
}

/// Исключения по видам: process, domain, ip.
#[derive(Debug, Default, Clone)]
pub struct Exclusions {
    pub process: Vec<String>,
    pub domain: Vec<String>,
    pub ip: Vec<String>,
}

impl Exclusions {
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.process.is_empty() && self.domain.is_empty() && self.ip.is_empty()
    }
}

/// Прочитать исключения из базы.
///
/// Берутся и глобальные, и привязанные к серверу: в базе они лежат в одной
/// таблице с полем scope и необязательным server_identity.
pub fn exclusions() -> Result<Exclusions, StoreError> {
    let conn = open()?;
    let mut stmt = conn
        .prepare("SELECT kind, value FROM exceptions ORDER BY kind, value")
        .map_err(|e| StoreError::Query(e.to_string()))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|e| StoreError::Query(e.to_string()))?;

    let mut result = Exclusions::default();
    for row in rows {
        let (kind, value) = row.map_err(|e| StoreError::Query(e.to_string()))?;
        match kind.as_str() {
            "process" => result.process.push(value),
            "domain" => result.domain.push(value),
            "ip" => result.ip.push(value),
            _ => {}
        }
    }
    Ok(result)
}

/// Идентификаторы скрытых серверов.
pub fn hidden_identities() -> Result<std::collections::HashSet<String>, StoreError> {
    let conn = open()?;
    let mut stmt = conn
        .prepare("SELECT identity FROM server_state WHERE hidden = 1")
        .map_err(|e| StoreError::Query(e.to_string()))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| StoreError::Query(e.to_string()))?;
    let mut set = std::collections::HashSet::new();
    for row in rows {
        set.insert(row.map_err(|e| StoreError::Query(e.to_string()))?);
    }
    Ok(set)
}

/// Скрыть или показать сервер. Строка должна существовать: она создаётся
/// при импорте подписки.
///
/// Число изменённых строк проверяется: `UPDATE` без совпадений молча
/// возвращал бы `Ok(())`, и скрытие «не работало бы» без единой ошибки.
pub fn set_server_hidden(identity: &str, hidden: bool) -> Result<(), String> {
    let conn = open_rw().map_err(|e| e.to_string())?;
    let changed = conn
        .execute(
            "UPDATE server_state SET hidden = ?1 WHERE identity = ?2",
            rusqlite::params![if hidden { 1 } else { 0 }, identity],
        )
        .map_err(|e| e.to_string())?;
    if changed == 0 {
        // Строки нет: создаём её, чтобы действие не пропало зря.
        conn.execute(
            "INSERT INTO server_state (identity, enabled, hidden) VALUES (?1, 1, ?2) \
             ON CONFLICT(identity) DO UPDATE SET hidden = excluded.hidden",
            rusqlite::params![identity, if hidden { 1 } else { 0 }],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Создать строки `server_state` для новых идентификаторов.
///
/// Прежний клиент делает это при каждом импорте: без строк скрытие и
/// состояние серверов в общей базе не к чему привязать.
pub fn sync_server_states(identities: &[String]) -> Result<(), String> {
    let conn = open_rw().map_err(|e| e.to_string())?;
    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    for identity in identities {
        tx.execute(
            "INSERT INTO server_state (identity, enabled, hidden) VALUES (?1, 1, 0) \
             ON CONFLICT(identity) DO NOTHING",
            rusqlite::params![identity],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

/// Записать настройку (режим, порты, direct_ru).
pub fn set_setting(key: &str, value: &str) -> Result<(), String> {
    let conn = open_rw().map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2)          ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        rusqlite::params![key, value],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Добавить исключение. kind: process | domain | ip.
pub fn add_exception(kind: &str, value: &str) -> Result<(), String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("пустое значение".to_string());
    }
    if !matches!(kind, "process" | "domain" | "ip") {
        return Err("неизвестный вид исключения".to_string());
    }
    let conn = open_rw().map_err(|e| e.to_string())?;
    // Повтор не создаёт дубль: пара (kind, value) должна быть одна.
    let exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM exceptions WHERE kind = ?1 AND value = ?2",
            rusqlite::params![kind, value],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())?;
    if exists > 0 {
        return Err("такое исключение уже есть".to_string());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    conn.execute(
        "INSERT INTO exceptions (kind, value, scope, server_identity, created_at) \
         VALUES (?1, ?2, 'global', NULL, ?3)",
        rusqlite::params![kind, value, format!("{now}")],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Удалить исключение по виду и значению.
pub fn remove_exception(kind: &str, value: &str) -> Result<(), String> {
    let conn = open_rw().map_err(|e| e.to_string())?;
    conn.execute(
        "DELETE FROM exceptions WHERE kind = ?1 AND value = ?2",
        rusqlite::params![kind, value],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Настройки ядра в удобном виде.
#[derive(Debug, Clone)]
pub struct AppSettings {
    pub socks_port: u16,
    pub http_port: u16,
    pub mode: String,
    pub direct_ru: bool,
    #[allow(dead_code)]
    pub active_identity: Option<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            socks_port: 18765,
            http_port: 18766,
            mode: "socks".to_string(),
            direct_ru: true,
            active_identity: None,
        }
    }
}

impl AppSettings {
    pub fn tun_enabled(&self) -> bool {
        self.mode == "tun"
    }
}

fn parse_port(value: Option<&String>, fallback: u16) -> u16 {
    value
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|p| *p != 0)
        .unwrap_or(fallback)
}

pub fn app_settings() -> Result<AppSettings, StoreError> {
    let map = settings()?;
    let defaults = AppSettings::default();
    Ok(AppSettings {
        socks_port: parse_port(map.get("socks_port"), defaults.socks_port),
        http_port: parse_port(map.get("http_port"), defaults.http_port),
        mode: map
            .get("mode")
            .cloned()
            .filter(|m| m == "tun" || m == "socks")
            .unwrap_or(defaults.mode),
        direct_ru: map.get("direct_ru").map(|v| v == "1").unwrap_or(true),
        active_identity: map
            .get("active_identity")
            .cloned()
            .filter(|v| !v.is_empty()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_decides_tun() {
        let mut s = AppSettings::default();
        assert!(!s.tun_enabled());
        s.mode = "tun".into();
        assert!(s.tun_enabled());
    }

    #[test]
    fn bad_port_falls_back() {
        assert_eq!(parse_port(Some(&"0".to_string()), 18765), 18765);
        assert_eq!(parse_port(Some(&"abc".to_string()), 18765), 18765);
        assert_eq!(parse_port(None, 18765), 18765);
        assert_eq!(parse_port(Some(&"19999".to_string()), 18765), 19999);
    }

    #[test]
    fn reserved_ports_produce_error_in_config() {
        // Проверка на уровне конфига: 10808 зарезервирован.
        use crate::config::{generate, ConfigOptions};
        use crate::servers::RawServer;
        let server = RawServer {
            name: "T".into(),
            host: vec!["h".into()],
            port: 443,
            protocol: "vless".into(),
            network: "tcp".into(),
            security: "reality".into(),
            sni: "h".into(),
            flow: String::new(),
            source_index: 0,
            uuid: "u".into(),
            public_key: "k".into(),
            short_id: String::new(),
            fingerprint: String::new(),
            spider_x: String::new(),
            encryption: "none".into(),
            packet_encoding: String::new(),
            path: String::new(),
            service_name: String::new(),
            alpn: vec![],
            params: vec![],
            address: String::new(),
        };
        let opts = ConfigOptions {
            socks_port: 10809,
            ..ConfigOptions::default()
        };
        assert!(generate(&server, &opts).is_err());
    }
}
