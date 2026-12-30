//! Каталог серверов из DPAPI-контейнера подписки.
//!
//! Файл `subscription-servers.json` — массив записей VLESS/REALITY.
//! Секреты (uuid, public_key) в интерфейс не попадают: наружу отдаётся
//! только то, что нужно человеку — имя, адрес, порт, сеть, страна.

use serde::Deserialize;
use std::path::{Path, PathBuf};

use crate::secret;

/// Одна запись подписки в том виде, в каком она лежит в файле.
///
/// Секреты (uuid, public_key, short_id) живут только в памяти процесса и
/// никогда не попадают ни в интерфейс, ни в логи.
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct RawServer {
    pub name: String,
    #[serde(default)]
    pub host: Vec<String>,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub security: String,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub source_index: usize,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub spider_x: String,
    /// Адрес соединения как он записан в подписке. Именно это поле
    /// входит в identity как есть — вычислять его из host/sni нельзя,
    /// иначе идентификаторы расходятся и скрытие не находит записи.
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub encryption: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub packet_encoding: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub service_name: String,
    #[serde(default)]
    pub alpn: Vec<String>,
    /// Параметры ссылки подписки: пары «ключ, [значения]».
    /// Формат подписки: [["mode",["auto"]], ["extra",["{...}"]]].
    #[serde(default)]
    pub params: Vec<(String, Vec<String>)>,
}

/// Запись для интерфейса: без секретов и без настроек ядра.
#[derive(Debug, Clone)]
pub struct ServerRow {
    /// Стабильный идентификатор строки в списке (индекс в подписке).
    pub index: usize,
    pub name: String,
    /// Исходное имя с эмодзи: по нему выбирается иконка страны.
    pub raw_name: String,
    /// «Звёздный» сервер: в подписке это ⭐ или ⚡ в имени. Такие серверы
    /// годятся для Gemini и помечаются значком в списке.
    pub starred: bool,
    /// Сервер с молнией \u{26A1} (быстрый LTE) — другой признак, не звезда.
    pub bolt: bool,
    /// Адрес для пинга: первый из списка хостов.
    pub host: String,
    pub port: u16,
    pub network: String,
    #[allow(dead_code)]
    pub security: String,
    /// Готовая подпись страны и флага для интерфейса.
    pub country: CountryMark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountryMark {
    Russia,
    Germany,
    Netherlands,
    Canada,
    Estonia,
    Kazakhstan,
    Italy,
    Usa,
    Japan,
    Belarus,
    Latvia,
    Finland,
    Sweden,
    Unknown,
}

impl CountryMark {
    /// Страна по имени сервера. В подписке названия человеческие
    /// («🇩🇪 🌐 WiFi доступ»), поэтому ориентируемся на текст, а не на IP.
    pub fn detect(name: &str) -> Self {
        let low = name.to_lowercase();
        let has = |w: &str| low.contains(w);
        if has("эстони") {
            CountryMark::Estonia
        } else if has("казах") || has("казахстан") {
            CountryMark::Kazakhstan
        } else if has("латви") {
            CountryMark::Latvia
        } else if has("беларус") {
            CountryMark::Belarus
        } else if has("канад") {
            CountryMark::Canada
        } else if has("итали") {
            CountryMark::Italy
        } else if has("япони") {
            CountryMark::Japan
        } else if has("финлянд") {
            CountryMark::Finland
        } else if has("швеци") {
            CountryMark::Sweden
        } else if has("сша") || has("usa") {
            CountryMark::Usa
        } else if has("нидерланд") {
            CountryMark::Netherlands
        } else if has("германи") || has("mlte") || has("wifi") || has("lte") {
            CountryMark::Germany
        } else if has("росси") {
            CountryMark::Russia
        } else {
            CountryMark::Unknown
        }
    }

    /// Подпись страны для списка.
    pub fn label(self) -> &'static str {
        match self {
            CountryMark::Russia => "Россия",
            CountryMark::Germany => "Германия",
            CountryMark::Netherlands => "Нидерланды",
            CountryMark::Canada => "Канада",
            CountryMark::Estonia => "Эстония",
            CountryMark::Kazakhstan => "Казахстан",
            CountryMark::Italy => "Италия",
            CountryMark::Usa => "США",
            CountryMark::Japan => "Япония",
            CountryMark::Belarus => "Беларусь",
            CountryMark::Latvia => "Латвия",
            CountryMark::Finland => "Финляндия",
            CountryMark::Sweden => "Швеция",
            CountryMark::Unknown => "Неизвестно",
        }
    }
}

/// Помечен ли сервер как «звёздный».
///
/// В подписке такие серверы отмечены ⭐ (U+2B50) в имени. Отдельно бывает
/// молния ⚡ — этот признак «звездой» не считается.
pub fn is_starred(name: &str) -> bool {
    name.contains('\u{2B50}')
}

/// Помечен ли сервер молнией (\u{26A1}) — отдельный признак, не «звезда».
pub fn is_bolt(name: &str) -> bool {
    name.contains('\u{26A1}')
}

/// Убрать эмодзи из имени сервера.
///
/// В подписке имена вида «🇩🇪 🌐 WiFi доступ». Roboto не содержит этих
/// символов, поэтому в окне они рисовались пустыми квадратами. Страну
/// показывает отдельная подпись, так что эмодзи в тексте не нужны.
#[allow(dead_code)]
pub fn clean_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        let c = ch as u32;
        let is_emoji = matches!(c,
            0x1F1E6..=0x1F1FF   // региональные индикаторы (флаги)
            | 0x1F300..=0x1FAFF // пиктограммы, символы
            | 0x2600..=0x27BF   // разное, дингбаты
            | 0x2B00..=0x2BFF   // стрелки и звёзды
            | 0xFE0F             // селектор варианта
            | 0x200D             // нулевой ширины соединитель
        );
        if !is_emoji {
            out.push(ch);
        }
    }
    // Схлопываем двойные пробелы, оставшиеся после вырезания эмодзи.
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Каталог данных клиента: `%USERPROFILE%\.local-share\local-vpn-client`.
pub fn data_dir() -> PathBuf {
    let home = std::env::var("USERPROFILE").unwrap_or_default();
    Path::new(&home)
        .join(".local-share")
        .join("local-vpn-client")
}

/// Прочитать сырые записи активной подписки: нужны генератору конфига.
pub fn load_raw() -> Result<Vec<RawServer>, String> {
    load_raw_tab(&crate::tabs::active_id())
}

/// Прочитать сырые записи конкретной вкладки подписок.
pub fn load_raw_tab(tab: &str) -> Result<Vec<RawServer>, String> {
    let path = crate::tabs::servers_path(tab);
    let mut raw: Vec<RawServer> = secret::load_json(&path).map_err(|e| e.to_string())?;
    // Стабильный порядок: по стране, затем по имени, чтобы список не прыгал.
    raw.sort_by(|a, b| {
        (CountryMark::detect(&a.name) as u8)
            .cmp(&(CountryMark::detect(&b.name) as u8))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(raw)
}

/// Строки для интерфейса из сырых записей.
pub fn rows_from_raw(raw: &[RawServer]) -> Vec<ServerRow> {
    raw.iter()
        .enumerate()
        .map(|(index, s)| {
            // Адрес — ровно поле `address` из подписки: по нему же идёт
            // подключение. `host` — это HTTP Host для маскировки, `sni` —
            // имя TLS; пинговать их значит мерить не тот сервер.
            let host = if s.address.trim().is_empty() {
                s.host
                    .iter()
                    .find(|h| !h.is_empty())
                    .cloned()
                    .or_else(|| {
                        if s.sni.is_empty() {
                            None
                        } else {
                            Some(s.sni.clone())
                        }
                    })
                    .unwrap_or_default()
            } else {
                s.address.trim().to_string()
            };
            ServerRow {
                index,
                name: s.name.clone(),
                raw_name: s.name.clone(),
                starred: is_starred(&s.name),
                bolt: is_bolt(&s.name),
                host,
                port: s.port,
                network: s.network.clone(),
                security: s.security.clone(),
                country: CountryMark::detect(&s.name),
            }
        })
        .collect()
}

/// Прочитать только строки для интерфейса.
/// Оставлено для тестов и внешних вызовов: интерфейс берёт `load_raw`.
#[allow(dead_code)]
pub fn load_servers() -> Result<Vec<ServerRow>, String> {
    Ok(rows_from_raw(&load_raw()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bolt_is_not_a_star() {
        let bolt = "\u{26A1} LTE 1";
        assert!(is_bolt(bolt), "молния не найдена");
        assert!(!is_starred(bolt), "молния ошибочно считается звездой");
    }

    #[test]
    fn starred_servers_are_detected() {
        assert!(is_starred("\u{1F1F0}\u{1F1FF} \u{2B50}\u{FE0F}\u{041A}\u{0430}\u{0437}\u{0430}\u{0445}\u{0430}\u{0441}\u{0442}\u{0430}\u{043D}"));
        assert!(is_starred(
            "\u{1F1FA}\u{1F1F8} \u{2B50}\u{FE0F}\u{0421}\u{0428}\u{0410}"
        ));
        assert!(!is_starred(
            "\u{1F1E9}\u{1F1EA} WiFi \u{0434}\u{043E}\u{0441}\u{0442}\u{0443}\u{043F}"
        ));
    }

    #[test]
    fn emoji_are_stripped_from_names() {
        assert_eq!(clean_name("🇩🇪 🌐 WiFi доступ"), "WiFi доступ");
        assert_eq!(clean_name("🇰🇿 ⭐️Казахастан"), "Казахастан");
        assert_eq!(
            clean_name("🇳🇱 Нидерланды (Общие 1)"),
            "Нидерланды (Общие 1)"
        );
        assert_eq!(clean_name("🇩🇪 🔵 MLTE 3"), "MLTE 3");
    }

    #[test]
    fn country_is_detected_from_russian_names() {
        assert_eq!(
            CountryMark::detect("🇩🇪 🌐 WiFi доступ"),
            CountryMark::Germany
        );
        assert_eq!(CountryMark::detect("🇪🇪 Эстония"), CountryMark::Estonia);
        assert_eq!(
            CountryMark::detect("🇰🇿 ⭐️Казахастан"),
            CountryMark::Kazakhstan
        );
        assert_eq!(CountryMark::detect("🇺🇸 ⭐️США"), CountryMark::Usa);
        assert_eq!(CountryMark::detect("🇩🇪 🔵 MLTE 3"), CountryMark::Germany);
        assert_eq!(CountryMark::detect("Непонятно"), CountryMark::Unknown);
    }

    #[test]
    fn row_uses_saved_address_for_ping() {
        // Пинговать нужно сохранённый адрес, а не HTTP Host для маскировки.
        let server = RawServer {
            name: "Тест".into(),
            host: vec!["camouflage.example.com".into()],
            port: 443,
            protocol: "vless".into(),
            network: "tcp".into(),
            security: "reality".into(),
            sni: "sni.example.org".into(),
            address: "real.example.net".into(),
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
        };
        let rows = rows_from_raw(std::slice::from_ref(&server));
        assert_eq!(rows[0].host, "real.example.net");
        assert_eq!(rows[0].port, 443);
    }
}
