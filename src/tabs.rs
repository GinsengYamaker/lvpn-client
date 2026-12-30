//! Несколько подписок как вкладки: метаданные, активная вкладка, пути к файлам.
//!
//! Данные каждой вкладки лежат отдельно, а метаданные (порядок, названия,
//! активная вкладка) — в DPAPI-контейнере `subscriptions-meta.bin`.
//!
//! Совместимость: «первая» вкладка с идентификатором `default` использует те же
//! файлы, что и прежний клиент (`subscription-servers.json`,
//! `subscription-url.bin`, `subscription-title.bin`). Поэтому уже загруженная
//! подписка не теряется и остаётся видимой другому клиенту.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::secret;
use crate::servers;

/// Идентификатор вкладки, использующей старые общие файлы.
pub const DEFAULT_ID: &str = "default";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tab {
    pub id: String,
    pub title: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Meta {
    #[serde(default = "default_tabs")]
    tabs: Vec<Tab>,
    #[serde(default)]
    active: String,
    /// Метаданные не прочитаны: писать поверх них нельзя, иначе остальные
    /// вкладки исчезнут из списка. В файл это поле не попадает.
    #[serde(skip)]
    broken: bool,
}

fn default_tabs() -> Vec<Tab> {
    vec![Tab {
        id: DEFAULT_ID.to_string(),
        title: String::new(),
    }]
}

fn meta_path() -> PathBuf {
    servers::data_dir().join("subscriptions-meta.bin")
}

/// Привести метаданные к рабочему виду: хотя бы одна вкладка, активная
/// ссылается на существующую.
fn normalized(mut meta: Meta) -> Meta {
    if meta.tabs.is_empty() {
        meta.tabs = default_tabs();
    }
    if !meta.tabs.iter().any(|t| t.id == meta.active) {
        meta.active = meta.tabs[0].id.clone();
    }
    meta
}

fn read_meta() -> Meta {
    match secret::load_json::<Meta>(&meta_path()) {
        Ok(meta) => normalized(meta),
        // Файла нет — это первый запуск или данные прежней версии с одной
        // подпиской: подставляем default, указывающий на старые файлы.
        Err(secret::SecretError::NotFound) => normalized(Meta {
            tabs: default_tabs(),
            active: DEFAULT_ID.to_string(),
            broken: false,
        }),
        // Повреждённый контейнер или сбой доступа — НЕ первый запуск.
        // Раньше любая ошибка превращалась в одну вкладку `default`, и
        // следующая запись теряла остальные вкладки из метаданных.
        Err(_) => {
            let mut meta = normalized(Meta {
                tabs: default_tabs(),
                active: DEFAULT_ID.to_string(),
                broken: true,
            });
            meta.broken = true;
            meta
        }
    }
}

fn write_meta(meta: &Meta) -> Result<(), String> {
    if meta.broken {
        return Err(
            "файл вкладок не прочитан (повреждён или занят) — изменения не записаны, \
             чтобы не потерять остальные подписки"
                .to_string(),
        );
    }
    let bytes = serde_json::to_vec(meta).map_err(|e| e.to_string())?;
    secret::save_bytes(&meta_path(), &bytes, "subscription-tabs").map_err(|e| e.to_string())
}

/// Все вкладки с подставленными названиями.
///
/// Название берётся из метаданных, а если оно пустое — вычисляется: для
/// `default` это прежний `subscription-title.bin` или домен провайдера.
pub fn list() -> Vec<Tab> {
    let meta = read_meta();
    meta.tabs
        .into_iter()
        .map(|mut tab| {
            if tab.title.trim().is_empty() {
                tab.title = title_for(&tab.id);
            }
            tab
        })
        .collect()
}

/// Идентификатор активной вкладки.
pub fn active_id() -> String {
    read_meta().active
}

/// Сделать вкладку активной.
pub fn set_active(id: &str) -> Result<(), String> {
    let mut meta = read_meta();
    if !meta.tabs.iter().any(|t| t.id == id) {
        return Err("такой подписки нет".to_string());
    }
    meta.active = id.to_string();
    write_meta(&meta)
}

/// Добавить вкладку и вернуть её идентификатор.
pub fn add(title: &str) -> Result<Tab, String> {
    let mut meta = read_meta();
    let id = new_id(&meta.tabs);
    let tab = Tab {
        id: id.clone(),
        title: title.trim().to_string(),
    };
    meta.tabs.push(tab.clone());
    meta.active = id;
    write_meta(&meta)?;
    Ok(tab)
}

/// Обновить название вкладки.
pub fn rename(id: &str, title: &str) -> Result<(), String> {
    let mut meta = read_meta();
    let Some(tab) = meta.tabs.iter_mut().find(|t| t.id == id) else {
        return Err("такой подписки нет".to_string());
    };
    tab.title = title.trim().to_string();
    write_meta(&meta)
}

/// Удалить вкладку вместе с её файлами.
///
/// Последнюю вкладку удалять нельзя: клиенту нужен хотя бы один каталог,
/// иначе интерфейс останется без списка серверов.
pub fn remove(id: &str) -> Result<(), String> {
    let mut meta = read_meta();
    if meta.tabs.len() <= 1 {
        return Err("нельзя удалить единственную подписку".to_string());
    }
    let before = meta.tabs.len();
    meta.tabs.retain(|t| t.id != id);
    if meta.tabs.len() == before {
        return Err("такой подписки нет".to_string());
    }
    if meta.active == id {
        meta.active = meta.tabs[0].id.clone();
    }
    write_meta(&meta)?;

    // Файлы вкладки: каталог, ссылка и снимки сырых ответов.
    for path in [
        servers_path(id),
        url_path(id),
        title_path(id),
        identities_path(id),
    ] {
        let _ = std::fs::remove_file(path);
    }
    clean_raw_snapshots(id);
    Ok(())
}

/// Название вкладки для показа.
pub fn title_for(id: &str) -> String {
    if id == DEFAULT_ID {
        let saved = saved_raw_title();
        if !saved.is_empty() {
            return saved;
        }
        if let Some(url) = read_url(id) {
            if let Some(host) = host_of(&url) {
                return host;
            }
        }
        if let Some(domain) = crate::subscription::provider_domain() {
            return domain;
        }
        return "Подписка".to_string();
    }
    if let Some(url) = read_url(id) {
        if let Some(host) = host_of(&url) {
            return host;
        }
    }
    "Подписка".to_string()
}

/// Адрес каталога серверов вкладки.
pub fn servers_path(id: &str) -> PathBuf {
    let dir = servers::data_dir();
    if id == DEFAULT_ID {
        dir.join("subscription-servers.json")
    } else {
        dir.join(format!("subscription-servers-{id}.json"))
    }
}

/// Адрес ссылки подписки вкладки.
pub fn url_path(id: &str) -> PathBuf {
    let dir = servers::data_dir();
    if id == DEFAULT_ID {
        dir.join("subscription-url.bin")
    } else {
        dir.join(format!("subscription-url-{id}.bin"))
    }
}

/// Адрес названия профиля вкладки.
pub fn title_path(id: &str) -> PathBuf {
    let dir = servers::data_dir();
    if id == DEFAULT_ID {
        dir.join("subscription-title.bin")
    } else {
        dir.join(format!("subscription-title-{id}.bin"))
    }
}

/// Адрес идентификаторов серверов вкладки.
pub fn identities_path(id: &str) -> PathBuf {
    let dir = servers::data_dir();
    if id == DEFAULT_ID {
        dir.join("subscription-identities.json")
    } else {
        dir.join(format!("subscription-identities-{id}.json"))
    }
}

/// Прочитать ссылку вкладки (сырые байты внутри DPAPI).
pub fn read_url(id: &str) -> Option<String> {
    let raw: Vec<u8> = secret::load_bytes(&url_path(id)).ok()?;
    let text = String::from_utf8(raw).ok()?.trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Прочитать сохранённое название профиля вкладки.
pub fn read_title(id: &str) -> Option<String> {
    let raw: Vec<u8> = secret::load_bytes(&title_path(id)).ok()?;
    let text = String::from_utf8(raw).ok()?.trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn saved_raw_title() -> String {
    read_title(DEFAULT_ID).unwrap_or_default()
}

/// Запомнить название профиля вкладки и обновить её подпись.
pub fn save_title(id: &str, title: &str) -> Result<(), String> {
    let title = title.trim();
    if title.is_empty() {
        return Ok(());
    }
    secret::save_bytes(&title_path(id), title.as_bytes(), "subscription-title")
        .map_err(|e| e.to_string())?;
    let _ = rename(id, title);
    Ok(())
}

fn host_of(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    // Обрезаем и путь, и query, и фрагмент: иначе URL без `/` после хоста
    // (`https://example.test?token=…`) отдавал название вместе с токеном.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// Новый идентификатор: метка времени плюс счётчик, без секретов.
fn new_id(existing: &[Tab]) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut candidate = format!("{now:x}");
    let mut suffix = 0u32;
    while existing.iter().any(|t| t.id == candidate) {
        suffix += 1;
        candidate = format!("{now:x}-{suffix}");
    }
    candidate
}

/// Удалить снимки сырых ответов, сделанные для этой вкладки.
///
/// Снимки именуются `subscription-<вкладка>-<метка>.bin`; для `default`
/// сохраняется прежний вид `subscription-<метка>.bin`.
///
/// Раньше для `default` брался широкий префикс `subscription-`, и удаление
/// первой вкладки сносило снимки ВСЕХ остальных. Обратная ловушка: у вкладки
/// `abc` префикс совпадал со снимками вкладки `abc-1`. Теперь после префикса
/// должна идти только числовая метка, а префиксы других вкладок пропускаются.
fn clean_raw_snapshots(id: &str) {
    let dir = servers::data_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    let prefix = if id == DEFAULT_ID {
        "subscription-".to_string()
    } else {
        format!("subscription-{id}-")
    };
    // Префиксы соседних вкладок: их файлы трогать нельзя даже частично.
    let foreign_prefixes: Vec<String> = read_meta()
        .tabs
        .iter()
        .filter(|tab| tab.id != id)
        .map(|tab| {
            if tab.id == DEFAULT_ID {
                "subscription-url".to_string()
            } else {
                format!("subscription-{}-", tab.id)
            }
        })
        .collect();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(&prefix) || !name.ends_with(".bin") {
            continue;
        }
        // Не трогаем чужие служебные файлы: ссылка, название и ключ.
        if name.starts_with("subscription-url") || name.starts_with("subscription-title") {
            continue;
        }
        // Снимки другой вкладки с похожим идентификатором.
        if foreign_prefixes
            .iter()
            .any(|other| name.starts_with(other.as_str()))
        {
            continue;
        }
        // Остаток после префикса — только метка времени.
        let stamp = name
            .trim_start_matches(prefix.as_str())
            .trim_end_matches(".bin");
        if stamp.is_empty() || !stamp.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let _ = std::fs::remove_file(entry.path());
    }
}

/// Оставить в каталоге `data_dir` имя файла сырого снимка для вкладки.
pub fn raw_snapshot_name(id: &str, stamp: &str) -> String {
    if id == DEFAULT_ID {
        format!("subscription-{stamp}.bin")
    } else {
        format!("subscription-{id}-{stamp}.bin")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_tab_keeps_legacy_paths() {
        assert!(servers_path(DEFAULT_ID).ends_with("subscription-servers.json"));
        assert!(url_path(DEFAULT_ID).ends_with("subscription-url.bin"));
    }

    #[test]
    fn other_tabs_get_their_own_files() {
        let path = servers_path("abc");
        assert_ne!(path, servers_path(DEFAULT_ID));
        assert!(path
            .to_string_lossy()
            .contains("subscription-servers-abc.json"));
    }

    #[test]
    fn normalization_always_leaves_a_tab() {
        let meta = normalized(Meta::default());
        assert_eq!(meta.tabs.len(), 1);
        assert_eq!(meta.active, DEFAULT_ID);
    }

    #[test]
    fn normalization_picks_existing_active() {
        let meta = normalized(Meta {
            tabs: vec![Tab {
                id: "x".into(),
                title: "X".into(),
            }],
            active: "gone".into(),
            broken: false,
        });
        assert_eq!(meta.active, "x");
    }

    #[test]
    fn raw_snapshot_names_do_not_collide() {
        assert_eq!(raw_snapshot_name(DEFAULT_ID, "42"), "subscription-42.bin");
        assert_eq!(raw_snapshot_name("a", "42"), "subscription-a-42.bin");
    }

    #[test]
    fn host_of_drops_query_and_fragment() {
        // Регрессия: ссылка без `/` после хоста отдавала название вместе
        // с токеном подписки.
        assert_eq!(
            host_of("https://example.test?token=synthetic"),
            Some("example.test".to_string())
        );
        assert_eq!(
            host_of("https://example.test#frag"),
            Some("example.test".to_string())
        );
        assert_eq!(
            host_of("https://example.test:8443/path?x=1"),
            Some("example.test".to_string())
        );
    }

    #[test]
    fn snapshot_stamp_must_be_numeric() {
        // Снимки вкладки `abc` не должны совпадать со снимками `abc-1`.
        let prefix = |id: &str| {
            if id == DEFAULT_ID {
                "subscription-".to_string()
            } else {
                format!("subscription-{id}-")
            }
        };
        let stamp = |id: &str, name: &str| -> Option<String> {
            let rest = name
                .strip_prefix(prefix(id).as_str())?
                .strip_suffix(".bin")?;
            if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
                None
            } else {
                Some(rest.to_string())
            }
        };
        // Файл другой вкладки не считается своим снимком.
        assert_eq!(stamp("abc", "subscription-abc-1-1770000000.bin"), None);
        assert_eq!(
            stamp("abc", "subscription-abc-1770000000.bin"),
            Some("1770000000".to_string())
        );
        // Снимки дополнительных вкладок не попадают под `default`.
        assert_eq!(stamp(DEFAULT_ID, "subscription-abc-1770000000.bin"), None);
        assert_eq!(
            stamp(DEFAULT_ID, "subscription-1770000000.bin"),
            Some("1770000000".to_string())
        );
    }
}
