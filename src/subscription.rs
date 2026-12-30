//! Импорт подписки по ссылке и обновление уже сохранённой.
//!
//! Правила: только HTTPS с проверкой сертификата, без редиректов, не более
//! 4 МиБ. Сырой ответ и разобранные серверы сохраняются в DPAPI-контейнеры,
//! поэтому секреты подписки на диске лежат зашифрованными.
//!
//! Импорт идёт «всё или ничего»: перед записью снимается снимок прежних
//! файлов, сбой возвращает их обратно.

use std::io::Read;
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

use serde_json::Value;

use crate::secret;
use crate::servers;
use crate::tabs;

/// Ограничение размера ответа.
pub const MAX_BYTES: usize = 4 * 1024 * 1024;
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Ссылка подписки содержит токен провайдера и не бывает длинной.
pub const MAX_URL_BYTES: usize = 4096;

/// Что делать: импортировать новую ссылку или обновить сохранённую.
pub enum Job {
    /// Импорт ссылки в указанную вкладку подписок.
    ImportUrl(String, String),
    /// Обновить сохранённую ссылку вкладки.
    Refresh(String),
}

/// Результат для интерфейса.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub ok: bool,
    pub message: String,
}

/// Запустить импорт в фоновом потоке: сеть не должна замораживать окно.
pub struct Importer {
    events: Receiver<Outcome>,
}

impl Importer {
    pub fn spawn(job: Job, ctx: eframe::egui::Context) -> Self {
        let (tx, events) = channel();
        std::thread::spawn(move || {
            let outcome = match run(job) {
                Ok(count) => Outcome {
                    ok: true,
                    message: format!("подписка загружена: серверов {count}"),
                },
                Err(e) => Outcome {
                    ok: false,
                    message: e,
                },
            };
            let _ = tx.send(outcome);
            ctx.request_repaint();
        });
        Importer { events }
    }

    pub fn poll(&self) -> Option<Outcome> {
        self.events.try_recv().ok()
    }
}

fn identity_key_path() -> std::path::PathBuf {
    servers::data_dir().join("identity-key.bin")
}

/// Прочитать сохранённый URL активной вкладки.
///
/// Внутри DPAPI-конверта лежат СЫРЫЕ байты (так писал и прежний клиент:
/// `service.py` читает их через `load_bytes`), поэтому `load_json` здесь
/// неприменим — он ждёт JSON внутри расшифрованных данных.
pub fn saved_url() -> Option<String> {
    tabs::read_url(&tabs::active_id())
}

/// Название подписки, подхваченное автоматически.
///
/// Порядок источников:
/// 1. `profile-title` из заголовка ответа — провайдер сам его присылает;
/// 2. домен провайдера из сохранённой ссылки;
/// 3. общий домен серверов (для подписки, импортированной содержимым).
pub fn subscription_title() -> String {
    let id = tabs::active_id();
    if let Some(title) = tabs::read_title(&id) {
        return title;
    }
    if let Some(url) = tabs::read_url(&id) {
        if let Some(host) = host_of(&url) {
            return host;
        }
    }
    // Подписка без ссылки: узнаём провайдера по хостам серверов.
    if let Some(domain) = provider_domain() {
        return domain;
    }
    "Подписка не загружена".to_string()
}

/// Общий домен хостов серверов активной подписки: обычно это домен провайдера.
pub fn provider_domain() -> Option<String> {
    let raw = servers::load_raw().ok()?;
    let mut counts: std::collections::HashMap<String, usize> = Default::default();
    for server in &raw {
        let host = server
            .host
            .iter()
            .find(|h| !h.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| server.sni.clone());
        let host = host.trim().to_lowercase();
        if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        // Домен второго уровня: последние две части.
        let parts: Vec<&str> = host.split('.').collect();
        if parts.len() < 2 {
            continue;
        }
        let domain = parts[parts.len() - 2..].join(".");
        *counts.entry(domain).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .filter(|(_, count)| *count >= 3)
        .max_by_key(|(_, count)| *count)
        .map(|(domain, _)| domain)
}

/// Хост из URL без схемы, пути, query и фрагмента.
fn host_of(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    // `?` и `#` тоже граница authority: ссылка вида `https://host?token=…`
    // не должна попадать в название подписки вместе с токеном.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

fn run(job: Job) -> Result<usize, String> {
    let (url, tab) = match job {
        Job::ImportUrl(url, tab) => {
            // Проверяем ссылку до сети: схема, порт и отсутствие управляющих
            // символов. Ошибка ввода не должна превращаться в запрос.
            let url = url.trim().to_string();
            if url.len() > MAX_URL_BYTES {
                return Err("ссылка подписки слишком длинная".to_string());
            }
            parse_target(&url)?;
            (url, tab)
        }
        Job::Refresh(tab) => {
            let url = tabs::read_url(&tab)
                .ok_or_else(|| "сохранённой ссылки нет — импортируй подписку".to_string())?;
            (url, tab)
        }
    };

    let (body, profile_title) = fetch(&url)?;
    let servers = parse_servers(&body)?;
    if servers.is_empty() {
        return Err("в ответе не найдено ни одного сервера".to_string());
    }

    let parsed: Vec<servers::RawServer> = servers
        .iter()
        .enumerate()
        .map(|(index, value)| {
            serde_json::from_value::<servers::RawServer>(value.clone()).map_err(|e| {
                // Текст serde-ошибки содержит само ошибочное значение, а там
                // может оказаться UUID или токен из подписки. В интерфейс
                // отдаём только номер записи и тип ошибки, без значения.
                let kind = error_kind(&e);
                format!("запись подписки №{} не разобрана: {kind}", index + 1)
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let servers_json =
        serde_json::to_vec(&parsed).map_err(|e| format!("каталог не сохранён: {e}"))?;

    let servers_path = tabs::servers_path(&tab);
    let identities_path = tabs::identities_path(&tab);
    let url_path = tabs::url_path(&tab);

    // Всё или ничего: сбой на любом шаге возвращает прежние файлы.
    // Снимок снимается ДО любых записей: раньше ключ создавался выше, и
    // первый импорт запоминал уже новый ключ как «прежний».
    let mut snapshot = Snapshot::new();
    snapshot.keep(&url_path);
    snapshot.keep(&tabs::title_path(&tab));
    snapshot.keep(&servers_path);
    snapshot.keep(&identities_path);
    snapshot.keep(&identity_key_path());
    let meta_path = servers::data_dir().join("subscriptions-meta.bin");
    snapshot.keep(&meta_path);

    // Создание ключа теперь идёт внутри транзакции: если импорт упадёт,
    // созданный ключ будет удалён вместе с остальным.
    let key = match identity_key() {
        Ok(key) => key,
        Err(e) => {
            let rollback = snapshot.restore();
            return Err(match rollback {
                Ok(()) => e,
                Err(problem) => format!("{e}; {problem}"),
            });
        }
    };

    let identities: Vec<String> = parsed
        .iter()
        .filter_map(|server| crate::identity::identity(server, &key))
        .collect();
    if identities.len() != parsed.len() {
        let rollback = snapshot.restore();
        return Err(match rollback {
            Ok(()) => "не удалось посчитать идентификаторы серверов".to_string(),
            Err(problem) => format!("не удалось посчитать идентификаторы серверов; {problem}"),
        });
    }
    let identities_json =
        serde_json::to_vec(&identities).map_err(|e| format!("идентификаторы не сохранены: {e}"))?;

    let dir = servers::data_dir();
    let raw_name = tabs::raw_snapshot_name(&tab, &timestamp());
    let raw_path = dir.join(&raw_name);
    // Raw-снимок тоже входит в транзакцию: иначе после ошибки на диске
    // оставался новый ответ провайдера вместо прежнего состояния.
    snapshot.keep(&raw_path);

    let result = (|| -> Result<usize, String> {
        secret::save_bytes(&raw_path, &body, "raw-subscription-response")
            .map_err(|e| e.to_string())?;
        secret::save_bytes(&servers_path, &servers_json, "parsed-subscription-servers")
            .map_err(|e| e.to_string())?;
        secret::save_bytes(
            &identities_path,
            &identities_json,
            "server-identity-hmac-values",
        )
        .map_err(|e| e.to_string())?;
        if let Some(title) = &profile_title {
            tabs::save_title(&tab, title)?;
        }
        // Ссылку запоминаем, чтобы «Обновить подписку» работала без ввода.
        secret::save_bytes(&url_path, url.as_bytes(), "subscription-url")
            .map_err(|e| e.to_string())?;

        // В общей базе строки создаются при импорте: без них скрытие
        // серверов пишет UPDATE, который ничего не находит. Ошибку не
        // подавляем: без строк скрытие серверов перестанет работать.
        crate::store::sync_server_states(&identities)?;
        Ok(parsed.len())
    })();

    if let Err(e) = &result {
        let rollback = snapshot.restore();
        return Err(match rollback {
            Ok(()) => format!("{e} (изменения отменены)"),
            Err(problem) => format!("{e}; откат неполный: {problem}"),
        });
    }
    result
}

/// Ключ HMAC: читает существующий или создаёт 32 случайных байта.
///
/// Ошибку чтения нельзя считать отсутствием ключа: иначе повреждённый
/// контейнер или отказ DPAPI приводил к молчаливому перевыпуску ключа, и все
/// сохранённые идентификаторы переставали совпадать.
fn identity_key() -> Result<Vec<u8>, String> {
    use windows::Win32::Security::Cryptography::{
        BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };

    let path = identity_key_path();
    match secret::load_bytes(&path) {
        Ok(existing) => {
            if existing.len() < 32 {
                return Err("сохранённый ключ идентификаторов повреждён".to_string());
            }
            // Ключ уже есть: сообщаем о нём кэшу интерфейса.
            crate::identity::cache_key(&existing);
            return Ok(existing);
        }
        // Файла нет — это первый импорт, ключ можно создать.
        Err(secret::SecretError::NotFound) => {}
        // Всё остальное — сбой, а не отсутствие: перевыпуск ключа уничтожит
        // совместимость со скрытием и активным сервером.
        Err(error) => {
            return Err(format!(
                "ключ идентификаторов не прочитан: {error}. Не перевыпускаю, чтобы не потерять скрытие серверов"
            ))
        }
    }

    let mut key = [0u8; 32];
    unsafe {
        let status = BCryptGenRandom(None, &mut key, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if status.is_err() {
            return Err("не удалось получить случайный ключ".to_string());
        }
    }
    secret::save_bytes(&path, &key, "server-identity-hmac-key").map_err(|e| e.to_string())?;
    crate::identity::cache_key(&key);
    Ok(key.to_vec())
}

/// Снимок прежних файлов для отката неудачного импорта.
struct Snapshot {
    files: Vec<(std::path::PathBuf, SnapshotEntry)>,
}

enum SnapshotEntry {
    Present(Vec<u8>),
    Absent,
    /// Файл есть, но прочитать не удалось: при откате не трогаем.
    Unknown,
}

impl Snapshot {
    fn new() -> Self {
        Snapshot { files: Vec::new() }
    }

    /// Запомнить файл. Отсутствие файла и ошибка чтения различаются: раньше
    /// любая ошибка означала `None`, и `restore()` удалял прежний файл.
    fn keep(&mut self, path: &std::path::Path) {
        let previous = match std::fs::read(path) {
            Ok(bytes) => SnapshotEntry::Present(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => SnapshotEntry::Absent,
            // Прочитать не смогли — НЕ трогаем файл при откате.
            Err(_) => SnapshotEntry::Unknown,
        };
        self.files.push((path.to_path_buf(), previous));
    }

    /// Вернуть файлы в прежнее состояние. Ошибки не подавляются: вызывающий
    /// должен узнать, что откат неполный.
    fn restore(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        for (path, previous) in &self.files {
            match previous {
                SnapshotEntry::Present(bytes) => {
                    if let Some(parent) = path.parent() {
                        if let Err(e) = std::fs::create_dir_all(parent) {
                            problems.push(format!("{}: {e}", path.display()));
                            continue;
                        }
                    }
                    if let Err(e) = std::fs::write(path, bytes) {
                        problems.push(format!("{}: {e}", path.display()));
                    }
                }
                SnapshotEntry::Absent => {
                    if let Err(e) = std::fs::remove_file(path) {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            problems.push(format!("{}: {e}", path.display()));
                        }
                    }
                }
                // Прежнее содержимое неизвестно — оставляем как есть.
                SnapshotEntry::Unknown => {}
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!("откат неполный: {}", problems.join("; ")))
        }
    }
}

fn timestamp() -> String {
    // Без внешних крейтов: секунды от эпохи как стабильная метка.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{now}")
}

/// Разобранная ссылка подписки.
#[derive(Debug, Clone, PartialEq)]
struct Target {
    host: String,
    port: u16,
    /// Путь с query, оканчивающийся слэшем.
    path: String,
}

/// Разобрать HTTPS-ссылку, отбросив всё, что может сломать запрос.
///
/// Управляющие символы и пробелы запрещены: раньше путь попадал в заголовок
/// запроса как есть, и перевод строки из ссылки дописывал заголовки. Схема
/// только `https`, логин/пароль в authority не допускаются.
fn parse_target(url: &str) -> Result<Target, String> {
    let url = url.trim();
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "ссылка должна начинаться с https://".to_string())?;

    if rest.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("в ссылке есть пробелы или управляющие символы".to_string());
    }

    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err("ссылка с логином или паролем не поддерживается".to_string());
    }

    // IPv6 в скобках: [::1]:8443
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let close = stripped
            .find(']')
            .ok_or_else(|| "неверный адрес".to_string())?;
        let host = &stripped[..close];
        let after = &stripped[close + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "неверный порт".to_string())?,
            None => 443,
        };
        (host.to_string(), port)
    } else if authority.matches(':').count() == 1 {
        let (h, p) = authority.rsplit_once(':').unwrap_or((authority, ""));
        (
            h.to_string(),
            p.parse::<u16>().map_err(|_| "неверный порт".to_string())?,
        )
    } else {
        (authority.to_string(), 443)
    };

    if host.is_empty() {
        return Err("в ссылке нет адреса".to_string());
    }
    if port == 0 {
        return Err("порт 0 не поддерживается".to_string());
    }

    // Фрагмент на сервер не уходит, для адреса он смысла не несёт.
    let path = path.split('#').next().unwrap_or("/");
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };

    Ok(Target { host, port, path })
}

/// GET по HTTPS с проверкой сертификата, без редиректов и с ограничением размера.
///
/// Транспорт — `ureq` поверх `rustls` с корневыми сертификатами `webpki-roots`.
/// Сертификат сервера проверяется всегда: подписка содержит секреты, и
/// принимать её по неподписанному каналу нельзя.
fn fetch(url: &str) -> Result<(Vec<u8>, Option<String>), String> {
    let target = parse_target(url)?;

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(FETCH_TIMEOUT)
        .timeout_read(FETCH_TIMEOUT)
        .timeout_write(FETCH_TIMEOUT)
        // Редиректы отключены: запрос не должен уйти на другой хост.
        .redirects(0)
        .user_agent("lvpn-client/0.1")
        .build();

    let response = match agent
        .get(url)
        .set("Accept", "text/plain, application/json, */*")
        .call()
    {
        Ok(response) => response,
        Err(ureq::Error::Status(code, _)) => {
            return Err(format!("провайдер вернул HTTP {code}"));
        }
        Err(ureq::Error::Transport(_)) => {
            // Текст транспорта содержит полный URL с токеном провайдера:
            // в интерфейс он попадать не должен.
            return Err(format!(
                "соединение с {}:{} не установлено",
                target.host, target.port
            ));
        }
    };

    // При `redirects(0)` библиотека возвращает 3xx как обычный ответ.
    let status = response.status();
    if !(200..300).contains(&status) {
        return Err(format!("провайдер вернул HTTP {status}"));
    }

    // profile-title — стандартный заголовок подписки: провайдер присылает
    // в нём человеческое название профиля.
    let title = response.header("profile-title").and_then(decode_title);

    let mut body = Vec::new();
    response
        .into_reader()
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| format!("чтение ответа: {e}"))?;
    if body.len() > MAX_BYTES {
        return Err("ответ подписки превышает 4 МиБ".to_string());
    }

    Ok((body, title))
}

/// Разобрать `profile-title`: часть провайдеров кодирует его в base64.
fn decode_title(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(encoded) = raw.strip_prefix("base64:") {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let bytes = STANDARD.decode(encoded.trim()).ok()?;
        let decoded = String::from_utf8_lossy(&bytes).trim().to_string();
        return if decoded.is_empty() {
            None
        } else {
            Some(decoded)
        };
    }
    Some(raw.to_string())
}

/// Вид ошибки разбора без значений полей.
///
/// `serde_json::Error::to_string()` включает само неверное значение, а оно
/// может быть секретом подписки. Здесь остаётся только категория.
fn error_kind(error: &serde_json::Error) -> &'static str {
    use serde_json::error::Category;
    match error.classify() {
        Category::Io => "ошибка чтения",
        Category::Syntax => "некорректный синтаксис",
        Category::Data => "неподходящее поле",
        Category::Eof => "неожиданный конец данных",
    }
}

/// Разобрать ответ подписки: base64 или голый список ссылок.
///
/// Возвращает массив записей в том же виде, в каком они лежат в подписке:
/// серверы собираются из vless:// ссылок с параметрами.
fn parse_servers(body: &[u8]) -> Result<Vec<Value>, String> {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();

    // Ответ может быть JSON-массивом готовых записей.
    if trimmed.starts_with('[') {
        if let Ok(value) = serde_json::from_str::<Vec<Value>>(trimmed) {
            return Ok(value);
        }
    }
    if trimmed.starts_with('{') {
        if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
            if let Some(arr) = value.get("servers").and_then(|v| v.as_array()) {
                return Ok(arr.clone());
            }
        }
    }

    // Иначе — base64 со списком ссылок.
    let decoded = decode_subscription_text(trimmed)?;
    let mut out = Vec::new();
    for (index, line) in decoded.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if let Some(server) = parse_vless(line, index) {
            out.push(server);
        }
    }
    Ok(out)
}

/// Подписка бывает закодирована base64, и внутри неё ещё раз.
fn decode_subscription_text(text: &str) -> Result<String, String> {
    use base64::{engine::general_purpose::STANDARD, Engine};

    // Уже открытый список ссылок?
    if text.contains("://") {
        return Ok(text.to_string());
    }
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = STANDARD
        .decode(&compact)
        .map_err(|_| "ответ не похож ни на список ссылок, ни на base64".to_string())?;
    let inner = String::from_utf8_lossy(&bytes).to_string();
    if inner.contains("://") {
        Ok(inner)
    } else {
        // Вложенный base64 встречается у части провайдеров.
        let compact2: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
        STANDARD
            .decode(&compact2)
            .map(|b| String::from_utf8_lossy(&b).to_string())
            .map_err(|_| "не удалось разобрать подписку".to_string())
    }
}

/// Разобрать одну ссылку vless:// в запись для конфига.
///
/// Поля приводятся к тому же каноническому виду, что и в прежней
/// реализации: `security`/`network` в нижнем регистре, IPv4-адрес без
/// квадратных скобок, повторы параметров — в одном кортеже. Иначе HMAC
/// идентификаторов не совпадёт с сохранённым и скрытие серверов перестанет
/// работать.
fn parse_vless(line: &str, index: usize) -> Option<Value> {
    let rest = line.strip_prefix("vless://")?;
    let (body, fragment) = match rest.split_once('#') {
        Some((b, f)) => (b, percent_decode(f, false)),
        None => (rest, String::new()),
    };
    let (authority, query) = match body.split_once('?') {
        Some((a, q)) => (a, q),
        None => (body, ""),
    };
    let (uuid, hostport) = match authority.split_once('@') {
        Some((u, h)) => (percent_decode(u, false).to_lowercase(), h.to_string()),
        None => return None,
    };
    if uuid.is_empty() || !is_uuid(&uuid) {
        return None;
    }

    let (raw_host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
        None => (hostport.clone(), 443),
    };
    if port == 0 {
        return None;
    }
    let host = normalize_address(&percent_decode(&raw_host, false));
    if host.is_empty() {
        return None;
    }

    // Повторы одного параметра собираются в один кортеж, как в прежнем
    // парсере; значения при этом декодируются одинаково.
    let mut grouped: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    let mut order: Vec<String> = Vec::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = percent_decode(k, true);
        let value = percent_decode(v, true);
        if !grouped.contains_key(&key) {
            order.push(key.clone());
        }
        grouped.entry(key).or_default().push(value);
    }
    order.sort();
    let params: Vec<(String, Vec<String>)> = order
        .into_iter()
        .filter_map(|key| grouped.remove(&key).map(|values| (key, values)))
        .collect();

    let first = |key: &str| -> String {
        params
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, values)| values.first())
            .cloned()
            .unwrap_or_default()
    };
    let list = |key: &str| -> Vec<String> {
        params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, values)| values.clone())
            .unwrap_or_default()
    };

    let security = {
        let value = first("security").to_lowercase();
        if value.is_empty() {
            "none".to_string()
        } else {
            value
        }
    };
    let network = {
        let value = first("type").to_lowercase();
        if value.is_empty() {
            "tcp".to_string()
        } else {
            value
        }
    };
    let encryption = {
        let value = first("encryption");
        if value.is_empty() {
            "none".to_string()
        } else {
            value
        }
    };

    Some(serde_json::json!({
        "name": fragment,
        "host": list("host"),
        "port": port,
        "protocol": "vless",
        "network": network,
        "security": security,
        "sni": first("sni"),
        "flow": first("flow"),
        "source_index": index,
        "uuid": uuid,
        "public_key": first("pbk"),
        "short_id": first("sid"),
        "fingerprint": first("fp"),
        "spider_x": first("spx"),
        "encryption": encryption,
        "packet_encoding": first("packetEncoding"),
        "path": first("path"),
        "service_name": first("serviceName"),
        "alpn": list("alpn"),
        "params": params,
        // Прежний клиент кладёт в `address` ровно хост из authority ссылки.
        "address": host,
    }))
}

fn is_uuid(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(len, part)| part.len() == *len && part.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Канонический адрес: IPv4 без скобок, домен в нижнем регистре без точки.
fn normalize_address(value: &str) -> String {
    let trimmed = value.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.parse::<std::net::IpAddr>().is_ok() {
        return unbracketed.to_string();
    }
    unbracketed.trim_end_matches('.').to_lowercase()
}

/// Процентное декодирование (имена серверов приходят в %-кодировке).
///
/// `+` превращается в пробел только в query: там это form-urlencoded.
/// В пути и фрагменте `+` — обычный символ, иначе `/a+b` превращался в `/a b`.
/// Срез `%XX` проверяется по границам UTF-8: иначе `%€` роняет процесс.
fn percent_decode(value: &str, plus_is_space: bool) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && value.is_char_boundary(i + 1)
            && value.is_char_boundary(i + 3)
        {
            let hex = &value[i + 1..i + 3];
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' && plus_is_space {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_is_extracted_from_url() {
        assert_eq!(
            host_of("https://sub.example.com/path?token=1"),
            Some("sub.example.com".to_string())
        );
        // Регрессия: URL без пути после хоста отдавал query как «хост».
        assert_eq!(
            host_of("https://example.test?token=synthetic"),
            Some("example.test".to_string())
        );
        assert_eq!(
            host_of("https://example.test#frag"),
            Some("example.test".to_string())
        );
        assert_eq!(
            host_of("https://example.com:8443/x"),
            Some("example.com".to_string())
        );
        assert_eq!(host_of("ftp://x"), None);
    }

    #[test]
    fn percent_decoding_restores_russian() {
        // %D0%AD%D1%81%D1%82 = "Эст"
        assert_eq!(percent_decode("%D0%AD%D1%81%D1%82", false), "Эст");
    }

    #[test]
    fn percent_decoding_survives_non_ascii_after_percent() {
        // Срез %XX не должен попадать внутрь многобайтного символа.
        assert_eq!(percent_decode("%€", false), "%€");
        assert_eq!(percent_decode("%你", true), "%你");
    }

    #[test]
    fn vless_link_is_parsed_with_params() {
        let line = "vless://11111111-1111-1111-1111-111111111111@Example.COM.:443?type=TCP&security=REALITY&pbk=KEY&sid=ab&fp=chrome&sni=example.com#%D0%A2%D0%B5%D1%81%D1%82";
        let parsed = parse_vless(line, 0).expect("разбор");
        assert_eq!(parsed["sni"], "example.com");
        assert_eq!(parsed["security"], "reality");
        assert_eq!(parsed["network"], "tcp");
        assert_eq!(parsed["public_key"], "KEY");
        assert_eq!(parsed["address"], "example.com");
        assert_eq!(parsed["name"], "Тест");
        assert_eq!(parsed["port"], 443);
    }

    #[test]
    fn repeated_params_are_grouped_and_sorted() {
        let line = "vless://11111111-1111-1111-1111-111111111111@h.example:443?b=2&a=1&a=3";
        let parsed = parse_vless(line, 0).expect("разбор");
        assert_eq!(
            parsed["params"],
            serde_json::json!([["a", ["1", "3"]], ["b", ["2"]]])
        );
    }

    #[test]
    fn link_with_control_characters_is_rejected() {
        // Инъекция заголовков через CRLF в пути должна отсекаться до сети.
        let crlf = format!("https://example.com/a{}X-Evil: 1", "\r\n");
        assert!(parse_target(&crlf).is_err());
        assert!(parse_target("https://example.com/a\tb").is_err());
        assert!(parse_target("https://example.com/a b").is_err());
        assert!(parse_target("http://example.com/").is_err());
        assert!(parse_target("https://user:pass@example.com/").is_err());
        assert!(parse_target("https://example.com:0/").is_err());
        assert!(parse_target("https://[::1]:8443/x").is_ok());
    }

    #[test]
    fn link_is_split_into_host_port_and_path() {
        let target = parse_target("https://sub.example.com/path?token=1#frag").unwrap();
        assert_eq!(target.host, "sub.example.com");
        assert_eq!(target.port, 443);
        assert_eq!(target.path, "/path?token=1");
        assert_eq!(parse_target("https://example.com:8443").unwrap().path, "/");
    }

    #[test]
    fn plain_list_without_base64_is_accepted() {
        let body = b"vless://11111111-1111-1111-1111-111111111111@h.example:443?security=tls&sni=h.example#One";
        let servers = parse_servers(body).expect("разбор");
        assert_eq!(servers.len(), 1);
    }

    #[test]
    fn base64_subscription_is_decoded() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let inner = "vless://11111111-1111-1111-1111-111111111111@h.example:443?security=tls#One";
        let encoded = STANDARD.encode(inner.as_bytes());
        let servers = parse_servers(encoded.as_bytes()).expect("разбор");
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0]["address"], "h.example");
    }

    #[test]
    fn plus_is_literal_in_path_and_space_in_query() {
        assert_eq!(
            parse_target("https://sub.example.com/a+b?x=1+2")
                .unwrap()
                .path,
            "/a+b?x=1+2"
        );
        assert_eq!(percent_decode("a+b", false), "a+b");
        assert_eq!(percent_decode("a+b", true), "a b");
    }

    #[test]
    fn path_is_decoded_exactly_once() {
        // `path` берётся из уже декодированных params: повторное декодирование
        // превращало %252F в «/» вместо «%2F».
        let line =
            "vless://11111111-1111-1111-1111-111111111111@h.example:443?type=ws&path=%252Fws";
        let parsed = parse_vless(line, 0).expect("разбор");
        assert_eq!(parsed["path"], "%2Fws");
    }

    #[test]
    fn provider_values_do_not_leak_into_error_text() {
        // Значение неверного типа не должно попадать в текст ошибки.
        let value = serde_json::json!({"name": "x", "port": "SECRET-TOKEN-VALUE"});
        let err = serde_json::from_value::<servers::RawServer>(value).unwrap_err();
        let message = format!("запись подписки №1 не разобрана: {}", error_kind(&err));
        assert!(!message.contains("SECRET-TOKEN-VALUE"), "{message}");
    }

    #[test]
    fn http_url_is_rejected() {
        // Проверка ссылки идёт до сети, поэтому вкладка тут не важна.
        assert!(run(Job::ImportUrl(
            "http://insecure/x".into(),
            crate::tabs::DEFAULT_ID.to_string()
        ))
        .is_err());
    }
}
