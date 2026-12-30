//! Управление процессом ядра Xray.
//!
//! Опасное место: чужой процесс останавливать нельзя, конфиг нельзя оставлять
//! недописанным, а сбойный запуск не должен отнимать интернет. Порядок проверок:
//!
//! 1. хеш `lvpn-core.exe` совпадает с закреплённым;
//! 2. `run -test -c` принимает кандидатский конфиг;
//! 3. процесс запускается с ЛОГОМ, а не в пустоту;
//! 4. появляется listener на нашем порту;
//! 5. остановка — только по живому child-хендлу после сверки пути.
//!
//! Владение процессом: `RunningEngine` останавливает ядро и в `Drop`, поэтому
//! ошибка или отмена на любом шаге после запуска не оставляет ядро работать
//! без владельца.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// Закреплённый хеш ядра: SHA-256 от содержимого `lvpn-core.exe`.
///
/// Клиент отказывается запускать ядро с другим хешем, поэтому имя файла ни на
/// что не влияет. Пиннинг нужен именно из-за этого: рядом в системе могут
/// лежать другие сборки Xray, и запуск «не того» бинарника с теми же правами
/// недопустим.
pub const ENGINE_SHA256: &str = "ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb";

pub const HEALTH_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug)]
pub enum EngineError {
    NotFound(String),
    BadHash(String),
    ConfigRejected(String),
    StartFailed(String),
    NotListening(String),
    ForeignProcess(String),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineError::NotFound(m) => write!(f, "ядро не найдено: {m}"),
            EngineError::BadHash(m) => write!(f, "хеш ядра не совпадает: {m}"),
            EngineError::ConfigRejected(m) => write!(f, "ядро отклонило конфигурацию: {m}"),
            EngineError::StartFailed(m) => write!(f, "ядро не запустилось: {m}"),
            EngineError::NotListening(m) => write!(f, "ядро не открыло порт: {m}"),
            EngineError::ForeignProcess(m) => write!(f, "чужой процесс: {m}"),
        }
    }
}

/// Пути, с которыми работает менеджер.
#[derive(Debug, Clone)]
pub struct EnginePaths {
    pub executable: PathBuf,
    pub config: PathBuf,
    pub log: PathBuf,
}

impl EnginePaths {
    /// Путь к ядру и рабочие файлы берутся из проекта панели: тот же бинарник
    /// и то же место для конфига, чтобы клиенты не расходились.
    pub fn resolve(project_root: &Path) -> Self {
        let home = std::env::var("USERPROFILE").unwrap_or_default();
        let run_dir = Path::new(&home)
            .join(".local-share")
            .join("local-vpn")
            .join("run");
        Self {
            executable: project_root
                .join(".cache")
                .join("extracted")
                .join("xray-26.12.22")
                .join("lvpn-core.exe"),
            config: run_dir.join("xray.json"),
            log: run_dir.join("xray.log"),
        }
    }

    /// Каталог ядра: оттуда Xray берёт `geoip.dat` и `geosite.dat`.
    fn engine_dir(&self) -> Option<&Path> {
        self.executable.parent()
    }
}

fn sha256_file(path: &Path) -> Result<String, EngineError> {
    let data = std::fs::read(path).map_err(|e| EngineError::NotFound(e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    Ok(format!("{:x}", hasher.finalize()))
}

/// Проверить, что наш бинарник — именно наш: по содержимому, не по имени.
pub fn verify_executable(path: &Path) -> Result<(), EngineError> {
    if !path.exists() {
        return Err(EngineError::NotFound(path.display().to_string()));
    }
    let actual = sha256_file(path)?;
    if actual != ENGINE_SHA256 {
        return Err(EngineError::BadHash(format!(
            "ожидался {ENGINE_SHA256}, получен {actual}"
        )));
    }
    Ok(())
}

/// Проверить конфиг штатным способом самого ядра.
///
/// `run -test -c` разбирает конфиг и завершается без запуска. Это дешевле и
/// точнее любой собственной валидации: принимает только то, что ядро реально
/// поймёт. Рабочий каталог — папка ядра, иначе `geosite.dat` не найдётся.
pub fn check_config(executable: &Path, config: &Path) -> Result<(), EngineError> {
    let mut command = crate::sysinfo::hidden_command(executable);
    command.args(["run", "-test", "-c"]).arg(config);
    if let Some(dir) = executable.parent() {
        command.current_dir(dir);
    }

    // Блокирующий `output()` мог висеть неограниченно: отмена кнопкой и
    // выход приложения его не прерывали. Запускаем и ждём с пределом.
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| EngineError::ConfigRejected(e.to_string()))?;

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(EngineError::ConfigRejected(
                        "проверка конфигурации не завершилась за 20 секунд".to_string(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                return Err(EngineError::ConfigRejected(e.to_string()));
            }
        }
    }

    let output = child
        .wait_with_output()
        .map_err(|e| EngineError::ConfigRejected(e.to_string()))?;
    if output.status.success() {
        return Ok(());
    }
    // Сообщение ядра содержит путь и причину; секретов в нём нет.
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = if stderr.trim().is_empty() {
        stdout
    } else {
        stderr
    };
    Err(EngineError::ConfigRejected(
        detail
            .lines()
            .rfind(|l| !l.trim().is_empty())
            .unwrap_or("причина неизвестна")
            .trim()
            .to_string(),
    ))
}

/// Записать конфиг атомарно: сбой записи не должен оставить половину файла.
///
/// Временный файл уникален для процесса: два экземпляра не должны
/// перезаписывать чужой `.candidate` и гоняться при `rename`.
pub fn write_config_atomic(path: &Path, data: &[u8]) -> Result<(), EngineError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| EngineError::StartFailed(e.to_string()))?;
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("json.candidate-{}-{stamp}", std::process::id()));
    {
        let mut file =
            std::fs::File::create(&tmp).map_err(|e| EngineError::StartFailed(e.to_string()))?;
        if let Err(e) = file.write_all(data).and_then(|_| file.flush()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(EngineError::StartFailed(e.to_string()));
        }
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        // Не оставляем мусор рядом с рабочим конфигом.
        let _ = std::fs::remove_file(&tmp);
        return Err(EngineError::StartFailed(e.to_string()));
    }
    Ok(())
}

/// Сохранить прежний рабочий конфиг рядом перед перезаписью.
pub fn backup_config(path: &Path) -> Option<PathBuf> {
    if !path.exists() {
        return None;
    }
    let backup = path.with_extension("json.previous");
    std::fs::copy(path, &backup).ok().map(|_| backup)
}

/// Вернуть прежний конфиг, если новый не прошёл проверку.
pub fn restore_config(path: &Path) -> bool {
    let backup = path.with_extension("json.previous");
    if !backup.exists() {
        return false;
    }
    std::fs::copy(&backup, path).is_ok()
}

/// Порт слушает кто-то?
pub fn port_is_listening(port: u16) -> bool {
    // Пробный connect — самый надёжный способ: он не зависит от локали,
    // кодировки и формата вывода netstat.
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(250),
    )
    .is_ok()
}

/// PID процесса, слушающего `127.0.0.1:port`, по выводу `netstat -ano`.
///
/// Сравнение точное: адрес и порт разбираются как endpoint, а не ищутся
/// подстрокой. Иначе поиск порта `1876` совпал бы с `127.0.0.1:18765`.
pub fn listener_pid(text: &str, port: u16) -> Option<u32> {
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        if !fields[0].eq_ignore_ascii_case("TCP") {
            continue;
        }
        if !fields[3].eq_ignore_ascii_case("LISTENING") {
            continue;
        }
        let Some((ip, raw_port)) = fields[1].rsplit_once(':') else {
            continue;
        };
        let Ok(found_port) = raw_port.parse::<u16>() else {
            continue;
        };
        if found_port != port || ip != "127.0.0.1" {
            continue;
        }
        if let Ok(pid) = fields[4].parse::<u32>() {
            return Some(pid);
        }
    }
    None
}

/// Запущенное ядро под нашим управлением.
///
/// Ядро останавливается и в `stop()`, и в `Drop`: если между запуском и
/// успешным возвратом из `do_connect` случилась ошибка или отмена, процесс
/// не останется жить без владельца.
pub struct RunningEngine {
    child: Option<Child>,
    pub pid: u32,
    pub port: u16,
    executable: PathBuf,
    /// Ядро поднимало TUN: только тогда при остановке снимаем адаптер.
    owns_tun: bool,
    /// Адаптеры, созданные этим запуском (появлялись после снимка `before`).
    tun_adapters: Vec<String>,
    /// Адаптеры, существовавшие до запуска: по ним вычисляются новые.
    tun_baseline: Vec<String>,
    stopped: bool,
}

impl RunningEngine {
    /// Остановить только свой процесс.
    pub fn stop(mut self) -> Result<(), EngineError> {
        self.shutdown(true)
    }

    fn shutdown(&mut self, wait_for_exit: bool) -> Result<(), EngineError> {
        if self.stopped {
            return Ok(());
        }
        self.stopped = true;

        let mut problems: Vec<String> = Vec::new();

        let foreign = process_executable(self.pid)
            .filter(|found| !paths_equal(found, &self.executable))
            .map(|p| p.display().to_string());

        if let Some(mut child) = self.child.take() {
            // Ошибки завершения раньше подавлялись: UI получал успех, а
            // процесс оставался жить. Теперь они попадают в результат.
            if let Err(e) = child.kill() {
                if process_alive(self.pid) {
                    problems.push(format!("процесс не завершён: {e}"));
                }
            }
            if let Err(e) = child.wait() {
                problems.push(format!("ожидание завершения: {e}"));
            }
        }

        if wait_for_exit {
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline && process_alive(self.pid) {
                std::thread::sleep(Duration::from_millis(50));
            }
            if process_alive(self.pid) {
                problems.push(format!("процесс {} жив после остановки", self.pid));
            }
        }

        // TerminateProcess не даёт Xray выполнить Close(), поэтому маршрут
        // 0.0.0.0/0 мог остаться и увести весь трафик в мёртвый адаптер.
        // Трогаем только адаптеры, созданные этим запуском.
        if self.owns_tun {
            // Адаптер появляется через 1–3 секунды после старта, поэтому
            // считаем «новые» в момент остановки, а не в момент запуска.
            let mut adapters = new_tun_adapters(&self.tun_baseline);
            // Плюс то, что уже было зафиксировано при запуске.
            for name in &self.tun_adapters {
                if !adapters.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                    adapters.push(name.clone());
                }
            }
            cleanup_tun_except(Some(self.port), &adapters);
        }

        if let Some(path) = foreign {
            problems.push(format!("PID {} — это {path}, а не наше ядро", self.pid));
        }

        if problems.is_empty() {
            Ok(())
        } else {
            Err(EngineError::StartFailed(problems.join("; ")))
        }
    }
}

impl Drop for RunningEngine {
    fn drop(&mut self) {
        // Страховка: ошибка в любом месте после запуска не оставит ядро жить.
        let _ = self.shutdown(false);
    }
}

/// Убрать адаптеры и маршруты именно этого экземпляра.
///
/// `our_adapters` — точные имена адаптеров, которые были созданы за время
/// этого запуска и ещё не существовали до него. Раньше очистка брала все
/// адаптеры с префиксом `lvpn-tun` и могла снести адаптер чужого экземпляра,
/// у которого другой порт. Проверка порта остаётся дополнительной защитой.
pub fn cleanup_tun_except(our_port: Option<u16>, our_adapters: &[String]) {
    if our_adapters.is_empty() {
        return;
    }

    if let Some(port) = our_port {
        if port_is_listening(port) {
            return;
        }
    }

    for name in our_adapters {
        // 1. Маршрут по умолчанию с нашего адаптера: без этого трафик уходит
        //    в никуда и интернет пропадает.
        crate::sysinfo::remove_our_default_routes(name);

        // 2. Сам адаптер: Xray обычно удаляет его сам, но при жёстком
        //    завершении он остаётся висеть. Своего API в Win32 для этого нет.
        let _ = crate::sysinfo::hidden_command("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "Remove-NetAdapter -Name '{name}' -Confirm:$false \
                     -ErrorAction SilentlyContinue"
                ),
            ])
            .stdin(Stdio::null())
            .output();
    }
}

/// Снять остатки TUN после аварийного выхода, когда точный список адаптеров
/// этого запуска неизвестен.
///
/// Чистим по префиксу только при двух условиях: на нашем порту никто не
/// слушает AND не осталось ни одного живого `lvpn-core.exe`. Иначе можно
/// снести адаптер работающего второго экземпляра.
pub fn cleanup_orphan_tun(our_port: Option<u16>, executable: &Path) {
    if let Some(port) = our_port {
        if port_is_listening(port) {
            return;
        }
    }
    if any_live_engine(executable) {
        return;
    }
    let ours = existing_tun_adapters();
    cleanup_tun_except(None, &ours);
}

/// Жив ли хоть один процесс нашего ядра.
fn any_live_engine(executable: &Path) -> bool {
    crate::sysinfo::processes_named("lvpn-core.exe")
        .into_iter()
        .any(|pid| {
            process_executable(pid)
                .map(|found| paths_equal(&found, executable))
                .unwrap_or(false)
        })
}

/// Текущие имена адаптеров с нашим префиксом.
///
/// Снимок берётся ДО запуска ядра: адаптеры, появившиеся позже, принадлежат
/// этому запуску, а существовавшие ранее — нет.
pub fn existing_tun_adapters() -> Vec<String> {
    crate::sysinfo::adapters()
        .into_iter()
        .map(|a| a.name)
        .filter(|n| {
            n.to_lowercase()
                .starts_with(crate::config::TUN_INTERFACE_NAME)
        })
        .collect()
}

/// Адаптеры, появившиеся после снимка `before`: созданы этим запуском.
pub fn new_tun_adapters(before: &[String]) -> Vec<String> {
    crate::sysinfo::adapters()
        .into_iter()
        .map(|a| a.name)
        .filter(|n| {
            n.to_lowercase()
                .starts_with(crate::config::TUN_INTERFACE_NAME)
        })
        .filter(|n| !before.iter().any(|old| old.eq_ignore_ascii_case(n)))
        .collect()
}

fn paths_equal(left: &Path, right: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().replace('\\', "/").to_lowercase();
    norm(left) == norm(right)
}

/// Путь процесса: нативный QueryFullProcessImageNameW вместо PowerShell.
fn process_executable(pid: u32) -> Option<PathBuf> {
    crate::sysinfo::process_path(pid)
}

fn process_alive(pid: u32) -> bool {
    crate::sysinfo::process_alive(pid)
}

/// Запуск с возможностью отмены: флаг проверяется в ожидании порта,
/// чтобы пользователь мог прервать процесс, не дожидаясь таймаута.
///
/// `owns_tun` — ядро поднимает TUN и при остановке требует очистки адаптера.
pub fn start_with_cancel(
    paths: &EnginePaths,
    port: u16,
    owns_tun: bool,
    mut on_progress: impl FnMut(&str),
    cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
) -> Result<RunningEngine, EngineError> {
    verify_executable(&paths.executable)?;
    on_progress("хеш ядра совпал");

    if let Some(parent) = paths.log.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.log)
        .map_err(|e| EngineError::StartFailed(format!("лог недоступен: {e}")))?;
    let log_err = log
        .try_clone()
        .map_err(|e| EngineError::StartFailed(e.to_string()))?;

    let mut command = crate::sysinfo::hidden_command(&paths.executable);
    command.args(["run", "-c"]).arg(&paths.config);
    if let Some(dir) = paths.engine_dir() {
        command.current_dir(dir);
    }

    // Снимок существующих TUN-адаптеров ДО запуска. Всё, что появится после,
    // создано этим ядром — только это и можно снимать при откате.
    let before_adapters = if owns_tun {
        existing_tun_adapters()
    } else {
        Vec::new()
    };

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|e| EngineError::StartFailed(e.to_string()))?;
    let pid = child.id();
    on_progress(&format!("процесс запущен, PID {pid}"));

    // Останавливает child и снимает адаптеры, созданные этим запуском.
    // Такой же путь нужен при отмене и таймауте: раньше там оставался только
    // `kill`, и созданный ядром TUN мог пережить неудачный запуск.
    let abort = |child: &mut Child| {
        let _ = child.kill();
        let _ = child.wait();
        if owns_tun {
            let created = new_tun_adapters(&before_adapters);
            // Порт уже закрыт или закрывается: проверка порта не нужна.
            cleanup_tun_except(None, &created);
        }
    };

    let deadline = Instant::now() + HEALTH_TIMEOUT;
    while Instant::now() < deadline {
        if let Some(flag) = &cancel {
            if flag.load(std::sync::atomic::Ordering::SeqCst) {
                abort(&mut child);
                return Err(EngineError::StartFailed("отменено".to_string()));
            }
        }
        if !process_alive(pid) {
            // Процесс мог успеть создать адаптер перед падением.
            abort(&mut child);
            return Err(EngineError::StartFailed(format!(
                "процесс {pid} завершился сразу после запуска; лог: {}",
                paths.log.display()
            )));
        }
        if port_is_listening(port) {
            // Порт слушает кто-то. Проверяем, что это именно наш child:
            // иначе готовность доказывал бы посторонний процесс.
            match listener_pid_by_netstat(port) {
                Some(owner) if owner == pid => {}
                // Чужой владелец порта: ядро не поднялось как надо.
                Some(owner) => {
                    abort(&mut child);
                    return Err(EngineError::ForeignProcess(format!(
                        "порт {port} слушает PID {owner}, а не наш {pid}"
                    )));
                }
                // netstat не дал ответа: не гасим рабочий процесс зря.
                None => {}
            }
            on_progress(&format!("порт {port} слушает"));
            return Ok(RunningEngine {
                child: Some(child),
                pid,
                port,
                executable: paths.executable.clone(),
                owns_tun,
                tun_adapters: Vec::new(),
                tun_baseline: before_adapters,
                stopped: false,
            });
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    // Порт не открылся: процесс нельзя оставлять висеть.
    abort(&mut child);
    Err(EngineError::NotListening(format!(
        "порт {port} не открылся за {} секунд",
        HEALTH_TIMEOUT.as_secs()
    )))
}

/// PID процесса, слушающего loopback-порт, через `netstat`.
fn listener_pid_by_netstat(port: u16) -> Option<u32> {
    let output = crate::sysinfo::hidden_command("netstat")
        .args(["-ano"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    listener_pid(&text, port)
}

/// Кто сейчас держит наш порт — наше ядро, чужой процесс или никто.
#[derive(Debug, Clone, PartialEq)]
pub enum ListenerState {
    None,
    Ours,
    Foreign,
}

pub fn listener_state(port: u16, executable: &Path) -> ListenerState {
    if !port_is_listening(port) {
        return ListenerState::None;
    }
    let output = crate::sysinfo::hidden_command("netstat")
        .args(["-ano"])
        .output();
    let Ok(output) = output else {
        return ListenerState::Foreign;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let Some(pid) = listener_pid(&text, port) else {
        return ListenerState::Foreign;
    };
    match process_executable(pid) {
        Some(exe) if paths_equal(&exe, executable) => ListenerState::Ours,
        _ => ListenerState::Foreign,
    }
}

/// Корень, относительно которого ищется ядро и датасеты.
///
/// Порядок: переменная `LVPN_PROJECT_ROOT` → каталог исполняемого файла →
/// текущий каталог. Переменная удобна для переносимой установки, когда ядро
/// лежит отдельно от клиента; без неё клиент считает корнем свою папку и
/// ожидает рядом `.cache/extracted/xray-<версия>/lvpn-core.exe`.
pub fn default_project_root() -> PathBuf {
    if let Ok(root) = std::env::var("LVPN_PROJECT_ROOT") {
        let root = root.trim();
        if !root.is_empty() {
            return PathBuf::from(root);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.to_path_buf();
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Корень для интеграционных тестов.
    ///
    /// `default_project_root()` берёт папку текущего процесса, а у тестов
    /// это `target\release\build\<hash>\out` — ядро там не лежит. Кроме
    /// того, разрешено переопределить переменной `LVPN_TEST_ROOT`, чтобы
    /// прогнать тесты против установленного клиента.
    fn test_root() -> PathBuf {
        if let Ok(root) = std::env::var("LVPN_TEST_ROOT") {
            if !root.trim().is_empty() {
                return PathBuf::from(root.trim());
            }
        }
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    #[test]
    fn hash_of_missing_file_is_an_error() {
        let err = verify_executable(Path::new("C:/no/such/lvpn-core.exe")).unwrap_err();
        assert!(matches!(err, EngineError::NotFound(_)));
    }

    /// Требует установленного ядра. Помечен `ignore`, а не проверкой
    /// `if exists`: иначе тест молча проходил бы на машине без ядра и
    /// создавал видимость проверки. Запуск: `cargo test -- --ignored`.
    #[test]
    #[ignore = "нужно ядро lvpn-core.exe в .cache/extracted/xray-26.12.22"]
    fn real_engine_matches_pinned_hash() {
        // Проверка на живой системе: без совпадения хеша клиент не должен
        // запускать ядро вовсе.
        let paths = EnginePaths::resolve(&test_root());
        assert!(
            paths.executable.exists(),
            "ядро не найдено: {}. Укажи корень через LVPN_TEST_ROOT",
            paths.executable.display()
        );
        verify_executable(&paths.executable).expect("хеш ядра должен совпадать");
    }

    /// Требует установленного ядра: спавнит процесс и ждёт его ответа.
    #[test]
    #[ignore = "нужно ядро lvpn-core.exe в .cache/extracted/xray-26.12.22"]
    fn conflicting_config_is_rejected_by_engine() {
        let paths = EnginePaths::resolve(&test_root());
        assert!(
            paths.executable.exists(),
            "ядро не найдено: {}. Укажи корень через LVPN_TEST_ROOT",
            paths.executable.display()
        );
        let bad = std::env::temp_dir().join("lvpn_bad_config.json");
        std::fs::write(&bad, br#"{"inbounds":[{"protocol":"nope"}]}"#).unwrap();
        let result = check_config(&paths.executable, &bad);
        let _ = std::fs::remove_file(&bad);
        assert!(result.is_err(), "ядро должно отвергнуть такой конфиг");
    }

    #[test]
    fn atomic_write_leaves_complete_file() {
        let dir = std::env::temp_dir().join("lvpn_atomic_test");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("cfg.json");
        write_config_atomic(&path, br#"{"ok":true}"#).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), br#"{"ok":true}"#);
        assert!(!dir.join("cfg.json.candidate").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn free_port_has_no_listener() {
        // Порт 1 на loopback почти всегда свободен.
        assert_eq!(
            listener_state(1, Path::new("C:/none.exe")),
            ListenerState::None
        );
    }

    #[test]
    fn listener_pid_matches_full_endpoint_only() {
        // Строка с портом 18765 не должна совпадать с поиском 1876/8765.
        let text = "  TCP    127.0.0.1:18765      0.0.0.0:0      LISTENING       4242\r\n";
        assert_eq!(listener_pid(text, 18765), Some(4242));
        assert_eq!(listener_pid(text, 1876), None);
        assert_eq!(listener_pid(text, 8765), None);
        // Listener на другом адресе — не наш loopback-порт.
        let foreign = "  TCP    0.0.0.0:18765          0.0.0.0:0      LISTENING       77\r\n";
        assert_eq!(listener_pid(foreign, 18765), None);
    }
}
