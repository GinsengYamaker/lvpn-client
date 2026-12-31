//! Управление подключением из интерфейса: рабочий поток, состояния, откат.
//!
//! Окно не должно замирать: запуск ядра занимает секунды, а откат после
//! неудачного свапа — до двадцати. Поэтому вся работа идёт в отдельном
//! потоке, а интерфейс только читает состояние и перерисовывается.

use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};

use crate::config::{self, ConfigOptions};
use crate::engine::{self, EnginePaths, ListenerState, RunningEngine};
use crate::servers::RawServer;
use crate::store;

/// Что делает клиент прямо сейчас.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Phase {
    #[default]
    Idle,
    /// Готовим конфиг и проверяем его ядром.
    Preparing,
    /// Запускаем процесс.
    Starting,
    /// Останавливаем.
    Stopping,
}

impl Phase {
    pub fn is_busy(&self) -> bool {
        !matches!(self, Phase::Idle)
    }

    pub fn label(&self) -> &'static str {
        match self {
            Phase::Idle => "",
            Phase::Preparing => "готовлю конфигурацию…",
            Phase::Starting => "запускаю ядро…",
            Phase::Stopping => "останавливаю…",
        }
    }
}

/// Состояние подключения, общее между потоком и окном.
#[derive(Default, Clone)]
pub struct ConnectionState {
    /// Запрошена отмена текущей операции.
    pub cancelling: bool,
    pub phase: Phase,
    pub message: String,
    pub error: Option<String>,
    pub active_name: Option<String>,
    pub active_index: Option<usize>,
    pub running: bool,
}

#[derive(Clone, Default)]
pub struct Connection(Arc<Mutex<ConnectionState>>);

impl Connection {
    pub fn snapshot(&self) -> ConnectionState {
        self.0
            .lock()
            .map(|s| ConnectionState {
                cancelling: s.cancelling,
                phase: s.phase.clone(),
                message: s.message.clone(),
                error: s.error.clone(),
                active_name: s.active_name.clone(),
                active_index: s.active_index,
                running: s.running,
            })
            .unwrap_or_default()
    }

    fn update(&self, f: impl FnOnce(&mut ConnectionState)) {
        if let Ok(mut state) = self.0.lock() {
            f(&mut state);
        }
    }

    pub fn is_busy(&self) -> bool {
        self.0.lock().map(|s| s.phase.is_busy()).unwrap_or(false)
    }
}

/// Ход операции для интерфейса.
enum Event {
    Progress(String),
    Done(String),
}

/// Рабочий поток держит запущенное ядро и получает команды.
pub struct Controller {
    pub state: Connection,
    /// Канал команд. `Option` — чтобы в `Drop` его можно было закрыть ДО
    /// ожидания потока: без явного закрытия рабочий поток навсегда остаётся
    /// в `recv()`, и `join()` висит вечно. Поля структуры уничтожаются уже
    /// после `drop()`, поэтому надеяться на автоматическое закрытие канала
    /// нельзя — процесс висел после закрытия окна.
    commands: Option<Sender<Command>>,
    /// Флаг отмены: рабочий поток проверяет его между шагами.
    cancel: Arc<std::sync::atomic::AtomicBool>,
    /// Handle рабочего потока: ждём его при выходе, чтобы очистка успела.
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for Controller {
    fn drop(&mut self) {
        // Порядок важен: сначала закрываем канал, и только потом ждём поток.
        //
        // `Sender` живёт в этой же структуре, и его собственный `Drop` идёт
        // ПОСЛЕ нашего — значит в момент `join()` канал был бы ещё открыт,
        // `recv()` не вернулся бы никогда, и приложение зависало при выходе.
        // Закрытие канала здесь будит рабочий поток, он выходит из цикла и
        // гасит ядро; `join` завершается за время очистки, а не за вечность.
        self.commands = None;
        // Отмена на случай, если поток сейчас не в `recv`, а в долгой
        // операции: подключение проверяет флаг между шагами.
        self.cancel.store(true, std::sync::atomic::Ordering::SeqCst);

        let handle = self.worker.lock().ok().and_then(|mut slot| slot.take());
        if let Some(handle) = handle {
            // Ожидание с пределом: рабочий поток может зависнуть в очистке
            // (например, на `Remove-NetAdapter`). Закрытие окна не должно
            // ждать его вечно — иначе приложение висит без окна.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(12);
            while std::time::Instant::now() < deadline {
                if handle.is_finished() {
                    let _ = handle.join();
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            // Поток не уложился: не ждём его. Ядро он гасит сам, а процесс
            // завершится вместе с основным потоком.
        }
    }
}

enum Command {
    Connect(Box<RawServer>, usize, ConfigOptions, String),
    Disconnect,
    /// Немедленно погасить наше ядро по порту, не дожидаясь команд потока.
    ForceStop,
}

impl Controller {
    /// Создать контроллер. Поток живёт всё время работы приложения.
    pub fn spawn(ctx: eframe::egui::Context) -> Self {
        let state = Connection::default();
        let (tx, rx) = channel::<Command>();
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let handle = {
            let state = state.clone();
            let cancel = Arc::clone(&cancel);
            std::thread::spawn(move || worker(rx, state, ctx, cancel))
        };

        Controller {
            state,
            commands: Some(tx),
            cancel,
            worker: Mutex::new(Some(handle)),
        }
    }

    /// Отправить команду рабочему потоку.
    ///
    /// `Err` возвращается, если поток уже завершился. Отдельный метод нужен
    /// из-за `Option`: в `Drop` канал закрывается намеренно, и обращения к
    /// нему после этого должны давать ошибку, а не панику.
    fn send(&self, command: Command) -> Result<(), ()> {
        match &self.commands {
            Some(tx) => tx.send(command).map_err(|_| ()),
            None => Err(()),
        }
    }

    pub fn connect(
        &self,
        server: RawServer,
        index: usize,
        options: ConfigOptions,
        display_name: String,
    ) {
        if self.state.is_busy() {
            return;
        }
        self.cancel
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.state.update(|s| {
            s.phase = Phase::Preparing;
            s.message = "готовлю конфигурацию…".to_string();
            s.error = None;
            s.cancelling = false;
        });
        let _ = self.send(Command::Connect(
            Box::new(server),
            index,
            options,
            display_name,
        ));
    }

    /// Прервать идущее подключение.
    ///
    /// Рабочий поток проверяет флаг между шагами и на каждом шаге ожидания,
    /// поэтому отмена срабатывает за доли секунды, а не по истечении таймаута.
    pub fn cancel(&self) {
        self.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
        self.state.update(|s| {
            s.cancelling = true;
            s.message = "отменяю…".to_string();
        });
    }

    /// Показать промежуточное сообщение, не начиная операцию.
    pub fn state_progress(&self, message: String) {
        self.state.update(|s| {
            s.message = message;
            s.error = None;
        });
    }

    /// Показать ошибку, не запуская операцию: проверки до старта.
    pub fn state_error(&self, message: String) {
        self.state.update(|s| {
            s.error = Some(message);
            s.message = String::new();
            s.running = false;
            s.phase = Phase::Idle;
        });
    }

    /// Аварийная остановка ядра: вызывается при выходе, когда обычный
    /// `disconnect` не успел. Ищет процесс по порту и гасит только своё.
    ///
    /// Сама работа НЕ выполняется здесь. Раньше `force_stop` шёл с потока
    /// интерфейса: `listener_state`, ожидание закрытия порта до 10 секунд и
    /// `powershell Remove-NetAdapter` выполнялись прямо в обработке трея.
    /// Если что-то из этого зависало, окно и значок в трее умирали навсегда:
    /// процесс жив, CPU ноль, меню не открывается. Теперь работу выполняет
    /// рабочий поток, а интерфейс только отдаёт команду.
    pub fn force_stop(&self) {
        self.state.update(|s| {
            s.running = false;
            s.phase = Phase::Idle;
        });
        // Команда уходит в рабочий поток. Если канал уже закрыт (поток
        // завершился), гасим ядро отдельным потоком: интерфейс не должен
        // ждать очистку даже в этом случае.
        if self.send(Command::ForceStop).is_err() {
            std::thread::spawn(|| {
                let paths = EnginePaths::resolve(&engine::default_project_root());
                let port = socks_port();
                if let ListenerState::Ours = engine::listener_state(port, &paths.executable) {
                    let _ = stop_ours(&paths, port);
                }
                engine::cleanup_orphan_tun(Some(port), &paths.executable);
            });
        }
    }

    pub fn disconnect(&self) {
        if self.state.is_busy() {
            return;
        }
        self.state.update(|s| {
            s.phase = Phase::Stopping;
            s.message = "останавливаю…".to_string();
        });
        let _ = self.send(Command::Disconnect);
    }
}

/// Порт SOCKS из настроек: аварийные проверки должны смотреть на тот же
/// порт, который реально использует ядро, а не на константу.
fn socks_port() -> u16 {
    store::app_settings()
        .map(|s| s.socks_port)
        .unwrap_or_else(|_| store::AppSettings::default().socks_port)
}

/// Поток управления: живёт, пока жив канал команд.
fn worker(
    rx: Receiver<Command>,
    state: Connection,
    ctx: eframe::egui::Context,
    cancel: Arc<std::sync::atomic::AtomicBool>,
) {
    let paths = EnginePaths::resolve(&engine::default_project_root());
    let mut running: Option<RunningEngine> = None;
    let mut active_name: Option<String> = None;
    let mut active_index: Option<usize> = None;

    // Начальное состояние: если порт уже держит наше ядро (запущено прошлым
    // сеансом или вручную), показываем это как подключённое.
    if engine::listener_state(socks_port(), &paths.executable) == ListenerState::Ours {
        state.update(|s| {
            s.running = true;
            s.message = "ядро уже запущено".to_string();
        });
    }

    while let Ok(command) = rx.recv() {
        match command {
            Command::Connect(server, index, options, display_name) => {
                let (tx, progress_rx) = channel::<Event>();
                let state_clone = state.clone();
                let ctx_clone = ctx.clone();
                let paths_clone = paths.clone();

                // Прогресс показываем сразу, не дожидаясь конца операции.
                let pump = {
                    let state = state_clone.clone();
                    let ctx = ctx_clone.clone();
                    std::thread::spawn(move || {
                        for event in progress_rx {
                            match event {
                                Event::Progress(msg) => state.update(|s| {
                                    s.message = msg;
                                    s.phase = Phase::Starting;
                                }),
                                Event::Done(name) => state.update(|s| {
                                    s.running = true;
                                    s.error = None;
                                    s.message = "подключено".to_string();
                                    s.active_name = Some(name);
                                }),
                            }
                            ctx.request_repaint();
                        }
                    })
                };

                // Прежнее соединение не трогаем до успешного запуска нового:
                // если новый запуск упадёт, рабочее соединение останется.
                // `do_connect` сам решает, что гасить на своём порту.
                let had_previous = running.is_some();

                let result = do_connect(&paths_clone, &server, &options, &tx, Arc::clone(&cancel));
                drop(tx);
                let _ = pump.join();

                match result {
                    Ok(engine) => {
                        // Атомарная замена владельца: старый handle получает
                        // `Drop` здесь, уже после того как новое ядро поднято.
                        let previous = running.replace(engine);
                        drop(previous);
                        active_name = Some(display_name.clone());
                        active_index = Some(index);
                        state.update(|s| {
                            s.phase = Phase::Idle;
                            s.running = true;
                            s.message = "подключено".to_string();
                            s.active_name = Some(display_name);
                            s.active_index = Some(index);
                            s.error = None;
                        });
                    }
                    Err(err) => {
                        let message = if had_previous {
                            format!("{err}. Прежнее подключение остановлено")
                        } else {
                            err
                        };
                        state.update(|s| {
                            s.phase = Phase::Idle;
                            s.running = false;
                            s.error = Some(message);
                            s.message = String::new();
                            s.active_name = None;
                            s.active_index = None;
                        });
                    }
                }
                ctx.request_repaint();
            }

            Command::ForceStop => {
                running.take();
                let paths = EnginePaths::resolve(&engine::default_project_root());
                let port = socks_port();
                let _ = stop_ours(&paths, port);
                engine::cleanup_orphan_tun(Some(port), &paths.executable);
                state.update(|s| {
                    s.phase = Phase::Idle;
                    s.running = false;
                    s.message = "остановлено".to_string();
                });
                ctx.request_repaint();
            }

            Command::Disconnect => {
                let paths = EnginePaths::resolve(&engine::default_project_root());
                let port = socks_port();
                let result: Result<(), String> = match running.take() {
                    Some(engine) => engine.stop().map_err(|e| e.to_string()),
                    None => {
                        // Ядро могло быть запущено прошлой сессией: тогда
                        // child-хендла нет, но процесс на нашем порту живой.
                        // Без этой ветки «Отключить» гасило индикатор, а ядро
                        // продолжало нести трафик.
                        if engine::listener_state(port, &paths.executable) == ListenerState::Ours {
                            stop_ours(&paths, port)
                        } else {
                            Ok(())
                        }
                    }
                };
                // Адаптер снимаем после остановки: если порт всё ещё слушает
                // другой экземпляр, очистка его не тронет.
                engine::cleanup_orphan_tun(Some(port), &paths.executable);
                match result {
                    Ok(()) => {
                        active_name = None;
                        active_index = None;
                        state.update(|s| {
                            s.phase = Phase::Idle;
                            s.running = false;
                            s.message = "отключено".to_string();
                            s.active_name = None;
                            s.active_index = None;
                            s.error = None;
                        });
                    }
                    Err(err) => state.update(|s| {
                        s.phase = Phase::Idle;
                        s.error = Some(err);
                    }),
                }
                ctx.request_repaint();
            }
        }
    }

    // Канал закрыт: приложение завершается, ядро надо погасить.
    if let Some(engine) = running.take() {
        let _ = engine.stop();
    }
    // Даже если ядра не было, адаптер и маршрут могли остаться от прошлого
    // запуска — снимаем их, но только когда живых ядер не осталось.
    let stop_paths = EnginePaths::resolve(&engine::default_project_root());
    engine::cleanup_orphan_tun(Some(socks_port()), &stop_paths.executable);
    let _ = (active_name, active_index);
}

/// Подготовить конфиг, проверить его ядром, запустить и проверить трафик.
fn do_connect(
    paths: &EnginePaths,
    server: &RawServer,
    options: &ConfigOptions,
    events: &Sender<Event>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
) -> Result<RunningEngine, String> {
    use std::sync::atomic::Ordering;

    /// Точка проверки отмены между шагами.
    macro_rules! check_cancel {
        () => {
            if cancel.load(Ordering::SeqCst) {
                return Err("Отменено".to_string());
            }
        };
    }

    let _ = events.send(Event::Progress("проверяю хеш ядра…".to_string()));
    engine::verify_executable(&paths.executable).map_err(|e| e.to_string())?;
    check_cancel!();

    let _ = events.send(Event::Progress("генерирую конфигурацию…".to_string()));
    let config = config::generate(server, options).map_err(|e| e.to_string())?;
    let bytes = serde_json::to_vec(&config).map_err(|e| e.to_string())?;
    // Прежний рабочий конфиг сохраняем рядом: если новый не пройдёт проверку
    // и запуск, на диске останется исправная версия, а не отклонённая.
    let backup = engine::backup_config(&paths.config);
    if let Err(e) = engine::write_config_atomic(&paths.config, &bytes) {
        if backup.is_some() {
            engine::restore_config(&paths.config);
        }
        return Err(e.to_string());
    }

    let _ = events.send(Event::Progress("проверяю конфигурацию ядром…".to_string()));
    if let Err(e) = engine::check_config(&paths.executable, &paths.config) {
        // Ядро отвергло кандидат: возвращаем прежний конфиг, чтобы неудачная
        // попытка не портила следующий запуск.
        if backup.is_some() {
            engine::restore_config(&paths.config);
        }
        return Err(e.to_string());
    }
    check_cancel!();

    // Порт мог остаться от прошлого запуска: тогда сначала гасим своё.
    match engine::listener_state(options.socks_port, &paths.executable) {
        ListenerState::Foreign => {
            return Err(format!(
                "порт {} занят чужой программой — освободи его или выбери другой",
                options.socks_port
            ))
        }
        ListenerState::Ours => {
            let _ = events.send(Event::Progress("останавливаю прежнее ядро…".to_string()));
            stop_ours(paths, options.socks_port)?;
        }
        ListenerState::None => {}
    }

    let _ = events.send(Event::Progress("запускаю ядро…".to_string()));
    let engine = engine::start_with_cancel(
        paths,
        options.socks_port,
        options.tun,
        |msg| {
            let _ = events.send(Event::Progress(msg.to_string()));
        },
        Some(Arc::clone(&cancel)),
    )
    .map_err(|e| e.to_string())?;

    // Дальше ошибка или отмена обязаны погасить уже запущенное ядро.
    // `?` здесь недостаточно: `RunningEngine` живёт в этой функции, и без
    // явной остановки он остался бы работать (TUN уводил бы трафик).
    macro_rules! abort_with {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(err) => {
                    let _ = engine.stop();
                    return Err(err);
                }
            }
        };
    }

    if cancel.load(std::sync::atomic::Ordering::SeqCst) {
        let _ = engine.stop();
        return Err("Отменено".to_string());
    }

    // В режиме TUN адаптер и маршруты встают не мгновенно. Проверять трафик
    // сразу — значит получить ложное «провайдер режет адрес».
    if options.tun {
        let _ = events.send(Event::Progress("поднимаю туннель…".to_string()));
        abort_with!(wait_for_tunnel(&cancel, events));
    }

    let _ = events.send(Event::Progress("проверяю трафик…".to_string()));
    match check_traffic_cancellable(options.http_port, &cancel) {
        Ok(exits) => {
            let _ = events.send(Event::Done(exits));
        }
        Err(reason) => {
            // Трафик не идёт или отмена — гасим ядро, чтобы не оставить
            // систему без сети.
            let _ = engine.stop();
            return Err(reason);
        }
    }
    Ok(engine)
}

/// Остановить своё ядро, найденное по порту.
///
/// Сверка пути и завершение идут по одному хендлу процесса
/// (`sysinfo::terminate_process`), внешний `taskkill` по PID больше не
/// используется: иначе между проверкой пути и убийством PID мог смениться.
fn stop_ours(paths: &EnginePaths, port: u16) -> Result<(), String> {
    let pid =
        port_owner(port).ok_or_else(|| "не удалось определить владельца порта".to_string())?;
    crate::sysinfo::terminate_process(pid, &paths.executable)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if !engine::port_is_listening(port) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err("прежнее ядро не освободило порт".to_string())
}

/// PID процесса, слушающего наш порт.
///
/// Источник — нативная таблица TCP, без `netstat`: эта функция вызывается
/// при остановке нажатием в трее, то есть на потоке интерфейса.
fn port_owner(port: u16) -> Option<u32> {
    engine::listener_pid(port)
}

/// Дождаться, пока туннель реально начнёт нести трафик.
///
/// Признак готовности: маршрут по умолчанию ушёл в наш адаптер `lvpn-tun`.
/// До этого момента проверять трафик бессмысленно: соединение через прокси
/// ещё не проходит, и любой отрицательный ответ — ложный.
fn wait_for_tunnel(
    cancel: &Arc<std::sync::atomic::AtomicBool>,
    events: &Sender<Event>,
) -> Result<(), String> {
    use std::sync::atomic::Ordering;

    // ЭТАП 1. Ждём появления адреса 172.30.x — это значит, что Xray создал
    // адаптер и выдал ему наш шлюз. Это происходит за 1-3 секунды и служит
    // надёжным признаком: адаптер уже есть, туннель поднимается.
    //
    // Замер: при уже поднятом стороннем туннеле адаптер lvpn-tun с адресом
    // 172.30.0.1 появлялся нормально — значит подъём работает, откатывать нельзя.
    let adapter_deadline = std::time::Instant::now() + std::time::Duration::from_secs(25);
    let mut adapter_name: Option<String> = None;
    while std::time::Instant::now() < adapter_deadline {
        if cancel.load(Ordering::SeqCst) {
            return Err("Отменено".to_string());
        }
        if let Some(a) = our_tunnel_adapter() {
            adapter_name = Some(a);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let Some(adapter) = adapter_name else {
        return Err(
            "Туннель не создался: адаптер с адресом 172.30.x не появился за 25 секунд".to_string(),
        );
    };

    // ЭТАП 2. Адаптер есть — теперь ждём маршрут по умолчанию через него.
    // Xray настраивает маршруты ПОСЛЕ создания адаптера, поэтому проверять
    // их одновременно с адаптером было ошибкой: маршрута ещё не было,
    // проверка не проходила, и рабочий туннель откатывался.
    //
    // Даже если маршрут не встанет, это НЕ повод гасить туннель: адаптер
    // работает, а маршрут можно поднять позже.
    let route_deadline = std::time::Instant::now() + std::time::Duration::from_secs(25);
    while std::time::Instant::now() < route_deadline {
        if cancel.load(Ordering::SeqCst) {
            return Err("Отменено".to_string());
        }
        let route = crate::sysinfo::default_route_interface_name();
        if route.as_deref() == Some(adapter.as_str()) {
            let _ = events.send(Event::Progress(format!(
                "туннель {adapter} поднят, маршрут через него"
            )));
            // Даём адаптеру мгновение на пропуск первых пакетов.
            std::thread::sleep(std::time::Duration::from_millis(1200));
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }

    // Адаптер есть, маршрута нет — это НЕ успех.
    //
    // Раньше здесь возвращался `Ok(())` с пояснением: клиент показывал
    // «Подключено», хотя системный трафик в туннель не шёл. Если человек
    // выбрал режим «весь трафик», отсутствие default route означает, что
    // защиты нет, и об этом надо сказать, а не рисовать зелёный индикатор.
    let route = crate::sysinfo::default_route_interface_name();
    Err(format!(
        "адаптер «{adapter}» создан, но маршрут по умолчанию остался на «{}»: \
         трафик идёт мимо туннеля. Проверь права администратора и выбери сервер заново",
        route.unwrap_or_else(|| "нет".to_string())
    ))
}

/// Найти наш TUN-адаптер по имени с префиксом `lvpn-tun` и адресу 172.30.x.
///
/// Имя может отличаться: Xray при повторном создании даёт суффикс
/// («lvpn-tun 2»), поэтому узнаём адаптер по префиксу имени и нашему шлюзу,
/// а не по одному адресу 172.30.x — иначе за свой можно принять чужой.
fn our_tunnel_adapter() -> Option<String> {
    crate::sysinfo::adapters()
        .into_iter()
        .find(|a| {
            a.up && a
                .name
                .to_lowercase()
                .starts_with(crate::config::TUN_INTERFACE_NAME)
                && a.ipv4
                    .map(|ip| ip.octets()[0] == 172 && ip.octets()[1] == 30)
                    .unwrap_or(false)
        })
        .map(|a| a.name)
}

/// Проверка трафика с возможностью отмены.
///
/// Запрос выполняется в отдельном потоке, а здесь опрашивается флаг отмены.
/// Пока ждём, процесс не убиваем: по отмене поток просто перестаёт ждать
/// результат, а ядро гасит вызывающий код.
fn check_traffic_cancellable(
    http_port: u16,
    cancel: &Arc<std::sync::atomic::AtomicBool>,
) -> Result<String, String> {
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::channel;

    let (tx, rx) = channel();
    let port = http_port;
    std::thread::spawn(move || {
        let _ = tx.send(check_traffic(port));
    });

    // Опрос каждые 100 мс: отмена замечается почти сразу.
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err("Отменено".to_string());
        }
        match rx.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok(result) => return result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err("Проверка трафика прервалась".to_string())
            }
        }
    }
}

/// Проверить сквозной трафик через HTTP-прокси и вернуть подпись выхода.
///
/// Запрос идёт нашим TLS-клиентом, а не внешним `curl` из PATH: иначе на
/// машине с подменённым PATH ответ «проверки» контролировал бы исполнитель.
/// Внешний сервис — `ipinfo.io`: он отдаёт только страну и город выхода.
fn check_traffic(http_port: u16) -> Result<String, String> {
    let proxy = ureq::Proxy::new(format!("http://127.0.0.1:{http_port}"))
        .map_err(|e| format!("прокси не настроен: {e}"))?;
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(6))
        .timeout_read(std::time::Duration::from_secs(12))
        .timeout_write(std::time::Duration::from_secs(6))
        .proxy(proxy)
        .build();

    let body = match agent.get("https://ipinfo.io/json").call() {
        Ok(response) => response
            .into_string()
            .map_err(|e| format!("ответ проверки трафика не прочитан: {e}"))?,
        Err(ureq::Error::Status(code, _)) => {
            return Err(format!("проверка трафика: сервис вернул HTTP {code}"))
        }
        Err(ureq::Error::Transport(_)) => {
            return Err(
                "Сервер отвечает по TCP, но трафик через него не идёт: провайдер режет адрес. \
                 Выбери другой сервер или режим «Только прокси»"
                    .to_string(),
            )
        }
    };
    if body.trim().is_empty() {
        return Err(
            "Сервер отвечает по TCP, но трафик через него не идёт: провайдер режет адрес. \
             Выбери другой сервер или режим «Только прокси»"
                .to_string(),
        );
    }
    let parsed: serde_json::Value = serde_json::from_str(&body)
        .map_err(|_| "ответ проверки трафика не разобран".to_string())?;
    let country = parsed
        .get("country")
        .and_then(|v| v.as_str())
        .unwrap_or("?");
    let city = parsed.get("city").and_then(|v| v.as_str()).unwrap_or("");
    Ok(if city.is_empty() {
        format!("трафик идёт, страна выхода {country}")
    } else {
        format!("трафик идёт, выход {country}, {city}")
    })
}

/// Собрать параметры генерации из сохранённых настроек.
pub fn options_from_settings(settings: &store::AppSettings) -> ConfigOptions {
    let exclusions = store::exclusions().unwrap_or_default();
    ConfigOptions {
        socks_port: settings.socks_port,
        http_port: settings.http_port,
        tun: settings.tun_enabled(),
        // Имя физического интерфейса нужно только для TUN; в SOCKS-режиме
        // Xray идёт системным маршрутом.
        tun_interface: if settings.tun_enabled() {
            physical_interface_name()
        } else {
            None
        },
        process_exclusions: exclusions.process,
        domain_exclusions: exclusions.domain,
        ip_exclusions: exclusions.ip,
        direct_ru: settings.direct_ru,
    }
}

/// Имя физического адаптера с наименьшей метрикой, кроме туннелей.
pub fn physical_interface_name() -> Option<String> {
    // Имя адаптера из IP Helper API: Xray ждёт его для autoOutboundsInterface.
    let adapter = crate::sysinfo::physical_adapter()?;
    if adapter.name.is_empty() {
        None
    } else {
        Some(adapter.name)
    }
}

/// Подпись сервера для интерфейса.
pub fn display_name(server: &RawServer) -> String {
    server.name.clone()
}

/// Проверить, не поднят ли TUN чужим клиентом.
pub fn foreign_tunnel() -> Option<String> {
    // TUN считается занятым ТОЛЬКО если маршрут по умолчанию реально идёт
    // через туннельный адаптер.
    //
    // Другой запущенный клиент сам по себе TUN не занимает: он может быть
    // открыт в режиме прокси, а его адаптер остался от прошлого подключения и
    // не несёт трафик. Проверка по имени процесса давала ложный отказ —
    // «при выключенном втором клиенте не могу включить VPN».
    crate::sysinfo::default_route_is_tunnel().filter(|name| !name.to_lowercase().contains("lvpn"))
}
