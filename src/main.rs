//! Нативное окно клиента: список серверов, пинг, статус ядра.

// Сборка без консольного окна: это GUI-приложение, и чёрное окно рядом с
// интерфейсом не нужно. Дочерние процессы (`netstat`, `taskkill`,
// `powershell`) запускаются с CREATE_NO_WINDOW — см. `sysinfo::hidden_command`.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod connection;
mod emoji;
mod engine;
mod identity;
mod instance;
mod ping;
mod secret;
mod servers;
mod store;
mod subscription;
mod sysinfo;
mod tabs;
mod tray;

use eframe::egui;
use egui_material3::theme::{
    apply_theme, get_global_color, load_fonts, load_themes, setup_local_theme,
    update_window_background, ThemeMode,
};

use connection::Controller;
use emoji::EmojiIcons;
use ping::{PingState, PingTable};
use servers::ServerRow;

/// Статус ядра, прочитанный с живого порта панели.
#[derive(Debug, Clone, Default)]
struct EngineStatus {
    #[allow(dead_code)]
    running: bool,
    active_name: String,
}

impl EngineStatus {
    fn read(active: Option<&ServerRow>) -> Self {
        let mut status = EngineStatus::default();

        if let Some(server) = active {
            status.active_name = server.name.clone();
        }

        // Живость ядра здесь НЕ проверяется: это TCP-connect до 600 мс,
        // который подвешивал клик по серверу. Настоящее состояние знает
        // контроллер подключения, а он обновляет его сам.
        status
    }
}

/// Данные страницы настроек, прочитанные один раз.
///
/// Состояние чужого туннеля здесь НЕ хранится: оно меняется в любой момент
/// (Happ закрыли, и адаптер ушёл), а кэш живёт до перезапуска клиента.
/// Раньше вердикт «TUN занят» лежал тут и залипал: пользователь выключал
/// Happ, а клиент продолжал отказывать. Проверка через IP Helper API стоит
/// микросекунды, поэтому считается в момент решения.
struct SettingsCache {
    exclusions: store::Exclusions,
    autostart: bool,
}

impl SettingsCache {
    fn load() -> Self {
        SettingsCache {
            exclusions: store::exclusions().unwrap_or_default(),
            autostart: store::settings()
                .ok()
                .and_then(|m| m.get("autostart").cloned())
                .map(|v| v == "1")
                .unwrap_or(false),
        }
    }
}

struct ClientApp {
    servers: Vec<ServerRow>,
    /// Полные записи нужны для генерации конфига: там uuid и ключи.
    raw: Vec<servers::RawServer>,
    pings: PingTable,
    status: EngineStatus,
    selected: Option<usize>,
    load_error: Option<String>,
    filter: String,
    dark: bool,
    mode: ThemeMode,
    controller: Controller,
    settings: store::AppSettings,
    tray: Option<tray::Tray>,
    /// Выход через меню трея: ядро гасим и завершаем приложение.
    quitting: bool,
    /// Показать один раз подсказку, что окно свёрнуто в трей.
    tray_hint: bool,
    /// Момент начала выхода: ждём остановки ядра, но не бесконечно.
    quit_started: Option<std::time::Instant>,
    /// Картинки стран и признаков: заменяют эмодзи, которые egui не склеивает.
    icons: Option<EmojiIcons>,
    /// Идентификаторы скрытых серверов (общая база с панелью).
    hidden: std::collections::HashSet<String>,
    /// Индексы скрытых записей: считается один раз, а не в каждом кадре.
    hidden_indexes: std::collections::HashSet<usize>,
    /// Показывать скрытые.
    show_hidden: bool,
    /// Сортировка: по стране/имени или по пингу.
    sort_by_ping: bool,
    /// Какая строка открыта правой кнопкой (для меню «скрыть»).
    context_for: Option<usize>,
    /// Открыта страница настроек.
    show_settings: bool,
    /// Буфер для ввода URL подписки.
    url_input: String,
    /// Сообщение об импорте или обновлении подписки.
    import_status: Option<String>,
    /// Фоновый импортёр подписки.
    importer: Option<subscription::Importer>,
    /// Название подписки (хост из ссылки).
    sub_title: String,
    /// Вкладки подписок: порядок, подписи, активная.
    sub_tabs: Vec<tabs::Tab>,
    /// Идентификатор активной вкладки подписки.
    active_tab: String,
    /// Буфер названия новой вкладки.
    new_tab_input: String,
    /// Крестик окна сворачивает в трей (флажок в меню трея).
    minimize_to_tray: bool,
    /// Контекст для фоновых задач из методов без доступа к ui.
    pending_ctx: Option<egui::Context>,
    /// Подсказка после переключения автозапуска.
    autostart_hint: Option<String>,
    /// Новое исключение: вид и значение.
    new_exception_kind: usize,
    new_exception_value: String,
    /// Ошибка добавления исключения.
    exception_error: Option<String>,
    /// Список запущенных программ для выбора исключения.
    /// `None` — список ещё не читали.
    running_programs: Option<Vec<sysinfo::RunningProgram>>,
    /// Фоновая загрузка списка программ: читать процессы в кадре нельзя,
    /// это на десятки миллисекунд на каждый кадр.
    programs_loading: Option<std::sync::mpsc::Receiver<Vec<sysinfo::RunningProgram>>>,
    /// Фильтр по имени программы в списке выбора.
    program_filter: String,
    /// Список программ развёрнут кнопкой «Выбрать программу».
    programs_open: bool,
    /// Отложенное подключение: ждём настройки, чтобы проверить TUN.
    pending_connect: Option<(usize, servers::RawServer, String)>,
    /// Фоновая загрузка настроек.
    settings_loading: Option<std::sync::mpsc::Receiver<SettingsCache>>,
    /// Кэш данных страницы настроек.
    /// Без него страница каждый кадр запускала PowerShell и читала базу —
    /// окно зависало на секунды (замер 29.12).
    settings_cache: Option<SettingsCache>,
    /// Последняя живая проверка чужого туннеля и её время: страница
    /// настроек рисуется 60 раз в секунду, а состояние меняется редко.
    foreign_tunnel_probe: Option<(Option<String>, std::time::Instant)>,
}

impl ClientApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        // Русский шрифт: встроенный в крейт Roboto без кириллицы, поэтому
        // подменяем своим файлом с полным набором.
        let font = asset("Roboto-Regular.ttf");
        let theme = asset("material-theme-blue.json");
        egui_material3::theme::setup_local_fonts(Some(&font.to_string_lossy()));
        setup_local_theme(Some(&theme.to_string_lossy()));
        load_fonts(&cc.egui_ctx);
        load_themes();
        apply_theme(&cc.egui_ctx, None::<fn() -> ThemeMode>);
        update_window_background(&cc.egui_ctx);

        // Список для интерфейса и полные записи для конфига читаются
        // одним и тем же зашифрованным файлом: разойтись они не могут.
        let (server_list, raw_list, load_error) = match servers::load_raw() {
            Ok(raw) => {
                let rows = servers::rows_from_raw(&raw);
                (rows, raw, None)
            }
            Err(e) => (Vec::new(), Vec::new(), Some(e)),
        };

        let settings = store::app_settings().unwrap_or_default();
        let mut app = ClientApp {
            selected: server_list.first().map(|s| s.index),
            status: EngineStatus::read(server_list.first()),
            servers: server_list,
            raw: raw_list,
            pings: PingTable::default(),
            load_error,
            filter: String::new(),
            // Тема, сортировка и видимость скрытых восстанавливаются
            // из общей базы: при выходе они туда и пишутся.
            dark: store::settings()
                .ok()
                .and_then(|m| m.get("ui_dark").cloned())
                .map(|v| v == "1")
                .unwrap_or(false),
            mode: ThemeMode::Light,
            controller: Controller::spawn(cc.egui_ctx.clone()),
            settings,
            // Ошибку трея не глотаем: без значка управление VPN недоступно,
            // а молчаливый отказ невозможно диагностировать.
            tray: match tray::Tray::new(cc.egui_ctx.clone()) {
                Ok(t) => Some(t),
                Err(e) => {
                    let _ = std::fs::write(std::env::temp_dir().join("lvpn_tray_error.txt"), &e);
                    None
                }
            },
            quitting: false,
            tray_hint: false,
            quit_started: None,
            icons: None,
            hidden: identity::hidden_set(),
            hidden_indexes: std::collections::HashSet::new(),
            show_hidden: false,
            sort_by_ping: false,
            context_for: None,
            show_settings: false,
            url_input: String::new(),
            import_status: None,
            importer: None,
            sub_title: subscription::subscription_title(),
            sub_tabs: tabs::list(),
            active_tab: tabs::active_id(),
            new_tab_input: String::new(),
            minimize_to_tray: store::settings()
                .ok()
                .and_then(|m| m.get("minimize_to_tray").cloned())
                .map(|v| v != "0")
                .unwrap_or(true),
            pending_ctx: Some(cc.egui_ctx.clone()),
            autostart_hint: None,
            new_exception_kind: 0,
            new_exception_value: String::new(),
            exception_error: None,
            running_programs: None,
            programs_loading: None,
            program_filter: String::new(),
            programs_open: false,
            pending_connect: None,
            settings_loading: None,
            settings_cache: None,
            foreign_tunnel_probe: None,
        };

        // Восстановить сохранённые переключатели интерфейса.
        if let Ok(map) = store::settings() {
            app.sort_by_ping = map.get("ui_sort_ping").map(|v| v == "1").unwrap_or(false);
            app.show_hidden = map.get("ui_show_hidden").map(|v| v == "1").unwrap_or(false);
        }
        if app.dark {
            app.mode = ThemeMode::Dark;
        }
        app.rebuild_hidden_indexes();
        // Кэш настроек нужен кнопке включения (проверка чужого TUN) и
        // странице настроек. Грузим в фоне сразу, чтобы не ждать при клике.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(SettingsCache::load());
        });
        app.settings_loading = Some(rx);
        app.sub_title = subscription::subscription_title();
        if !app.servers.is_empty() {
            app.start_ping(&cc.egui_ctx);
            // Автоподключение к последнему серверу: как в веб-панели.
            app.autoconnect_last();
        }
        app
    }

    fn start_ping(&mut self, ctx: &egui::Context) {
        let targets: Vec<(usize, String, u16)> = self
            .servers
            .iter()
            .map(|s| (s.index, s.host.clone(), s.port))
            .collect();
        // Статус НЕ записывается в поле: он вычисляется по фактическому
        // состоянию замеров. Раньше здесь оставалось «0 из 32» навсегда —
        // сообщение висело, даже когда пинг давно закончился.
        ping::start_batch(targets, self.pings.clone(), ctx.clone());
    }

    /// Статус пинга: показывает прогресс ТОЛЬКО пока идёт проверка.
    ///
    /// Когда все замеры готовы, строка исчезает: итог и так виден в карточке
    /// («живых: N из M»), а висящее сообщение выглядело как зависшая кнопка.
    fn ping_progress(&self) -> Option<String> {
        let total = self.servers.len();
        if total == 0 {
            return None;
        }
        let checking = self
            .servers
            .iter()
            .filter(|s| matches!(self.pings.get(s.index), PingState::Checking))
            .count();
        if checking == 0 {
            return None;
        }
        let done = total - checking;
        Some(format!("проверка пинга: {done} из {total}…"))
    }

    /// Разобрать команды трея и обновить его меню под состояние.
    fn pump_tray(&mut self, ctx: &egui::Context) {
        let commands = match &mut self.tray {
            Some(tray) => tray.poll(),
            None => Vec::new(),
        };

        for command in commands {
            match command {
                tray::TrayCommand::Show => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    self.tray_hint = false;
                }
                tray::TrayCommand::Connect => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    self.connect_selected();
                }
                tray::TrayCommand::Disconnect => {
                    self.controller.disconnect();
                }
                tray::TrayCommand::Quit => {
                    // Полная выгрузка: сначала гасим ядро, потом закрываемся.
                    self.quitting = true;
                    self.controller.disconnect();
                    self.quit_started = Some(std::time::Instant::now());
                }
                tray::TrayCommand::SetMinimizeToTray(enabled) => {
                    self.minimize_to_tray = enabled;
                    let _ = store::set_setting("minimize_to_tray", if enabled { "1" } else { "0" });
                }
            }
        }

        // Готовый кэш настроек забираем каждый кадр, кто бы его ни запросил.
        if let Some(rx) = &self.settings_loading {
            if let Ok(cache) = rx.try_recv() {
                self.settings_cache = Some(cache);
                self.settings_loading = None;

                // Если пользователь уже нажал «Включить» в режиме TUN —
                // продолжаем подключение теперь, когда настройки прочитаны.
                if let Some((index, raw, name)) = self.pending_connect.take() {
                    if let Some(foreign) = connection::foreign_tunnel() {
                        self.controller.state_error(format!(
                            "Режим TUN занят адаптером «{foreign}». Закрой его \
                             или переключись в «Только прокси»"
                        ));
                    } else {
                        let options = connection::options_from_settings(&self.settings);
                        self.controller.connect(raw, index, options, name);
                    }
                }
            }
        }

        // Результат импорта подписки.
        if let Some(importer) = &self.importer {
            if let Some(outcome) = importer.poll() {
                self.import_status = Some(outcome.message);
                // Импортёр освобождается в любом случае: раньше при ошибке
                // он оставался занятым, и «Обновить подписку» навсегда
                // отвечало «обновление уже идёт».
                self.importer = None;
                if outcome.ok {
                    self.reload_catalog();
                }
            }
        }

        // Пока идёт фоновая работа, окно должно перерисовываться само:
        // иначе egui засыпает, и результат пинга/импорта не появляется.
        if self.importer.is_some() || self.pings_in_flight() || self.settings_loading.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }

        // Ждём завершения остановки ядра, потом действительно закрываем окно.
        if let Some(started) = self.quit_started {
            let busy = self.controller.state.is_busy();
            let elapsed = started.elapsed();
            if !busy || elapsed > std::time::Duration::from_secs(15) {
                if busy {
                    // Ядро не ответило за отведённое время — всё равно выходим,
                    // иначе приложение останется висеть без окна.
                    self.controller.force_stop();
                }
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }

        if let Some(tray) = &self.tray {
            let snap = self.controller.state.snapshot();
            tray.sync(
                snap.running,
                snap.phase.is_busy(),
                snap.active_name.as_deref(),
                &snap.message,
            );
        }
    }

    /// Подключиться к выбранному серверу: конфиг и ядро целиком на Rust.
    fn connect_selected(&mut self) {
        let Some(index) = self.selected else {
            return;
        };
        let Some(raw) = self.raw.get(index).cloned() else {
            return;
        };
        let name = connection::display_name(&raw);

        if self.settings.tun_enabled() {
            // Проверка через IP Helper API стоит микросекунды, поэтому
            // выполняется здесь, а не берётся из кэша страницы настроек.
            // Кэш залипал: Happ закрывали, а клиент продолжал отказывать.
            if let Some(foreign) = connection::foreign_tunnel() {
                self.controller.state_error(format!(
                    "Режим TUN уже занят адаптером «{foreign}». Закрой его \
                     или переключись в «Только прокси»"
                ));
                return;
            }
        }

        let options = connection::options_from_settings(&self.settings);
        // Запоминаем сервер: при следующем запуске подключимся к нему сами.
        self.remember_active(&raw);
        self.controller.connect(raw, index, options, name);
    }

    /// Сохранить сервер как последний рабочий.
    ///
    /// Пишется идентификатор, а не имя: имя в подписке может смениться,
    /// а соединение остаться тем же.
    fn remember_active(&self, server: &servers::RawServer) {
        let Some(key) = identity::identity_key() else {
            return;
        };
        let Some(id) = identity::identity(server, &key) else {
            return;
        };
        let _ = store::set_setting("active_identity", &id);
        let _ = store::set_setting("active_engine", "xray");
    }

    /// Подключиться к последнему серверу при старте.
    ///
    /// Повторяет поведение веб-панели: берётся сохранённый идентификатор,
    /// находится в текущей подписке, и если он не скрыт и не удалён —
    /// запускается подключение. Любая ошибка оставляет VPN выключенным,
    /// чтобы не отнять интернет у системы.
    fn autoconnect_last(&mut self) {
        // В режиме TUN автоподключение НЕ выполняется.
        //
        // TUN забирает маршрут по умолчанию у всей системы. Если поднимать
        // его автоматически при старте, клиент отнимает интернет у других
        // VPN и у самого пользователя ещё до того, как он что-то нажал
        // (проверено 29.12: каждый запуск клиента ронял сеть).
        // TUN поднимается ТОЛЬКО по явному нажатию кнопки.
        if self.settings.tun_enabled() {
            // Просто не подключаемся. Сообщение не показываем: это штатное
            // поведение, а плашка висела постоянно и мешала.
            return;
        }

        let Some(id) = store::settings()
            .ok()
            .and_then(|m| m.get("active_identity").cloned())
            .filter(|v| !v.is_empty())
        else {
            return;
        };
        let Some(key) = identity::identity_key() else {
            return;
        };

        // Ищем запись с этим идентификатором среди серверов подписки.
        let found =
            self.raw.iter().enumerate().find(|(_, server)| {
                identity::identity(server, &key).as_deref() == Some(id.as_str())
            });
        let Some((index, server)) = found else {
            self.controller
                .state_error("Последний сервер отсутствует в подписке — выбери другой".to_string());
            return;
        };

        // Скрытый сервер не подключаем автоматически: пользователь его убрал.
        if self.hidden_indexes.contains(&index) {
            return;
        }

        let name = connection::display_name(server);
        self.selected = Some(index);
        self.controller.state_progress(format!(
            "подключаюсь к последнему серверу: {}",
            emoji::strip(&name)
        ));
        let (index_copy, server_copy, name_copy) = (index, server.clone(), name);

        // Проверка чужого туннеля — в момент подключения, не из кэша.
        if self.settings.tun_enabled() {
            if let Some(foreign) = connection::foreign_tunnel() {
                self.controller.state_error(format!(
                    "Режим TUN занят адаптером «{foreign}». Автоподключение пропущено"
                ));
                return;
            }
        }
        let options = connection::options_from_settings(&self.settings);
        self.controller
            .connect(server_copy, index_copy, options, name_copy);
    }

    fn apply_mode(&mut self, ctx: &egui::Context) {
        if let Ok(mut g) = egui_material3::theme::get_global_theme().lock() {
            g.theme_mode = self.mode;
        }
        apply_theme(ctx, None::<fn() -> ThemeMode>);
        update_window_background(ctx);
        ctx.request_repaint();
    }

    /// Пересчитать индексы скрытых записей из множества идентификаторов.
    ///
    /// Вызывается при загрузке каталога и после изменения видимости, а не
    /// в каждом кадре: иначе интерфейс считал HMAC на 32 записи за кадр.
    fn rebuild_hidden_indexes(&mut self) {
        self.hidden_indexes.clear();
        let Some(key) = identity::identity_key() else {
            return;
        };
        for (pos, raw) in self.raw.iter().enumerate() {
            if let Some(id) = identity::identity(raw, &key) {
                if self.hidden.contains(&id) {
                    self.hidden_indexes.insert(pos);
                }
            }
        }
    }

    fn visible(&self) -> Vec<&ServerRow> {
        let f = self.filter.to_lowercase();
        let mut rows: Vec<&ServerRow> = self
            .servers
            .iter()
            .filter(|s| {
                if !self.show_hidden && self.hidden_indexes.contains(&s.index) {
                    return false;
                }
                f.is_empty()
                    || s.name.to_lowercase().contains(&f)
                    || s.country.label().to_lowercase().contains(&f)
            })
            .collect();

        if self.sort_by_ping {
            // Живые сверху по возрастанию, затем проверяемые, затем мёртвые.
            rows.sort_by(|a, b| {
                let sa = self.pings.get(a.index);
                let sb = self.pings.get(b.index);
                let rank = |state: &PingState| match state {
                    PingState::Ok(ms) => (0u8, *ms),
                    PingState::Checking => (1, 0.0),
                    PingState::Unknown => (2, 0.0),
                    _ => (3, 0.0),
                };
                rank(&sa)
                    .partial_cmp(&rank(&sb))
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.name.cmp(&b.name))
            });
        }
        rows
    }

    fn header(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            ui.heading("singleVPN");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let mut dark = self.dark;
                if ui.checkbox(&mut dark, "Тёмная").changed() {
                    self.dark = dark;
                    self.mode = if dark {
                        ThemeMode::Dark
                    } else {
                        ThemeMode::Light
                    };
                    self.apply_mode(ctx);
                    // Тема запоминается: при следующем запуске будет та же.
                    let _ = store::set_setting("ui_dark", if dark { "1" } else { "0" });
                }
            });
        });
        ui.add_space(2.0);
        self.subscription_tabs(ui, ctx);
    }

    /// Полоса вкладок подписок: как вкладки браузера.
    ///
    /// Каждая вкладка — отдельная подписка со своим каталогом серверов.
    /// Переключение меняет активную вкладку в хранилище и перечитывает список.
    fn subscription_tabs(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut switch_to: Option<String> = None;
        let mut remove: Option<String> = None;
        let mut add = false;

        let active = self.active_tab.clone();
        egui::ScrollArea::horizontal()
            .id_salt("sub_tabs_scroll")
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    for tab in &self.sub_tabs {
                        let selected = tab.id == active;
                        let label = if tab.title.trim().is_empty() {
                            "Подписка".to_string()
                        } else {
                            tab.title.clone()
                        };
                        let text = egui::RichText::new(label).size(13.0).color(if selected {
                            get_global_color("onSecondaryContainer")
                        } else {
                            get_global_color("onSurfaceVariant")
                        });
                        let fill = if selected {
                            get_global_color("secondaryContainer")
                        } else {
                            get_global_color("surfaceContainerLow")
                        };
                        egui::Frame::new()
                            .fill(fill)
                            .corner_radius(10.0)
                            .inner_margin(egui::Margin::symmetric(10, 5))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    if ui.add(egui::Button::new(text).frame(false)).clicked() {
                                        switch_to = Some(tab.id.clone());
                                    }
                                    // Крестик закрытия: у единственной вкладки его нет.
                                    if self.sub_tabs.len() > 1
                                        && ui
                                            .add(
                                                egui::Button::new(
                                                    egui::RichText::new("x").size(11.0).color(
                                                        get_global_color("onSurfaceVariant"),
                                                    ),
                                                )
                                                .frame(false)
                                                .min_size(egui::vec2(14.0, 14.0)),
                                            )
                                            .on_hover_text("Закрыть подписку")
                                            .clicked()
                                    {
                                        remove = Some(tab.id.clone());
                                    }
                                });
                            });
                    }

                    // Новая вкладка: название вводится прямо в строке.
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_tab_input)
                            .hint_text("+ подписка")
                            .desired_width(120.0),
                    );
                    if ui
                        .add_enabled(
                            !self.new_tab_input.trim().is_empty(),
                            egui::Button::new("+"),
                        )
                        .clicked()
                    {
                        add = true;
                    }
                });
            });

        if let Some(id) = switch_to {
            if id != self.active_tab {
                if let Err(e) = tabs::set_active(&id) {
                    self.import_status = Some(format!("подписка не переключена: {e}"));
                } else {
                    self.activate_tab(&id, ctx);
                }
            }
        }

        if let Some(id) = remove {
            match tabs::remove(&id) {
                Ok(()) => {
                    self.sub_tabs = tabs::list();
                    let now = tabs::active_id();
                    self.activate_tab(&now, ctx);
                }
                Err(e) => self.import_status = Some(e),
            }
        }

        if add {
            let title = self.new_tab_input.trim().to_string();
            match tabs::add(&title) {
                Ok(tab) => {
                    self.new_tab_input.clear();
                    self.sub_tabs = tabs::list();
                    self.activate_tab(&tab.id, ctx);
                    self.import_status = Some(format!(
                        "создана подписка «{title}»: вставь ссылку в настройках"
                    ));
                    self.show_settings = true;
                }
                Err(e) => self.import_status = Some(e),
            }
        }
    }

    /// Переключиться на другую вкладку подписки.
    fn activate_tab(&mut self, id: &str, ctx: &egui::Context) {
        self.active_tab = id.to_string();
        self.sub_tabs = tabs::list();
        self.sub_title = subscription::subscription_title();
        self.selected = None;
        self.reload_catalog();
        self.hidden = identity::hidden_set();
        self.rebuild_hidden_indexes();
        if !self.servers.is_empty() {
            self.start_ping(ctx);
        }
        self.import_status = Some(format!("подписка: {}", self.sub_title));
        ctx.request_repaint();
    }

    fn status_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let surface = get_global_color("surfaceContainerHigh");
        egui::Frame::new()
            .fill(surface)
            .corner_radius(16.0)
            .inner_margin(egui::Margin::same(16))
            .show(ui, |ui| {
                let live = self.controller.state.snapshot();
                let conn = live.clone();
                let busy = conn.phase.is_busy();

                // Вся карточка — одна строка: слева сведения, справа круг.
                // Так круг стоит в правом верхнем углу блока, а не по центру.
                let size = 92.0;
                ui.horizontal_top(|ui| {
                    // ------- левая колонка: состояние и сведения -------
                    let left_w = (ui.available_width() - size - 20.0).max(200.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(left_w, size + 10.0),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            let (label, color) = if live.running && !live.phase.is_busy() {
                                ("Подключено", get_global_color("primary"))
                            } else if live.phase.is_busy() {
                                (live.phase.label(), get_global_color("onSurfaceVariant"))
                            } else {
                                ("Отключено", get_global_color("error"))
                            };
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new(label).size(20.0).color(color));
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let alive = self.pings.alive_count();
                                        ui.label(format!(
                                            "живых: {alive} из {}",
                                            self.servers.len()
                                        ));
                                    },
                                );
                            });

                            ui.add_space(4.0);
                            let shown_name = live
                                .active_name
                                .clone()
                                .unwrap_or_else(|| self.status.active_name.clone());
                            ui.horizontal(|ui| {
                                if let Some(icons) = &self.icons {
                                    // Иконка рисуется только когда сервер выбран:
                                    // на пустом имени `icon_key` даёт «unknown».
                                    let key = if shown_name.is_empty() {
                                        None
                                    } else {
                                        Some(emoji::icon_key(&shown_name))
                                    };
                                    if let Some(tex) = key.and_then(|k| icons.get(k)) {
                                        ui.add(
                                            egui::Image::new(tex)
                                                .fit_to_exact_size(egui::vec2(20.0, 20.0)),
                                        );
                                    }
                                }
                                if shown_name.is_empty() {
                                    ui.label("Активный сервер не выбран");
                                } else {
                                    ui.label(
                                        egui::RichText::new(emoji::strip(&shown_name))
                                            .size(16.0)
                                            .strong()
                                            .color(get_global_color("onSurface")),
                                    );
                                    if let Some(icons) = &self.icons {
                                        let key = if servers::is_starred(&shown_name) {
                                            Some("star")
                                        } else if servers::is_bolt(&shown_name) {
                                            Some("bolt")
                                        } else {
                                            None
                                        };
                                        if let Some(key) = key {
                                            if let Some(tex) = icons.get(key) {
                                                ui.add(
                                                    egui::Image::new(tex)
                                                        .fit_to_exact_size(egui::vec2(16.0, 16.0)),
                                                );
                                            }
                                        }
                                    }
                                }
                            });

                            ui.label(
                                egui::RichText::new(format!("Подписка: {}", self.sub_title))
                                    .small()
                                    .color(get_global_color("onSurfaceVariant")),
                            );

                            let mode_text = if self.settings.tun_enabled() {
                                "весь трафик (TUN)"
                            } else {
                                "только прокси (SOCKS)"
                            };
                            ui.label(
                                egui::RichText::new(format!(
                                    "Режим: {mode_text}   •   прокси 127.0.0.1:{} / {}",
                                    self.settings.socks_port, self.settings.http_port
                                ))
                                .small()
                                .color(get_global_color("onSurfaceVariant")),
                            );
                        },
                    );

                    // ------- правая колонка: круг со свечением -------
                    let (rect, response) = ui.allocate_exact_size(
                        egui::vec2(size + 16.0, size + 10.0),
                        egui::Sense::click(),
                    );
                    let center =
                        egui::pos2(rect.right() - size * 0.5 - 8.0, rect.top() + size * 0.5);
                    let hovered = response.hovered();
                    let painter = ui.painter();

                    // Цвет: зелёный включено, красный выключено, синий операция.
                    let (glow, intense) = if busy {
                        (get_global_color("primary"), 0.55)
                    } else if conn.running {
                        (egui::Color32::from_rgb(46, 204, 113), 0.90)
                    } else {
                        (egui::Color32::from_rgb(231, 76, 60), 0.55)
                    };

                    let pulse = if busy {
                        let t = ui.input(|i| i.time) as f32;
                        0.5 + 0.5 * (t * 3.0).sin()
                    } else {
                        1.0
                    };
                    for step in 0..7 {
                        let k = step as f32 / 7.0;
                        let radius = size * 0.50 + k * 15.0;
                        let alpha = (intense * pulse * (1.0 - k) * 0.34 * 255.0) as u8;
                        painter.circle_stroke(
                            center,
                            radius,
                            egui::Stroke::new(
                                1.8,
                                egui::Color32::from_rgba_unmultiplied(
                                    glow.r(),
                                    glow.g(),
                                    glow.b(),
                                    alpha,
                                ),
                            ),
                        );
                    }
                    painter.circle_filled(
                        center,
                        size * 0.42,
                        get_global_color("surfaceContainerHighest"),
                    );
                    painter.circle_stroke(
                        center,
                        size * 0.42,
                        egui::Stroke::new(
                            if hovered { 3.0 } else { 2.0 },
                            glow.gamma_multiply(if hovered { 1.05 } else { 0.92 }),
                        ),
                    );

                    if busy {
                        use std::f32::consts::TAU;
                        let t = ui.input(|i| i.time) as f32;
                        let shot = (t * 2.2) % TAU;
                        let steps = 36;
                        let pts: Vec<egui::Pos2> = (0..=steps)
                            .map(|k| {
                                let a = shot + TAU * 0.62 * (k as f32 / steps as f32);
                                egui::pos2(
                                    center.x + size * 0.46 * a.cos(),
                                    center.y + size * 0.46 * a.sin(),
                                )
                            })
                            .collect();
                        painter.add(egui::Shape::line(pts, egui::Stroke::new(3.0, glow)));
                    }

                    let icon_r = size * 0.16;
                    let stroke = egui::Stroke::new(3.4, glow);
                    let gap = 0.75f32;
                    let steps = 30;
                    let pts: Vec<egui::Pos2> = (0..=steps)
                        .map(|k| {
                            let a = -std::f32::consts::FRAC_PI_2
                                + gap
                                + (std::f32::consts::TAU - 2.0 * gap) * (k as f32 / steps as f32);
                            egui::pos2(
                                center.x + icon_r * a.cos(),
                                center.y + icon_r * a.sin() + icon_r * 0.12,
                            )
                        })
                        .collect();
                    painter.add(egui::Shape::line(pts, stroke));
                    painter.line_segment(
                        [
                            egui::pos2(center.x, center.y - icon_r * 1.3),
                            egui::pos2(center.x, center.y - icon_r * 0.15),
                        ],
                        stroke,
                    );

                    if hovered {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if response.clicked() {
                        if busy {
                            self.controller.cancel();
                        } else if conn.running {
                            self.controller.disconnect();
                        } else {
                            self.connect_selected();
                        }
                    }
                    if busy || hovered {
                        ui.ctx().request_repaint();
                    }
                });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!busy, egui::Button::new("Проверить пинг"))
                        .clicked()
                    {
                        self.import_status = None;
                        self.start_ping(ctx);
                        ctx.request_repaint();
                    }
                    if ui.button("Настройки").clicked() {
                        self.show_settings = !self.show_settings;
                        self.settings_cache = None;
                        ctx.request_repaint();
                    }
                    if ui.button("Обновить подписку").clicked() {
                        self.import_status = Some("обновление подписки…".to_string());
                        self.refresh_subscription();
                        ctx.request_repaint();
                    }
                });

                // Статус последнего действия: пинг или подписка.
                let status_line = self.import_status.clone().or_else(|| self.ping_progress());
                if let Some(line) = status_line {
                    ui.add_space(8.0);
                    let mut dismiss = false;
                    egui::Frame::new()
                        .fill(get_global_color("primaryContainer"))
                        .corner_radius(10.0)
                        .inner_margin(egui::Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let button = egui::Button::new(
                                            egui::RichText::new("x")
                                                .size(14.0)
                                                .color(get_global_color("onPrimaryContainer")),
                                        )
                                        .min_size(egui::vec2(24.0, 24.0))
                                        .frame(false);
                                        if ui.add(button).clicked() {
                                            dismiss = true;
                                        }
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                ui.label(
                                                    egui::RichText::new(&line).color(
                                                        get_global_color("onPrimaryContainer"),
                                                    ),
                                                );
                                            },
                                        );
                                    },
                                );
                            });
                        });
                    if dismiss {
                        self.import_status = None;
                    }
                }

                if !conn.message.is_empty() {
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(&conn.message)
                            .small()
                            .color(get_global_color("onSurfaceVariant")),
                    );
                }
                if let Some(err) = &conn.error {
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(err)
                            .small()
                            .color(get_global_color("error")),
                    );
                }
            });
    }

    fn list(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Серверы");
            let mut sort_ping = self.sort_by_ping;
            if ui.checkbox(&mut sort_ping, "по пингу").changed() {
                self.sort_by_ping = sort_ping;
                let _ = store::set_setting("ui_sort_ping", if sort_ping { "1" } else { "0" });
            }
            let mut show_hidden = self.show_hidden;
            if ui.checkbox(&mut show_hidden, "скрытые").changed() {
                self.show_hidden = show_hidden;
                let _ = store::set_setting("ui_show_hidden", if show_hidden { "1" } else { "0" });
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .hint_text("поиск")
                        .desired_width(150.0),
                );
            });
        });
        ui.add_space(6.0);

        let mut clicked = None;
        let mut menu_target = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for server in self.visible() {
                    let state = self.pings.get(server.index);
                    let selected = self.selected == Some(server.index);
                    let fill = if selected {
                        get_global_color("secondaryContainer")
                    } else {
                        get_global_color("surfaceContainerLow")
                    };

                    let response = egui::Frame::new()
                        .fill(fill)
                        .corner_radius(12.0)
                        .inner_margin(egui::Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                // Картинка страны вместо эмодзи: egui не
                                // склеивает флаги из двух символов, поэтому
                                // они рисовались пустыми квадратами.
                                if let Some(icons) = &self.icons {
                                    let key = emoji::icon_key(&server.raw_name);
                                    if let Some(tex) = icons.get(key) {
                                        ui.add(
                                            egui::Image::new(tex)
                                                .fit_to_exact_size(egui::vec2(22.0, 22.0)),
                                        );
                                    }
                                }
                                ui.vertical(|ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new(emoji::strip(&server.name))
                                                .strong()
                                                .size(15.0)
                                                .color(get_global_color("onSurface")),
                                        );
                                        // Звёздные серверы помечаем картинкой:
                                        // символ звезды в Roboto отсутствует
                                        // и рисовался квадратом.
                                        if let Some(icons) = &self.icons {
                                            // Звезда и молния — разные признаки.
                                            let key = if server.starred {
                                                Some("star")
                                            } else if server.bolt {
                                                Some("bolt")
                                            } else {
                                                None
                                            };
                                            if let Some(key) = key {
                                                if let Some(tex) = icons.get(key) {
                                                    ui.add(
                                                        egui::Image::new(tex).fit_to_exact_size(
                                                            egui::vec2(15.0, 15.0),
                                                        ),
                                                    );
                                                }
                                            }
                                        }
                                    });
                                    let net = if server.network.is_empty() {
                                        "tcp"
                                    } else {
                                        &server.network
                                    };
                                    let sub = format!(
                                        "{}  •  {}:{}  •  {}",
                                        server.country.label(),
                                        server.host,
                                        server.port,
                                        net
                                    );
                                    ui.label(
                                        egui::RichText::new(sub)
                                            .small()
                                            .color(get_global_color("onSurfaceVariant")),
                                    );
                                });
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let color = match state {
                                            PingState::Ok(_) => get_global_color("primary"),
                                            PingState::Checking => {
                                                get_global_color("onSurfaceVariant")
                                            }
                                            _ => get_global_color("error"),
                                        };
                                        ui.label(
                                            egui::RichText::new(state.short())
                                                .color(color)
                                                .strong(),
                                        );
                                    },
                                );
                            });
                        })
                        .response;

                    // Правая кнопка ловится только у ответа с Sense::click():
                    // interact() внутри рамочного блока не получает secondary.
                    let clicked_response = ui.interact(
                        response.rect,
                        egui::Id::unique(("srv_row", server.index)),
                        egui::Sense::click(),
                    );
                    if clicked_response.clicked() {
                        clicked = Some(server.index);
                    }
                    if clicked_response.secondary_clicked() {
                        menu_target = Some(server.index);
                        if let Some(pos) = ui.ctx().pointer_latest_pos() {
                            ui.ctx().memory_mut(|m| {
                                m.data
                                    .insert_temp(egui::Id::unique("menu_pos_v1".to_string()), pos)
                            });
                        }
                    }
                    ui.add_space(6.0);
                }
            });

        if let Some(index) = clicked {
            // Только запомнить выбор. Проверка порта здесь стоила до 600 мс
            // на каждый клик, из-за чего список «залипал» (жалоба 29.12).
            self.selected = Some(index);
        }

        if let Some(index) = menu_target {
            self.context_for = Some(index);
        }

        // Меню правой кнопки: скрыть/показать и подключиться.
        if let Some(index) = self.context_for {
            let name = self
                .servers
                .iter()
                .find(|s| s.index == index)
                .map(|s| emoji::strip(&s.name))
                .unwrap_or_default();
            let mut close = false;
            egui::Area::new(egui::Id::unique("server_menu_v1".to_string()))
                .fixed_pos(
                    ui.ctx()
                        .memory(|m| {
                            m.data
                                .get_temp::<egui::Pos2>(egui::Id::unique("menu_pos_v1".to_string()))
                        })
                        .unwrap_or(egui::pos2(200.0, 200.0)),
                )
                .show(ui.ctx(), |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.set_min_width(200.0);
                        ui.label(egui::RichText::new(&name).strong());
                        ui.separator();
                        if ui.button("Подключить").clicked() {
                            self.selected = Some(index);
                            self.connect_selected();
                            close = true;
                        }
                        let is_hidden = self.is_hidden(index);
                        let label = if is_hidden {
                            "Показать в списке"
                        } else {
                            "Скрыть из списка"
                        };
                        if ui.button(label).clicked() {
                            self.toggle_hidden(index);
                            close = true;
                        }
                        if ui.button("Отмена").clicked() {
                            close = true;
                        }
                    });
                });
            if close || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.context_for = None;
            }
        }
    }

    /// Обновить сохранённую подписку в фоне.
    fn refresh_subscription(&mut self) {
        if self.importer.is_some() {
            self.import_status = Some("обновление уже идёт…".to_string());
            return;
        }
        if subscription::saved_url().is_none() {
            // Подписку когда-то загрузили содержимым, ссылка не сохранена —
            // обновлять нечего. Говорим это прямо и открываем настройки,
            // где есть поле ввода.
            self.import_status = Some(
                "Ссылка подписки не сохранена. Открыл настройки — вставь ссылку и нажми «Импортировать»"
                    .to_string(),
            );
            self.show_settings = true;
            self.settings_cache = None;
            return;
        }
        self.import_status = Some("обновляю подписку…".to_string());
        self.start_import(subscription::Job::Refresh(self.active_tab.clone()));
    }

    fn start_import(&mut self, job: subscription::Job) {
        // Импорт идемпотентен только по вкладке и ссылке, а файлы общие:
        // второй параллельный поток писал бы те же пути и откатывал снимок
        // первого. Поэтому одновременно разрешён ровно один импорт.
        if self.importer.is_some() {
            self.import_status = Some("импорт уже идёт…".to_string());
            return;
        }
        if let Some(ctx) = self.pending_ctx.clone() {
            self.importer = Some(subscription::Importer::spawn(job, ctx));
        }
    }

    /// Перечитать каталог после импорта.
    fn reload_catalog(&mut self) {
        match servers::load_raw() {
            Ok(raw) => {
                self.servers = servers::rows_from_raw(&raw);
                self.raw = raw;
                self.load_error = None;
                self.selected = self.servers.first().map(|s| s.index);
                self.hidden = identity::hidden_set();
                self.rebuild_hidden_indexes();
                self.sub_title = subscription::subscription_title();
                self.settings = store::app_settings().unwrap_or_default();
            }
            Err(e) => self.load_error = Some(e),
        }
    }

    /// Применить настройку в общей базе.
    fn save_setting(&mut self, key: &str, value: &str) {
        if let Err(e) = store::set_setting(key, value) {
            self.controller
                .state_error(format!("настройка не сохранена: {e}"));
        }
        self.settings = store::app_settings().unwrap_or_default();
    }

    /// Живая проверка чужого туннеля с кэшем на секунду.
    ///
    /// Нужна только для строки предупреждения на странице настроек: сама
    /// проверка дешёвая, но кадров 60 в секунду, а состояние адаптера
    /// меняется редко. Для решения «подключаться или нет» используется
    /// `connection::foreign_tunnel()` напрямую — там важна свежесть.
    fn foreign_tunnel_throttled(&mut self) -> Option<String> {
        const TTL: std::time::Duration = std::time::Duration::from_secs(1);
        let fresh = self
            .foreign_tunnel_probe
            .as_ref()
            .filter(|(_, at)| at.elapsed() < TTL)
            .map(|(value, _)| value.clone());
        match fresh {
            Some(value) => value,
            None => {
                let value = connection::foreign_tunnel();
                self.foreign_tunnel_probe = Some((value.clone(), std::time::Instant::now()));
                value
            }
        }
    }

    /// Страница настроек: режим, российские сайты, автозапуск, исключения.
    fn settings_page(&mut self, ui: &mut egui::Ui) {
        // Кэш грузится в ФОНОВОМ потоке: проверка чужого туннеля идёт через
        // PowerShell и занимает до секунды. Если грузить здесь, переход в
        // настройки замирает на это время (жалоба 29.12).
        if self.settings_cache.is_none() && self.settings_loading.is_none() {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(SettingsCache::load());
            });
            self.settings_loading = Some(rx);
        }
        if let Some(rx) = &self.settings_loading {
            if let Ok(cache) = rx.try_recv() {
                self.settings_cache = Some(cache);
                self.settings_loading = None;
            } else {
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(100));
            }
        }

        let Some(mut cache) = self.settings_cache.take() else {
            ui.horizontal(|ui| {
                if ui.button("< Назад").clicked() {
                    self.show_settings = false;
                    self.settings_cache = None;
                }
                ui.add_space(8.0);
                ui.heading("Настройки");
            });
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new("читаю настройки…").color(get_global_color("onSurfaceVariant")),
            );
            return;
        };

        // Один кадр = один обновлённый кэш. Раньше после изменения исключений
        // и автозапуска кэш обнулялся, но в конце кадра возвращался старый —
        // сброс отменялся, и список/checkbox оставались устаревшими.
        let mut drop_cache = false;
        let mut leave_page = false;

        // Кнопка возврата — в заголовке: внизу страницы её не видно
        // без прокрутки (жалоба 29.12 «не могу выйти из настроек»).
        ui.horizontal(|ui| {
            if ui.button("< Назад").clicked() {
                self.show_settings = false;
                leave_page = true;
            }
            ui.add_space(8.0);
            ui.heading("Настройки");
        });
        ui.add_space(10.0);

        ui.label(egui::RichText::new("Режим").strong());
        let mut tun = self.settings.tun_enabled();
        ui.horizontal(|ui| {
            if ui
                .radio_value(&mut tun, false, "Только прокси (SOCKS)")
                .changed()
            {
                self.save_setting("mode", "socks");
            }
            if ui
                .radio_value(&mut tun, true, "Весь трафик (TUN)")
                .changed()
            {
                self.save_setting("mode", "tun");
            }
        });
        // Проверка чужого туннеля — живьём, но с троттлингом в секунду:
        // IP Helper API дешёвый, однако дёргать его 60 раз в секунду ради
        // одной строки текста незачем. Кэш страницы для этого не годится —
        // он живёт до перезапуска, и предупреждение залипало после закрытия
        // чужого клиента.
        if self.settings.tun_enabled() {
            if let Some(foreign) = self.foreign_tunnel_throttled() {
                ui.label(
                    egui::RichText::new(format!(
                        "Внимание: TUN занят адаптером «{foreign}». Закрой его перед включением."
                    ))
                    .small()
                    .color(get_global_color("error")),
                );
            }
        }

        ui.add_space(12.0);
        let mut direct_ru = self.settings.direct_ru;
        if ui
            .checkbox(&mut direct_ru, "Российские сайты напрямую")
            .changed()
        {
            self.save_setting("direct_ru", if direct_ru { "1" } else { "0" });
        }
        ui.label(
            egui::RichText::new("Wildberries, Ozon и банки открываются мимо туннеля")
                .small()
                .color(get_global_color("onSurfaceVariant")),
        );

        ui.add_space(12.0);
        let mut autostart_now = cache.autostart;
        if ui
            .checkbox(&mut autostart_now, "Запускать вместе с Windows")
            .changed()
        {
            self.save_setting("autostart", if autostart_now { "1" } else { "0" });
            // Применяем ярлык; при ошибке возвращаем и настройку, и checkbox,
            // иначе сохранённое значение расходится с фактическим состоянием.
            match apply_autostart(autostart_now) {
                Ok(msg) => {
                    self.autostart_hint = Some(msg);
                    cache.autostart = autostart_now;
                }
                Err(e) => {
                    self.save_setting("autostart", if autostart_now { "0" } else { "1" });
                    cache.autostart = !autostart_now;
                    self.autostart_hint = Some(e);
                }
            }
        }
        if let Some(hint) = &self.autostart_hint {
            ui.label(
                egui::RichText::new(hint)
                    .small()
                    .color(get_global_color("onSurfaceVariant")),
            );
        }

        ui.add_space(16.0);
        ui.separator();
        ui.add_space(10.0);

        ui.label(egui::RichText::new("Подписка").strong());
        ui.label(
            egui::RichText::new(&self.sub_title)
                .small()
                .color(get_global_color("onSurfaceVariant")),
        );
        ui.add_space(6.0);
        ui.add(
            egui::TextEdit::singleline(&mut self.url_input)
                .hint_text("https://… ссылка подписки")
                .desired_width(ui.available_width()),
        );
        ui.horizontal(|ui| {
            if ui.button("Импортировать").clicked() && !self.url_input.trim().is_empty()
            {
                let url = self.url_input.trim().to_string();
                self.import_status = Some("загружаю подписку…".to_string());
                self.start_import(subscription::Job::ImportUrl(url, self.active_tab.clone()));
                ui.ctx().request_repaint();
            }
            if ui.button("Обновить подписку").clicked() {
                self.refresh_subscription();
                ui.ctx().request_repaint();
            }
        });
        if let Some(status) = &self.import_status {
            ui.label(
                egui::RichText::new(status)
                    .small()
                    .color(get_global_color("onSurfaceVariant")),
            );
        }

        ui.add_space(16.0);
        ui.separator();
        ui.add_space(10.0);

        ui.label(egui::RichText::new("Исключения").strong());
        ui.label(
            egui::RichText::new("Сайты, адреса и программы идут мимо туннеля")
                .small()
                .color(get_global_color("onSurfaceVariant")),
        );
        ui.add_space(6.0);

        // Форма добавления: без неё список был только для чтения.
        const KINDS: [(&str, &str); 3] = [
            ("domain", "домен"),
            ("process", "программа"),
            ("ip", "адрес"),
        ];
        // Перенос строки вместо жёсткого резерва: раньше под кнопки
        // вычиталось 210 пт, а «Выбрать программу» + «Добавить» на масштабе
        // 150% занимают больше — кнопка «Добавить» уезжала за край окна.
        // Здесь ширина поля считается от реального места, а кнопки при
        // нехватке переносятся на следующую строку, а не обрезаются.
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("exc_kind")
                .selected_text(KINDS[self.new_exception_kind].1)
                .width(120.0)
                .show_ui(ui, |ui| {
                    for (i, (_, label)) in KINDS.iter().enumerate() {
                        ui.selectable_value(&mut self.new_exception_kind, i, *label);
                    }
                });
            // Поле берёт остаток строки за вычетом комбобокса и двух кнопок.
            // Ширины кнопок измеряются по фактическому тексту и шрифту, а не
            // оцениваются числом: на масштабе 150% шрифт крупнее, и прежний
            // резерв в 210 пт не вмещал «Выбрать программу» + «Добавить» —
            // вторая кнопка уезжала за правый край окна.
            let kind_w = 120.0;
            let spacing = ui.spacing().item_spacing.x;
            let buttons_w = button_text_width(ui, "Выбрать программу")
                + spacing
                + button_text_width(ui, "Добавить")
                + spacing * 2.0;
            let field_width = (ui.available_width() - kind_w - buttons_w).max(120.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.new_exception_value)
                    .hint_text(match KINDS[self.new_exception_kind].0 {
                        "domain" => "example.com",
                        "process" => r"C:\Path\program.exe",
                        _ => "1.2.3.4",
                    })
                    .desired_width(field_width),
            );
            // Выбор из запущенных программ: путь вручную набирать неудобно и
            // легко ошибиться. Как в веб-версии — кнопка, список, клик.
            if ui.button("Выбрать программу").clicked() {
                self.new_exception_kind = 1;
                self.programs_open = !self.programs_open;
                // Список читаем при открытии, а не в кадре: перечисление
                // процессов на каждый кадр повесило бы интерфейс.
                if self.programs_open && self.running_programs.is_none() {
                    let (tx, rx) = std::sync::mpsc::channel();
                    std::thread::spawn(move || {
                        let _ = tx.send(sysinfo::running_programs());
                    });
                    self.programs_loading = Some(rx);
                }
                ui.ctx().request_repaint();
            }
            if ui.button("Добавить").clicked() && !self.new_exception_value.trim().is_empty()
            {
                let kind = KINDS[self.new_exception_kind].0;
                match store::add_exception(kind, &self.new_exception_value) {
                    Ok(()) => {
                        self.new_exception_value.clear();
                        self.exception_error = None;
                        // Перечитываем только список исключений, активную
                        // вкладку и автозапуск не трогая.
                        cache.exclusions = store::exclusions().unwrap_or_default();
                    }
                    Err(e) => self.exception_error = Some(e),
                }
                ui.ctx().request_repaint();
            }
        });

        // Результат фоновой загрузки списка программ.
        if let Some(rx) = &self.programs_loading {
            if let Ok(programs) = rx.try_recv() {
                self.running_programs = Some(programs);
                self.programs_loading = None;
            } else {
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(150));
            }
        }

        // Панель выбора программы: фильтр и кликабельные имена.
        if self.programs_open {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.program_filter)
                        .hint_text("поиск программы")
                        .desired_width(200.0),
                );
                if self.programs_loading.is_some() {
                    ui.label(
                        egui::RichText::new("читаю список процессов…")
                            .small()
                            .color(get_global_color("onSurfaceVariant")),
                    );
                } else if let Some(list) = &self.running_programs {
                    // Фильтр по имени и пути: имя не всегда помнишь точно.
                    let needle = self.program_filter.trim().to_lowercase();
                    let matched = list
                        .iter()
                        .filter(|p| {
                            needle.is_empty()
                                || p.name.to_lowercase().contains(&needle)
                                || p.path.to_lowercase().contains(&needle)
                        })
                        .count();
                    ui.label(
                        egui::RichText::new(format!("{matched} из {}", list.len()))
                            .small()
                            .color(get_global_color("onSurfaceVariant")),
                    );
                }
            });

            if let Some(list) = &self.running_programs {
                let needle = self.program_filter.trim().to_lowercase();
                let mut picked: Option<String> = None;
                egui::ScrollArea::vertical()
                    .max_height(180.0)
                    .id_salt("programs_scroll")
                    .show(ui, |ui| {
                        for program in list.iter().filter(|p| {
                            needle.is_empty()
                                || p.name.to_lowercase().contains(&needle)
                                || p.path.to_lowercase().contains(&needle)
                        }) {
                            // Имя — кнопка, полный путь — в подсказке: в
                            // строку списка он не влезает.
                            let response = ui
                                .add(egui::Button::new(&program.name).small())
                                .on_hover_text(&program.path);
                            if response.clicked() {
                                picked = Some(program.path.clone());
                            }
                        }
                    });
                if let Some(path) = picked {
                    // Подставляем путь, а не имя: одинаковые имена у разных
                    // программ дали бы исключение не той программы.
                    self.new_exception_value = path;
                    self.programs_open = false;
                    self.program_filter.clear();
                }
            }
        }

        if let Some(err) = &self.exception_error {
            ui.label(
                egui::RichText::new(err)
                    .small()
                    .color(get_global_color("error")),
            );
        }

        let exclusions = &cache.exclusions;
        egui::ScrollArea::vertical()
            .max_height(200.0)
            .show(ui, |ui| {
                for (title, items) in [
                    ("Программы", &exclusions.process),
                    ("Домены", &exclusions.domain),
                    ("Адреса", &exclusions.ip),
                ] {
                    if items.is_empty() {
                        continue;
                    }
                    ui.label(egui::RichText::new(title).small().strong());
                    for item in items {
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new(item).small());
                            if ui.small_button("убрать").clicked() {
                                let kind = match title {
                                    "Программы" => "process",
                                    "Домены" => "domain",
                                    _ => "ip",
                                };
                                if store::remove_exception(kind, item).is_ok() {
                                    // Список обновим после цикла: он взят
                                    // из того же `cache`, который перечитываем.
                                    drop_cache = true;
                                }
                            }
                        });
                    }
                    ui.add_space(6.0);
                }
            });

        ui.add_space(10.0);
        // Внизу оставляем только перечитывание: возврат есть в заголовке.
        if ui.button("Перечитать").clicked() {
            drop_cache = true;
        }

        if drop_cache {
            // Список исключений изменился: перечитываем, не сбрасывая
            // остальные поля кэша и не оставляя страницу без данных.
            if let Ok(exclusions) = store::exclusions() {
                cache.exclusions = exclusions;
            }
            cache.autostart = store::settings()
                .ok()
                .and_then(|m| m.get("autostart").cloned())
                .map(|v| v == "1")
                .unwrap_or(false);
        }

        if leave_page {
            self.settings_cache = None;
        } else {
            self.settings_cache = Some(cache);
        }
    }

    /// Остались ли серверы в состоянии «проверка».
    fn pings_in_flight(&self) -> bool {
        self.servers
            .iter()
            .any(|s| matches!(self.pings.get(s.index), PingState::Checking))
    }

    /// Скрыт ли сервер (по его идентификатору в общей базе).
    fn is_hidden(&self, index: usize) -> bool {
        self.hidden_indexes.contains(&index)
    }

    /// Скрыть или показать сервер.
    fn toggle_hidden(&mut self, index: usize) {
        let Some(key) = identity::identity_key() else {
            return;
        };
        let Some(raw) = self.raw.get(index) else {
            return;
        };
        let Some(id) = identity::identity(raw, &key) else {
            return;
        };
        let now_hidden = !self.hidden.contains(&id);
        match identity::set_hidden(&id, now_hidden) {
            Ok(()) => {
                if now_hidden {
                    self.hidden.insert(id);
                } else {
                    self.hidden.remove(&id);
                }
                self.rebuild_hidden_indexes();
            }
            Err(e) => {
                self.controller
                    .state_error(format!("не удалось изменить видимость: {e}"));
            }
        }
    }
}

impl eframe::App for ClientApp {
    /// Вызывается ПЕРЕД каждым кадром и, в отличие от `ui`, ещё и когда окно
    /// скрыто в трей. Здесь обрабатываются команды меню трея: иначе «Выход»
    /// при свёрнутом окне не срабатывал никогда.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.pump_tray(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        // Первый кадр: только здесь можно грузить текстуры и применять тему.
        if self.icons.is_none() {
            self.icons = Some(EmojiIcons::load(&ctx));
            if self.dark {
                self.apply_mode(&ctx);
            }
        }

        // Крестик окна сворачивает в трей, а не закрывает приложение:
        // VPN продолжает работать, окно прячется. Флажок в меню трея
        // отключает это поведение.
        if ctx.input(|i| i.viewport().close_requested()) && !self.quitting {
            if self.minimize_to_tray {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                self.tray_hint = true;
            } else {
                // Сворачивание выключено: закрываемся штатно, погасив ядро.
                self.quitting = true;
                self.controller.disconnect();
                self.quit_started = Some(std::time::Instant::now());
            }
        }

        let surface = get_global_color("surface");
        let mut style = (*ctx.global_style()).clone();
        style.visuals.panel_fill = surface;
        style.visuals.window_fill = surface;
        ctx.set_global_style(style);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(surface)
                    .inner_margin(egui::Margin::same(20)),
            )
            .show(ui, |ui| {
                self.header(ui, &ctx);
                ui.add_space(12.0);

                // Настройки заменяют экран целиком: карточка статуса и
                // список серверов в этом режиме не рисуются.
                if self.show_settings {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.settings_page(ui));
                    return;
                }

                self.status_card(ui, &ctx);
                ui.add_space(14.0);

                if let Some(err) = &self.load_error {
                    ui.colored_label(
                        get_global_color("error"),
                        format!("Не удалось прочитать список серверов: {err}"),
                    );
                    return;
                }
                if self.servers.is_empty() {
                    ui.label("Список серверов пуст. Импортируй подписку в настройках.");
                    return;
                }
                self.list(ui);
            });
    }
}

/// Путь к ресурсу: сначала рядом с .exe, затем от рабочего каталога.
///
/// Ярлык на рабочем столе может запустить приложение с любым рабочим
/// каталогом, поэтому ресурсы ищем относительно самого исполняемого файла.
pub fn asset(name: &str) -> std::path::PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("assets").join(name);
            if candidate.exists() {
                return candidate;
            }
            let flat = dir.join(name);
            if flat.exists() {
                return flat;
            }
        }
    }
    std::path::PathBuf::from("assets").join(name)
}

/// Ширина кнопки с таким текстом, в логических пунктах.
///
/// Нужна, чтобы резервировать место под кнопки по фактическому шрифту, а не
/// числом. На масштабе 150% тот же текст шире, и жёсткий резерв в 210 пт уже
/// не вмещал «Выбрать программу» + «Добавить»: вторая кнопка уходила за край.
/// К ширине текста добавляются внутренние отступы кнопки egui по обе стороны.
fn button_text_width(ui: &egui::Ui, text: &str) -> f32 {
    let galley = ui.painter().layout_no_wrap(
        text.to_owned(),
        egui::FontId::proportional(14.0),
        egui::Color32::WHITE,
    );
    // 16 пт — типичный горизонтальный padding кнопки (по 8 с каждой стороны);
    // берём с запасом, чтобы кнопка не обрезала текст.
    galley.size().x + 20.0
}

/// Иконка окна и панели задач. Берём тот же файл, что у трея.
fn window_icon() -> egui::IconData {
    if let Ok(image) = image::open(asset("app.png")) {
        let rgba = image.to_rgba8();
        let (width, height) = rgba.dimensions();
        return egui::IconData {
            rgba: rgba.into_raw(),
            width,
            height,
        };
    }
    // Запасной вариант: простой круг, чтобы окно не осталось без иконки.
    let size = 64u32;
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - 31.5;
            let dy = y as f32 - 31.5;
            if dx * dx + dy * dy < 26.0 * 26.0 {
                rgba.extend_from_slice(&[0x2E, 0x6F, 0xD9, 0xFF]);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    egui::IconData {
        rgba,
        width: size,
        height: size,
    }
}

/// Включить или выключить запуск вместе с Windows.
///
/// Ярлык кладётся в папку «Автозагрузка» пользователя — без прав
/// администратора и без правки реестра.
fn apply_autostart(enabled: bool) -> Result<String, String> {
    let home = std::env::var("USERPROFILE").map_err(|_| "нет USERPROFILE")?;
    let startup = std::path::Path::new(&home)
        .join("AppData")
        .join("Roaming")
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("Startup");
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // Имя файла без кириллицы: так надёжнее для любых локалей.
    // Имя совпадает с названием приложения в окне и трее.
    let link = startup.join("singleVPN.lnk");
    // Ярлык от прежнего имени: если остался, автозапуск сработал бы дважды.
    let legacy = startup.join("LocalVPN.lnk");

    if !enabled {
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&legacy);
        return Ok("Автозапуск выключен".to_string());
    }
    // Ярлык от прежнего имени удаляется и при включении, иначе автозапуск
    // срабатывает дважды: оба ярлыка живут в одной папке.
    let _ = std::fs::remove_file(&legacy);
    // Сборка из `cargo` не должна прописываться в автозапуск: её путь
    // пропадёт после `cargo clean`. Проверяем именно каталог сборки, а не
    // подстроку «target» в любом месте пути: раньше папка вида
    // `C:\projects\target-app` ошибочно считалась сборкой.
    let is_cargo_build = exe
        .components()
        .any(|part| part.as_os_str().eq_ignore_ascii_case("target"));
    if is_cargo_build {
        return Ok("Автозапуск включает установленная версия, не сборка из cargo".to_string());
    }
    // Ярлык пишется напрямую в формате .lnk: без PowerShell и без COM.
    // Запуск powershell.exe занимал до секунды и подвешивал интерфейс.
    let workdir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    mslnk::ShellLink::new(&exe)
        .map_err(|e| e.to_string())?
        .create_lnk(&link)
        .map_err(|e| e.to_string())?;
    if link.exists() {
        let _ = workdir;
        Ok("Автозапуск включён".to_string())
    } else {
        Err("не удалось создать ярлык автозапуска".to_string())
    }
}

fn main() -> eframe::Result<()> {
    // Один экземпляр на пользователя. Второй запуск не открывает второе окно
    // и второй значок в трее: он будит уже работающее приложение и выходит.
    // Без этой проверки два клиента делили порт и путь к ядру, и закрытие
    // второго гасило ядро первого вместе с интернетом.
    let _guard = match instance::acquire() {
        instance::Guard::First(guard) => guard,
        instance::Guard::AlreadyRunning => return Ok(()),
    };

    // Размер и позиция считаются вместе и в ЛОГИЧЕСКИХ пунктах: egui ждёт
    // их, а рабочая область приходит в физических пикселях. Раньше физическая
    // высота умножалось на 0.75 как логическая — при масштабе 150% окно
    // выходило на 191 px выше экрана и низ уезжал за край.
    // Высота — три четверти рабочей области: во всю высоту окно упиралось
    // в панель задач и перекрывало экран целиком.
    let (w, h, x, y) = crate::sysinfo::centered_window_rect(900.0, 0.75);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([w, h])
            .with_position([x, y])
            .with_min_inner_size([640.0, 480.0])
            .with_title("singleVPN")
            .with_icon(window_icon()),
        ..Default::default()
    };

    eframe::run_native(
        "singleVPN",
        options,
        Box::new(|cc| Ok(Box::new(ClientApp::new(cc)))),
    )
}
