//! Иконка в системном трее и меню по правой кнопке.
//!
//! Правила поведения:
//! * крестик окна — свернуть в трей, VPN продолжает работать;
//! * «Выход» в меню трея — полностью остановить ядро и выгрузить приложение.
//!
//! Windows требует, чтобы цикл событий уже работал на потоке, создающем
//! трей: поэтому `Tray` создаётся внутри замыкания eframe, а не до него.

use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;

use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

/// Что пользователь выбрал в трее.
#[derive(Debug, Clone, PartialEq)]
pub enum TrayCommand {
    /// Показать окно на передний план.
    Show,
    /// Подключиться к выбранному в окне серверу.
    Connect,
    /// Отключить и остановить ядро.
    Disconnect,
    /// Полный выход: остановить ядро и закрыть приложение.
    Quit,
    /// Переключён флажок «Сворачивать в трей».
    SetMinimizeToTray(bool),
}

pub struct Tray {
    /// Держим иконку живой: при уничтожении она исчезает из трея.
    _icon: TrayIcon,
    status_item: MenuItem,
    connect_item: MenuItem,
    disconnect_item: MenuItem,
    events: Receiver<TrayCommand>,
    show_id: muda::MenuId,
    connect_id: muda::MenuId,
    disconnect_id: muda::MenuId,
    quit_id: muda::MenuId,
    _about: CheckMenuItem,
    /// Текущее состояние флажка: изменение отслеживается в `poll`.
    minimize_to_tray: bool,
}

impl Tray {
    /// Создать трей. Вызывать из основного потока с работающим циклом событий.
    ///
    /// `ctx` нужен, чтобы обработчик меню будил интерфейс: когда окно скрыто,
    /// egui не рисует кадры, и без явного `request_repaint` команда «Выход»
    /// оставалась в очереди навсегда (жалоба 29.12).
    pub fn new(ctx: egui::Context) -> Result<Self, String> {
        let menu = Menu::new();

        let status_item = MenuItem::new("Не подключено", false, None);
        let connect_item = MenuItem::new("Подключить", true, None);
        let disconnect_item = MenuItem::new("Отключить", false, None);
        let about_item = CheckMenuItem::new("Сворачивать в трей", true, true, None);
        let show_item = MenuItem::new("Открыть окно", true, None);
        let quit_item = MenuItem::new("Выход (остановить VPN)", true, None);

        menu.append(&status_item).map_err(|e| e.to_string())?;
        menu.append(&PredefinedMenuItem::separator())
            .map_err(|e| e.to_string())?;
        menu.append(&connect_item).map_err(|e| e.to_string())?;
        menu.append(&disconnect_item).map_err(|e| e.to_string())?;
        menu.append(&PredefinedMenuItem::separator())
            .map_err(|e| e.to_string())?;
        menu.append(&about_item).map_err(|e| e.to_string())?;
        menu.append(&show_item).map_err(|e| e.to_string())?;
        menu.append(&PredefinedMenuItem::separator())
            .map_err(|e| e.to_string())?;
        menu.append(&quit_item).map_err(|e| e.to_string())?;

        // События значка (клик/двойной клик) приходят в глобальную очередь.
        // Ставим обработчик, который будит интерфейс: без него при скрытом
        // окне кадров нет и клик по значку не замечается.
        let wake = ctx.clone();
        tray_icon::TrayIconEvent::set_event_handler(Some(move |_event| {
            wake.request_repaint();
        }));

        let icon = load_icon()?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("singleVPN")
            .with_icon(icon)
            .build()
            .map_err(|e| format!("трей не создан: {e}"))?;

        // События меню приходят в глобальную очередь tray-icon. Перекладываем
        // их в свой канал, чтобы окно только читало, а не разбирало id.
        let show_id = show_item.id().clone();
        let connect_id = connect_item.id().clone();
        let disconnect_id = disconnect_item.id().clone();
        let quit_id = quit_item.id().clone();
        let (tx, events) = channel();

        let ids = (
            show_id.clone(),
            connect_id.clone(),
            disconnect_id.clone(),
            quit_id.clone(),
        );
        // muda ждёт Arc<dyn Fn(MenuEvent)>, а не голый вызов.
        MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
            let command = if event.id == ids.0 {
                Some(TrayCommand::Show)
            } else if event.id == ids.1 {
                Some(TrayCommand::Connect)
            } else if event.id == ids.2 {
                Some(TrayCommand::Disconnect)
            } else if event.id == ids.3 {
                Some(TrayCommand::Quit)
            } else {
                None
            };
            if let Some(command) = command {
                let _ = tx.send(command);
                // Разбудить цикл событий: при скрытом окне кадров нет.
                ctx.request_repaint();
            }
        })));

        Ok(Tray {
            _icon: tray,
            status_item,
            connect_item,
            disconnect_item,
            events,
            show_id,
            connect_id,
            disconnect_id,
            quit_id,
            _about: about_item,
            minimize_to_tray: true,
        })
    }

    /// Забрать все накопившиеся команды из меню.
    pub fn poll(&mut self) -> Vec<TrayCommand> {
        use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};

        // Клик по значку показывает окно. Забираем ВСЕ накопившиеся события:
        // одинарный клик Windows присылает как Click, а при быстром двойном —
        // ещё и DoubleClick. Раньше читалось только одно событие за кадр,
        // и второй клик терялся.
        let mut commands: Vec<TrayCommand> = self.events.try_iter().collect();
        // Флажок «Сворачивать в трей»: раньше он создавался, но его клик
        // нигде не обрабатывался и поведение окна не менял.
        if self._about.is_checked() != self.minimize_to_tray {
            self.minimize_to_tray = self._about.is_checked();
            commands.push(TrayCommand::SetMinimizeToTray(self.minimize_to_tray));
        }
        while let Ok(event) = TrayIconEvent::receiver().try_recv() {
            match event {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => commands.push(TrayCommand::Show),
                _ => {}
            }
        }
        let _ = (
            &self.show_id,
            &self.connect_id,
            &self.disconnect_id,
            &self.quit_id,
        );
        commands
    }

    /// Обновить вид меню под текущее состояние.
    pub fn sync(&self, running: bool, busy: bool, active: Option<&str>, detail: &str) {
        let status = match (running, busy) {
            (_, true) => format!("Состояние: {detail}"),
            (true, false) => match active {
                Some(name) => format!("Подключено: {name}"),
                None => "Подключено".to_string(),
            },
            (false, false) => "Не подключено".to_string(),
        };
        self.status_item.set_text(status);
        self.connect_item.set_enabled(!busy && !running);
        self.disconnect_item.set_enabled(!busy && running);
    }
}

/// Загрузить иконку приложения из файла рядом с исполняемым файлом.
fn load_icon() -> Result<Icon, String> {
    // Путь считается от .exe: ярлык может запустить из любого каталога.
    // Основная иконка — светлый щит с синей S.
    let candidates = [
        crate::asset("app.png"),
        std::path::PathBuf::from("assets/app.png"),
        std::path::PathBuf::from("app.png"),
    ];
    for path in candidates {
        if let Ok(image) = image::open(&path) {
            let rgba = image.to_rgba8();
            let (w, h) = rgba.dimensions();
            return Icon::from_rgba(rgba.into_raw(), w, h)
                .map_err(|e| format!("иконка не принята: {e}"));
        }
    }
    // Если файла нет, рисуем простой значок сами: трей без иконки невозможен.
    let size = 32u32;
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - 15.5;
            let dy = y as f32 - 15.5;
            let inside = dx * dx + dy * dy < 13.0 * 13.0;
            if inside {
                rgba.extend_from_slice(&[0x2E, 0x6F, 0xD9, 0xFF]);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    Icon::from_rgba(rgba, size, size).map_err(|e| e.to_string())
}
