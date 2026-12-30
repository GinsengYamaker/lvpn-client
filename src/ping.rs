//! TCP-пинг серверов в фоновых потоках.
//!
//! Разрешение имени и соединение разделены по времени, результат кладётся в
//! общий словарь, интерфейс только читает. Окно не замирает, потому что сеть
//! живёт в отдельных потоках.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const PING_TIMEOUT: Duration = Duration::from_secs(3);
pub const DNS_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq)]
pub enum PingState {
    Unknown,
    Checking,
    Ok(f32),
    /// Сервер ответил, но соединение отклонено или адрес закрыт.
    Unreachable(String),
    /// Имя не разрешилось за отведённое время.
    DnsError(String),
}

impl PingState {
    /// Короткая подпись для строки списка.
    pub fn short(&self) -> String {
        match self {
            PingState::Unknown => "—".to_string(),
            PingState::Checking => "проверка…".to_string(),
            PingState::Ok(ms) => format!("{ms:.0} мс"),
            PingState::Unreachable(_) => "нет ответа".to_string(),
            PingState::DnsError(_) => "имя не резолвится".to_string(),
        }
    }

    pub fn is_alive(&self) -> bool {
        matches!(self, PingState::Ok(_))
    }
}

/// IPv4-адрес физического интерфейса, через который реально идёт интернет.
///
/// Нужен, чтобы мерить настоящий путь до сервера. В режиме TUN обычный connect
/// уходит в поднятый туннель и меряет задержку до локального прокси (1–2 мс),
/// а не до сервера. Привязка сокета к адресу адаптера Ethernet обходит туннель.
fn physical_ip() -> Option<IpAddr> {
    static CACHED: OnceLock<Option<IpAddr>> = OnceLock::new();
    *CACHED.get_or_init(|| {
        // Нативный IP Helper API вместо PowerShell: микросекунды вместо
        // 300-1000 мс на запуск дочернего процесса.
        let adapter = crate::sysinfo::physical_adapter()?;
        adapter.ipv4.map(IpAddr::V4)
    })
}

/// TCP-connect с привязкой к физическому интерфейсу.
fn connect_via(bind: Option<IpAddr>, addr: SocketAddr, timeout: Duration) -> std::io::Result<()> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if let Some(ip) = bind {
        // bind к адресу Ethernet: connect уходит мимо туннеля, на реальный путь.
        socket.bind(&SocketAddr::new(ip, 0).into())?;
    }
    socket.set_read_timeout(Some(timeout))?;
    socket.connect_timeout(&addr.into(), timeout)
}

/// TCP-пинг одного адреса: сначала DNS с ограничением времени, затем connect.
pub fn ping_once(host: &str, port: u16) -> PingState {
    if host.is_empty() || port == 0 {
        return PingState::Unreachable("нет адреса или порта".to_string());
    }

    // Разрешение имени отдельным потоком: getaddrinfo не умеет таймаут,
    // а без него медленный DNS подвешивает весь список.
    let (tx, rx) = channel();
    let owned = format!("{host}:{port}");
    std::thread::spawn(move || {
        let resolved: Result<Vec<_>, _> = (owned.as_str()).to_socket_addrs().map(|i| i.collect());
        let _ = tx.send(resolved);
    });

    let addrs = match rx.recv_timeout(DNS_TIMEOUT) {
        Ok(Ok(list)) if !list.is_empty() => list,
        Ok(Ok(_)) => return PingState::DnsError("имя не дало адресов".to_string()),
        Ok(Err(e)) => return PingState::DnsError(e.to_string()),
        Err(_) => return PingState::DnsError("превышено время ожидания DNS".to_string()),
    };

    let bind = physical_ip();
    let mut last_error = String::from("нет адресов");
    for addr in addrs {
        let started = Instant::now();
        match connect_via(bind, addr, PING_TIMEOUT) {
            Ok(()) => {
                let ms = started.elapsed().as_secs_f32() * 1000.0;
                return PingState::Ok(ms);
            }
            Err(e) => last_error = e.to_string(),
        }
    }
    PingState::Unreachable(last_error)
}

/// Общее состояние пингов между потоками и интерфейсом.
#[derive(Clone, Default)]
pub struct PingTable(Arc<Mutex<HashMap<usize, PingState>>>);

impl PingTable {
    pub fn get(&self, index: usize) -> PingState {
        self.0
            .lock()
            .ok()
            .and_then(|m| m.get(&index).cloned())
            .unwrap_or(PingState::Unknown)
    }

    fn set(&self, index: usize, state: PingState) {
        if let Ok(mut m) = self.0.lock() {
            m.insert(index, state);
        }
    }

    pub fn alive_count(&self) -> usize {
        self.0
            .lock()
            .map(|m| m.values().filter(|s| s.is_alive()).count())
            .unwrap_or(0)
    }
}

/// Запустить пинг набора серверов. Возвращает таблицу, которая наполняется
/// по мере готовности; интерфейс перерисовывается по `ctx.request_repaint()`.
pub fn start_batch(
    targets: Vec<(usize, String, u16)>,
    table: PingTable,
    ctx: eframe::egui::Context,
) {
    for (index, _, _) in &targets {
        table.set(*index, PingState::Checking);
    }
    ctx.request_repaint();

    // Ограничиваем параллельность: двадцать одновременных connect на медленном
    // канале дают завышенные миллисекунды и мешают друг другу.
    let workers = 4usize;
    let queue = Arc::new(Mutex::new(targets));
    let done = Arc::new(Mutex::new(0usize));
    let total = queue.lock().map(|q| q.len()).unwrap_or(0);

    for _ in 0..workers {
        let queue = Arc::clone(&queue);
        let table = table.clone();
        let ctx = ctx.clone();
        let done = Arc::clone(&done);
        std::thread::spawn(move || loop {
            let next = queue.lock().ok().and_then(|mut q| {
                if q.is_empty() {
                    None
                } else {
                    Some(q.remove(0))
                }
            });
            let Some((index, host, port)) = next else {
                return;
            };
            let state = ping_once(&host, port);
            table.set(index, state);
            if let Ok(mut d) = done.lock() {
                *d += 1;
                if *d >= total {
                    ctx.request_repaint();
                }
            }
            ctx.request_repaint();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_host_is_unreachable() {
        assert!(matches!(ping_once("", 443), PingState::Unreachable(_)));
    }

    #[test]
    fn bad_name_gives_dns_error() {
        let state = ping_once("this-host-must-not-exist.invalid", 443);
        assert!(
            matches!(state, PingState::DnsError(_)),
            "ожидалась ошибка DNS, получено {state:?}"
        );
    }

    #[test]
    fn localhost_closed_port_is_unreachable() {
        // Порт 1 на loopback почти всегда закрыт: проверяем ветку отказа.
        let state = ping_once("127.0.0.1", 1);
        assert!(
            matches!(state, PingState::Unreachable(_)),
            "ожидался отказ, получено {state:?}"
        );
    }

    #[test]
    fn short_labels_are_russian() {
        assert_eq!(PingState::Ok(255.4).short(), "255 мс");
        assert_eq!(PingState::Checking.short(), "проверка…");
    }
}
