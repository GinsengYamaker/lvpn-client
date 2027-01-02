//! Нативные замены для мест, где раньше вызывался PowerShell.
//!
//! PowerShell запускается 300–1000 мс: старт .NET, загрузка модулей, только
//! потом полезная работа. В горячем пути интерфейса это неприемлемо —
//! окно подвисало на каждый клик.
//!
//! Здесь всё через Win32:
//! * IP Helper API (`GetAdaptersAddresses`, `GetIpForwardTable2`) — адаптеры,
//!   адреса и маршрут по умолчанию;
//! * Toolhelp (`CreateToolhelp32Snapshot`) — путь процесса по PID.
//!
//! Все функции вызываются за микросекунды, без дочерних процессов.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use windows::Win32::Foundation::{CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetIpForwardTable2, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR_IN};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

/// Не показывать окно консоли у дочернего процесса.
///
/// Клиент собран как GUI-приложение (`windows_subsystem = "windows"`), поэтому
/// у него самого консоли нет. Дочерние `netstat`, `taskkill` и сам
/// `powershell.exe` — консольные, и без этого флага Windows на долю секунды
/// открывала бы чёрное окно поверх интерфейса. Флаг действует всегда, но
/// видимый эффект даёт только в GUI-сборке, поэтому ставим его безусловно.
#[cfg(windows)]
pub fn hidden_command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut command = std::process::Command::new(program);
    command.creation_flags(CREATE_NO_WINDOW);
    command
}

/// Имя адаптера, адрес и его метрика — то, что нужно генератору TUN и пингу.
#[derive(Debug, Clone)]
pub struct AdapterInfo {
    /// Индекс интерфейса IPv4: по нему сопоставляем с таблицей маршрутов.
    pub if_index: u32,
    pub name: String,
    pub description: String,
    pub ipv4: Option<Ipv4Addr>,
    pub metric: u32,
    /// Метрика маршрута по умолчанию через этот интерфейс (0xff_ff_ff_ff —
    /// маршрута нет).
    pub routing_metric: u32,
    pub up: bool,
}

/// Все адаптеры с IPv4-адресами. Один вызов API вместо четырёх PowerShell.
pub fn adapters() -> Vec<AdapterInfo> {
    unsafe {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;
        let mut buffer: Vec<u8> = Vec::new();
        let mut ok = false;

        for _ in 0..3 {
            buffer.resize(size as usize, 0);
            let result = GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            );
            if result == ERROR_SUCCESS.0 {
                ok = true;
                break;
            }
            if result != ERROR_BUFFER_OVERFLOW.0 {
                return Vec::new();
            }
        }

        // Три раунда BUFFER_OVERFLOW подряд (список адаптеров менялся каждый
        // раз) — буфер не содержит валидного списка. Разбирать его нельзя:
        // это чтение мусора по указателям.
        if !ok {
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !current.is_null() {
            let adapter = &*current;

            let name = wide_to_string(adapter.FriendlyName);
            let description = wide_to_string(adapter.Description);
            let up = adapter.OperStatus == IfOperStatusUp;
            let metric = adapter.Ipv4Metric;
            // Ищем IPv4-адрес среди юникаст-адресов.
            let mut ipv4 = None;
            let mut addr_ptr = adapter.FirstUnicastAddress;
            while !addr_ptr.is_null() {
                let addr = &*addr_ptr;
                let sockaddr = addr.Address.lpSockaddr;
                if !sockaddr.is_null() && (*sockaddr).sa_family == AF_INET {
                    let v4 = &*(sockaddr as *const SOCKADDR_IN);
                    let octets = v4.sin_addr.S_un.S_addr.to_ne_bytes();
                    ipv4 = Some(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]));
                    break;
                }
                addr_ptr = addr.Next;
            }

            out.push(AdapterInfo {
                if_index: adapter.Anonymous1.Anonymous.IfIndex,
                name,
                description,
                ipv4,
                metric,
                routing_metric: u32::MAX,
                up,
            });

            current = adapter.Next;
        }

        // Метрика default route нужна, чтобы выбрать физический интерфейс
        // по полной метрике (маршрут + интерфейс), а не только по одной.
        let routes = default_routes();
        for adapter in &mut out {
            if let Some((_, metric)) = routes
                .iter()
                .filter(|(index, _)| *index == adapter.if_index)
                .min_by_key(|(_, metric)| *metric)
            {
                adapter.routing_metric = *metric;
            }
        }
        out
    }
}

/// Все маршруты `/0` (IPv4): индекс интерфейса и метрика маршрута.
fn default_routes() -> Vec<(u32, u32)> {
    unsafe {
        let mut table: *mut windows::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_TABLE2 =
            std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table).is_err() || table.is_null() {
            return Vec::new();
        }
        let count = (*table).NumEntries as usize;
        let rows = (*table).Table.as_ptr() as *const MIB_IPFORWARD_ROW2;
        let mut out = Vec::new();
        for i in 0..count {
            let row = &*rows.add(i);
            if row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            if row.Loopback != 0 || row.NextHop.si_family != AF_INET {
                continue;
            }
            out.push((row.InterfaceIndex, row.Metric));
        }
        FreeMibTable(table as *const core::ffi::c_void);
        out
    }
}

/// Адаптер, через который идёт интернет: по маршруту по умолчанию,
/// а если его нет — по наименьшей метрике среди поднятых не-туннелей.
pub fn physical_adapter() -> Option<AdapterInfo> {
    let all = adapters();
    let tun_marker = |a: &AdapterInfo| tunnel_like(a);

    // Маршрут по умолчанию точнее метрики: он говорит, куда реально идёт трафик.
    // Но если этот маршрут уже ведёт в туннель (наш или чужой), брать его
    // нельзя: Xray привязал бы исходящие к тому же туннелю и получил петлю.
    if let Some(index) = default_route_interface() {
        if let Some(found) = all
            .iter()
            .find(|a| a.up && a.ipv4.is_some() && adapter_index(a) == Some(index))
        {
            if !tun_marker(found) {
                return Some(found.clone());
            }
        }
    }

    let mut candidates: Vec<&AdapterInfo> = all
        .iter()
        .filter(|a| a.up && a.ipv4.is_some() && !tun_marker(a))
        .collect();
    // Полная метрика: маршрут + интерфейс. Только `row.Metric` без метрики
    // адаптера выбирал не тот интерфейс при нескольких default route.
    candidates.sort_by_key(|a| (a.routing_metric, a.metric));
    candidates.first().map(|a| (*a).clone())
}

/// Похож ли адаптер на туннель: по имени, описанию или адресу 172.30.x.
fn tunnel_like(adapter: &AdapterInfo) -> bool {
    let n = adapter.name.to_lowercase();
    let d = adapter.description.to_lowercase();
    n.contains("lvpn")
        || n.contains("tun")
        || d.contains("tunnel")
        || d.contains("wireguard")
        || d.contains("wintun")
        || adapter
            .ipv4
            .map(|ip| ip.octets()[0] == 172 && ip.octets()[1] == 30)
            .unwrap_or(false)
}

/// Индекс интерфейса IPv4.
fn adapter_index(adapter: &AdapterInfo) -> Option<u32> {
    if adapter.if_index == 0 {
        None
    } else {
        Some(adapter.if_index)
    }
}

/// Интерфейс маршрута по умолчанию (IPv4) через GetIpForwardTable2.
fn default_route_interface() -> Option<u32> {
    unsafe {
        let mut table: *mut windows::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_TABLE2 =
            std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table).is_err() || table.is_null() {
            return None;
        }
        let count = (*table).NumEntries as usize;
        let rows = (*table).Table.as_ptr() as *const MIB_IPFORWARD_ROW2;
        // Метрики интерфейсов: Windows складывает метрику маршрута и метрику
        // интерфейса. Сравнение только по `row.Metric` могло выбрать не тот
        // default route, когда их несколько. Здесь же храним состояние:
        // строка маршрута через выключенный адаптер переживает выход из
        // чужого клиента и трафик не несёт, поэтому её нельзя считать
        // маршрутом по умолчанию.
        let iface_metrics: std::collections::HashMap<u32, (u32, bool)> = adapters()
            .into_iter()
            .map(|a| (a.if_index, (a.metric, a.up)))
            .collect();
        let mut best: Option<(u64, u32)> = None; // (полная метрика, ifindex)
                                                 // Лучший маршрут без учёта состояния интерфейса. Нужен как запасной
                                                 // вариант: только что созданный адаптер может ещё не быть Up, и без
                                                 // него поиск вернул бы «маршрута нет» на первых итерациях подъёма.
        let mut fallback: Option<(u64, u32)> = None;
        for i in 0..count {
            let row = &*rows.add(i);
            let prefix = row.DestinationPrefix.PrefixLength;
            let addr = &row.DestinationPrefix.Prefix.si_family;
            if *addr != AF_INET {
                continue;
            }
            // Маршрут по умолчанию — префикс /0.
            if prefix != 0 {
                continue;
            }
            if row.Loopback != 0 || row.NextHop.si_family != AF_INET {
                continue;
            }
            let ifindex = row.InterfaceIndex;
            let (iface_metric, up) = iface_metrics.get(&ifindex).copied().unwrap_or((0, false));
            let metric = row.Metric as u64 + iface_metric as u64;
            if fallback.map(|(m, _)| metric < m).unwrap_or(true) {
                fallback = Some((metric, ifindex));
            }
            // Интерфейс не поднят — маршрут нерабочий: строка переживает
            // выход из чужого клиента и трафик не несёт.
            if !up {
                continue;
            }
            if best.map(|(m, _)| metric < m).unwrap_or(true) {
                best = Some((metric, ifindex));
            }
        }
        FreeMibTable(table as *const core::ffi::c_void);
        // Поднятый интерфейс лучше неподнятого, даже если метрика у него
        // хуже: маршрут через лежащий адаптер всё равно не работает.
        best.or(fallback).map(|(_, idx)| idx)
    }
}

/// Полный путь исполняемого файла процесса.
///
/// PowerShell-вариант через CIM стоил ~0.5 с; здесь один вызов
/// `QueryFullProcessImageNameW` — микросекунды.
pub fn process_path(pid: u32) -> Option<PathBuf> {
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        if handle.is_invalid() {
            return None;
        }
        let mut buffer = [0u16; 1024];
        let mut size = buffer.len() as u32;
        let result = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            windows::core::PWSTR(buffer.as_mut_ptr()),
            &mut size,
        );
        let _ = CloseHandle(handle);
        if result.is_err() {
            return None;
        }
        let path = String::from_utf16_lossy(&buffer[..size as usize]);
        if path.is_empty() {
            None
        } else {
            Some(PathBuf::from(path))
        }
    }
}

/// Имя исполняемого файла процесса (без пути).
#[allow(dead_code)]
pub fn process_exe_name(pid: u32) -> Option<String> {
    unsafe {
        let snapshot: HANDLE = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut name = None;
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                if entry.th32ProcessID == pid {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    name = Some(String::from_utf16_lossy(&entry.szExeFile[..len]));
                    break;
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        name
    }
}

/// Остановить процесс по PID, но только если его путь совпадает с ожидаемым.
///
/// Проверка пути и завершение идут по ОДНОМУ хендлу: между отдельным
/// `netstat`/`taskkill` процесс мог умереть, а PID — достаться другой
/// программе, и тогда `taskkill /F /PID` убил бы чужое. Здесь хендл открыт на
/// конкретный процесс, путь прочитан с него же, и завершается он же.
pub fn terminate_process(pid: u32, expected: &std::path::Path) -> Result<(), String> {
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_NAME_FORMAT,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };

    unsafe {
        let handle = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
            false,
            pid,
        )
        .map_err(|e| format!("процесс {pid} не открыт: {e}"))?;
        if handle.is_invalid() {
            return Err(format!("процесс {pid} не открыт"));
        }
        let mut buffer = [0u16; 1024];
        let mut size = buffer.len() as u32;
        let queried = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            windows::core::PWSTR(buffer.as_mut_ptr()),
            &mut size,
        );
        if queried.is_err() {
            let _ = CloseHandle(handle);
            return Err(format!("путь процесса {pid} не прочитан"));
        }
        let found = String::from_utf16_lossy(&buffer[..size as usize]);
        let norm = |value: &str| value.replace('\\', "/").to_lowercase();
        if norm(&found) != norm(&expected.to_string_lossy()) {
            let _ = CloseHandle(handle);
            return Err(format!("порт держит чужой процесс {found}"));
        }
        let result = TerminateProcess(handle, 1);
        let _ = CloseHandle(handle);
        result.map_err(|e| format!("процесс {pid} не завершён: {e}"))
    }
}

/// Жив ли процесс с таким PID.
pub fn process_alive(pid: u32) -> bool {
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    unsafe {
        match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(handle) if !handle.is_invalid() => {
                let _ = CloseHandle(handle);
                true
            }
            _ => false,
        }
    }
}

/// Снять маршрут по умолчанию с нашего TUN-адаптера.
///
/// Нужно после жёсткого завершения ядра: `TerminateProcess` не даёт Xray
/// вызвать свой `Close()`, и маршрут `0.0.0.0/0` может остаться, уводя весь
/// трафик в мёртвый адаптер. Трогаем ТОЛЬКО адаптер с нашим именем —
/// чужие туннели не изменяются.
pub fn remove_our_default_routes(our_name: &str) -> usize {
    use windows::Win32::NetworkManagement::IpHelper::{
        DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2,
        MIB_IPFORWARD_TABLE2,
    };

    let our_lower = our_name.to_lowercase();
    // Индексы нашего адаптера: их может быть несколько (v4-адреса).
    let our_indexes: Vec<u32> = adapters()
        .into_iter()
        .filter(|a| a.name.to_lowercase() == our_lower)
        .map(|a| a.if_index)
        .collect();
    if our_indexes.is_empty() {
        return 0;
    }

    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table).is_err() || table.is_null() {
            return 0;
        }
        let count = (*table).NumEntries as usize;
        let rows = (*table).Table.as_ptr() as *const MIB_IPFORWARD_ROW2;
        let mut removed = 0usize;

        for i in 0..count {
            let row = &*rows.add(i);
            // Только маршрут по умолчанию и только на нашем адаптере.
            if row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            if !our_indexes.contains(&row.InterfaceIndex) {
                continue;
            }
            // Копия нужна: DeleteIpForwardEntry2 принимает указатель на строку,
            // а таблица после удаления остаётся валидной только для чтения.
            let copy = std::ptr::read(row);
            if DeleteIpForwardEntry2(&copy).is_ok() {
                removed += 1;
            }
        }
        FreeMibTable(table as *const core::ffi::c_void);
        removed
    }
}

/// Имя адаптера, на который указывает маршрут по умолчанию.
pub fn default_route_interface_name() -> Option<String> {
    let index = default_route_interface()?;
    adapters()
        .into_iter()
        .find(|a| a.if_index == index)
        .map(|a| a.name)
}

/// Идёт ли весь трафик через туннель прямо сейчас.
///
/// Проверяется маршрут по умолчанию: если он указывает на адаптер с
/// признаком туннеля, система уже за туннелем. Это надёжнее проверки
/// «есть ли адаптер с tun в имени»: остаточный адаптер может висеть
/// после закрытия чужого клиента, а маршрут при этом уже обычный.
///
/// Адаптер дополнительно должен быть поднят. После выхода из Happ его
/// `happ-tun` вместе со строкой маршрута остаётся в таблице, и без этой
/// проверки клиент продолжал считать TUN занятым при выключенном Happ —
/// жалоба «Happ не запущен, а ошибка есть».
pub fn default_route_is_tunnel() -> Option<String> {
    let index = default_route_interface()?;
    let adapter = adapters().into_iter().find(|a| a.if_index == index)?;
    tunnel_verdict(&adapter)
}

/// Решение по одному адаптеру: он держит трафик как туннель?
///
/// Отделено от чтения таблиц, чтобы правило проверялось тестом без живого
/// адаптера: опущенный `happ-tun` остаётся в таблице маршрутов после выхода
/// из Happ, и считать его занятым TUN нельзя.
fn tunnel_verdict(adapter: &AdapterInfo) -> Option<String> {
    if !adapter.up {
        return None;
    }
    let n = adapter.name.to_lowercase();
    let d = adapter.description.to_lowercase();
    if n.contains("tun") || d.contains("tunnel") || d.contains("wireguard") {
        Some(adapter.name.clone())
    } else {
        None
    }
}

/// Живой процесс по имени (без учёта регистра, с .exe).
/// Оставлено для отладки и будущих проверок.
#[allow(dead_code)]
pub fn process_running(name: &str) -> bool {
    let target = name.to_lowercase();
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return false;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut found = false;
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe = String::from_utf16_lossy(&entry.szExeFile[..len]).to_lowercase();
                if exe == target {
                    found = true;
                    break;
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        found
    }
}

/// Все PID процессов с указанным именем.
pub fn processes_named(name: &str) -> Vec<u32> {
    let target = name.to_lowercase();
    let mut found = Vec::new();
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return found;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe = String::from_utf16_lossy(&entry.szExeFile[..len]).to_lowercase();
                if exe == target {
                    found.push(entry.th32ProcessID);
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    found
}

/// Запущенная программа: имя файла и полный путь, без PID.
///
/// PID наружу не отдаётся: он меняется при каждом запуске и непригоден как
/// идентификатор для исключения. Имя и путь переживают перезапуск.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProgram {
    pub name: String,
    pub path: String,
}

/// Список запущенных программ для выбора в исключения.
///
/// Уникальные по паре (имя, путь), отсортированные по имени. Читается
/// Toolhelp-снимком с последующим `QueryFullProcessImageNameW` на каждый
/// процесс — без PowerShell: список нужен по нажатию кнопки, а запуск
/// `powershell.exe` занял бы до секунды и подвесил бы интерфейс.
///
/// Процессы, путь которых прочитать нельзя (системные, чужие с ограниченным
/// доступом), пропускаются: без пути исключение по имени небезопасно —
/// под него попали бы все процессы с таким же именем.
pub fn running_programs() -> Vec<RunningProgram> {
    let mut seen = std::collections::HashSet::new();
    let mut programs = Vec::new();

    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return programs;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                // PID 0 и 4 — системные псевдопроцессы, пути у них нет.
                if pid > 4 && name.to_lowercase().ends_with(".exe") {
                    if let Some(path) = process_path(pid) {
                        let text = path.to_string_lossy().to_string();
                        if !text.is_empty() {
                            let key = (name.to_lowercase(), text.to_lowercase());
                            if seen.insert(key) {
                                programs.push(RunningProgram {
                                    name,
                                    path: text.replace('\\', "/"),
                                });
                            }
                        }
                    }
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }

    programs.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
    });
    programs
}

/// PID процесса, слушающего `127.0.0.1:port`, без запуска `netstat`.
///
/// Раньше владелец порта определялся разбором вывода `netstat -ano`: это
/// дочерний процесс на несколько десятков миллисекунд, а вызывался он в том
/// числе из обработки трея, то есть на потоке интерфейса. При подвисании
/// `netstat` окно переставало отвечать навсегда — значок в трее оставался
/// мёртвым, меню не открывалось. `GetExtendedTcpTable` отдаёт ту же таблицу
/// одним вызовом в своём процессе.
///
/// `WSAStartup` не нужен: `GetExtendedTcpTable` из IP Helper работает без
/// инициализации WinSock, в отличие от `GetTcpTable` из wininet-семейства.
pub fn listener_pid(port: u16) -> Option<u32> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_LISTENER,
    };

    let mut size: u32 = 0;
    unsafe {
        // Первый вызов с пустым буфером: API отвечает ERROR_INSUFFICIENT_BUFFER
        // и сообщает нужный размер. Это штатный путь, а не ошибка.
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
    }
    if size == 0 {
        return None;
    }

    // Буфер выравнивается под MIB_TCPTABLE_OWNER_PID: API пишет структуру
    // с выравниванием u32, и Vec<u8> длиной не кратной 4 читался бы как
    // смещённая память.
    let mut buffer: Vec<u32> = vec![0; (size as usize).div_ceil(4)];
    let bytes = buffer.len() * 4;
    let mut written = bytes as u32;
    let result = unsafe {
        GetExtendedTcpTable(
            Some(buffer.as_mut_ptr() as *mut core::ffi::c_void),
            &mut written,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if result != ERROR_SUCCESS.0 {
        return None;
    }

    // Таблица: dwNumEntries, затем массив строк переменной длины. Читаем
    // через as_ptr, а не индексацией [1]: у структуры объявлен массив из
    // одного элемента, и обращение по индексу вышло бы за границы.
    unsafe {
        let table = buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
        let count = (*table).dwNumEntries as usize;
        let rows: *const MIB_TCPROW_OWNER_PID =
            std::ptr::addr_of!((*table).table) as *const MIB_TCPROW_OWNER_PID;
        for index in 0..count {
            let row = &*rows.add(index);
            if local_port(row.dwLocalPort) != port {
                continue;
            }
            if local_addr(row.dwLocalAddr) != Ipv4Addr::LOCALHOST {
                continue;
            }
            return Some(row.dwOwningPid);
        }
    }
    None
}

/// Порт из поля `dwLocalPort`: младшие 16 бит хранятся в сетевом порядке.
fn local_port(value: u32) -> u16 {
    u16::from_be((value & 0xFFFF) as u16)
}

/// Адрес из поля `dwLocalAddr`: четыре байта в сетевом порядке.
fn local_addr(value: u32) -> Ipv4Addr {
    Ipv4Addr::from(value.to_le_bytes())
}

/// Запустить команду и дождаться её с пределом времени.
///
/// `Command::output()` ждёт завершения бесконечно. `powershell.exe` —
/// тяжёлый процесс (старт .NET, загрузка модулей), и на загруженной машине
/// он может не ответить никогда. Если такой вызов идёт с потока интерфейса,
/// окно перестаёт отвечать: именно так значок в трее оставался мёртвым —
/// процесс жив, CPU ноль, меню не открывается.
///
/// По истечении срока процесс завершается принудительно и возвращается
/// `None`: вызывающий код считает работу невыполненной, но не висит.
pub fn run_with_timeout(
    program: impl AsRef<std::ffi::OsStr>,
    args: &[&str],
    timeout: std::time::Duration,
) -> Option<std::process::Output> {
    let mut child = hidden_command(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .ok()?;

    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                return None;
            }
        }
    }
    child.wait_with_output().ok()
}

/// Рабочая область основного монитора (без панели задач) в ФИЗИЧЕСКИХ пикселях.
///
/// Возвращаются физические пиксели, а не логические пункты: `SPI_GETWORKAREA`
/// работает в физических координатах. Переводить в логические нужно на месте
/// использования — egui ждёт логические.
fn work_area() -> Option<(i32, i32, i32, i32)> {
    use windows::Win32::Foundation::RECT;
    use windows::Win32::UI::WindowsAndMessaging::{
        SystemParametersInfoW, SPI_GETWORKAREA, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
    };
    unsafe {
        let mut rect = RECT::default();
        let ok = SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some(&mut rect as *mut RECT as *mut core::ffi::c_void),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        );
        if ok.is_err() {
            return None;
        }
        if rect.right <= rect.left || rect.bottom <= rect.top {
            return None;
        }
        Some((rect.left, rect.top, rect.right, rect.bottom))
    }
}

/// Масштаб интерфейса: физические пиксели на логический пункт.
///
/// egui оперирует логическими пунктами, а `SPI_GETWORKAREA` и `GetWindowRect`
/// — физическими. На 150% (DPI 144) это 1.5. Без пересчёта окно, заданное по
/// физической высоте, выходит на треть выше экрана и уезжает низом за край:
/// 1528 физических пикселей умножались на 0.75 как логические и давали
/// 1146 лог. пт = 1719 физ. px при доступных 1528.
pub fn display_scale() -> f32 {
    use windows::Win32::UI::HiDpi::GetDpiForSystem;
    // 96 — базовый DPI Windows (100%). Константы DEFAULT_DPI в этом крейте
    // нет, поэтому значение задано явно.
    const BASE_DPI: u32 = 96;
    // Процесс объявлен DPI-aware (иначе Windows растягивала бы окно и метрики
    // расходились ещё сильнее), поэтому DPI спрашиваем у системы.
    let dpi = unsafe { GetDpiForSystem() };
    if dpi == 0 {
        1.0
    } else {
        dpi as f32 / BASE_DPI as f32
    }
}

/// Прямоугольник окна по центру рабочей области, в логических пунктах.
///
/// `(ширина, высота, x, y)`. Высота — `height_ratio` от рабочей области:
/// во всю высоту окно упиралось в панель задач и перекрывало экран целиком.
pub fn centered_window_rect(width: f32, height_ratio: f32) -> (f32, f32, f32, f32) {
    let scale = display_scale();
    let scale = if scale <= 0.0 { 1.0 } else { scale };
    // Запасной вариант, если API не ответил: типичное окно 900x570.
    let Some((left, top, right, bottom)) = work_area() else {
        return (900.0, 570.0, 0.0, 0.0);
    };

    // Физические пиксели → логические пункты, и только потом арифметика.
    let work_w = (right - left) as f32 / scale;
    let work_h = (bottom - top) as f32 / scale;

    let mut width = width;
    let mut height = (work_h * height_ratio).round();

    // Не больше рабочей области: на маленьких экранах 900 пунктов могли бы
    // не влезть по ширине.
    let max_w = (work_w - 40.0).max(320.0);
    if width > max_w {
        width = max_w;
    }
    let max_h = (work_h - 40.0).max(320.0);
    if height > max_h {
        height = max_h;
    }

    // Отступ сверху: окно по центру, но не выше рабочей области.
    let x = (left as f32 / scale) + ((work_w - width) / 2.0).max(0.0);
    let y = (top as f32 / scale) + ((work_h - height) / 2.0).max(0.0);
    (width, height, x, y)
}

fn wide_to_string(ptr: windows::core::PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0usize;
        while *ptr.0.add(len) != 0 {
            len += 1;
            if len > 512 {
                break;
            }
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr.0, len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapters_are_listed_without_powershell() {
        let list = adapters();
        assert!(!list.is_empty(), "адаптеры не найдены");
        assert!(
            list.iter().any(|a| a.up && a.ipv4.is_some()),
            "нет ни одного поднятого адаптера с IPv4"
        );
    }

    #[test]
    fn physical_adapter_is_not_a_tunnel() {
        if let Some(adapter) = physical_adapter() {
            let n = adapter.name.to_lowercase();
            assert!(!n.contains("lvpn"), "выбран наш собственный туннель");
            assert!(adapter.ipv4.is_some(), "у физического адаптера нет IPv4");
        }
    }

    #[test]
    fn current_process_is_alive_and_named() {
        let pid = std::process::id();
        assert!(process_alive(pid));
        let name = process_exe_name(pid).unwrap_or_default();
        assert!(!name.is_empty(), "имя процесса не прочитано");
    }

    #[test]
    fn downed_foreign_tunnel_does_not_count_as_busy() {
        // Регрессия: Happ закрывали, `happ-tun` оставался в таблице
        // маршрутов, и клиент продолжал отказывать «TUN уже занят».
        let downed = AdapterInfo {
            if_index: 35,
            name: "happ-tun".to_string(),
            description: "sing-tun Tunnel".to_string(),
            ipv4: Some(std::net::Ipv4Addr::new(172, 18, 0, 1)),
            metric: 0,
            routing_metric: 0,
            up: false,
        };
        assert_eq!(tunnel_verdict(&downed), None);

        // Поднятый чужой туннель по-прежнему считается занятым.
        let up = AdapterInfo { up: true, ..downed };
        assert_eq!(tunnel_verdict(&up), Some("happ-tun".to_string()));
    }

    #[test]
    fn physical_adapter_is_never_a_tunnel() {
        let plain = AdapterInfo {
            if_index: 16,
            name: "Ethernet".to_string(),
            description: "Realtek PCIe GbE Family Controller".to_string(),
            ipv4: Some(std::net::Ipv4Addr::new(192, 168, 0, 2)),
            metric: 10,
            routing_metric: 0,
            up: true,
        };
        assert_eq!(tunnel_verdict(&plain), None);
    }

    #[test]
    fn default_route_never_points_to_our_own_tunnel() {
        // Смысл проверки: ОСТАТОЧНЫЙ маршрут не должен вести в наш туннель.
        // Если клиент подключён, маршрут через `lvpn-tun` — это норма, а не
        // дефект: тест обязан это различать, иначе он падает у каждого, кто
        // запустит `cargo test` с включённым VPN.
        let Some(name) = default_route_is_tunnel() else {
            return;
        };
        if !name.to_lowercase().contains("lvpn") {
            return; // чужой туннель допустим
        }
        // Маршрут наш — проверяем, есть ли живое ядро под ним.
        let engines = processes_named("lvpn-core.exe");
        assert!(
            !engines.is_empty(),
            "маршрут по умолчанию идёт через «{name}», но ядро не запущено: \
             остаточный маршрут тянет весь трафик в мёртвый адаптер"
        );
        for pid in engines {
            assert!(
                process_alive(pid),
                "ядро {pid} числится в списке, но не отвечает на OpenProcess"
            );
        }
    }

    #[test]
    fn current_exe_is_running() {
        let name = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
            .unwrap_or_default();
        if !name.is_empty() {
            assert!(
                process_running(&name),
                "не найден собственный процесс {name}"
            );
        }
    }

    #[test]
    fn dead_pid_is_not_alive() {
        // 0xFFFFFFF0 заведомо не существует.
        assert!(!process_alive(0xFFFF_FFF0));
    }

    /// Список программ для исключений: живой снимок этой машины.
    ///
    /// Проверяется то, на что опирается интерфейс: собственный процесс в
    /// списке есть, пути абсолютные, дубликатов нет, сортировка по имени.
    /// Если список опустеет или в нём появятся относительные пути, исключение
    /// по программе молча не сработает — поэтому проверка живая, а не на
    /// выдуманных данных.
    #[test]
    fn running_programs_are_unique_and_absolute() {
        let programs = running_programs();
        assert!(!programs.is_empty(), "список запущенных программ пуст");

        let own = std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        assert!(
            programs.iter().any(|p| p.path.eq_ignore_ascii_case(&own)),
            "собственный процесс не попал в список программ"
        );

        // Без пути исключение по имени задело бы чужие процессы.
        for program in &programs {
            assert!(!program.path.is_empty(), "пустой путь у {}", program.name);
            assert!(
                program.path.contains(":/"),
                "путь не абсолютный: {}",
                program.path
            );
            assert!(
                program
                    .name
                    .eq_ignore_ascii_case(program.path.rsplit('/').next().unwrap_or_default()),
                "имя {} не совпадает с концом пути {}",
                program.name,
                program.path
            );
        }

        // Уникальность по паре (имя, путь): дубликаты в списке выглядели бы
        // как несколько одинаковых кнопок.
        let mut keys: Vec<(String, String)> = programs
            .iter()
            .map(|p| (p.name.to_lowercase(), p.path.to_lowercase()))
            .collect();
        let before = keys.len();
        keys.sort();
        keys.dedup();
        assert_eq!(before, keys.len(), "в списке есть дубликаты");

        // Сортировка по имени: список читают глазами, порядок должен быть.
        let names: Vec<String> = programs.iter().map(|p| p.name.to_lowercase()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "список не отсортирован по имени");
    }
}
