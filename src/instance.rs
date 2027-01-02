//! Один экземпляр приложения на пользователя.
//!
//! Зачем: два клиента делят один профиль, один порт SOCKS и один путь к
//! ядру. Второй экземпляр видит ядро первого как «своё» (порт слушает
//! `lvpn-core.exe`, путь совпадает) и при остановке гасит его — вместе с
//! интернетом у обоих. Плюс два значка в трее, из которых один остаётся
//! мёртвым после закрытия второго.
//!
//! Как: именованный мьютекс ядра (`CreateMutexW`). Имя в пространстве
//! `Local\` — экземпляр на пользователя, а не на всю машину: два разных
//! пользователя на одном компьютере не мешают друг другу.
//!
//! Второй запуск не молчит: он будит окно первого (`ShowWindow` +
//! `SetForegroundWindow`) и завершается, поэтому пользователь видит уже
//! открытое приложение, а не пустоту.

/// Имя мьютекса. Префикс `Local\` — область сеанса пользователя.
const MUTEX_NAME: &str = "Local\\singleVPN-instance";

/// Заголовок главного окна: по нему ищется уже запущенный экземпляр.
const WINDOW_TITLE: &str = "singleVPN";

/// Итог проверки единственного экземпляра.
pub enum Guard {
    /// Мы первые: мьютекс наш, хендл держим до конца процесса.
    First(InstanceGuard),
    /// Уже запущен другой экземпляр, его окно выведено на передний план.
    AlreadyRunning,
}

/// Держит мьютекс живым. Освобождается вместе с хендлом при выходе.
///
/// Хендл намеренно не закрывается вручную: закрытие мьютекса освободило бы
/// имя, и следующий запуск решил бы, что он первый. Пока процесс жив,
/// мьютекс должен быть занят.
pub struct InstanceGuard {
    handle: windows::Win32::Foundation::HANDLE,
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        // Хендл закрывается при завершении процесса и так. Явное закрытие
        // нужно только при штатном выходе через Drop: иначе мьютекс остался
        // бы занятым до конца процесса, а окна уже нет.
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

/// Проверить, можно ли запускаться, и при отказе разбудить первый экземпляр.
///
/// `SINGLEVPN_INSTANCE_SUFFIX` добавляет суффикс к имени мьютекса. Это нужно
/// только для проверки сборки на изолированном профиле: без суффикса тестовый
/// экземпляр честно упирается в мьютекс рабочего клиента и не стартует.
/// В обычной работе переменная не задана, имя остаётся боевым.
pub fn acquire() -> Guard {
    let suffix = std::env::var("SINGLEVPN_INSTANCE_SUFFIX").unwrap_or_default();
    if suffix.trim().is_empty() {
        acquire_named(MUTEX_NAME)
    } else {
        acquire_named(&format!("{MUTEX_NAME}-{}", suffix.trim()))
    }
}

/// Проверка на произвольном имени: нужно тесту, чтобы не спорить с живым
/// экземпляром пользователя за боевой мьютекс.
fn acquire_named(name: &str) -> Guard {
    use windows::core::HSTRING;
    use windows::Win32::Foundation::{GetLastError, SetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;

    // CreateMutexW при существующем имени не падает: он возвращает хендл на
    // уже созданный объект и ставит ERROR_ALREADY_EXISTS. Отсюда проверка
    // именно кода ошибки, а не результата вызова.
    //
    // SetLastError(0) обязателен: код читается сразу после вызова, и без
    // сброса туда мог попасть чужой код от предыдущей операции — тогда
    // первый же запуск счёл бы себя вторым.
    let handle = unsafe {
        SetLastError(windows::Win32::Foundation::WIN32_ERROR(0));
        match CreateMutexW(None, false, &HSTRING::from(name)) {
            Ok(handle) => handle,
            // Мьютекс не создан — не блокируем запуск из-за этого. Лучше
            // пустить второй экземпляр, чем не пустить первый.
            Err(_) => {
                return Guard::First(InstanceGuard {
                    handle: Default::default(),
                })
            }
        }
    };

    let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    if already {
        // Свой хендл закрываем: мьютекс принадлежит первому экземпляру.
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(handle);
        }
        focus_existing();
        return Guard::AlreadyRunning;
    }

    Guard::First(InstanceGuard { handle })
}

/// Вывести окно уже запущенного экземпляра на передний план.
///
/// Окно бывает в двух скрытых состояниях, и обрабатывать их надо по-разному:
/// свёрнутое в панель задач (`IsIconic`) восстанавливается `SW_RESTORE`, а
/// спрятанное крестиком «в трей» — это `ShowWindow(SW_HIDE)`, для него нужен
/// `SW_SHOW`. Скрытое окно из другого процесса иначе не вернуть: сообщение
/// `Visible(true)` шлётся внутри приложения и здесь недоступно.
fn focus_existing() {
    use windows::core::HSTRING;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{
        FindWindowW, IsIconic, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    unsafe {
        let Ok(hwnd) = FindWindowW(None, &HSTRING::from(WINDOW_TITLE)) else {
            return;
        };
        if hwnd == HWND::default() {
            return;
        }
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        } else {
            // Не свёрнуто, но могло быть скрыто в трей: SW_SHOW показывает и
            // такое окно, ничего не меняя у уже видимого.
            let _ = ShowWindow(hwnd, SW_SHOW);
        }
        // SetForegroundWindow может отказать: Windows не даёт чужому процессу
        // забрать фокус без разрешения пользователя. Тогда окно хотя бы
        // покажется и мигнёт в панели задач — этого достаточно как сигнала.
        let _ = SetForegroundWindow(hwnd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Второй захват того же имени должен увидеть занятый мьютекс.
    ///
    /// Проверяется на отдельном имени: боевой мьютекс может быть занят
    /// работающим клиентом пользователя, и тест тогда «доказывал» бы не то.
    #[test]
    fn second_acquire_of_same_name_is_refused() {
        let name = format!("Local\\singleVPN-test-{}", std::process::id());
        let first = acquire_named(&name);
        assert!(
            matches!(first, Guard::First(_)),
            "первый захват должен пройти"
        );
        assert!(
            matches!(acquire_named(&name), Guard::AlreadyRunning),
            "второй захват того же имени должен быть отклонён"
        );
        // Пока первый держит хендл, имя занято — даже после отказа.
        assert!(matches!(acquire_named(&name), Guard::AlreadyRunning));
        drop(first);
        // После освобождения имя снова свободно: закрытие хендла отдаёт
        // мьютекс, а не оставляет его занятым навсегда.
        assert!(
            matches!(acquire_named(&name), Guard::First(_)),
            "после освобождения мьютекс должен захватываться снова"
        );
    }
}
