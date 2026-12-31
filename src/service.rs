//! Контроллер службы работает без рабочего стола и без профиля вошедшего
//! пользователя. Доступ к данным задаёт установщик через SID службы.
use super::*;
use std::ffi::c_void;
use std::sync::atomic::{AtomicPtr, Ordering};
use windows_sys::Win32::System::Services::*;

static HANDLE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
const NAME: *const u16 = windows_sys::w!("PIMServer");

fn report(state: u32, code: u32) {
    let handle = HANDLE.load(Ordering::Acquire);
    if handle.is_null() {
        return;
    }
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 30000 } else { 0 },
    };
    // Дескриптор выдаётся диспетчером Windows на весь срок жизни ServiceMain.
    unsafe {
        SetServiceStatus(handle, &status);
    }
}
// В общедоступном файле только фактический адрес, версия и признак запуска.
// Ключ из state не попадает ни в ярлык, ни в аргументы браузера.
pub(super) fn publish_address(addr: std::net::SocketAddr, running: bool) {
    if !HANDLE.load(Ordering::Acquire).is_null()
        && let Ok(exe) = std::env::current_exe()
    {
        let _ = fs::write(
            exe.with_file_name("panel.addr"),
            format!("{} {addr} {running}", env!("CARGO_PKG_VERSION")),
        );
    }
}

/// Тестовая панель и консоль работают с правами текущего пользователя.
pub(super) fn registered() -> bool {
    !HANDLE.load(Ordering::Acquire).is_null()
}

pub(super) fn ready() {
    report(SERVICE_RUNNING, 0)
}

unsafe extern "system" fn control(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            // Обработчик SCM не должен ожидать окончания дисковых операций.
            report(SERVICE_STOP_PENDING, 0);
            panel::STOP.notify_one();
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => windows_sys::Win32::Foundation::ERROR_CALL_NOT_IMPLEMENTED,
    }
}
fn run() -> io::Result<()> {
    let file = std::env::current_exe()?
        .with_file_name("state")
        .join("settings.json");
    // К моменту остановки службы помощник уже проверил пакет в памяти
    // и запустил установщик из собственного каталога.
    let _ = std::fs::remove_file(file.with_file_name(crate::updates::FILE));
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(panel::headless(file))
}
unsafe extern "system" fn entry(_: u32, _: *mut *mut u16) {
    let h = unsafe { RegisterServiceCtrlHandlerExW(NAME, Some(control), std::ptr::null()) };
    if h.is_null() {
        return;
    }
    HANDLE.store(h, Ordering::Release);
    report(SERVICE_START_PENDING, 0);
    let code = match std::panic::catch_unwind(run) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => e.raw_os_error().unwrap_or(1064) as u32,
        Err(_) => 1064,
    };
    report(SERVICE_STOPPED, code)
}
pub(super) fn dispatch() -> io::Result<()> {
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: NAME.cast_mut(),
            lpServiceProc: Some(entry),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // Таблица и строка имени существуют до завершения диспетчера.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
