//! Установка из распакованной мастером копии. Рабочие данные и ключи
//! не входят в пакет, при обновлении изменяются только программы и адрес панели.
use super::*;
use access::win::{grant, inventory, local};
use std::{
    net::{SocketAddr, TcpListener},
    os::windows::{fs::MetadataExt, process::CommandExt},
    path::Path,
    process::Command,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    System::{Services::*, SystemInformation::GetSystemDirectoryW},
    UI::WindowsAndMessaging::*,
};

const FILES: [&str; 2] = ["pim-control.exe", "pim-server.exe"];
const SID: &str = r"NT SERVICE\PIMServer";
fn fail(msg: impl ToString) -> io::Error {
    io::Error::other(msg.to_string())
}
fn explain(e: Error) -> io::Error {
    fail(e.1)
}

// Не ищем программы с правами администратора в рабочем каталоге.
pub(super) fn tool(name: &str, args: &[&str]) -> io::Result<()> {
    let mut buf = [0u16; 512];
    // Буфер вмещает путь и завершающий ноль.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return Err(fail("Не найден системный каталог"));
    }
    let path = PathBuf::from(String::from_utf16_lossy(&buf[..n])).join(name);
    let status = Command::new(path)
        .args(args)
        .creation_flags(0x08000000)
        .status()?;
    if !status.success() {
        return Err(fail(format!(
            "{name}, {}. Код Windows {}",
            args[0],
            status.code().unwrap_or(-1)
        )));
    }
    Ok(())
}

struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // Каждый успешный Open... возвращает отдельный дескриптор.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
fn state() -> io::Result<Option<u32>> {
    // Только чтение фактического состояния SCM, независимо от языка Windows.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(io::Error::last_os_error());
        }
        let scm = Handle(scm);
        let service = OpenServiceW(scm.0, windows_sys::w!("PIMServer"), SERVICE_QUERY_STATUS);
        if service.is_null() {
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(1060) {
                Ok(None)
            } else {
                Err(e)
            };
        }
        let service = Handle(service);
        let mut status = SERVICE_STATUS::default();
        if QueryServiceStatus(service.0, &mut status) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(status.dwCurrentState))
    }
}
fn wait(target: u32) -> io::Result<()> {
    let since = Instant::now();
    loop {
        let current = state()?;
        if current == Some(target) {
            return Ok(());
        }
        if since.elapsed() > Duration::from_secs(60)
            || current.is_none()
            || (target == SERVICE_RUNNING && current == Some(SERVICE_STOPPED))
        {
            return Err(fail(
                "Служба PIMServer не перешла в ожидаемое состояние. Проверьте журнал Windows.",
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}
fn stop() -> io::Result<()> {
    if state()? == Some(SERVICE_START_PENDING) {
        wait(SERVICE_RUNNING)?
    }
    match state()? {
        Some(SERVICE_STOPPED) => return Ok(()),
        Some(SERVICE_STOP_PENDING) => (),
        _ => tool("sc.exe", &["stop", "PIMServer"])?,
    }
    wait(SERVICE_STOPPED)
}
fn start() -> io::Result<()> {
    tool("sc.exe", &["start", "PIMServer"])?;
    wait(SERVICE_RUNNING)
}

fn regular(path: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.file_attributes() & 0x400 != 0 {
        return Err(fail("Ссылки вместо файлов программы недопустимы"));
    }
    Ok(())
}

// Сначала готовим обе копии на том же диске. Пока служба не остановлена,
// не трогаем действующие EXE. После успешного запуска откат не выполняем,
// поскольку процесс уже мог изменить формат данных.
fn replace(
    root: &Path,
    source: &Path,
    shutdown: impl FnOnce() -> io::Result<()>,
    launch: impl Fn() -> io::Result<()>,
) -> io::Result<()> {
    let staging = tempfile::tempdir_in(root)?;
    for name in FILES {
        regular(&root.join(name))?;
        fs::copy(source, staging.path().join(name))?;
    }
    shutdown()?;
    let mut moved = Vec::new();
    let result = (|| {
        for name in FILES {
            let path = root.join(name);
            let backup = staging.path().join(format!("{name}.previous"));
            // SCM сообщает STOPPED чуть раньше выгрузки EXE из памяти.
            let since = Instant::now();
            while let Err(e) = fs::rename(&path, &backup) {
                if since.elapsed() > Duration::from_secs(8) {
                    return Err(e);
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            moved.push((path.clone(), backup));
            fs::rename(staging.path().join(name), &path)?;
        }
        launch()
    })();
    if let Err(e) = result {
        let backup = staging.keep();
        for (path, previous) in moved.into_iter().rev() {
            if let Err(err) = fs::rename(previous, path) {
                return Err(fail(format!(
                    "{e}. Не удалось восстановить программы ({err}). Копии в {}",
                    backup.display()
                )));
            }
        }
        launch().map_err(|other| {
            fail(format!(
                "{e}. Прежние программы восстановлены, но запуск не удался. {other}"
            ))
        })?;
        return Err(fail(format!(
            "{e}. Восстановлены и запущены прежние программы."
        )));
    }
    Ok(())
}

fn url(addr: SocketAddr) -> String {
    let mut addr = addr;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    format!("http://{addr}/")
}
fn endpoint(root: &Path) -> io::Result<(SocketAddr, bool)> {
    let raw = fs::read_to_string(root.join("panel.addr"))?;
    let mut it = raw.split_whitespace();
    if it.next() == Some(env!("CARGO_PKG_VERSION"))
        && let Some(addr) = it.next().and_then(|s| s.parse::<SocketAddr>().ok())
        && addr.port() == panel::PORT
    {
        return Ok((addr, it.next() == Some("true")));
    }
    Err(fail("Служба не сообщила адрес панели"))
}
pub(super) fn open_panel() -> io::Result<()> {
    let exe = std::env::current_exe()?;
    if matches!(state(), Ok(Some(SERVICE_RUNNING)))
        && let Ok((addr, _)) = endpoint(exe.parent().unwrap())
    {
        panel::launch(&url(addr));
    } else {
        // Не запускаем вторую базу в интерактивном режиме.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                windows_sys::w!("Не удалось открыть панель. Проверьте состояние службы PIMServer."),
                windows_sys::w!("PIM Server"),
                MB_ICONWARNING,
            );
        }
    }
    Ok(())
}

// Отдельный файл доступен ярлыку на чтение. В каталог программ службе
// запись не выдаётся. Новый файл не наследует ссылки на старый объект.
fn marker(root: &Path) -> io::Result<()> {
    let path = root.join("panel.addr");
    let tmp = tempfile::NamedTempFile::new_in(root)?;
    grant(tmp.path(), false, SID).map_err(explain)?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Применяем к новой папке до записи данных. Не наследуем
/// права чтения из общедоступной родительской папки.
pub(super) fn protect_new_data(path: &Path) -> io::Result<()> {
    tool(
        "icacls.exe",
        &[
            path.to_str().ok_or_else(|| fail("Проверьте путь"))?,
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            r"NT SERVICE\PIMServer:(OI)(CI)M",
            "/L",
        ],
    )
}

fn validate_dirs(root: &Path, data: &Path) -> io::Result<()> {
    local(root).map_err(explain)?;
    local(data).map_err(explain)?;
    let norm = |p: &Path| {
        format!(
            "{}\\",
            p.to_string_lossy().trim_end_matches('\\').to_lowercase()
        )
    };
    if norm(root).starts_with(&norm(data)) || norm(data).starts_with(&norm(root)) {
        return Err(fail(
            "Выберите отдельные папки программ и данных, не вложенные друг в друга",
        ));
    }
    if root.exists() && fs::read_dir(root)?.next().is_some() {
        return Err(fail("Папка программ должна быть пустой"));
    }
    if data.exists() {
        inventory(data).map_err(explain)?;
        if data.join("server.lock").exists() {
            File::open(data.join("server.lock"))?
                .try_lock()
                .map_err(|_| fail("База используется другим сервером"))?;
        }
    }
    Ok(())
}
fn install_new(root: &Path, data: &Path, source: &Path) -> io::Result<()> {
    validate_dirs(root, data)?;
    for port in [panel::PORT, 8940] {
        TcpListener::bind(("127.0.0.1", port)).map_err(|_| {
            fail(format!(
                "Порт {port} занят. Закройте второй экземпляр сервера."
            ))
        })?;
    }
    let private = root.join("state");
    let fresh = !data.exists() || fs::read_dir(data)?.next().is_none();
    fs::create_dir_all(data)?;
    fs::create_dir_all(root)?;
    validate_dirs(root, data)?;
    // Убираем наследование разрешений на изменение из нестандартного каталога.
    // Ключ администратора создаётся только после защиты state.
    let restrict = |p: &Path, readers: bool| {
        let mut args = vec![
            p.to_str().unwrap(),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ];
        if readers {
            args.extend(["*S-1-5-32-545:(OI)(CI)RX", "*S-1-5-19:(OI)(CI)RX"]);
        }
        tool("icacls.exe", &args)
    };
    restrict(root, true)?;
    // Мастер может сам создать выбранную папку при переходе между шагами.
    if fresh {
        restrict(data, false)?;
    }
    fs::create_dir(&private)?;
    let mut created = false;
    let result = (|| -> io::Result<()> {
        restrict(&private, false)?;
        for name in FILES {
            fs::copy(source, root.join(name))?;
        }
        let settings = json!({"ip":"127.0.0.1","port":8940,"directory":data});
        fs::write(
            private.join("settings.json"),
            serde_json::to_vec_pretty(&settings)?,
        )?;
        fs::write(private.join("admin.key"), Uuid::new_v4().to_string())?;
        let image = format!("\"{}\" service", root.join(FILES[0]).display());
        tool(
            "sc.exe",
            &[
                "create",
                "PIMServer",
                "binPath=",
                &image,
                "start=",
                "auto",
                "obj=",
                r"NT AUTHORITY\LocalService",
                "DisplayName=",
                "PIM Server",
            ],
        )?;
        created = true;
        tool("sc.exe", &["sidtype", "PIMServer", "unrestricted"])?;
        grant(&private, true, SID).map_err(explain)?;
        marker(root)?;
        // Поддерживаем перенос существующей базы с отключённым наследованием.
        for (path, dir) in inventory(data).map_err(explain)? {
            grant(&path, dir, SID).map_err(explain)?;
        }
        start()
    })();
    if let Err(e) = result {
        if created {
            stop()?;
            tool("sc.exe", &["delete", "PIMServer"])?;
        }
        // Только известные файлы этой попытки, каталог данных не удаляем.
        for file in [
            "pim-control.exe",
            "pim-server.exe",
            "panel.addr",
            r"state\admin.key",
            r"state\settings.json",
        ] {
            let _ = fs::remove_file(root.join(file));
        }
        let _ = fs::remove_dir(private);
        return Err(e);
    }
    Ok(())
}

fn deploy(root: &Path, data: &str) -> io::Result<bool> {
    let source = std::env::current_exe()?;
    local(root).map_err(explain)?;
    if data == "--update" {
        if state()?.is_none() {
            return Err(fail("Служба не найдена"));
        }
        let private = root.join("state");
        local(&private).map_err(explain)?;
        let file = private.join("settings.json");
        regular(&file)?;
        let _: config::Settings = serde_json::from_slice(&fs::read(file)?)?;
        let key = private.join("admin.key");
        regular(&key)?;
        if !fs::read_to_string(key)?
            .trim()
            .parse::<Uuid>()
            .is_ok_and(|k| !k.is_nil())
        {
            return Err(fail("Проверьте ключ панели управления"));
        }
        replace(
            root,
            &source,
            || {
                stop()?;
                if let Err(e) = marker(root) {
                    start()?;
                    return Err(e);
                }
                Ok(())
            },
            start,
        )?;
    } else {
        if state()?.is_some() {
            return Err(fail(
                "Служба уже установлена. Повторно откройте мастер обновления.",
            ));
        }
        install_new(root, Path::new(data), &source)?;
    }
    // Если недоступен VPN или диск, оставляем работающую панель восстановления.
    Ok(endpoint(root).is_ok_and(|(_, running)| running))
}

pub(super) fn install(root: &str, data: &str, report: &str) -> io::Result<()> {
    match deploy(Path::new(root), data) {
        Ok(true) => Ok(()),
        Ok(false) => fs::write(
            report,
            "Служба запущена. Проверьте в панели доступ к каталогу данных и сетевому адресу. Клиентский сервер пока не подтвердил запуск.",
        ),
        Err(e) => {
            let _ = fs::write(report, e.to_string());
            Err(e)
        }
    }
}

pub(super) fn remove() -> io::Result<()> {
    if state()?.is_some() {
        stop()?;
        tool("sc.exe", &["delete", "PIMServer"])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn separate_programs_and_database() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Программы PIM");
        let data = tmp.path().join("Данные PIM");
        validate_dirs(&root, &data).unwrap();
        assert!(validate_dirs(&root, &root.join("data")).is_err());
        assert!(validate_dirs(&data.join("bin"), &data).is_err());
        fs::create_dir(&data).unwrap();
        let _server = Server::open(data.clone()).unwrap();
        assert!(validate_dirs(&root, &data).is_err());
        drop(_server);
        validate_dirs(&root, &data).unwrap();
        fs::write(data.join("unrelated"), b"x").unwrap();
        assert!(validate_dirs(&root, &data).is_err());
    }

    #[test]
    fn desktop_shortcut_reads_current_address_only() {
        let tmp = tempfile::tempdir().unwrap();
        let addr = tmp.path().join("panel.addr");
        for (ip, expected) in [
            ("0.0.0.0", "127.0.0.1"),
            ("[::]", "[::1]"),
            ("192.0.2.1", "192.0.2.1"),
        ] {
            fs::write(
                &addr,
                format!("{} {ip}:48884 true", env!("CARGO_PKG_VERSION")),
            )
            .unwrap();
            let (socket, active) = endpoint(tmp.path()).unwrap();
            assert!(active);
            assert_eq!(url(socket), format!("http://{expected}:48884/"));
        }
        fs::write(
            addr,
            format!("{} https://example.invalid true", env!("CARGO_PKG_VERSION")),
        )
        .unwrap();
        assert!(endpoint(tmp.path()).is_err());
    }

    #[test]
    fn update_and_rollback_preserve_state() {
        for failure in ["", "stop", "start"] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let private = root.join("state");
            fs::create_dir(&private).unwrap();
            let key = Uuid::new_v4().to_string();
            fs::write(private.join("admin.key"), &key).unwrap();
            fs::write(private.join("settings.json"), b"settings").unwrap();
            fs::create_dir(private.join("data")).unwrap();
            fs::write(private.join("data/store.json"), b"original").unwrap();
            for name in FILES {
                fs::write(root.join(name), name).unwrap()
            }
            let source = root.join("new");
            fs::write(&source, b"new").unwrap();
            let phase = Cell::new(0);
            let result = replace(
                root,
                &source,
                || {
                    for name in FILES {
                        assert_eq!(fs::read_to_string(root.join(name))?, name);
                    }
                    phase.set(1);
                    if failure == "stop" {
                        return Err(fail("stop"));
                    }
                    Ok(())
                },
                || {
                    let first = phase.get() == 1;
                    for name in FILES {
                        assert_eq!(
                            fs::read_to_string(root.join(name))?,
                            if first { "new" } else { name }
                        );
                    }
                    phase.set(phase.get() + 1);
                    if failure == "start" && first {
                        return Err(fail("start"));
                    }
                    Ok(())
                },
            );
            assert_eq!(result.is_ok(), failure.is_empty());
            assert_eq!(
                phase.get(),
                match failure {
                    "stop" => 1,
                    "start" => 3,
                    _ => 2,
                }
            );
            assert_eq!(fs::read_to_string(private.join("admin.key")).unwrap(), key);
            assert_eq!(
                fs::read(private.join("settings.json")).unwrap(),
                b"settings"
            );
            assert_eq!(
                fs::read(private.join("data/store.json")).unwrap(),
                b"original"
            );
        }
    }
}
