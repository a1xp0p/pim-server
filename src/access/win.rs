use super::*;
use std::os::windows::{ffi::OsStrExt, fs::MetadataExt, io::AsRawHandle, process::CommandExt};
use windows_sys::Win32::{
    Storage::FileSystem::*,
    System::SystemInformation::GetSystemDirectoryW,
    UI::{Shell::ShellExecuteW, WindowsAndMessaging::*},
};

const REQUEST: &str = "folder-request.json";
const SID: &str = r"NT SERVICE\PIMServer";

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn error(e: io::Error) -> Error {
    if e.kind() == io::ErrorKind::PermissionDenied {
        APPROVE
    } else {
        DENIED
    }
}

// Не передаём icacls шаблоны, пути устройств, сетевые диски, потоки NTFS
// или пути с неоднозначным представлением в Win32.
pub(crate) fn local(path: &Path) -> Result<(), Error> {
    local_path(path, false)
}

// Корень диска можно только просмотреть. Назначать ему права или выбирать
// в качестве папки данных нельзя.
pub(crate) fn local_path(path: &Path, allow_root: bool) -> Result<(), Error> {
    let raw = path.to_str().ok_or(INVALID)?;
    let bytes = raw.as_bytes();
    let is_root = allow_root && bytes.len() == 3;
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || &bytes[1..3] != b":\\"
        || raw[3..].contains([':', '/', '*', '?', '"', '<', '>', '|'])
        || raw.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        || !is_root
            && raw[3..]
                .trim_end_matches('\\')
                .split('\\')
                .any(|s| s.is_empty() || s.ends_with(['.', ' ']))
    {
        return Err(INVALID);
    }
    let root = wide(Path::new(&raw[..3]));
    // Буфер содержит только имя диска и завершающий ноль.
    if !matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3) {
        return Err(INVALID);
    }
    for p in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        match fs::symlink_metadata(p) {
            Ok(m) if m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 => (),
            Ok(_) => return Err(INVALID),
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(error(e)),
        }
    }
    Ok(())
}

// Сначала проверяем весь состав. Наследуемое разрешение нельзя назначать
// общему каталогу, содержащему программы или чужие документы.
pub(crate) fn inventory(root: &Path) -> Result<Vec<(PathBuf, bool)>, Error> {
    let mut list = vec![(root.to_owned(), true)];
    let mut pos = 0;
    while pos < list.len() {
        let (dir, is_dir) = list[pos].clone();
        pos += 1;
        if !is_dir {
            continue;
        }
        for item in fs::read_dir(&dir).map_err(error)? {
            let item = item.map_err(error)?;
            let p = item.path();
            let m = item.metadata().map_err(error)?;
            let name = item.file_name().into_string().map_err(|_| INVALID)?;
            let rel = p.strip_prefix(root).map_err(|_| INVALID)?;
            let depth = rel.components().count();
            let uuid = |s: &str| Uuid::parse_str(s).is_ok_and(|id| id.to_string() == s);
            let valid = match (depth, m.is_dir()) {
                (1, true) => matches!(name.as_str(), "tasks" | "attachments" | "chat-files" | "inventory"),
                (1, false) => matches!(name.as_str(), "store.json" | "server.lock"),
                (2, true) if rel.starts_with("inventory") => uuid(&name),
                (3, false) if rel.starts_with("inventory") => name.strip_suffix(".json").is_some_and(uuid),
                (2, false) if rel.starts_with("tasks") => {
                    name.strip_suffix(".json").is_some_and(uuid)
                }
                (2, false) if rel.starts_with("chat-files") => uuid(&name),
                (2 | 3, true) | (4, false) if rel.starts_with("attachments") => uuid(&name),
                _ => false,
            };
            if !valid || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(INVALID);
            }
            if !m.is_dir() {
                // Проверяем число ссылок до изменения ACL, без чтения содержимого.
                use std::os::windows::fs::OpenOptionsExt;
                let file = File::options()
                    .access_mode(0)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(&p)
                    .map_err(error)?;
                let mut info = BY_HANDLE_FILE_INFORMATION::default();
                // Дескриптор остаётся открыт до завершения вызова.
                if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
                    || info.nNumberOfLinks != 1
                    || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                {
                    return Err(INVALID);
                }
            }
            list.push((p, m.is_dir()));
        }
    }
    Ok(list)
}

pub(crate) fn grant(path: &Path, dir: bool, account: &str) -> Result<(), Error> {
    let mut buf = [0u16; 512];
    // Используем системную программу по абсолютному пути, без cmd и PATH.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(DENIED);
    }
    let exe = PathBuf::from(String::from_utf16_lossy(&buf[..len])).join("icacls.exe");
    let rule = if dir { "(OI)(CI)M" } else { "M" };
    let result = std::process::Command::new(exe)
        .arg(path)
        .arg("/grant")
        .arg(format!("{account}:{rule}"))
        .arg("/L")
        .creation_flags(0x08000000)
        .output()
        .map_err(error)?;
    if !result.status.success() {
        return Err(APPROVE);
    }
    Ok(())
}

fn inspect(root: &Path, admin: bool) -> Result<(), Error> {
    inspect_for(root, admin, SID)
}

fn inspect_for(root: &Path, admin: bool, account: &str) -> Result<(), Error> {
    local(root)?;
    fs::create_dir_all(root).map_err(error)?;
    local(root)?;
    let list = inventory(root)?;
    for (p, dir) in list {
        if admin {
            // Администратор не может проверить доступ своим токеном вместо
            // службы. После подтверждения учитываем и отключённое наследование.
            grant(&p, dir, account)?;
        } else if let Err(e) = probe(&p, dir) {
            if error(e) != APPROVE {
                return Err(DENIED);
            }
            grant(&p, dir, account)?;
            // Явный запрет или атрибут «только чтение» сильнее выданного разрешения.
            probe(&p, dir).map_err(|_| DENIED)?;
        }
    }
    Ok(())
}

pub(super) fn prepare_service(path: &Path, state: &Path) -> Result<(), Error> {
    prepare_target(path, state, false)
}

/// При переносе запрещаем даже корректную, но непустую базу назначения.
/// Это правило действует и при подтверждении с повышенными правами.
pub(crate) fn empty(path: &Path) -> Result<(), Error> {
    local(path)?;
    match fs::read_dir(path) {
        Ok(mut list) => {
            if list.next().is_some() {
                Err((StatusCode::CONFLICT, "Для переноса выберите пустую папку"))
            } else {
                Ok(())
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(error(e)),
    }
}

// Если службе нельзя создать новую папку, эту же операцию выполнит
// помощник после проверки пути и подтверждения администратором.
fn inspect_target(path: &Path, moving: bool, admin: bool) -> Result<(), Error> {
    if moving {
        empty(path)?;
    } else {
        local(path)?;
    }
    if (admin || crate::service::registered()) && !path.try_exists().map_err(error)? {
        let parent = path.parent().ok_or(INVALID)?;
        fs::create_dir_all(parent).map_err(error)?;
        fs::create_dir(path).map_err(error)?;
        local(path)?;
        if crate::setup::protect_new_data(path).is_err() {
            let _ = fs::remove_dir(path);
            return Err(APPROVE);
        }
    }
    inspect(path, admin)
}

pub(crate) fn prepare_target(path: &Path, state: &Path, moving: bool) -> Result<(), Error> {
    let request = state.join(REQUEST);
    let result = inspect_target(path, moving, false);
    if result == Err(APPROVE) {
        // Только путь и время, никаких ключей или команд. Сохраняем отдельно
        // от settings.json, чтобы отказ UAC не менял параметры запуска.
        let mut tmp = tempfile::NamedTempFile::new_in(state).map_err(|_| DENIED)?;
        serde_json::to_writer(&mut tmp, &(now(), path, moving)).map_err(|_| DENIED)?;
        tmp.persist(request).map_err(|_| DENIED)?;
    } else {
        let _ = fs::remove_file(request);
    }
    result
}

// Обработчик локальной ссылки всегда получает фиксированный аргумент.
// Адрес из браузера не передаётся в повышенный процесс.
pub(crate) fn helper(elevate: bool) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let message = |text: &str, flags: u32| {
        let text = wide(Path::new(text));
        // Текст и заголовок живут до закрытия модального окна.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                windows_sys::w!("PIM Server"),
                flags,
            )
        }
    };
    if elevate {
        let path = wide(&exe);
        // Windows запрашивает согласие интерактивного администратора.
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                windows_sys::w!("runas"),
                path.as_ptr(),
                windows_sys::w!("approve-folder"),
                std::ptr::null(),
                0,
            )
        };
        if result as usize <= 32 {
            message(
                "Права не изменены. Повторите подтверждение.",
                MB_ICONWARNING,
            );
        }
        return Ok(());
    }
    let request = exe.with_file_name("state").join(REQUEST);
    let data = fs::read(&request)
        .ok()
        .and_then(|b| serde_json::from_slice::<(u64, PathBuf, bool)>(&b).ok());
    if let Some((time, path, moving)) = data
        && matches!(now().checked_sub(time), Some(0..=300))
        && local(&path).is_ok()
    {
        let prompt = format!(
            "Разрешить {SID} изменять эту папку и данные PIM внутри неё?\n\n{}\n\nПроверьте полный путь перед подтверждением.",
            path.display()
        );
        if message(&prompt, MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES {
            match inspect_target(&path, moving, true) {
                Ok(()) => {
                    message(
                        "Права назначены. Вернитесь в панель и повторите действие для проверки прав.",
                        MB_ICONINFORMATION,
                    );
                }
                Err((_, reason)) => {
                    message(
                        &format!(
                            "Не удалось назначить все права. Проверьте владельца и запреты доступа.\n{reason}"
                        ),
                        MB_ICONERROR,
                    );
                }
            }
        }
    } else {
        message(
            "Нет действующего запроса. Повторите действие в панели. Запрос действителен 5 минут.",
            MB_ICONWARNING,
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restrict_service_grants_to_pim_data() {
        for p in [
            r"C:\",
            r"\\host\data",
            r"C:\data\..",
            r"C:\data\*",
            r"C:\data:stream",
            r"C:\folder.\test",
        ] {
            assert_eq!(local(Path::new(p)), Err(INVALID));
        }
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("Копия данных");
        fs::create_dir(&db).unwrap();
        let store = db.join("store.json");
        fs::write(&store, b"{}").unwrap();
        let tasks = db.join("tasks");
        fs::create_dir(&tasks).unwrap();
        fs::write(tasks.join(format!("{}.json", Uuid::new_v4())), b"{}").unwrap();
        let reports = db.join("inventory").join(Uuid::new_v4().to_string());
        fs::create_dir_all(&reports).unwrap();
        fs::write(reports.join(format!("{}.json", Uuid::new_v4())), b"[]").unwrap();
        inspect(&db, false).unwrap();
        assert_eq!(fs::read(&store).unwrap(), b"{}");
        fs::write(db.join("other.txt"), b"other").unwrap();
        assert_eq!(inspect(&db, false), Err(INVALID));
        fs::remove_file(db.join("other.txt")).unwrap();
        fs::hard_link(&store, root.path().join("outside")).unwrap();
        assert_eq!(inspect(&db, false), Err(INVALID));
    }

    #[test]
    fn grant_inherits_and_preserves_data() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("store.json");
        fs::write(&file, b"{}").unwrap();
        // Реальное изменение ACL только во временной папке и только для себя.
        let sid = std::process::Command::new("whoami.exe")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .unwrap();
        let account = String::from_utf8_lossy(&sid.stdout)
            .trim()
            .split(',')
            .next_back()
            .unwrap()
            .trim_matches('"')
            .to_owned();
        assert!(account.starts_with("S-1-"));
        let sid = format!("*{account}");
        // Имитируем скопированный файл, не наследующий права каталога.
        let result = std::process::Command::new("icacls.exe")
            .arg(&file)
            .args(["/inheritance:r", "/grant:r", &format!("{sid}:R")])
            .output()
            .unwrap();
        assert!(result.status.success());
        assert_eq!(
            probe(&file, false).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        inspect_for(root.path(), false, &sid).unwrap();
        inspect(root.path(), false).unwrap();
        assert_eq!(fs::read(file).unwrap(), b"{}");
    }
}
