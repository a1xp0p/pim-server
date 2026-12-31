//! Выбор каталога выполняется на сервере после проверки ключа панели.
//! Во время переноса контроллер сериализует команды, HTTP-панель не закрывается.
use super::*;
use crate::access::win::{empty, inventory, local, local_path, prepare_target};
use ring::digest::{Context, SHA256};
use std::io::Read;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, GetLogicalDrives,
};

fn conflict(text: &str) -> Failure {
    (StatusCode::CONFLICT, text.into())
}
fn disk(e: io::Error) -> Failure {
    (
        StatusCode::BAD_REQUEST,
        format!("Ошибка доступа к данным. {e}"),
    )
}

pub(super) fn browse(directory: &str) -> Result<Value, Failure> {
    let mut items = Vec::new();
    if directory.is_empty() {
        // Маска локальной машины. GetDriveType внутри local_path исключает сетевые диски.
        let mask = unsafe { GetLogicalDrives() };
        for i in 0..26 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let drive = format!("{}:\\", (b'A' + i) as char);
            if local_path(Path::new(&drive), true).is_ok() {
                items.push(json!({"name":drive,"path":drive}));
            }
        }
        return Ok(json!({"path":"","items":items}));
    }
    let dir = Path::new(directory);
    local_path(dir, true).map_err(failure)?;
    let parent = dir.parent();
    let mut names = vec![];
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied && parent.is_some() => {
            // Саму папку можно выбрать и запросить доступ через локальный UAC.
            return Ok(json!({"path":dir,"parent":parent,"items":[],"restricted":true}));
        }
        Err(e) => return Err(disk(e)),
    };
    for entry in entries.flatten() {
        if let Ok(m) = entry.metadata()
            && m.is_dir()
            && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && let Ok(name) = entry.file_name().into_string()
        {
            names.push(name);
        }
    }
    names.sort_by_cached_key(|s| s.to_lowercase());
    for name in names {
        items.push(json!({"path":dir.join(&name),"name":name}));
    }
    Ok(json!({"path":dir,"parent":parent,"items":items}))
}

// Учитываем короткие имена Windows и ещё не созданные части пути.
fn resolved(path: &Path) -> io::Result<String> {
    let mut missing = Vec::new();
    let mut p = path;
    while !p.try_exists()? {
        missing.push(
            p.file_name()
                .ok_or_else(|| io::Error::other("Проверьте путь"))?,
        );
        p = p
            .parent()
            .ok_or_else(|| io::Error::other("Нет такого диска"))?;
    }
    let mut real = fs::canonicalize(p)?;
    for part in missing.into_iter().rev() {
        real.push(part);
    }
    Ok(format!(
        "{}\\",
        real.to_string_lossy().trim_end_matches('\\').to_lowercase()
    ))
}

fn check_pair(src: &Path, dst: &Path) -> Result<(), Failure> {
    let a = resolved(src).map_err(disk)?;
    let b = resolved(dst).map_err(disk)?;
    if a.starts_with(&b) || b.starts_with(&a) {
        return Err(conflict(
            "Текущая и новая папки должны быть разными и не вложенными друг в друга",
        ));
    }
    Ok(())
}

// Проверяем SHA-256 по повторному чтению с диска. Большие вложения
// обрабатываем порциями, не загружаем всю базу в память.
fn stream(path: &Path, mut out: impl Write) -> io::Result<[u8; 32]> {
    let mut file = File::options()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other("Вместо файла обнаружена ссылка"));
    }
    let mut hash = Context::new(&SHA256);
    let mut buf = vec![0; 128 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        hash.update(&buf[..n]);
    }
    Ok(hash.finish().as_ref().try_into().unwrap())
}

struct CopySet {
    created: Vec<(PathBuf, bool)>,
    originals: Vec<(PathBuf, Option<[u8; 32]>)>,
    committed: bool,
}
impl Drop for CopySet {
    fn drop(&mut self) {
        if !self.committed {
            // Не удаляем чужие файлы, появившиеся параллельно с переносом.
            for (p, dir) in self.created.iter().rev() {
                let _ = if *dir {
                    fs::remove_dir(p)
                } else {
                    fs::remove_file(p)
                };
            }
        }
    }
}
impl CopySet {
    fn copy(&mut self, src: &Path, dst: &Path) -> Result<(), Failure> {
        let all = inventory(src).map_err(failure)?;
        for (path, dir) in all.into_iter().skip(1) {
            let rel = path.strip_prefix(src).map_err(|_| failure(DISK))?;
            if rel == Path::new("server.lock") {
                continue;
            }
            let target = dst.join(rel);
            let digest = if dir {
                fs::create_dir(&target).map_err(disk)?;
                self.created.push((target, true));
                None
            } else {
                let mut file = File::create_new(&target).map_err(disk)?;
                self.created.push((target.clone(), false));
                let digest = stream(&path, &mut file).map_err(disk)?;
                file.sync_all().map_err(disk)?;
                drop(file);
                if digest != stream(&target, io::sink()).map_err(disk)? {
                    return Err(conflict(
                        "Контрольная сумма копии не совпала. Перенос отменён",
                    ));
                }
                Some(digest)
            };
            self.originals.push((path, digest));
        }
        Ok(())
    }
    fn cleanup(&self) -> io::Result<()> {
        // До подтверждённого запуска новой базы исходники не трогаем.
        // Изменённый извне файл остаётся на месте.
        for (path, digest) in self.originals.iter().rev() {
            if let Some(expected) = digest {
                if stream(path, io::sink())? != *expected {
                    return Err(io::Error::other("Исходный файл изменился"));
                }
                fs::remove_file(path)?;
            } else {
                fs::remove_dir(path)?
            }
        }
        Ok(())
    }
}

impl Controller {
    pub(super) fn move_data(
        &mut self,
        source: &str,
        directory: &str,
        keep: bool,
    ) -> Result<String, Failure> {
        let old = self.startup.current.clone();
        let src = &old.directory;
        let dst = Path::new(directory.trim());
        if src != Path::new(source)
            || self.waiting_ip
            || self.startup.saved.as_ref().is_some_and(|s| s != &old)
        {
            return Err(conflict(
                "Параметры изменились. Примените сохранённые настройки и заново откройте перенос",
            ));
        }
        local(src).map_err(failure)?;
        if !src.join("server.lock").is_file() {
            return Err(conflict("Нет рабочей базы PIM в текущей папке"));
        }
        if let Err(e) = empty(dst) {
            if e.0 != StatusCode::PRECONDITION_REQUIRED || !self.managed {
                return Err(failure(e));
            }
        } else {
            check_pair(src, dst)?;
        }
        // Права проверяем заранее, чтобы не отключать клиентов на время UAC.
        if self.managed {
            prepare_target(
                dst,
                self.startup.state_dir().ok_or_else(|| failure(DISK))?,
                true,
            )
            .map_err(failure)?;
        } else {
            access::prepare(dst, None).map_err(failure)?;
        }
        check_pair(src, dst)?;
        empty(dst).map_err(failure)?;
        let running = self.worker.is_some();
        self.stop().map_err(disk)?;
        let result = self.transfer(&old, dst, keep);
        if result.is_err()
            && running
            && self.startup.current == old
            && let Err(e) = self.launch()
        {
            self.startup.problem = Some(e.to_string());
            return Err(conflict(&format!(
                "Перенос прерван. Не удалось вновь запустить исходную базу. {e}"
            )));
        }
        result
    }

    fn transfer(
        &mut self,
        old: &config::Settings,
        dst: &Path,
        keep: bool,
    ) -> Result<String, Failure> {
        let src = &old.directory;
        local(src).map_err(failure)?;
        empty(dst).map_err(failure)?;
        let source_lock = File::options()
            .write(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(src.join("server.lock"))
            .map_err(disk)?;
        source_lock
            .try_lock()
            .map_err(|_| conflict("Исходная база занята другим процессом"))?;
        let mut batch = CopySet {
            created: vec![],
            originals: vec![],
            committed: false,
        };
        let lockfile = dst.join("server.lock");
        let target_lock = File::create_new(&lockfile).map_err(disk)?;
        batch.created.push((lockfile, false));
        target_lock
            .try_lock()
            .map_err(|_| conflict("Новая папка занята"))?;
        batch.copy(src, dst)?;
        // Исключаем посторонние записи и проверяем доступ к новым файлам
        // под той же учётной записью, под которой работает сервер.
        if inventory(dst).map_err(failure)?.len() != batch.created.len() + 1 {
            return Err(conflict("В новой папке появились посторонние данные"));
        }
        access::prepare(dst, self.startup.state_dir().filter(|_| self.managed)).map_err(failure)?;
        let mut next = old.clone();
        next.directory = dst.to_owned();
        self.startup.persist(next.clone()).map_err(failure)?;
        self.startup.current = next;
        batch.committed = true;
        drop(target_lock);
        if let Err(e) = self.launch() {
            self.startup.problem = Some(e.to_string());
            if self.startup.persist(old.clone()).is_err() {
                return Err(conflict(
                    "Запуск не удался. Не удалось восстановить настройки. Обе копии сохранены, проверьте путь в панели",
                ));
            }
            self.startup.current = old.clone();
            return Err(conflict(&format!(
                "Не удалось открыть новую базу. Прежний путь восстановлен, обе копии сохранены. {e}"
            )));
        }
        // Дожидаемся ответа именно нового процесса, пока полная исходная
        // копия ещё доступна. После старта клиенты уже могут менять новую базу.
        if self
            .worker
            .as_mut()
            .is_none_or(|worker| worker.request(Command::Status).is_err())
        {
            return Err(conflict(
                "Новый сервер не ответил. Обе копии сохранены. Проверьте состояние панели",
            ));
        }
        if keep {
            return Ok(
                "Сервер запущен из новой папки. В прежней папке оставлена резервная копия.".into(),
            );
        }
        let cleaned = batch.cleanup();
        drop(source_lock);
        if cleaned.is_err() || fs::remove_file(src.join("server.lock")).is_err() {
            return Ok("Сервер запущен из новой папки. Часть исходных файлов не удалось удалить. Проверьте прежнюю папку.".into());
        }
        Ok("Данные перенесены и проверены. Сервер запущен из новой папки.".into())
    }
}
