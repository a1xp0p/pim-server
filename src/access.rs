//! Проверка доступа от имени фактического процесса. Изменение DACL не входит
//! в обычное право Modify, поэтому для чужой папки может понадобиться UAC.
use super::*;
use std::path::Path;

const INVALID: Error = (
    StatusCode::BAD_REQUEST,
    "Выберите отдельную локальную папку PIM без ссылок и посторонних файлов",
);
const DENIED: Error = (
    StatusCode::BAD_REQUEST,
    "Не удалось проверить чтение и запись данных. Проверьте путь, блокировки и права на файлы",
);
#[cfg(windows)]
const APPROVE: Error = (
    StatusCode::PRECONDITION_REQUIRED,
    "Для назначения прав требуется подтверждение администратора на сервере.",
);

/// Не открываем базу через Server::open: это захватило бы блокировку
/// и могло бы запустить миграцию до сохранения настроек.
fn probe(path: &Path, dir: bool) -> io::Result<()> {
    if dir {
        fs::read_dir(path)?;
        let mut temp = tempfile::NamedTempFile::new_in(path)?;
        io::Write::write_all(&mut temp, b"PIM")?;
        temp.close()
    } else {
        let mut options = File::options();
        options.read(true).write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // При сохранении сервер атомарно заменяет существующий файл.
            options.access_mode(0xc0010000); // GENERIC_READ | GENERIC_WRITE | DELETE
        }
        options.open(path).map(drop)
    }
}

#[cfg(windows)]
pub(super) mod win;
#[cfg(windows)]
pub(super) use win::helper;

pub(super) fn prepare(path: &Path, state: Option<&Path>) -> Result<(), Error> {
    #[cfg(windows)]
    if let Some(state) = state {
        return win::prepare_service(path, state);
    }
    // Консоль работает с правами текущего пользователя, SID службы ей не нужен.
    let _ = state;
    fs::create_dir_all(path).map_err(|_| DENIED)?;
    probe(path, true).map_err(|_| DENIED)?;
    for name in ["store.json", "server.lock"] {
        let file = path.join(name);
        if file.try_exists().map_err(|_| DENIED)? {
            probe(&file, false).map_err(|_| DENIED)?;
        }
    }
    Ok(())
}
