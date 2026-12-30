//! В истории хранится только описание. Клиент не может выбрать путь на сервере.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::io::Write;

const LIMIT: usize = 8 * 1024 * 1024;
#[derive(Deserialize)]
pub(super) struct Incoming {
    name: String,
    bytes: String,
}
pub(super) struct Decoded {
    name: String,
    data: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct FileInfo {
    id: Uuid,
    name: String,
    size: usize,
}

impl Incoming {
    pub(super) fn decode(self) -> Result<Decoded, Error> {
        if self.name.trim().is_empty()
            || self.name.len() > 512
            || self.name.contains(['/', '\\'])
            || self.name.chars().any(char::is_control)
            || self.bytes.len() > LIMIT.div_ceil(3) * 4
        {
            return Err(BAD);
        }
        let data = STANDARD.decode(self.bytes).map_err(|_| BAD)?;
        if data.len() > LIMIT {
            return Err(BAD);
        }
        Ok(Decoded {
            name: self.name,
            data,
        })
    }
}
impl Decoded {
    // Сначала полностью записываем двоичные данные, затем публикуем ссылку в store.json.
    pub(super) fn save(self, s: &Server) -> Result<FileInfo, Error> {
        let file = FileInfo {
            id: Uuid::new_v4(),
            name: self.name,
            size: self.data.len(),
        };
        let path = file.path(s);
        let dir = path.parent().unwrap();
        fs::create_dir_all(dir).map_err(|_| DISK)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|_| DISK)?;
        tmp.write_all(&self.data).map_err(|_| DISK)?;
        tmp.as_file().sync_all().map_err(|_| DISK)?;
        tmp.persist_noclobber(path).map_err(|_| DISK)?;
        Ok(file)
    }
}
impl FileInfo {
    fn path(&self, s: &Server) -> PathBuf {
        s.file
            .parent()
            .unwrap()
            .join("chat-files")
            .join(self.id.to_string())
    }
    fn read(&self, s: &Server) -> Result<Vec<u8>, Error> {
        let data = fs::read(self.path(s)).map_err(|_| DISK)?;
        if data.len() != self.size {
            return Err(DISK);
        }
        Ok(data)
    }
    pub(super) fn matches(&self, s: &Server, f: &Decoded) -> Result<bool, Error> {
        Ok(self.name == f.name && self.read(s)? == f.data)
    }
    pub(super) fn download(&self, s: &Server) -> Result<Value, Error> {
        Ok(json!({"bytes":STANDARD.encode(self.read(s)?),"name":self.name}))
    }
    pub(super) fn rollback(self, s: &Server) {
        let _ = fs::remove_file(self.path(s));
    }
}
