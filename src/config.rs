//! Параметры запуска хранятся вне каталога переписки. Иначе при смене
//! каталога следующий процесс не смог бы узнать, где искать настройки.
use super::*;
use std::net::{IpAddr, SocketAddr};
use tokio::net::TcpListener;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub(super) struct Settings {
    pub ip: IpAddr,
    pub port: u16,
    pub directory: PathBuf,
}

impl Settings {
    fn address(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port)
    }

    fn validate(&self) -> Result<(), Error> {
        if self.port == 0 || self.port == crate::panel::PORT {
            return Err((
                StatusCode::BAD_REQUEST,
                "Укажите порт от 1 до 65535, кроме порта панели 48884",
            ));
        }
        if !self.directory.is_absolute() {
            return Err((
                StatusCode::BAD_REQUEST,
                "Укажите полный путь к каталогу данных",
            ));
        }
        Ok(())
    }
}

pub(super) struct Startup {
    file: PathBuf,
    pub current: Settings,
    pub saved: Option<Settings>,
    pub problem: Option<String>,
}

pub(super) fn location() -> io::Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("XDG_CONFIG_HOME"))
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .ok_or_else(|| io::Error::other("Не найден каталог настроек пользователя"))?;
    Ok(base.join("PIM Server").join("settings.json"))
}

impl Startup {
    // Рабочий процесс получает только уже выбранный адрес и каталог.
    // Состояние службы не зависит от профиля Windows текущего пользователя.
    pub fn worker(addr: SocketAddr, directory: PathBuf) -> Self {
        let current = Settings {
            ip: addr.ip(),
            port: addr.port(),
            directory,
        };
        Self {
            file: PathBuf::new(),
            saved: Some(current.clone()),
            current,
            problem: None,
        }
    }
    pub fn load(file: PathBuf, manual: Option<(SocketAddr, PathBuf)>) -> io::Result<Self> {
        let mut problem = None;
        let saved = match fs::read(&file) {
            Ok(bytes) => match serde_json::from_slice::<Settings>(&bytes) {
                Ok(s) if s.validate().is_ok() => Some(s),
                _ => {
                    problem =
                        Some("Файл настроек повреждён. Проверьте и сохраните параметры.".into());
                    None
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                problem = Some(format!("Не удалось прочитать настройки. {e}"));
                None
            }
        };
        // Аргументы командной строки действуют один раз. Существующую
        // конфигурацию меняет только кнопка сохранения в локальной панели.
        let current = if let Some((addr, dir)) = manual {
            problem = None;
            Settings {
                ip: addr.ip(),
                port: addr.port(),
                directory: std::path::absolute(dir)?,
            }
        } else if let Some(s) = &saved {
            s.clone()
        } else {
            Settings {
                ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                port: 8940,
                directory: std::path::absolute("pim-server-data")?,
            }
        };
        Ok(Self {
            file,
            current,
            saved,
            problem,
        })
    }

    pub fn address(&self) -> String {
        self.current.address().to_string()
    }

    pub fn activate(&mut self) {
        if let Some(next) = self.saved.clone() {
            self.current = next;
        }
        self.problem = None;
    }

    pub(super) fn state_dir(&self) -> Option<&std::path::Path> {
        self.file.parent()
    }

    pub fn status(&self) -> Value {
        json!({"current":self.current,"saved":self.saved,"problem":self.problem})
    }

    #[cfg(test)]
    fn configure(&mut self, ip: String, port: u16, directory: String) -> Result<(), Error> {
        self.configure_panel(ip, port, directory, false)
    }

    pub fn configure_panel(
        &mut self,
        ip: String,
        port: u16,
        directory: String,
        managed: bool,
    ) -> Result<(), Error> {
        let ip = ip.trim().parse::<IpAddr>().map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "Введите IP-адрес без протокола и порта",
            )
        })?;
        let next = Settings {
            ip,
            port,
            directory: directory.trim().into(),
        };
        // Не разрешаем сетевому запросу заставить службу обращаться к чужой SMB-шаре.
        #[cfg(windows)]
        if !matches!(next.directory.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))
        {
            return Err((
                StatusCode::BAD_REQUEST,
                "Укажите каталог на локальном диске",
            ));
        }
        next.validate()?;
        // Создаём выбранную папку при явном сохранении. Переписку не копируем
        // и не заменяем, даже если в другой папке уже есть своя база.
        access::prepare(&next.directory, self.file.parent().filter(|_| managed))?;
        self.persist(next)
    }

    /// Проверка прав выполняется до остановки или до переключения базы.
    /// При откате записываем прежние параметры без изменения её содержимого.
    pub(super) fn persist(&mut self, next: Settings) -> Result<(), Error> {
        let config_error = (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Не удалось сохранить файл настроек сервера",
        );
        let parent = self.file.parent().ok_or(config_error)?;
        fs::create_dir_all(parent).map_err(|_| config_error)?;
        let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|_| config_error)?;
        serde_json::to_writer_pretty(&mut temp, &next).map_err(|_| config_error)?;
        temp.as_file().sync_all().map_err(|_| config_error)?;
        temp.persist(&self.file).map_err(|_| config_error)?;
        self.saved = Some(next);
        Ok(())
    }

    pub async fn connect(&mut self) -> Option<(TcpListener, Shared)> {
        if self.problem.is_some() {
            return None;
        }
        // Не создаём пустую базу на месте недоступного диска или переименованной папки.
        if self
            .saved
            .as_ref()
            .is_some_and(|s| s.directory == self.current.directory)
            && !self.current.directory.is_dir()
        {
            self.problem = Some(
                "Сохранённый каталог данных недоступен. Проверьте путь и подключение диска.".into(),
            );
            return None;
        }
        let listener = match TcpListener::bind(self.current.address()).await {
            Ok(l) => l,
            Err(e) => {
                self.problem = Some(format!(
                    "Не удалось открыть {}. {e}",
                    self.current.address()
                ));
                return None;
            }
        };
        if let Ok(actual) = listener.local_addr() {
            self.current.port = actual.port()
        }
        match Server::open(self.current.directory.clone()) {
            Ok(s) => Some((listener, Arc::new(Mutex::new(s)))),
            Err(e) => {
                self.problem = Some(format!("Не удалось открыть данные сервера. {e}"));
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn saved_settings_select_data_and_listener_without_arguments() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("config/settings.json");
        let dir = root.path().join("Рабочая папка");
        let manual = ("127.0.0.1:0".parse().unwrap(), root.path().join("old"));
        let mut first = Startup::load(file.clone(), Some(manual.clone())).unwrap();
        let (original, old) = first.connect().await.unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = target.local_addr().unwrap();
        first
            .configure(
                addr.ip().to_string(),
                addr.port(),
                dir.to_str().unwrap().into(),
            )
            .unwrap();
        assert_eq!(original.local_addr().unwrap().to_string(), first.address());
        assert_eq!(old.lock().unwrap().file, manual.1.join("store.json"));
        let mut data = Server::open(dir.clone()).unwrap();
        data.account("example".into(), "test".into()).unwrap();
        drop(data);
        let mut busy = Startup::load(file.clone(), None).unwrap();
        assert!(busy.connect().await.is_none());
        assert!(busy.problem.is_some());
        drop(target);
        let mut next = Startup::load(file.clone(), None).unwrap();
        let (listener, server) = next.connect().await.unwrap();
        assert_eq!(listener.local_addr().unwrap(), addr);
        assert!(server.lock().unwrap().data.users.contains_key("example"));
        let overridden = Startup::load(file.clone(), Some(manual)).unwrap();
        assert_ne!(overridden.current, next.current);
        assert_eq!(Startup::load(file, None).unwrap().current, next.current);
    }
    #[tokio::test]
    async fn bad_settings_do_not_replace_last_valid_configuration() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("settings.json");
        let mut startup = Startup::load(file.clone(), None).unwrap();
        assert_eq!(startup.address(), "127.0.0.1:8940");
        let dir = root.path().join("data");
        let path = dir.to_str().unwrap();
        startup.configure("::1".into(), 12345, path.into()).unwrap();
        let good = fs::read(&file).unwrap();
        for (ip, port, folder) in [
            ("bad", 12, path),
            ("127.0.0.1", 0, path),
            ("127.0.0.1", 44, "relative"),
            ("127.0.0.1", 44, file.to_str().unwrap()),
        ] {
            assert!(startup.configure(ip.into(), port, folder.into()).is_err());
            assert_eq!(fs::read(&file).unwrap(), good)
        }
        fs::rename(&dir, root.path().join("moved")).unwrap();
        let mut next = Startup::load(file.clone(), None).unwrap();
        assert!(next.connect().await.is_none());
        assert!(!dir.exists());
        fs::write(&file, b"{").unwrap();
        let mut broken = Startup::load(file, None).unwrap();
        assert!(broken.connect().await.is_none());
        assert!(broken.problem.is_some());
        broken
            .configure("127.0.0.1".into(), 12345, path.into())
            .unwrap();
        assert!(Startup::load(broken.file, None).unwrap().problem.is_none())
    }
}
