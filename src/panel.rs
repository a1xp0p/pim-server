//! Локальная панель администратора слушает собственный порт на loopback.
//! На клиентском порту нет ни страницы панели, ни команд администратора.
use super::*;
use axum::{http::HeaderMap, response::Html, routing::get};
use std::collections::{BTreeSet, VecDeque};

#[derive(Default)]
pub(super) struct Monitor {
    events: VecDeque<Value>,
    seen: Map<Uuid, u64>,
}
impl Monitor {
    // В журнал попадают только названия операций и проверенные логины.
    // Не сохраняем тела запросов, тексты сообщений, пароли и ключи.
    fn event(&mut self, kind: &str, user: &str) {
        if self.events.len() == 250 {
            self.events.pop_back();
        }
        self.events
            .push_front(json!({"at":now(),"kind":kind,"user":user}));
    }
}

impl Server {
    pub(super) fn tracked(&mut self, token: Option<Uuid>, req: Request) -> Result<Value, Error> {
        let user = match &req {
            Request::Login { user, .. } if self.data.users.contains_key(user) => user.clone(),
            _ => token
                .and_then(|id| self.sessions.get(&id))
                .map(|(name, _)| name.clone())
                .unwrap_or_default(),
        };
        let kind = match &req {
            Request::Task { edit: Some(_), .. } => "Изменение задачи",
            Request::Task { .. } | Request::Upload { .. } | Request::Download { .. } => "",
            Request::Login { .. } => "Вход",
            Request::Logout => "Выход",
            Request::Group { .. } => "Создание группы",
            Request::Send { .. } => "Отправка сообщения",
            Request::Read { .. } | Request::Sync { .. } => "",
        };
        let result = self.handle(token, req);
        self.monitor
            .seen
            .retain(|id, _| self.sessions.contains_key(id));
        if let Ok(value) = &result {
            if let Some(id) = token.or_else(|| value["token"].as_str()?.parse().ok())
                && self.sessions.contains_key(&id)
            {
                self.monitor.seen.insert(id, now());
            }
            if !kind.is_empty() {
                self.monitor.event(kind, &user)
            }
        } else if let Err((code, _)) = &result {
            self.monitor.event(
                &format!(
                    "Ошибка {} · {}",
                    code.as_u16(),
                    if kind.is_empty() {
                        "Синхронизация"
                    } else {
                        kind
                    }
                ),
                &user,
            )
        }
        result
    }
    fn create_user(&mut self, user: String, password: String) -> Result<(), Error> {
        // Команда user в консоли допускает сброс пароля. Форма создания
        // никогда не заменяет существующий аккаунт, даже при двойном запросе.
        if self.data.users.contains_key(&user) {
            return Err((StatusCode::CONFLICT, "Этот логин уже занят"));
        }
        if let Err(e) = self.account(user.clone(), password) {
            self.data.users.remove(&user);
            if e.kind() == io::ErrorKind::InvalidInput {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "Логин до 64 байт из букв, цифр и _.-, пароль непустой",
                ));
            }
            self.monitor.event("Ошибка сохранения пользователя", "");
            return Err(DISK);
        }
        self.monitor.event("Создан пользователь", &user);
        Ok(())
    }
    fn overview(&self, address: &str, since: u64) -> Value {
        let t = now();
        // Живой клиент опрашивает сервер каждые три секунды. Не считаем
        // все суточные ключи активными после закрытия окна клиента.
        let online: BTreeSet<_> = self
            .monitor
            .seen
            .iter()
            .filter(|(_, at)| t.saturating_sub(**at) <= 20)
            .filter_map(|(id, _)| self.sessions.get(id))
            .filter(|(_, end)| *end > t)
            .map(|(user, _)| user)
            .collect();
        json!({"version":env!("CARGO_PKG_VERSION"),"buildDate":env!("PIM_DATE"),"address":address,"uptime":t.saturating_sub(since),
            "users":self.data.users.keys().collect::<Vec<_>>(),"online":online,"messages":self.data.messages.len(),
            "groups":self.data.groups.len(),"events":self.monitor.events})
    }
}

#[derive(Clone)]
struct Panel {
    server: Option<Shared>,
    startup: Arc<Mutex<config::Startup>>,
    since: u64,
    key: Uuid,
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Command {
    Status,
    Configure {
        ip: String,
        port: u16,
        directory: String,
    },
    Create {
        user: String,
        password: String,
    },
}
async fn admin(
    State(p): State<Panel>,
    headers: HeaderMap,
    Json(cmd): Json<Command>,
) -> Result<Json<Value>, Error> {
    if headers
        .get("x-pim-admin")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<Uuid>().ok())
        != Some(p.key)
    {
        return Err((StatusCode::FORBIDDEN, "Откройте панель из окна сервера"));
    }
    tokio::task::spawn_blocking(move || {
        // Проверка каталога может занять время. Не удерживаем блокировку
        // хранилища сообщений при сохранении параметров следующего запуска.
        let mut startup=p.startup.lock().map_err(|_|DISK)?;
        let changed=matches!(cmd,Command::Configure{..});
        if let Command::Configure{ip,port,directory}=cmd{
            startup.configure(ip,port,directory)?;
        }else if let Command::Create{user,password}=cmd{
            p.server.as_ref().ok_or((StatusCode::SERVICE_UNAVAILABLE,"Сервер остановлен"))?.lock().map_err(|_|DISK)?.create_user(user,password)?;
        }
        let mut reply=if let Some(server)=&p.server{
            let mut s=server.lock().map_err(|_|DISK)?;
            if changed {s.monitor.event("Сохранены настройки запуска","")}
            s.overview(&startup.address(),p.since)
        }else{
            json!({"version":env!("CARGO_PKG_VERSION"),"buildDate":env!("PIM_DATE"),"users":[],"online":[],"groups":"—","messages":"—","events":[]})
        };
        reply["startup"]=startup.status();
        Ok(Json(reply))
    })
    .await
    .map_err(|_| DISK)?
}
async fn page() -> impl axum::response::IntoResponse {
    (
        [
            ("cache-control", "no-store"),
            (
                "content-security-policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            ),
            ("referrer-policy", "no-referrer"),
        ],
        Html(include_str!("panel.html")),
    )
}
fn launch(url: &str) {
    #[cfg(windows)]
    {
        let wide: Vec<_> = url.encode_utf16().chain([0]).collect();
        // Строка составлена только из loopback, назначенного порта и UUID.
        let result = unsafe {
            windows_sys::Win32::UI::Shell::ShellExecuteW(
                std::ptr::null_mut(),
                std::ptr::null(),
                wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            )
        };
        if result as usize > 32 {
            return;
        }
    }
    #[cfg(not(windows))]
    if std::process::Command::new(if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    })
    .arg(url)
    .spawn()
    .is_ok()
    {
        return;
    }
    eprintln!("Не удалось открыть браузер. Повторите запуск панели клавишей Enter.")
}

pub(super) async fn start(server: Option<Shared>, startup: config::Startup) -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let key = Uuid::new_v4();
    // Фрагмент URL не отправляется HTTP-серверу и не попадает в журнал.
    let url = format!("http://{}/#{key}", listener.local_addr()?);
    if let Some(s) = &server {
        s.lock()
            .map_err(|_| io::Error::other("Ошибка запуска"))?
            .monitor
            .event("Сервер запущен", "");
    }
    let panel = Panel {
        server,
        startup: Arc::new(Mutex::new(startup)),
        since: now(),
        key,
    };
    let app = Router::new()
        .route("/", get(page))
        .route("/admin", post(admin))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(panel);
    tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app).await {
            eprintln!("Панель остановлена: {err}")
        }
    });
    println!("Enter — открыть панель в браузере. Ctrl+C — остановить сервер.");
    std::thread::spawn(move || {
        launch(&url);
        for line in io::stdin().lines().map_while(Result::ok) {
            if line.trim().is_empty() {
                launch(&url)
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn panel_access_create_and_activity() {
        let dir = tempfile::tempdir().unwrap();
        let server = Arc::new(Mutex::new(Server::open(dir.path().into()).unwrap()));
        let panel = Panel {
            server: Some(server.clone()),
            startup: Arc::new(Mutex::new(
                config::Startup::load(dir.path().join("settings.json"), None).unwrap(),
            )),
            key: Uuid::new_v4(),
            since: now(),
        };
        let create = || {
            Json(Command::Create {
                user: "test".into(),
                password: "example-only".into(),
            })
        };
        assert_eq!(
            admin(State(panel.clone()), HeaderMap::new(), create())
                .await
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-pim-admin", panel.key.to_string().parse().unwrap());
        let reply = admin(State(panel.clone()), headers.clone(), create())
            .await
            .unwrap()
            .0;
        assert_eq!(reply["users"], json!(["test"]));
        let duplicate = Json(Command::Create {
            user: "test".into(),
            password: "other".into(),
        });
        assert_eq!(
            admin(State(panel), headers, duplicate).await.unwrap_err().0,
            StatusCode::CONFLICT
        );
        drop(server);
        // Проверяем пароль после повторного чтения файла, а не только в памяти.
        let mut s = Server::open(dir.path().into()).unwrap();
        let login = s
            .tracked(
                None,
                Request::Login {
                    user: "test".into(),
                    password: "example-only".into(),
                },
            )
            .unwrap();
        let token = login["token"].as_str().unwrap();
        let reply = s.overview("localhost", now());
        assert_eq!(reply["online"], json!(["test"]));
        assert_eq!(reply["events"][0]["kind"], "Вход");
        for private in [token, "example-only", "hash", "salt"] {
            assert!(!reply.to_string().contains(private))
        }
        s.tracked(Some(token.parse().unwrap()), Request::Logout)
            .unwrap();
        assert_eq!(s.overview("localhost", now())["online"], json!([]));
    }
    #[test]
    fn bounded_events_and_write_failure() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Server::open(dir.path().into()).unwrap();
        for _ in 0..270 {
            s.monitor.event("Событие", "")
        }
        assert_eq!(s.monitor.events.len(), 250);
        // Каталог на месте файла имитирует сбой записи. Не оставляем
        // доступной учётную запись, которую сервер не смог сохранить.
        fs::create_dir(&s.file).unwrap();
        assert_eq!(s.create_user("test".into(), "example".into()), Err(DISK));
        assert!(s.data.users.is_empty());
    }
}
