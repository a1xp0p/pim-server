//! Панель привязана к IP сервера и переживает остановку рабочего процесса.
//! На клиентском порту нет ни страницы панели, ни команд администратора.
use super::*;
use axum::{http::HeaderMap, response::Html, routing::get};
use std::collections::{BTreeSet, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::{Child, ChildStdout, Stdio};
pub(super) const PORT: u16 = 48884;

#[derive(Default)]
pub(super) struct Monitor {
    events: VecDeque<Value>,
    pub(super) seen: Map<Uuid, u64>,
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
            Request::Member { .. } | Request::Invite { .. } | Request::Decide { .. } => {
                "Участники чата"
            }
            Request::History { .. } => "",
            Request::Group { .. } => "Создание группы",
            Request::Send { .. } => "Отправка сообщения",
            Request::Read { .. } | Request::Sync { .. } | Request::ChatFile { .. } => "",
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
        // Повторная отправка формы создания не меняет чужой пароль.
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
    fn manage(&mut self, cmd: Command) -> Result<(), Error> {
        let missing = (StatusCode::NOT_FOUND, "Пользователь не найден");
        match cmd {
            Command::Status => {}
            Command::Create { user, password } => self.create_user(user, password)?,
            Command::Password { user, password } => {
                if !self.data.users.contains_key(&user) {
                    return Err(missing);
                }
                if password.trim().is_empty() {
                    return Err((StatusCode::BAD_REQUEST, "Введите новый пароль"));
                }
                self.account(user.clone(), password).map_err(|_| DISK)?;
                self.monitor.event("Изменён пароль", &user);
            }
            Command::Block { user, blocked } => {
                let mut next = self.data.users.get(&user).ok_or(missing)?.clone();
                if next.blocked != blocked {
                    next.blocked = blocked;
                    self.commit_account(user.clone(), next).map_err(|_| DISK)?;
                    self.monitor.event(
                        if blocked {
                            "Вход заблокирован"
                        } else {
                            "Вход разрешён"
                        },
                        &user,
                    );
                }
            }
            _ => return Err(BAD),
        }
        Ok(())
    }
    // Панель и список контактов используют один критерий присутствия.
    pub(super) fn online_users(&self, t: u64) -> BTreeSet<&String> {
        // Живой клиент опрашивает сервер каждые три секунды. Не считаем
        // все суточные ключи активными после закрытия окна клиента.
        self.monitor
            .seen
            .iter()
            .filter(|(_, at)| t.saturating_sub(**at) <= 20)
            .filter_map(|(id, _)| self.sessions.get(id))
            .filter(|(_, end)| *end > t)
            .map(|(user, _)| user)
            .collect()
    }

    fn overview(&self, address: &str, since: u64) -> Value {
        let t = now();
        let online = self.online_users(t);
        json!({"version":env!("CARGO_PKG_VERSION"),"buildDate":env!("PIM_DATE"),"address":address,"uptime":t.saturating_sub(since),
            "users":self.data.users.keys().collect::<Vec<_>>(),"blocked":self.data.users.iter().filter(|(_,a)|a.blocked).map(|(name,_)|name).collect::<Vec<_>>(),"online":online,"messages":self.data.messages.len(),
            "groups":self.data.groups.len(),"events":self.monitor.events})
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Command {
    Status,
    #[cfg(windows)]
    CheckUpdate,
    #[cfg(windows)]
    Update {
        version: String,
    },
    #[cfg(windows)]
    Browse {
        directory: String,
    },
    #[cfg(windows)]
    Move {
        source: String,
        directory: String,
        #[serde(default)]
        keep: bool,
    },
    Start,
    Stop,
    Restart,
    Configure {
        ip: String,
        port: u16,
        directory: String,
    },
    Create {
        user: String,
        password: String,
    },
    Password {
        user: String,
        password: String,
    },
    Block {
        user: String,
        blocked: bool,
    },
}
type Failure = (StatusCode, String);
fn failure(e: Error) -> Failure {
    (e.0, e.1.into())
}

// Между службой и сервером нет дополнительного сетевого порта.
// Запросы передаются через унаследованные каналы, без паролей в аргументах.
fn send_line(out: &mut impl Write, body: &impl Serialize) -> io::Result<()> {
    serde_json::to_writer(&mut *out, body)?;
    out.write_all(b"\n")?;
    out.flush()
}
pub(super) async fn worker(addr: &str, dir: &str) -> io::Result<()> {
    let mut startup = config::Startup::worker(
        addr.parse()
            .map_err(|_| io::Error::other("Проверьте адрес"))?,
        dir.into(),
    );
    let Some((listener, server)) = startup.connect().await else {
        return send_line(&mut io::stdout(), &json!({"error":startup.problem}));
    };
    let since = now();
    server.lock().unwrap().monitor.event("Сервер запущен", "");
    let (end, done) = tokio::sync::oneshot::channel::<()>();
    let app = client_api(server.clone());
    let api = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = done.await;
            })
            .await
    });
    let process = || -> io::Result<()> {
        let mut out = io::stdout().lock();
        send_line(&mut out, &json!({"port":startup.current.port}))?;
        for input in io::stdin().lock().lines() {
            let cmd: Command = serde_json::from_str(&input?)?;
            let reply = {
                let mut s = server
                    .lock()
                    .map_err(|_| io::Error::other("Ошибка сервера"))?;
                match s.manage(cmd) {
                    Ok(()) => s.overview(&startup.address(), since),
                    Err((code, text)) => json!({"error":text,"code":code.as_u16()}),
                }
            };
            send_line(&mut out, &reply)?;
        }
        Ok(())
    };
    // EOF при остановке или сбое управляющего процесса. Даём текущим
    // обращениям завершиться. Runtime ожидает незаконченные записи на диск.
    let result = process();
    let _ = end.send(());
    let _ = tokio::time::timeout(std::time::Duration::from_secs(8), api).await;
    result
}

struct Worker {
    child: Child,
    output: BufReader<ChildStdout>,
}
impl Worker {
    fn read(&mut self) -> io::Result<Value> {
        let mut line = String::new();
        if self.output.read_line(&mut line)? == 0 {
            return Err(io::Error::other("Сервер завершил работу"));
        }
        Ok(serde_json::from_str(&line)?)
    }
    fn request(&mut self, cmd: Command) -> io::Result<Value> {
        send_line(
            self.child
                .stdin
                .as_mut()
                .ok_or_else(|| io::Error::other("Сервер остановлен"))?,
            &cmd,
        )?;
        self.read()
    }
    fn stop(&mut self) -> io::Result<()> {
        drop(self.child.stdin.take());
        self.child.wait()?;
        Ok(())
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
struct Controller {
    startup: config::Startup,
    executable: PathBuf,
    worker: Option<Worker>,
    switch: tokio::sync::mpsc::UnboundedSender<TcpListener>,
    panel_addr: SocketAddr,
    managed: bool,
    closing: bool,
    waiting_ip: bool,
}
fn bind(ip: std::net::IpAddr) -> io::Result<TcpListener> {
    let listener = TcpListener::bind(SocketAddr::new(ip, PORT))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}
#[cfg(windows)]
mod folders;

impl Controller {
    fn launch(&mut self) -> io::Result<()> {
        let dir = &self.startup.current.directory;
        if self.startup.saved.is_none() && !self.managed {
            fs::create_dir_all(dir)?
        }
        if !dir.is_dir() {
            return Err(io::Error::other(
                "Каталог данных недоступен. Проверьте путь и права доступа.",
            ));
        }
        if self.startup.current.port == PORT {
            return Err(io::Error::other("Порт 48884 занят панелью"));
        }
        let mut command = std::process::Command::new(&self.executable);
        command
            .arg("worker")
            .arg(self.startup.address())
            .arg(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        let mut child = command.spawn()?;
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut worker = Worker { child, output };
        let reply = worker.read()?;
        if let Some(message) = reply["error"].as_str() {
            return Err(io::Error::other(message.to_string()));
        }
        self.startup.current.port = reply["port"]
            .as_u64()
            .ok_or_else(|| io::Error::other("Несовместимая версия сервера"))?
            as u16;
        self.worker = Some(worker);
        self.startup.problem = None;
        Ok(())
    }
    fn stop(&mut self) -> io::Result<()> {
        if let Some(mut worker) = self.worker.take() {
            worker.stop()?;
        }
        Ok(())
    }
    // Сначала проверяем новый IP. Если он недоступен, сохраняем старую
    // работающую панель, чтобы администратор мог исправить настройки.
    fn restart(&mut self) -> Result<(), Failure> {
        if self.startup.saved.is_none() && self.startup.problem.is_some() && self.managed {
            return Err((
                StatusCode::BAD_REQUEST,
                "Сохраните корректные настройки запуска".into(),
            ));
        }
        let ip = self
            .startup
            .saved
            .as_ref()
            .unwrap_or(&self.startup.current)
            .ip;
        let next = if ip != self.panel_addr.ip() {
            Some(bind(ip).map_err(|e| {
                (
                    StatusCode::CONFLICT,
                    format!("Не удалось открыть панель на {ip}. {e}"),
                )
            })?)
        } else {
            None
        };
        self.stop().map_err(|_| failure(DISK))?;
        self.waiting_ip = false;
        self.startup.activate();
        if let Some(listener) = next {
            self.switch.send(listener).map_err(|_| failure(DISK))?;
            self.panel_addr = SocketAddr::new(ip, PORT);
        }
        if let Err(e) = self.launch() {
            self.startup.problem = Some(e.to_string())
        }
        Ok(())
    }
    fn handle(&mut self, cmd: Command) -> Result<Value, Failure> {
        #[cfg(windows)]
        if !matches!(cmd, Command::Status) && updates::installing() {
            return Err((StatusCode::CONFLICT, "Идёт установка обновления.".into()));
        }
        if self.closing {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "Служба останавливается".into(),
            ));
        }
        #[cfg(windows)]
        let mut moved = None;
        let cmd = match cmd {
            #[cfg(windows)]
            Command::Browse { directory } => return folders::browse(&directory),
            #[cfg(windows)]
            Command::Move {
                source,
                directory,
                keep,
            } => {
                moved = Some(self.move_data(&source, &directory, keep)?);
                Command::Status
            }
            Command::Configure {
                ip,
                port,
                directory,
            } => {
                self.startup
                    .configure_panel(ip, port, directory, self.managed)
                    .map_err(failure)?;
                Command::Status
            }
            Command::Start | Command::Restart => {
                if matches!(cmd, Command::Restart) || self.worker.is_none() {
                    self.restart()?
                }
                Command::Status
            }
            Command::Stop => {
                self.waiting_ip = false;
                self.stop().map_err(|_| failure(DISK))?;
                Command::Status
            }
            other => other,
        };
        let mut reply = json!({"version":env!("CARGO_PKG_VERSION"),"buildDate":env!("PIM_DATE"),"users":[],"blocked":[],"online":[],"groups":"—","messages":"—","events":[]});
        if let Some(worker) = &mut self.worker {
            let read_only = matches!(cmd, Command::Status);
            match worker.request(cmd) {
                Ok(data) => {
                    if let Some(message) = data["error"].as_str() {
                        return Err((
                            StatusCode::from_u16(data["code"].as_u64().unwrap_or(500) as u16)
                                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                            message.to_owned(),
                        ));
                    }
                    reply = data;
                }
                Err(e) => {
                    self.worker.take();
                    self.startup.problem = Some(e.to_string());
                    if !read_only {
                        return Err(failure(DISK));
                    }
                }
            }
        } else if !matches!(cmd, Command::Status) {
            return Err((StatusCode::SERVICE_UNAVAILABLE, "Сервер остановлен".into()));
        }
        reply["startup"] = self.startup.status();
        reply["running"] = json!(self.worker.is_some());
        reply["panel"] = json!(self.panel_addr.to_string());
        reply["managed"] = json!(self.managed);
        reply["folders"] = json!(cfg!(windows));
        reply["updates"] = json!(cfg!(windows));
        reply["controlVersion"] = json!(env!("CARGO_PKG_VERSION"));
        #[cfg(windows)]
        if let Some(message) = moved {
            reply["moved"] = json!(message);
        }
        Ok(reply)
    }
}
#[derive(Clone)]
struct Panel {
    control: Arc<Mutex<Controller>>,
    key: Uuid,
}
async fn admin(
    State(p): State<Panel>,
    headers: HeaderMap,
    Json(cmd): Json<Command>,
) -> Result<Json<Value>, Failure> {
    if headers
        .get("x-pim-admin")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<Uuid>().ok())
        != Some(p.key)
    {
        return Err((
            StatusCode::FORBIDDEN,
            "Введите ключ панели управления".into(),
        ));
    }
    #[cfg(windows)]
    {
        let failed = |msg: &'static str| (StatusCode::BAD_GATEWAY, msg.to_owned());
        if matches!(cmd, Command::CheckUpdate) {
            return updates::check().await.map(Json).map_err(failed);
        }
        if let Command::Update { ref version } = cmd {
            // Не ставим обновление в очередь за переносом базы и не держим
            // контроллер во время сетевых запросов.
            let conflict = || {
                (
                    StatusCode::CONFLICT,
                    "Сервер занят или настройки ещё не применены.".into(),
                )
            };
            let check = |c: &Controller| {
                c.managed
                    && !c.closing
                    && !c.waiting_ip
                    && c.startup.saved.as_ref() == Some(&c.startup.current)
                    && !updates::installing()
            };
            if !check(&*p.control.try_lock().map_err(|_| conflict())?) {
                return Err(conflict());
            }
            // Не загружаем несколько копий пакета при одновременных запросах.
            static DOWNLOAD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
            let _guard = DOWNLOAD.try_lock().map_err(|_| conflict())?;
            let data = updates::download(version).await.map_err(failed)?;
            return tokio::task::spawn_blocking(move || {
                let c = p.control.try_lock().map_err(|_| conflict())?;
                if !check(&c) {
                    return Err(conflict());
                }
                updates::schedule(c.startup.state_dir().ok_or_else(conflict)?, &data)
                    .map(Json)
                    .map_err(failed)
            })
            .await
            .map_err(|_| failure(DISK))?;
        }
    }
    tokio::task::spawn_blocking(move || {
        p.control
            .lock()
            .map_err(|_| failure(DISK))?
            .handle(cmd)
            .map(Json)
    })
    .await
    .map_err(|_| failure(DISK))?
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
pub(super) fn launch(url: &str) {
    #[cfg(windows)]
    {
        let wide: Vec<_> = url.encode_utf16().chain([0]).collect();
        // Строка составлена из числового адреса, порта панели и UUID.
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

// В службе ключ создаётся один раз установщиком в защищённом каталоге.
// По HTTP его не выдаём даже при запросе с самого сервера.
pub(super) async fn headless(file: PathBuf) -> io::Result<()> {
    let key = fs::read_to_string(file.with_file_name("admin.key"))?
        .trim()
        .parse::<Uuid>()
        .map_err(|_| io::Error::other("Повреждён ключ панели"))?;
    if key.is_nil() || !file.is_file() {
        return Err(io::Error::other("Проверьте настройки службы"));
    }
    start(config::Startup::load(file, None)?, key, false).await
}

pub(super) static STOP: tokio::sync::Notify = tokio::sync::Notify::const_new();
pub(super) async fn start(startup: config::Startup, key: Uuid, gui: bool) -> io::Result<()> {
    let mut executable = std::env::current_exe()?;
    if !gui {
        executable.set_file_name(if cfg!(windows) {
            "pim-server.exe"
        } else {
            "pim-server"
        });
    }
    let (switch, mut incoming) = tokio::sync::mpsc::unbounded_channel();
    let mut listener = bind(startup.current.ip).or_else(|e| {
        if e.kind() == io::ErrorKind::AddrNotAvailable {
            bind(std::net::Ipv4Addr::LOCALHOST.into())
        } else {
            Err(e)
        }
    })?;
    let panel_addr = listener.local_addr()?;
    let waiting_ip = panel_addr.ip() != startup.current.ip;
    let mut controller = Controller {
        startup,
        executable,
        worker: None,
        switch,
        panel_addr,
        managed: !gui,
        closing: false,
        waiting_ip,
    };
    if waiting_ip {
        controller.startup.problem =
            Some("Ожидание сетевого адреса сервера. Повтор через 5 секунд.".into());
    } else if controller.startup.problem.is_none()
        && let Err(e) = controller.launch()
    {
        controller.startup.problem = Some(e.to_string())
    }
    let control = Arc::new(Mutex::new(controller));
    // При старте Windows адаптер VPN может появиться позже службы.
    // До его появления доступна только локальная панель восстановления.
    if waiting_ip {
        let recovery = control.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                let state = recovery.clone();
                let retry = tokio::task::spawn_blocking(move || {
                    let Ok(mut c) = state.lock() else {
                        return false;
                    };
                    if c.closing || !c.waiting_ip {
                        return false;
                    }
                    c.restart().is_err()
                })
                .await;
                if !matches!(retry, Ok(true)) {
                    break;
                }
            }
        });
    }
    let app = Router::new()
        .route("/", get(page))
        .route("/admin", post(admin))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(Panel {
            control: control.clone(),
            key,
        });
    if gui {
        println!("Панель http://{panel_addr}/ · Enter — открыть в браузере, Ctrl+C — выход.");
        let state = control.clone();
        std::thread::spawn(move || {
            let show = || {
                let Ok(c) = state.lock() else { return };
                let mut addr = c.panel_addr;
                drop(c);
                if addr.ip().is_unspecified() {
                    addr.set_ip(if addr.is_ipv4() {
                        std::net::Ipv4Addr::LOCALHOST.into()
                    } else {
                        std::net::Ipv6Addr::LOCALHOST.into()
                    })
                }
                launch(&format!("http://{addr}/#{key}"))
            };
            show();
            for line in io::stdin().lines().map_while(Result::ok) {
                if line.trim().is_empty() {
                    show()
                }
            }
        });
    }
    #[cfg(windows)]
    if !gui {
        // Служба сообщает установщику готовность только после запуска рабочего процесса
        // либо перехода в режим восстановления панели.
        crate::service::publish_address(
            panel_addr,
            control.lock().is_ok_and(|c| c.worker.is_some()),
        );
        crate::service::ready();
    }
    loop {
        let tcp = tokio::net::TcpListener::from_std(listener)?;
        let router = app.clone();
        let (shutdown, done) = tokio::sync::oneshot::channel::<()>();
        let mut http = tokio::spawn(async move {
            axum::serve(tcp, router)
                .with_graceful_shutdown(async {
                    let _ = done.await;
                })
                .await
        });
        tokio::select! {
            _=STOP.notified()=>{
                let _=shutdown.send(());
                let mut controller=control.lock().map_err(|_|io::Error::other("Ошибка управления"))?;
                controller.closing=true;
                return controller.stop()
            },
            Some(next)=incoming.recv()=>{
                // Уже принятый HTTP-запрос получит ответ с новым адресом.
                let _=shutdown.send(());
                #[cfg(windows)]
                if !gui && let Ok(addr) = next.local_addr() {
                    crate::service::publish_address(addr,control.lock().is_ok_and(|c|c.worker.is_some()));
                }
                listener=next
            },
            result=&mut http=>return result?,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn password_block_and_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Server::open(dir.path().into()).unwrap();
        let user = "test".to_string();
        let login = |s: &mut Server, p: &str| {
            s.tracked(
                None,
                Request::Login {
                    user: user.clone(),
                    password: p.into(),
                },
            )
        };
        s.create_user(user.clone(), "old".into()).unwrap();
        let id = s.data.users[&user].id;
        assert_eq!(
            s.create_user(user.clone(), "other".into()).unwrap_err().0,
            StatusCode::CONFLICT
        );
        let token = login(&mut s, "old").unwrap()["token"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        s.manage(Command::Password {
            user: user.clone(),
            password: "new".into(),
        })
        .unwrap();
        assert_eq!(s.handle(Some(token), Request::Sync { after: 0 }), Err(AUTH));
        assert_eq!(login(&mut s, "old"), Err(AUTH));
        let token = login(&mut s, "new").unwrap()["token"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        s.manage(Command::Block {
            user: user.clone(),
            blocked: true,
        })
        .unwrap();
        assert_eq!(s.handle(Some(token), Request::Sync { after: 0 }), Err(AUTH));
        s.account(user.clone(), "third".into()).unwrap();
        drop(s);
        let mut s = Server::open(dir.path().into()).unwrap();
        assert_eq!(s.data.users[&user].id, id);
        assert_eq!(login(&mut s, "third"), Err(AUTH));
        s.manage(Command::Block {
            user: user.clone(),
            blocked: false,
        })
        .unwrap();
        let token = login(&mut s, "third").unwrap()["token"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let reply = s.overview("localhost", now());
        assert_eq!(reply["online"], json!(["test"]));
        let sync = s.handle(Some(token), Request::Sync { after: 0 }).unwrap();
        assert_eq!(sync["online"], reply["online"]);
        assert!(s.online_users(now() + 21).is_empty());
        for secret in ["third", "hash", "salt"] {
            assert!(!reply.to_string().contains(secret))
        }
        // При ошибке записи не меняются ни пароль, ни действующий сеанс.
        s.file = dir.path().to_path_buf();
        assert_eq!(
            s.manage(Command::Password {
                user: user.clone(),
                password: "bad".into()
            }),
            Err(DISK)
        );
        assert_eq!(
            s.manage(Command::Block {
                user: user.clone(),
                blocked: true
            }),
            Err(DISK)
        );
        assert!(s.handle(Some(token), Request::Sync { after: 0 }).is_ok());
        assert!(login(&mut s, "third").is_ok());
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
