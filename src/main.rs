use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::post,
};
use ring::pbkdf2;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap as Map,
    fs::{self, File},
    io,
    num::NonZeroU32,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
mod access;
mod calls;
mod chat_files;
mod config;
mod media;
mod inventory;
mod assistant;
mod membership;
mod panel;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod setup;
mod tasks;
mod tls;
mod turn;
#[cfg(windows)]
mod updates;
mod webrtc;

// Одинаковые ограничения для панели и консольного создания.
fn validated_name(name: &str) -> Result<String, Error> {
    let name = name.trim();
    if name.chars().count() > 128 || name.chars().any(char::is_control) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Представление — одна строка до 128 символов",
        ));
    }
    Ok(name.into())
}

#[derive(Clone, Serialize, Deserialize)]
struct Account {
    // В старых файлах представления нет. Ключом учётной записи остаётся логин.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    display_name: String,
    #[serde(default)]
    blocked: bool,
    #[serde(default)]
    id: Uuid,
    salt: Uuid,
    hash: [u8; 32],
    read: Map<String, usize>,
}
const ROUNDS: NonZeroU32 = NonZeroU32::new(600_000).unwrap();
#[derive(Serialize, Deserialize, PartialEq)]
struct Topic {
    id: Uuid,
    title: String,
}
#[derive(Serialize, Deserialize)]
struct Message {
    id: Uuid,
    seq: usize,
    at: u64,
    from: String,
    to: String,
    text: String,
    task: Option<Topic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file: Option<chat_files::FileInfo>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Group {
    #[serde(default)]
    owner: String,
    #[serde(default)]
    changes: Vec<membership::Change>,
    name: String,
    members: Vec<String>,
}
#[derive(Default, Serialize, Deserialize)]
struct Data {
    users: Map<String, Account>,
    #[serde(default)]
    invitations: Map<Uuid, membership::Invite>,
    groups: Map<Uuid, Group>,
    messages: Vec<Message>,
}
struct Server {
    calls: calls::Calls,
    tasks: Map<Uuid, tasks::Record>,
    file: PathBuf,
    data: Data,
    permits: Map<Uuid, inventory::Permit>,
    sessions: Map<Uuid, (String, u64)>,
    monitor: panel::Monitor,
    _lock: File,
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
type Error = (StatusCode, &'static str);
const BAD: Error = (StatusCode::BAD_REQUEST, "Проверьте адресата и содержимое");
const AUTH: Error = (
    StatusCode::UNAUTHORIZED,
    "Проверьте логин и пароль или войдите заново",
);
const DISK: Error = (
    StatusCode::INTERNAL_SERVER_ERROR,
    "Ошибка хранения на сервере",
);
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Request {
    Assistant { command: assistant::Command },
    CallLog { events: Vec<(u32, calls::Diagnostic, u32)> },
    Call {
        command: calls::Command,
    },
    ItPair { id: Uuid },
    ItHistory { id: Uuid },
    ItPush { code: Uuid, report: Value },
    Login {
        user: String,
        password: String,
    },
    Logout,
    Task {
        id: Uuid,
        edit: Option<Box<tasks::Edit>>,
    },
    Upload {
        id: Uuid,
        bytes: String,
    },
    Download {
        id: Uuid,
        file: tasks::Blob,
    },
    Sync {
        after: usize,
    },
    Group {
        id: Uuid,
        name: String,
        members: Vec<String>,
    },
    History {
        id: Uuid,
        after: usize,
        until: usize,
    },
    Member {
        id: Uuid,
        guest: String,
        revision: usize,
        change: Uuid,
        remove: bool,
    },
    Invite {
        id: Uuid,
        peer: String,
        guest: String,
        until: usize,
    },
    Decide {
        id: Uuid,
        accept: bool,
    },
    ChatFile {
        seq: usize,
    },
    #[serde(alias = "sendfile")]
    Send {
        id: Uuid,
        to: String,
        text: String,
        task: Option<Topic>,
        file: Option<chat_files::Incoming>,
    },
    Read {
        to: String,
        seq: usize,
    },
}
impl Server {
    fn open(dir: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("server.lock"))?;
        lock.try_lock()?;
        let file = dir.join("store.json");
        let mut data: Data = match fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Data::default(),
            Err(e) => return Err(e),
        };
        // Логин можно изменить, идентификатор аккаунта остаётся постоянным.
        let mut migrated = false;
        for account in data.users.values_mut() {
            if account.id.is_nil() {
                account.id = Uuid::new_v4();
                migrated = true;
            }
        }
        let server = Self {
            calls: Default::default(),
            tasks: tasks::load(&dir)?,
            file,
            data,
            permits: Map::new(),
            sessions: Map::new(),
            monitor: panel::Monitor::default(),
            _lock: lock,
        };
        if migrated {
            server.save()?;
        }
        Ok(server)
    }
    // Подтверждаем запись только после замены целого файла. Повреждённую базу не обнуляем.
    fn save(&self) -> io::Result<()> {
        let mut temp = tempfile::NamedTempFile::new_in(self.file.parent().unwrap())?;
        serde_json::to_writer(&mut temp, &self.data)?;
        temp.as_file().sync_all()?;
        temp.persist(&self.file)?;
        Ok(())
    }
    fn account(&mut self, user: String, password: String) -> io::Result<()> {
        self.save_credentials(user, password, String::new())
    }

    // В справочник передаём только заполненные представления, без данных авторизации.
    fn display_names(&self) -> Map<&String, &String> {
        self.data
            .users
            .iter()
            .filter(|(_, a)| !a.display_name.is_empty())
            .map(|(login, a)| (login, &a.display_name))
            .collect()
    }

    // Новое имя и пароль записываем вместе. При смене пароля сохраняем прежнее имя.
    fn save_credentials(
        &mut self,
        user: String,
        password: String,
        display_name: String,
    ) -> io::Result<()> {
        if user.is_empty()
            || user.len() > 64
            || !user
                .chars()
                .all(|c| c.is_alphanumeric() || "_.-".contains(c))
            || password.trim().is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Логин до 64 байт из букв, цифр и _.-, пароль непустой",
            ));
        }
        let salt = Uuid::new_v4();
        let mut hash = [0; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            ROUNDS,
            salt.as_bytes(),
            password.as_bytes(),
            &mut hash,
        );
        // Смена пароля не снимает блокировку и не меняет связи с задачами.
        let mut next = self
            .data
            .users
            .get(&user)
            .cloned()
            .unwrap_or_else(|| Account {
                display_name,
                id: Uuid::new_v4(),
                blocked: false,
                salt,
                hash,
                read: Map::new(),
            });
        next.salt = salt;
        next.hash = hash;
        self.commit_account(user, next)
    }
    fn commit_account(&mut self, user: String, next: Account) -> io::Result<()> {
        // Только изменение доступа требует завершения сеансов после успешной записи.
        self.persist_account(user.clone(), next)?;
        self.sessions.retain(|_, (login, _)| *login != user);
        self.monitor
            .seen
            .retain(|key, _| self.sessions.contains_key(key));
        Ok(())
    }

    // Откат при ошибке одинаков для прав доступа и представления.
    fn persist_account(&mut self, user: String, next: Account) -> io::Result<()> {
        let old = self.data.users.insert(user.clone(), next);
        if let Err(e) = self.save() {
            if let Some(old) = old {
                self.data.users.insert(user, old);
            } else {
                self.data.users.remove(&user);
            }
            return Err(e);
        }
        Ok(())
    }
    // Для личной переписки ключ диалога у получателя — логин отправителя.
    fn channel<'a>(&self, m: &'a Message, user: &str) -> Option<&'a str> {
        // Даже автор не получает старые файлы после исключения из группы.
        if m.to.starts_with('@') {
            return self.group_member(&m.to, user).then_some(&m.to);
        }
        if m.from == user {
            Some(&m.to)
        } else if m.to == user {
            Some(&m.from)
        } else {
            None
        }
    }
    fn group_member(&self, to: &str, user: &str) -> bool {
        to.strip_prefix('@')
            .and_then(|s| s.parse::<Uuid>().ok())
            .and_then(|id| self.data.groups.get(&id))
            .is_some_and(|g| g.members.iter().any(|u| u == user))
    }
    // В панели отображается независимый идентификатор, а не секрет сеанса.
    fn from_peer(&mut self, ip: String, token: Option<Uuid>, req: Request) -> Result<Value, Error> {
        let t = now();
        self.monitor.revoked.retain(|_, until| *until > t);
        if token.is_some_and(|k| self.monitor.revoked.contains_key(&k)) {
            return Err((StatusCode::FORBIDDEN, "Сеанс отозван"));
        }
        let login = matches!(req, Request::Login { .. });
        if login {
            self.monitor.failures.retain(|_, (until, _)| *until > t);
            if self.monitor.failures.get(&ip).is_some_and(|v| v.1 >= 8)
                || self.monitor.failures.len() >= 4096
            {
                return Err((StatusCode::TOO_MANY_REQUESTS, "Повторите вход через минуту"));
            }
        }
        let result = self.tracked(token, req);
        self.monitor
            .clients
            .retain(|id, _| self.sessions.contains_key(id));
        if login {
            if let Ok(v) = &result {
                if let Some(id) = v["token"].as_str().and_then(|s| s.parse().ok()) {
                    self.monitor
                        .clients
                        .insert(id, (Uuid::new_v4(), ip.clone()));
                }
            } else {
                self.monitor
                    .failures
                    .entry(ip.clone())
                    .or_insert((t + 60, 0))
                    .1 += 1;
            }
            if let Some(record) = self.monitor.events.front_mut() {
                record["ip"] = json!(ip)
            }
        }
        result
    }
    fn handle(&mut self, token: Option<Uuid>, req: Request) -> Result<Value, Error> {
        let t = now();
        self.sessions.retain(|_, (_, until)| *until > t);
        if let Request::Login { user, password } = req {
            let a = self
                .data
                .users
                .get(&user)
                .filter(|a| !a.blocked)
                .ok_or(AUTH)?;
            pbkdf2::verify(
                pbkdf2::PBKDF2_HMAC_SHA256,
                ROUNDS,
                a.salt.as_bytes(),
                password.as_bytes(),
                &a.hash,
            )
            .map_err(|_| AUTH)?;
            let id = Uuid::new_v4();
            self.sessions.insert(id, (user, t + 86400));
            return Ok(json!({"token":id}));
        }
        if let Request::ItPush { code, report } = req {
            return self.receive(code, &report);
        }
        let key = token.ok_or(AUTH)?;
        let (user, _) = self.sessions.get(&key).ok_or(AUTH)?.clone();
        // Не показываем приглашение даже при синхронизации сразу после исключения из чата.
        if matches!(req, Request::Sync { .. }) {
            self.sweep();
        }
        let d = &self.data;
        let actor = d.users[&user].id;
        match req {
            Request::CallLog { events } => {
                // Отчёт виден только администратору в ограниченном журнале текущего процесса.
                if events.is_empty() || events.len() > 64 {
                    return Err(BAD);
                }
                let mut summary = String::from("Звонок Android");
                for (ms, event, count) in events {
                    summary.push_str(&format!(" · {ms}мс {event:?}"));
                    if count > 0 || matches!(event, calls::Diagnostic::StunSent | calls::Diagnostic::StunReceived | calls::Diagnostic::AudioReceived | calls::Diagnostic::AudioSent | calls::Diagnostic::VideoReceived | calls::Diagnostic::VideoSent) {
                        summary.push_str(&format!("={count}"));
                    }
                }
                self.monitor.event(&summary, &user);
                return Ok(json!({"received":true}));
            }
            Request::Call { command } => return self.call_control(key, user, command),
            Request::Task { id, edit } => return self.task(&user, actor, id, edit),
            Request::Upload { id, bytes } => return self.upload(actor, id, bytes),
            Request::Download { id, file } => return self.download(actor, id, file),
            Request::Assistant { command } => return self.assistant(actor, command),
            Request::ItPair { id } => return self.issue(key, id),
            Request::ItHistory { id } => return self.snapshots(actor, id),
            Request::Login { .. } | Request::ItPush { .. } => unreachable!(),
            Request::Logout => {
                self.sessions.remove(&key);
            }
            Request::History { id, after, until } => return self.history(&user, id, after, until),
            Request::Member {
                id,
                guest,
                revision,
                change,
                remove,
            } => return self.member_change(&user, id, guest, revision, change, remove),
            Request::Invite {
                id,
                peer,
                guest,
                until,
            } => return self.invite(user, id, peer, guest, until),
            Request::Decide { id, accept } => return self.decide(&user, id, accept),
            Request::Sync { after } => {
                // Журнал — долговечная очередь. Курсор передаёт конкретный клиент, поэтому
                // чтение на одном устройстве не лишает остальные устройства истории.
                let mut cursor = after;
                let mut rows = Vec::new();
                for m in d.messages.get(after..).ok_or(BAD)? {
                    cursor = m.seq;
                    if self.channel(m, &user).is_some() {
                        rows.push(m);
                        if rows.len() == 100 {
                            break;
                        }
                    }
                }
                let groups: Map<_, _> = d
                    .groups
                    .iter()
                    .filter(|(_, g)| g.members.contains(&user))
                    .collect();
                let accounts: Map<_, _> = d.users.iter().map(|(name, a)| (name, a.id)).collect();
                let tasks: Map<_, _> = self
                    .tasks
                    .iter()
                    .filter(|(_, r)| r.member(actor))
                    .map(|(id, r)| (id, r.revision()))
                    .collect();
                return Ok(
                    json!({"calls":self.calls.list(&user,key),"online":self.online_users(now()),"membership":true,"invitations":d.invitations.iter().filter(|(_,v)|v.peer==user && v.accepted.is_none()).collect::<Map<_,_>>(),"displayNames":self.display_names(),"accounts":accounts,"tasks":tasks,"users":d.users.keys().collect::<Vec<_>>(),"groups":groups,"messages":rows,"cursor":cursor,"more":cursor<d.messages.len(),"read":d.users[&user].read}),
                );
            }
            Request::Group {
                id,
                name,
                mut members,
            } => {
                if d.invitations.contains_key(&id) {
                    return Err(BAD);
                }
                members.push(user.clone());
                members.sort();
                members.dedup();
                if members.len() < 2
                    || members.iter().any(|u| !d.users.contains_key(u))
                    || name.trim().is_empty()
                    || name.len() > 320
                {
                    return Err(BAD);
                }
                if let Some(old) = d.groups.get(&id) {
                    return if old.name == name && old.members == members {
                        Ok(json!({}))
                    } else {
                        Err(BAD)
                    };
                }
                self.data.groups.insert(
                    id,
                    Group {
                        name,
                        members,
                        owner: user,
                        changes: vec![],
                    },
                );
                if self.save().is_err() {
                    self.data.groups.remove(&id);
                    return Err(DISK);
                }
            }
            Request::ChatFile { seq } => {
                let m = d.messages.get(seq.checked_sub(1).ok_or(BAD)?).ok_or(BAD)?;
                // Номер сообщения не даёт прав на скачивание из чужого диалога.
                self.channel(m, &user).ok_or(BAD)?;
                return m.file.as_ref().ok_or(BAD)?.download(self);
            }
            Request::Send {
                id,
                to,
                text,
                task,
                file,
            } => {
                if to == user
                    || !(d.users.contains_key(&to) || self.group_member(&to, &user))
                    || (text.trim().is_empty() && file.is_none())
                    || text.len() > 32768
                    || task
                        .as_ref()
                        .is_some_and(|x| x.title.trim().is_empty() || x.title.len() > 2048)
                {
                    return Err(BAD);
                }
                let file = file.map(chat_files::Incoming::decode).transpose()?;
                // Повтор после потери HTTP-ответа не создаёт второе сообщение или файл.
                if let Some(m) = d.messages.iter().find(|m| m.from == user && m.id == id) {
                    let same = match (&m.file, &file) {
                        (None, None) => true,
                        (Some(old), Some(new)) => old.matches(self, new)?,
                        _ => false,
                    };
                    return if same && m.to == to && m.text == text && m.task == task {
                        Ok(json!({}))
                    } else {
                        Err(BAD)
                    };
                }
                let seq = d.messages.len() + 1;
                let file = file.map(|f| f.save(self)).transpose()?;
                self.data.messages.push(Message {
                    id,
                    seq,
                    at: t,
                    from: user,
                    to,
                    text,
                    task,
                    file,
                });
                if self.save().is_err() {
                    if let Some(f) = self.data.messages.pop().and_then(|m| m.file) {
                        f.rollback(self);
                    }
                    return Err(DISK);
                }
            }
            Request::Read { to, seq } => {
                if self.channel(
                    d.messages.get(seq.checked_sub(1).ok_or(BAD)?).ok_or(BAD)?,
                    &user,
                ) != Some(&to)
                {
                    return Err(BAD);
                }
                let old = d.users[&user].read.get(&to).copied().unwrap_or_default();
                if seq > old {
                    self.data
                        .users
                        .get_mut(&user)
                        .unwrap()
                        .read
                        .insert(to.clone(), seq);
                    if self.save().is_err() {
                        self.data.users.get_mut(&user).unwrap().read.insert(to, old);
                        return Err(DISK);
                    }
                }
            }
        }
        Ok(json!({}))
    }
}
type Shared = Arc<Mutex<Server>>;
#[derive(Deserialize)]
struct Envelope {
    token: Option<Uuid>,
    #[serde(flatten)]
    request: Request,
}
async fn api(
    State(s): State<Shared>,
    peer: Option<axum::Extension<std::net::SocketAddr>>,
    local: Option<axum::Extension<calls::Local>>,
    Json(mut e): Json<Envelope>,
) -> Result<Json<Value>, Error> {
    tokio::task::spawn_blocking(move || {
        let mut server = s.lock().map_err(|_| DISK)?;
        if let Request::Call { command } = &mut e.request {
            command.local = local.and_then(|l| l.0.0);
        }
        let ip = peer.map(|v| v.0.ip().to_string()).unwrap_or_default();
        server.from_peer(ip, e.token, e.request).map(Json)
    })
    .await
    .map_err(|_| DISK)?
}
fn client_api(server: Shared) -> Router {
    Router::new()
        .route("/v1", post(api))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .merge(
            Router::new()
                .route("/v1/files", post(api))
                .layer(DefaultBodyLimit::max(90 * 1024 * 1024)),
        )
        .with_state(server)
}
async fn serve(listener: tokio::net::TcpListener, server: Shared) -> io::Result<()> {
    let addr = listener.local_addr()?;
    println!("PIM {} · {}", env!("CARGO_PKG_VERSION"), addr);
    let (_tx, rx) = tokio::sync::oneshot::channel();
    let dir = config::location()?;
    let state = dir
        .parent()
        .ok_or_else(|| io::Error::other("Нет каталога настроек"))?;
    server.lock().unwrap().calls.external = webrtc::load(state).unwrap_or_else(|_| {
        eprintln!("Проверьте webrtc.txt. Звонки доступны только по локальному адресу");
        None
    });
    let secure = tls::startup(state)?;
    server.lock().unwrap().calls.turn.settings = turn::Settings::load(state).unwrap_or_default();
    tls::listen(
        listener,
        client_api(server.clone()),
        secure,
        rx,
        false,
        Some(server),
    )
    .await
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    #[cfg(windows)]
    if let [cmd, root, data, report] = args.as_slice()
        && cmd == "setup-install"
    {
        return setup::install(root, data, report);
    }
    #[cfg(windows)]
    if let [cmd, state] = args.as_slice()
        && cmd == "apply-update"
    {
        return updates::apply(std::path::Path::new(state));
    }
    #[cfg(windows)]
    if args == ["setup-remove"] {
        return setup::remove();
    }
    #[cfg(windows)]
    if args == ["open-panel"] {
        return setup::open_panel();
    }
    #[cfg(windows)]
    if args == ["request-folder"] || args == ["approve-folder"] {
        return access::helper(args[0] == "request-folder");
    }
    #[cfg(windows)]
    if args == ["service"] {
        return service::dispatch();
    }
    if let [cmd, addr, dir] = args.as_slice()
        && cmd == "worker"
    {
        return panel::worker(addr, dir).await;
    }
    if let [cmd, file] = args.as_slice()
        && cmd == "panel"
    {
        return panel::headless(PathBuf::from(file)).await;
    }
    // Для старых групп без владельца назначение выполняется локально на остановленной базе.
    if let [cmd, id, login, dir] = args.as_slice()
        && cmd == "group-owner"
    {
        let mut server = Server::open(dir.into())?;
        let key = Uuid::parse_str(id).map_err(io::Error::other)?;
        let group = server
            .data
            .groups
            .get_mut(&key)
            .filter(|g| g.members.contains(login))
            .ok_or_else(|| io::Error::other("Выберите участника группы"))?;
        group.owner = login.clone();
        return server.save();
    }
    if args.is_empty() || args.first().is_some_and(|s| s == "gui") {
        let manual = match args.as_slice() {
            [] | [_] => None,
            [_, addr, dir] => Some((
                tokio::net::lookup_host(addr)
                    .await?
                    .next()
                    .ok_or_else(|| io::Error::other("Не найден IP-адрес"))?,
                PathBuf::from(dir),
            )),
            _ => return Err(io::Error::other("pim-server gui IP:PORT DIR")),
        };
        let startup = config::Startup::load(config::location()?, manual)?;
        return panel::start(startup, Uuid::new_v4(), true).await;
    }
    let [cmd, arg, dir] = args.as_slice() else {
        return Err(io::Error::other(
            "pim-server user LOGIN DIR | serve IP:PORT DIR | gui IP:PORT DIR",
        ));
    };
    let mut s = Server::open(dir.into())?;
    match cmd.as_str() {
        "user" => {
            let display_name = if s.data.users.contains_key(arg) {
                println!("Смена пароля существующего пользователя");
                String::new()
            } else {
                println!("Представление (Enter — использовать логин):");
                let mut name = String::new();
                io::stdin().read_line(&mut name)?;
                validated_name(&name)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.1))?
            };
            let password = rpassword::prompt_password("Пароль: ")?;
            if password != rpassword::prompt_password("Повторите пароль: ")? {
                return Err(io::Error::other("Пароли не совпадают"));
            }
            s.save_credentials(arg.clone(), password, display_name)
        }
        "serve" => {
            serve(
                tokio::net::TcpListener::bind(arg).await?,
                Arc::new(Mutex::new(s)),
            )
            .await
        }
        _ => Err(io::Error::other("Ожидается user, serve или gui")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn call(server: &mut Server, token: Option<Uuid>, request: Value) -> Result<Value, Error> {
        server.handle(token, serde_json::from_value(request).unwrap())
    }
    fn login(server: &mut Server, user: &str) -> Option<Uuid> {
        let r = call(
            server,
            None,
            json!({"op":"login","user":user,"password":"test"}),
        )
        .unwrap();
        Some(serde_json::from_value(r["token"].clone()).unwrap())
    }
    #[test]
    fn chat_two_devices_and_private_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Server::open(dir.path().into()).unwrap();
        for u in ["one", "two", "third"] {
            s.account(u.into(), "test".into()).unwrap();
        }
        let pc = login(&mut s, "one");
        let phone = login(&mut s, "one");
        let other = login(&mut s, "third");
        let recipient = login(&mut s, "two");
        let sync = json!({"op":"sync","after":0});
        let mut send = json!({"op":"sendfile","id":Uuid::new_v4(),"to":"two","text":"",
            "file":{"name":"Фото.png","bytes":"AAEC/w=="}});
        call(&mut s, pc, send.clone()).unwrap();
        call(&mut s, phone, send.clone()).unwrap();
        send["file"]["bytes"] = json!("AAAA");
        assert_eq!(call(&mut s, phone, send.clone()), Err(BAD));
        let get = json!({"op":"chatfile","seq":1});
        for token in [phone, pc, recipient] {
            let rows = call(&mut s, token, sync.clone()).unwrap();
            assert_eq!(rows["cursor"], 1);
            assert_eq!(rows["messages"][0]["file"]["size"], 4);
            assert_eq!(
                call(&mut s, token, get.clone()).unwrap()["bytes"],
                "AAEC/w=="
            );
        }
        assert_eq!(call(&mut s, other, get.clone()), Err(BAD));
        call(&mut s, phone, json!({"op":"logout"})).unwrap();
        assert_eq!(call(&mut s, phone, sync.clone()), Err(AUTH));
        let group = Uuid::new_v4();
        call(
            &mut s,
            pc,
            json!({"op":"group","id":group,"name":"Общий","members":["two"]}),
        )
        .unwrap();
        send["to"] = json!(format!("@{group}"));
        send["id"] = json!(Uuid::new_v4());
        call(&mut s, pc, send.clone()).unwrap();
        let group_file = json!({"op":"chatfile","seq":2});
        assert_eq!(call(&mut s, other, group_file.clone()), Err(BAD));
        assert!(call(&mut s, recipient, group_file).is_ok());
        send["id"] = json!(Uuid::new_v4());
        send["file"]["name"] = json!("../other");
        assert_eq!(call(&mut s, pc, send), Err(BAD));
        drop(s);
        let mut s = Server::open(dir.path().into()).unwrap();
        let b = login(&mut s, "two");
        assert_eq!(call(&mut s, b, get).unwrap()["bytes"], "AAEC/w==");
    }

    #[test]
    fn shared_task_revisions_membership_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Server::open(dir.path().into()).unwrap();
        for u in ["one", "two", "third"] {
            s.account(u.into(), "test".into()).unwrap()
        }
        let a = login(&mut s, "one");
        let b = login(&mut s, "two");
        let other = login(&mut s, "third");
        let id = Uuid::new_v4();
        let file = call(&mut s, a, json!({"op":"upload","id":id,"bytes":"YWJj"})).unwrap();
        let mut req = json!({"op":"task","id":id,"edit":{"base":0,"op":Uuid::new_v4(),"comment":"","body":{
            "requester":s.data.users["one"].id,"assignee":s.data.users["two"].id,"name":"Пример",
            "state":3,"phase":"assigned","description":"","rich":"","result":"","due":"","priority":1,"wait":"",
            "files":[{"file":file,"name":"demo.txt","size":3,"image":false}]
        }}});
        for _ in 0..2 {
            assert_eq!(call(&mut s, a, req.clone()).unwrap()["revision"], 1);
        }
        let fetch = json!({"op":"task","id":id});
        assert_eq!(
            call(&mut s, other, fetch.clone()).unwrap(),
            json!({"removed":true})
        );
        let download = json!({"op":"download","id":id,"file":file});
        assert!(call(&mut s, other, download.clone()).is_err());
        assert_eq!(call(&mut s, b, download).unwrap()["bytes"], "YWJj");
        req["edit"]["op"] = json!(Uuid::new_v4());
        req["edit"]["body"]["name"] = json!("Исполнитель изменил название");
        assert_eq!(
            call(&mut s, b, req.clone()).unwrap()["conflict"]["revision"],
            1
        );
        req["edit"]["base"] = json!(1);
        assert_eq!(call(&mut s, b, req.clone()).unwrap()["revision"], 2);
        req["edit"]["op"] = json!(Uuid::new_v4());
        req["edit"]["base"] = json!(2);
        req["edit"]["body"]["assignee"] = json!(s.data.users["third"].id);
        assert_eq!(call(&mut s, b, req).unwrap()["removed"], true);
        assert_eq!(call(&mut s, b, fetch.clone()).unwrap()["removed"], true);
        drop(s);
        let mut s = Server::open(dir.path().into()).unwrap();
        let c = login(&mut s, "third");
        let restored = call(&mut s, c, fetch).unwrap();
        assert_eq!(restored["revision"], 3);
        assert_eq!(restored["history"][1]["user"], "two");
        assert_eq!(
            restored["history"][1]["changes"]["name"],
            "Исполнитель изменил название"
        );
    }
    #[test]
    fn offline_private_group_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Server::open(dir.path().into()).unwrap();
        assert!(Server::open(dir.path().into()).is_err());
        for user in ["one", "two", "three", "outside"] {
            s.account(user.into(), "test".into()).unwrap()
        }
        let sync = json!({"op":"sync","after":0});
        assert_eq!(call(&mut s, None, sync.clone()), Err(AUTH));
        assert_eq!(
            call(
                &mut s,
                None,
                json!({"op":"login","user":"one","password":"bad"})
            ),
            Err(AUTH)
        );
        let a = login(&mut s, "one");
        let g = Uuid::new_v4();
        let to = format!("@{g}");
        call(
            &mut s,
            a,
            json!({"op":"group","id":g,"members":["two","three"],"name":"team"}),
        )
        .unwrap();
        let private = json!({"op":"send","id":Uuid::new_v4(),"to":"two","text":"hello"});
        let group = json!({"op":"send","id":Uuid::new_v4(),"to":to,"text":"comment","task":{"id":Uuid::new_v4(),"title":"topic"}});
        for msg in [&private, &group, &private] {
            call(&mut s, a, msg.clone()).unwrap();
        }
        drop(s);
        let mut s = Server::open(dir.path().into()).unwrap();
        assert_eq!(call(&mut s, a, sync.clone()), Err(AUTH));
        let b = login(&mut s, "two");
        let rows = call(&mut s, b, sync.clone()).unwrap();
        assert_eq!(rows["messages"].as_array().unwrap().len(), 2);
        assert_eq!(rows["messages"][1]["task"], group["task"]);
        assert_eq!(
            call(&mut s, b, json!({"op":"sync","after":2})).unwrap()["messages"],
            json!([])
        );
        call(&mut s, b, json!({"op":"read","seq":1,"to":"one"})).unwrap();
        let c = login(&mut s, "three");
        assert_eq!(
            call(&mut s, c, sync.clone()).unwrap()["messages"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let outsider = login(&mut s, "outside");
        let data = call(&mut s, outsider, sync.clone()).unwrap();
        assert_eq!(data["messages"], json!([]));
        assert_eq!(data["groups"], json!({}));
        assert_eq!(call(&mut s, outsider, group), Err(BAD));
        call(&mut s, b, json!({"op":"logout"})).unwrap();
        assert_eq!(call(&mut s, b, sync.clone()), Err(AUTH));
        drop(s);
        let mut s = Server::open(dir.path().into()).unwrap();
        let b = login(&mut s, "two");
        assert_eq!(call(&mut s, b, sync).unwrap()["read"]["one"], 1);
    }
    #[test]
    fn membership_backfill_consent_and_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Server::open(dir.path().into()).unwrap();
        for name in ["one", "two", "third"] {
            s.account(name.into(), "test".into()).unwrap()
        }
        let owner = login(&mut s, "one");
        let peer = login(&mut s, "two");
        let guest = login(&mut s, "third");
        let group = Uuid::new_v4();
        let room = format!("@{group}");
        call(
            &mut s,
            owner,
            json!({"op":"group","id":group,"members":["two"],"name":"test"}),
        )
        .unwrap();
        let file = |to: &str| json!({"op":"sendfile","id":Uuid::new_v4(),"to":to,"text":"test","file":{"name":"x.bin","bytes":"AAEC/w=="}});
        call(&mut s, owner, file(&room)).unwrap();
        for i in 2..=101 {
            s.data.messages.push(Message {
                seq: i,
                id: Uuid::new_v4(),
                at: now(),
                to: room.clone(),
                from: "two".into(),
                text: "sample".into(),
                task: None,
                file: None,
            })
        }
        let history = |after| json!({"op":"history","id":group,"after":after,"until":101});
        let member = |revision, remove| json!({"op":"member","id":group,"guest":"third","revision":revision,"remove":remove,"change":Uuid::new_v4()});
        let change = member(0, false);
        assert!(call(&mut s, guest, history(0)).is_err());
        assert!(call(&mut s, peer, change.clone()).is_err());
        call(&mut s, owner, change.clone()).unwrap();
        call(&mut s, owner, change).unwrap();
        assert!(call(&mut s, owner, member(0, true)).is_err());
        let download = json!({"op":"chatfile","seq":1});
        for token in [guest, login(&mut s, "third")] {
            assert_eq!(
                call(&mut s, token, history(0)).unwrap()["messages"]
                    .as_array()
                    .unwrap()
                    .len(),
                100
            );
            assert_eq!(
                call(&mut s, token, history(100)).unwrap()["messages"][0]["seq"],
                101
            );
            assert!(call(&mut s, token, download.clone()).is_ok())
        }
        call(&mut s, owner, member(1, true)).unwrap();
        assert!(call(&mut s, guest, download).is_err());
        assert!(call(&mut s, guest, history(0)).is_err());
        call(&mut s, owner, file("two")).unwrap();
        let invite = |id| json!({"op":"invite","id":id,"peer":"two","guest":"third","until":102});
        let decide = |id, accept| json!({"op":"decide","id":id,"accept":accept});
        let no = Uuid::new_v4();
        call(&mut s, owner, invite(no)).unwrap();
        call(&mut s, peer, decide(no, false)).unwrap();
        assert!(call(&mut s, peer, decide(no, true)).is_err());
        let yes = Uuid::new_v4();
        call(&mut s, owner, invite(yes)).unwrap();
        call(&mut s, owner, file("two")).unwrap();
        assert!(call(&mut s, guest, decide(yes, true)).is_err());
        call(&mut s, peer, decide(yes, true)).unwrap();
        call(&mut s, peer, decide(yes, true)).unwrap();
        drop(s);
        let mut s = Server::open(dir.path().into()).unwrap();
        let guest = login(&mut s, "third");
        let reply = call(&mut s, guest, json!({"op":"sync","after":0})).unwrap();
        assert_eq!(reply["messages"].as_array().unwrap().len(), 1);
        assert_eq!(reply["messages"][0]["seq"], 104);
        assert!(call(&mut s, guest, json!({"op":"chatfile","seq":104})).is_ok());
        assert!(call(&mut s, guest, json!({"op":"chatfile","seq":103})).is_err());
    }
    #[test]
    fn invalid_store_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        fs::write(&path, "{").unwrap();
        assert!(Server::open(dir.path().into()).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "{");
    }
}

#[cfg(test)]
mod call_tests;
#[cfg(test)]
mod test_link;
