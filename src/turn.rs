//! TURN в процессе PIM. У каждого TCP-подключения своя машина состояний.
//! Внешние пакеты никогда не определяют фактический адрес назначения UDP.
use crate::{Shared, webrtc::Endpoint};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use turn_server_proto::{
    api::{Transmit, TurnServerApi, TurnServerPollRet as Poll},
    server::TurnServer,
    types::{
        AddressFamily,
        TransportType::{Tcp, Udp},
        stun::{attribute::Username, message::Message},
    },
};
use uuid::Uuid;

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Settings {
    pub host: String,
    pub tcp: u16,
    pub tls: u16,
    pub limit: u16,
    pub kbps: u32,
}
impl Settings {
    fn valid(&self) -> bool {
        (self.tcp == 0 && self.tls == 0)
            || (self.tcp != self.tls
                && (1..=512).contains(&self.limit)
                && (64..=100000).contains(&self.kbps)
                && !self.host.is_empty()
                && self.host.len() <= 253
                && self.host.split('.').all(|s| {
                    !s.is_empty()
                        && s.len() <= 63
                        && !s.starts_with('-')
                        && !s.ends_with('-')
                        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }))
    }
    pub fn load(dir: &Path) -> io::Result<Self> {
        match std::fs::read(dir.join("turn.json")) {
            Ok(bytes) => {
                let s: Self = serde_json::from_slice(&bytes)?;
                if s.valid() {
                    Ok(s)
                } else {
                    Err(io::ErrorKind::InvalidInput.into())
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        if !self.valid() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        std::fs::create_dir_all(dir)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(&serde_json::to_vec(self)?)?;
        tmp.as_file().sync_all()?;
        tmp.persist(dir.join("turn.json"))?;
        Ok(())
    }
}

#[derive(Default)]
pub struct Service {
    pub settings: Settings,
    urls: Vec<String>,
    pub error: String,
    stats: Arc<Stats>,
    tls: Option<tokio::sync::watch::Sender<TlsAcceptor>>,
}
#[derive(Default)]
struct Stats {
    active: AtomicU64,
    bytes: AtomicU64,
    allocated: AtomicU64,
}
struct Connected(Arc<Stats>);
impl Drop for Connected {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}

// Срок жизни пароля равен участию в комнате. Повторный offer не отзывает пароль.
pub struct Ticket {
    user: String,
    password: String,
    local: SocketAddr,
    external: Option<SocketAddr>,
}
impl Ticket {
    pub fn new(local: SocketAddr, external: Option<Endpoint>) -> Self {
        Self {
            user: Uuid::new_v4().simple().to_string(),
            password: Uuid::new_v4().simple().to_string(),
            local,
            external: external.and_then(|e| e.candidate(local)),
        }
    }
    pub fn matches(&self, user: &str) -> bool {
        self.user == user
    }
}
impl Service {
    pub fn attach(&self, view: &mut Value, ticket: Option<&Ticket>) {
        if let Some(t) = ticket
            && !self.urls.is_empty()
        {
            view["iceServers"] =
                json!([{"urls":self.urls,"username":t.user,"credential":t.password}])
        }
    }
    pub fn status(&self) -> Value {
        json!({"urls":self.urls,"error":self.error,"active":self.stats.active.load(Relaxed),"bytes":self.stats.bytes.load(Relaxed),"allocated":self.stats.allocated.load(Relaxed)})
    }
    pub fn renew(&self, tls: TlsAcceptor) {
        if let Some(tx) = &self.tls {
            tx.send_replace(tls);
        }
    }
}

// Только успешно открытые порты попадают в ICE. Ошибка TURN не отключает API и прямой UDP.
pub async fn start(state: &Shared, api: SocketAddr, tls: Option<TlsAcceptor>) -> JoinSet<()> {
    let mut listeners = JoinSet::new();
    let settings = state.lock().unwrap().calls.turn.settings.clone();
    let permits = Arc::new(tokio::sync::Semaphore::new(settings.limit.into()));
    for (port, secure) in [(settings.tcp, false), (settings.tls, true)] {
        if port == 0 {
            continue;
        }
        let mut addr = api;
        addr.set_port(port);
        let listener = TcpListener::bind(addr).await;
        let mut s = state.lock().unwrap();
        let service = &mut s.calls.turn;
        let Ok(listener) = listener else {
            service.error += &format!("Порт {port} недоступен. ");
            continue;
        };
        let receiver = if secure {
            let Some(tls) = tls.clone() else {
                service.error += "Для TURN TLS нужен сертификат HTTPS. ";
                continue;
            };
            let (tx, rx) = tokio::sync::watch::channel(tls);
            service.tls = Some(tx);
            Some(rx)
        } else {
            None
        };
        let scheme = if secure { "turns" } else { "turn" };
        service
            .urls
            .push(format!("{scheme}:{}:{port}?transport=tcp", settings.host));
        let stats = service.stats.clone();
        let permits = permits.clone();
        let state = Arc::downgrade(state);
        listeners.spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                let result = tokio::select! {
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
                    result = listener.accept() => result,
                };
                let Ok((socket, client)) = result else {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                };
                // Один лимит на оба порта, в том числе на незавершённые рукопожатия.
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    continue;
                };
                let Ok(local) = socket.local_addr() else {
                    continue;
                };
                let _ = socket.set_nodelay(true);
                let tls = receiver.as_ref().map(|r| r.borrow().clone());
                let state = state.clone();
                let stats = stats.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Some(t) = tls {
                        if let Ok(Ok(stream)) =
                            timeout(Duration::from_secs(8), t.accept(socket)).await
                        {
                            let _ = relay(stream, local, client, state, stats, settings.kbps).await;
                        }
                    } else {
                        let _ = relay(socket, local, client, state, stats, settings.kbps).await;
                    }
                });
            }
        });
    }
    listeners
}

// STUN и ChannelData в TCP идут подряд, включая выравнивание до четырёх байт.
// Ограничиваем длину до выделения памяти и обрабатываем неполное чтение.
fn frame(data: &[u8]) -> io::Result<usize> {
    if data.len() < 4 {
        return Ok(4);
    }
    let len = u16::from_be_bytes([data[2], data[3]]) as usize;
    match data[0] >> 6 {
        0 if len <= 16384 && len % 4 == 0 => Ok(len + 20),
        1 if len <= 16384 => Ok(4 + len.next_multiple_of(4)),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}
async fn relay(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    local: SocketAddr,
    client: SocketAddr,
    state: Weak<std::sync::Mutex<crate::Server>>,
    stats: Arc<Stats>,
    kbps: u32,
) -> io::Result<()> {
    let mut turn = TurnServer::new(Tcp, local, "PIM".into());
    let mut ticket = Weak::<Ticket>::new();
    let mut connected = None;
    let mut udp = None::<UdpSocket>;
    let mut peer = None;
    let mut buffer = [0u8; 16404];
    let mut used = 0;
    let mut packet = [0u8; 16404];
    let start = Instant::now();
    let mut last = start;
    let mut window = start;
    let mut bytes = 0;
    let mut interval = tokio::time::interval(Duration::from_millis(500));
    loop {
        let now = Instant::now();
        if window.elapsed() >= Duration::from_secs(1) {
            window = now;
            bytes = 0
        }
        if last.elapsed() > Duration::from_secs(45)
            || (udp.is_none() && start.elapsed() > Duration::from_secs(10))
            || (connected.is_some() && ticket.strong_count() == 0)
        {
            return Ok(());
        }
        let end = frame(&buffer[..used])?;
        let input = tokio::select! {
         _=interval.tick()=>None,
         result=stream.read(&mut buffer[used..end])=>{
          let n=result?;if n==0{return Ok(())}used+=n;
          if used<4||used<frame(&buffer[..used])?{continue}
          let data=&buffer[..used];used=0;
          if ticket.strong_count()==0 && let Ok(msg)=Message::from_bytes(data) && let Ok(name)=msg.attribute::<Username>(){
           let Some(s)=state.upgrade() else{return Ok(())};
           let Some(t)=s.lock().unwrap().calls.ticket(name.username()) else{return Ok(())};
           turn.add_user(t.user.clone(),t.password.clone());ticket=Arc::downgrade(&t);
          }
          Some(Transmit::new(data,Tcp,client,local))
         }
         result=async{udp.as_ref().unwrap().recv(&mut packet).await},if udp.is_some()&&peer.is_some()=>{
          let n=result?;Some(Transmit::new(&packet[..n],Udp,peer.unwrap(),udp.as_ref().unwrap().local_addr()?))
         }
        };
        let at = turn_server_proto::types::Instant::ZERO + start.elapsed();
        let mut out = None;
        if let Some(input) = input {
            last = Instant::now();
            bytes += input.data.len();
            if bytes > kbps as usize * 125 {
                continue;
            }
            stats.bytes.fetch_add(input.data.len() as u64, Relaxed);
            out = turn.recv(input, at).map(|v| v.build());
        }
        loop {
            if let Some(mut tx) = out.take().or_else(|| turn.poll_transmit(at)) {
                if tx.transport == Tcp && tx.to == client {
                    let len = tx.data.len().next_multiple_of(4);
                    tx.data.resize(len, 0);
                    timeout(Duration::from_secs(5), stream.write_all(&tx.data)).await??;
                } else if tx.transport == Udp
                    && let Some(socket) = &udp
                    && let Some(t) = ticket.upgrade()
                    && (tx.to == t.local || Some(tx.to) == t.external)
                {
                    peer = Some(tx.to);
                    socket.send(&tx.data).await?;
                }
                continue;
            }
            match turn.poll(at) {
                Poll::WaitUntil(_) => {
                    out = turn.poll_transmit(at);
                    if out.is_none() {
                        break;
                    }
                }
                Poll::AllocateSocket {
                    transport,
                    listen_addr,
                    client_addr,
                    allocation_transport,
                    family,
                } => {
                    let Some(t) = ticket.upgrade() else {
                        return Ok(());
                    };
                    if udp.is_some()
                        || allocation_transport != Udp
                        || (family == AddressFamily::IPV4) != t.local.is_ipv4()
                    {
                        return Ok(());
                    }
                    // Соединённый сокет принимает ответы только от собственного SFU.
                    let socket = UdpSocket::bind(SocketAddr::new(t.local.ip(), 0)).await?;
                    socket.connect(t.local).await?;
                    turn.allocated_socket(
                        transport,
                        listen_addr,
                        client_addr,
                        allocation_transport,
                        family,
                        Ok(socket.local_addr()?),
                        at,
                    );
                    udp = Some(socket);
                    stats.active.fetch_add(1, Relaxed);
                    stats.allocated.fetch_add(1, Relaxed);
                    connected = Some(Connected(stats.clone()));
                }
                _ => return Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip_and_invalid_update() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Settings::load(dir.path()).unwrap();
        assert_eq!((cfg.tcp, cfg.tls), (0, 0));
        cfg = Settings {
            host: "calls.example.org".into(),
            tcp: 3478,
            tls: 443,
            limit: 64,
            kbps: 6000,
        };
        cfg.save(dir.path()).unwrap();
        cfg.tcp = 443;
        assert!(cfg.save(dir.path()).is_err());
        cfg.tcp = 0;
        cfg.host = "bad.example.org?transport=udp".into();
        assert!(cfg.save(dir.path()).is_err());
        let saved = Settings::load(dir.path()).unwrap();
        assert_eq!((saved.tcp, saved.tls), (3478, 443));
        assert_eq!(saved.host, "calls.example.org");
    }

    #[test]
    fn stream_boundaries() {
        assert_eq!(frame(&[0, 1]).unwrap(), 4);
        assert_eq!(frame(&[0, 3, 0, 8]).unwrap(), 28);
        assert_eq!(frame(&[64, 0, 0, 5]).unwrap(), 12);
        assert!(frame(&[0, 3, 0, 1]).is_err());
        assert!(frame(&[64, 0, 255, 255]).is_err());
        assert!(frame(&[128, 0, 0, 0]).is_err());
    }

    // Данные TURN получает только вызывающий клиент. Удаление сеанса отзывает их.
    #[test]
    fn isolated_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = crate::Server::open(dir.path().into()).unwrap();
        s.calls.tx = Some(std::sync::mpsc::sync_channel(1).0);
        s.calls
            .turn
            .urls
            .push("turn:localhost:3478?transport=tcp".into());
        let key = Uuid::new_v4();
        for name in ["alice", "bob"] {
            s.account(name.into(), "lab".into()).unwrap()
        }
        s.sessions.insert(key, ("alice".into(), crate::now() + 100));
        let mut cmd: crate::calls::Command =
            serde_json::from_value(json!({"action":"start","to":"bob"})).unwrap();
        cmd.local = Some("127.0.0.1:8941".parse().unwrap());
        let view = s.call_control(key, "alice".into(), cmd).unwrap();
        let ice = &view["iceServers"][0];
        let user = ice["username"].as_str().unwrap();
        let pass = ice["credential"].as_str().unwrap();
        let ticket = Arc::downgrade(&s.calls.ticket(user).unwrap());
        assert!(s.calls.ticket("unknown").is_none());
        for v in [
            s.calls.list("alice", key),
            s.calls.list("bob", Uuid::new_v4()),
            s.calls.turn.status(),
        ] {
            let text = v.to_string();
            assert!(!text.contains(user) && !text.contains(pass));
        }
        s.sessions.remove(&key);
        s.sweep();
        assert!(ticket.upgrade().is_none());
        assert!(s.calls.ticket(user).is_none());
    }
}
