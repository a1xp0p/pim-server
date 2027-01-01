//! Права определяет текущий сеанс PIM. SDP и ключи медиа живут только в памяти.
use super::*;
use std::{
    net::{SocketAddr, UdpSocket},
    sync::atomic::{AtomicU8, Ordering::Relaxed},
    time::Duration,
};
// Только известные коды и числа. Произвольный текст клиента не попадает в панель.
#[derive(Debug, Deserialize)]
pub enum Diagnostic {
    Audio,
    Video,
    Direct,
    VPN,
    WireGuard,
    Mic,
    Service,
    Join,
    Offer,
    LocalSDP,
    SendOffer,
    Answer,
    RemoteSDP,
    CandidateUDP,
    PrivateUDP,
    PublicUDP,
    Checking,
    Connected,
    Completed,
    Disconnected,
    Failed,
    GatheringDone,
    IceError,
    PeerConnected,
    Retry,
    Timeout,
    PollError,
    Denied,
    NotFound,
    NotReadable,
    InvalidState,
    OperationError,
    TypeError,
    Auth,
    TLS,
    Network,
    ServerUnavailable,
    BadRequest,
    Error,
    CameraError,
    Ended,
    Closed,
    StunSent,
    StunReceived,
    AudioSent,
    AudioReceived,
    VideoSent,
    VideoReceived,
    NoStats,
}
pub const LIMIT: usize = 6;
#[derive(Clone, Copy)]
pub struct Local(pub Option<SocketAddr>);
#[derive(Deserialize)]
pub struct Command {
    action: String,
    id: Option<Uuid>,
    to: Option<String>,
    offer: Option<String>,
    target: Option<String>,
    quality: Option<u8>,
    video: Option<bool>,
    screen: Option<bool>,
    muted: Option<bool>,
    #[serde(skip)]
    pub local: Option<SocketAddr>,
}
#[derive(Default)]
pub struct Calls {
    pub turn: crate::turn::Service,
    pub external: Option<crate::webrtc::Endpoint>,
    rooms: Map<Uuid, Room>,
    pub(super) tx: Option<std::sync::mpsc::SyncSender<media::Peer>>,
}
struct Room {
    owner: String,
    to: String,
    created: u64,
    answered: Option<u64>,
    video: bool,
    invited: Vec<String>,
    members: Map<String, Member>,
    ended: Option<&'static str>,
}
struct Member {
    ticket: Option<Arc<crate::turn::Ticket>>,
    key: Uuid,
    slot: usize,
    seen: u64,
    screen: bool,
    video: bool,
    muted: bool,
    // Удаление последней сильной ссылки немедленно отзывает доступ к SFU.
    lease: Arc<AtomicU8>,
}
impl Room {
    fn add(&mut self, name: String, key: Uuid) -> Result<(), Error> {
        let slot = (0..LIMIT)
            .find(|s| !self.members.values().any(|m| m.slot == *s))
            .ok_or((StatusCode::CONFLICT, "Конференция заполнена"))?;
        self.members.insert(
            name,
            Member {
                ticket: None,
                key,
                slot,
                seen: now(),
                video: false,
                screen: false,
                muted: false,
                lease: Arc::new(AtomicU8::new(2)),
            },
        );
        if self.members.len() > 1 {
            self.answered.get_or_insert(now());
        }
        Ok(())
    }
    fn view(&self, id: Uuid, name: &str, key: Uuid) -> Value {
        let people:Vec<_>=self.members.iter().map(|(n,m)|json!({"name":n,"slot":m.slot,"video":m.video,"screen":m.screen,"muted":m.muted})).collect();
        json!({"id":id,"from":self.owner,"to":self.to,"created":self.created,"answered":self.answered,"video":self.video,"people":people,"limit":if self.to.starts_with('@'){LIMIT}else{2},
 "slot":self.members.get(name).filter(|m|m.key==key).map(|m|m.slot)})
    }
}
impl Calls {
    // Пароли не попадают в общий список комнат, историю и отчёты.
    pub fn ticket(&self, user: &str) -> Option<Arc<crate::turn::Ticket>> {
        self.rooms
            .values()
            .filter(|r| r.ended.is_none())
            .flat_map(|r| r.members.values())
            .filter_map(|m| m.ticket.as_ref())
            .find(|t| t.matches(user))
            .cloned()
    }
    pub fn list(&self, name: &str, key: Uuid) -> Value {
        if self.tx.is_none() {
            return Value::Null;
        }
        let visible: Vec<_> = self
            .rooms
            .iter()
            .filter(|(_, r)| {
                r.ended.is_none()
                    && r.invited.iter().any(|u| u == name)
                    && r.members.get(name).is_none_or(|m| m.key == key)
            })
            .map(|(id, r)| r.view(*id, name, key))
            .collect();
        json!(visible)
    }
}
// Закрытие клиентского слушателя останавливает и передачу звука.
pub struct Guard(std::sync::Weak<Mutex<Server>>);
impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(s) = self.0.upgrade()
            && let Ok(mut s) = s.lock()
        {
            s.calls = Calls::default()
        }
    }
}
pub fn start(server: &Shared, addr: Option<SocketAddr>) -> Guard {
    let weak = Arc::downgrade(server);
    let guard = Guard(weak.clone());
    if let Some(addr) = addr
        && let Ok(socket) = UdpSocket::bind(addr)
        && let Ok(mut s) = server.lock()
    {
        let (tx, rx) = std::sync::mpsc::sync_channel(32);
        s.calls.tx = Some(tx);
        std::thread::spawn(move || media::run(socket, rx));
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(500));
                let Some(server) = weak.upgrade() else { break };
                if let Ok(mut s) = server.lock() {
                    if s.calls.tx.is_none() {
                        break;
                    }
                    s.sweep();
                }
            }
        });
    } else {
        eprintln!("Звонки недоступны: не удалось открыть UDP-порт PIM")
    }
    guard
}
impl Server {
    // Проверяем членство даже без запросов от участника, в том числе после отзыва сеанса.
    pub(super) fn sweep(&mut self) {
        let t = now();
        let mut done = Vec::new();
        for (&id, r) in &mut self.calls.rooms {
            let group = r.to.strip_prefix('@').and_then(|v| v.parse::<Uuid>().ok());
            r.invited.retain(|n| {
                self.data.users.get(n).is_some_and(|a| !a.blocked)
                    && group.is_none_or(|g| {
                        self.data
                            .groups
                            .get(&g)
                            .is_some_and(|g| g.members.contains(n))
                    })
            });
            r.members.retain(|n, m| {
                r.invited.contains(n)
                    && m.seen + 25 > t
                    && self
                        .sessions
                        .get(&m.key)
                        .is_some_and(|(u, until)| u == n && *until > t)
            });
            if !r.members.contains_key(&r.owner)
                || r.invited.len() < 2
                || (group.is_none() && r.answered.is_some() && r.members.len() < 2)
                || (r.answered.is_none() && t >= r.created + 55)
                || r.ended.is_some()
            {
                done.push(id)
            }
        }
        for id in done {
            let mut r = self.calls.rooms.remove(&id).unwrap();
            r.members.clear();
            let text = match r.ended {
                Some(s) => s.to_owned(),
                None => match r.answered {
                    Some(at) => format!(
                        "Звонок завершён · {} мин {:02} с",
                        (t - at) / 60,
                        (t - at) % 60
                    ),
                    None => "Пропущенный вызов".into(),
                },
            };
            // В журнал попадает только итог. При ошибке записи повторяем с тем же UUID.
            self.data.messages.push(Message {
                id,
                seq: self.data.messages.len() + 1,
                from: r.owner.clone(),
                to: r.to.clone(),
                at: t,
                text,
                task: None,
                file: None,
            });
            if self.save().is_err() {
                self.data.messages.pop();
                r.ended = Some("Звонок завершён");
                self.calls.rooms.insert(id, r);
            }
        }
    }
    pub fn call_control(&mut self, key: Uuid, user: String, c: Command) -> Result<Value, Error> {
        self.sweep();
        let tx = self
            .calls
            .tx
            .as_ref()
            .ok_or((StatusCode::SERVICE_UNAVAILABLE, "UDP недоступен"))?;
        if c.action == "list" {
            return Ok(self.calls.list(&user, key));
        }
        let busy = |n: &str| self.calls.rooms.values().any(|r| r.members.contains_key(n));
        let conflict = (StatusCode::CONFLICT, "Участник уже разговаривает");
        if c.action == "start" {
            if busy(&user) || self.calls.rooms.len() >= 32 {
                return Err(conflict);
            }
            let to = c.to.ok_or(BAD)?;
            let mut invited = if to.starts_with('@') {
                if !self.group_member(&to, &user) || self.calls.rooms.values().any(|r| r.to == to) {
                    return Err(BAD);
                }
                self.data.groups[&to[1..].parse::<Uuid>().map_err(|_| BAD)?]
                    .members
                    .clone()
            } else {
                if to == user {
                    return Err(BAD);
                }
                if busy(&to) {
                    return Err(conflict);
                }
                vec![user.clone(), to.clone()]
            };
            invited.retain(|n| self.data.users.get(n).is_some_and(|a| !a.blocked));
            if invited.len() < 2 {
                return Err(BAD);
            }
            let mut room = Room {
                owner: user.clone(),
                to,
                created: now(),
                answered: None,
                video: c.video.unwrap_or(false),
                invited,
                members: Map::new(),
                ended: None,
            };
            room.add(user.clone(), key)?;
            let id = Uuid::new_v4();
            let mut view = room.view(id, &user, key);
            let m = room.members.get_mut(&user).unwrap();
            m.ticket = c
                .local
                .map(|local| Arc::new(crate::turn::Ticket::new(local, self.calls.external)));
            self.calls.turn.attach(&mut view, m.ticket.as_deref());
            self.calls.rooms.insert(id, room);
            return Ok(view);
        }
        let id = c.id.ok_or(BAD)?;
        if c.action == "join" && busy(&user) {
            return Err(conflict);
        }
        let Some(r) = self
            .calls
            .rooms
            .get_mut(&id)
            .filter(|r| r.ended.is_none() && r.invited.contains(&user))
        else {
            return Ok(json!({"ended":true}));
        };
        if c.action == "join" {
            r.add(user.clone(), key)?
        }
        if c.action == "decline" && !r.members.contains_key(&user) {
            r.invited.retain(|n| n != &user);
            if !r.to.starts_with('@') {
                r.ended = Some("Вызов отклонён")
            }
            self.sweep();
            return Ok(json!({"ended":true}));
        }
        let m = r
            .members
            .get_mut(&user)
            .filter(|m| m.key == key)
            .ok_or(BAD)?;
        m.seen = now();
        match c.action.as_str() {
            "join" => {
                m.ticket = c
                    .local
                    .map(|local| Arc::new(crate::turn::Ticket::new(local, self.calls.external)));
                let ticket = m.ticket.clone();
                let mut view = r.view(id, &user, key);
                self.calls.turn.attach(&mut view, ticket.as_deref());
                return Ok(view);
            }
            "poll" => {
                // В младших битах хранится качество приёма, выше — тип публикации.
                let flags = if c.screen == Some(true) {
                    8
                } else if c.video == Some(true) {
                    4
                } else {
                    0
                };
                m.lease
                    .store(c.quality.unwrap_or(2).min(3) | flags, Relaxed);
                m.video = c.video.unwrap_or(false);
                m.screen = c.screen.unwrap_or(false);
                m.muted = c.muted.unwrap_or(false)
            }
            "offer" => {
                let offer = c.offer.filter(|s| s.len() <= 65536).ok_or(BAD)?;
                let lease = Arc::new(AtomicU8::new(m.lease.load(Relaxed)));
                let (peer, answer) = media::Peer::new(
                    id,
                    m.slot,
                    if r.to.starts_with('@') { LIMIT } else { 2 },
                    c.local.ok_or(BAD)?,
                    self.calls.external,
                    &offer,
                    Arc::downgrade(&lease),
                )
                .ok_or(BAD)?;
                tx.try_send(peer)
                    .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Медиасервер занят"))?;
                m.lease = lease;
                return Ok(json!({"type":"answer","sdp":answer}));
            }
            "remove" if user == r.owner => {
                let target = c.target.filter(|t| t != &user).ok_or(BAD)?;
                r.members.remove(&target);
                r.invited.retain(|n| n != &target);
            }
            "leave" => {
                r.members.remove(&user);
                r.invited.retain(|name| name != &user);
                if r.answered.is_none() && r.owner == user {
                    r.ended = Some("Вызов отменён / пропущен")
                }
                self.sweep();
                return Ok(json!({"ended":true}));
            }
            _ => return Err(BAD),
        }
        Ok(r.view(id, &user, key))
    }
}

#[cfg(test)]
impl Calls {
    pub fn rooms_empty(&self) -> bool {
        self.rooms.is_empty()
    }
}
