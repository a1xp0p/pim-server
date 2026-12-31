//! Один сокет на слушатель PIM. SFU пересылает кадры Opus и VP8 без перекодирования.
use super::{Uuid, calls::LIMIT};
use std::{
    net::{SocketAddr, UdpSocket},
    sync::{
        Weak,
        atomic::{AtomicU8, Ordering::Relaxed},
        mpsc::{Receiver, TryRecvError},
    },
    time::{Duration, Instant},
};
use str0m::{
    Candidate, Event, Input, Output, Rtc,
    change::SdpOffer,
    media::{KeyframeRequestKind, Mid},
    net::{Protocol, Receive},
};
pub struct Peer {
    room: Uuid,
    slot: usize,
    local: SocketAddr,
    rtc: Rtc,
    lease: Weak<AtomicU8>,
    next: Instant,
    voice: Instant,
    level: i8,
    pli: Instant,
}
fn mid(i: usize) -> Mid {
    Mid::from(i.to_string().as_str())
}
impl Peer {
    pub fn new(
        room: Uuid,
        slot: usize,
        slots: usize,
        local: SocketAddr,
        external: Option<crate::webrtc::Endpoint>,
        sdp: &str,
        lease: Weak<AtomicU8>,
    ) -> Option<(Self, String)> {
        // Номер пары audio/video неизменен на время звонка. Чужие дорожки публиковать нельзя.
        let lines: Vec<_> = sdp
            .lines()
            .filter_map(|s| s.strip_prefix("a=mid:"))
            .collect();
        if lines.len() != 2 * slots || lines.iter().enumerate().any(|(i, s)| i.to_string() != *s) {
            return None;
        }
        let offer = SdpOffer::from_sdp_string(sdp).ok()?;
        let now = Instant::now();
        let mut rtc = Rtc::builder()
            .set_ice_lite(true)
            .clear_codecs()
            .enable_opus(true, false)
            .enable_vp8(true)
            .build(now);
        rtc.add_local_candidate(Candidate::host(local, "udp").ok()?)?;
        // Один и тот же сокет доступен напрямую и через статическую трансляцию.
        // Внешний адрес не привязываем к интерфейсу и не выбираем по IP клиента:
        // после SNAT удалённый клиент может выглядеть как локальный.
        if let Some(public) = external.and_then(|e| e.candidate(local)) {
            // В ICE Lite str0m принимает только host. При статическом пробросе
            // второй адрес ведёт на тот же сокет, обратный NAT выполняет роутер.
            rtc.add_local_candidate(Candidate::host(public, "udp").ok()?)?;
        }
        let answer = rtc.sdp_api().accept_offer(offer).ok()?.to_sdp_string();
        Some((
            Peer {
                room,
                slot,
                local,
                rtc,
                lease,
                next: now,
                voice: now,
                level: -127,
                pli: now,
            },
            answer,
        ))
    }
    // После каждой операции str0m требуется вычитать все накопленные события.
    fn drain(&mut self, socket: &UdpSocket, events: &mut Vec<(Uuid, usize, Event)>) {
        loop {
            match self.rtc.poll_output() {
                Ok(Output::Timeout(t)) => {
                    self.next = t;
                    break;
                }
                Ok(Output::Transmit(p)) => {
                    let _ = socket.send_to(&p.contents, p.destination);
                }
                Ok(Output::Event(e)) => match e {
                    Event::MediaData(ref data)
                        if data.mid == mid(2 * self.slot) || data.mid == mid(2 * self.slot + 1) =>
                    {
                        if data.mid == mid(2 * self.slot) {
                            let level = data.ext_vals.audio_level.unwrap_or(-35);
                            if level >= self.level
                                || self.voice.elapsed() > Duration::from_millis(300)
                            {
                                self.voice = Instant::now();
                                self.level = level;
                            }
                        }
                        events.push((self.room, self.slot, e))
                    }
                    Event::KeyframeRequest(_) => events.push((self.room, self.slot, e)),
                    _ => {}
                },
                Err(_) => {
                    self.rtc.disconnect();
                    break;
                }
            }
        }
    }
}
pub fn run(socket: UdpSocket, rx: Receiver<Peer>) {
    if socket.set_nonblocking(true).is_err() {
        return;
    }
    let mut peers: Vec<Peer> = vec![];
    let mut buf = [0; 65536];
    let mut events = vec![];
    loop {
        match rx.try_recv() {
            Ok(mut p) => {
                p.drain(&socket, &mut events);
                peers.push(p)
            }
            Err(TryRecvError::Disconnected) => break,
            Err(TryRecvError::Empty) => {}
        }
        peers.retain(|p| p.lease.strong_count() > 0 && p.rtc.is_alive());
        let mut idle = true;
        if let Ok((n, source)) = socket.recv_from(&mut buf) {
            idle = false;
            for p in &mut peers {
                let Ok(contents) = buf[..n].try_into() else {
                    break;
                };
                let input = Input::Receive(
                    Instant::now(),
                    Receive {
                        proto: Protocol::Udp,
                        source,
                        destination: p.local,
                        contents,
                    },
                );
                if p.rtc.accepts(&input) {
                    let _ = p.rtc.handle_input(input);
                    p.drain(&socket, &mut events);
                    break;
                }
            }
        }
        for p in &mut peers {
            if p.next <= Instant::now() {
                let _ = p.rtc.handle_input(Input::Timeout(Instant::now()));
                p.drain(&socket, &mut events)
            }
        }
        while let Some((room, slot, event)) = events.pop() {
            // Сначала голос активных участников. Ограничение действует отдельно для каждого получателя.
            let mut speakers: Vec<_> = peers
                .iter()
                .filter(|p| p.room == room)
                .map(|p| {
                    (
                        if p.voice.elapsed().as_millis() < 650 {
                            p.level
                        } else {
                            -127
                        },
                        p.slot,
                    )
                })
                .collect();
            speakers.sort_unstable_by(|a, b| b.cmp(a));
            // Экран важнее камеры. Участник без видео не занимает место на слабом канале.
            let mut pictures: Vec<_> = speakers
                .iter()
                .filter_map(|&(level, s)| {
                    let peer = peers.iter().find(|p| p.room == room && p.slot == s)?;
                    let flags = peer.lease.upgrade()?.load(Relaxed);
                    (flags & 12 != 0).then_some((flags & 8, level, s))
                })
                .collect();
            pictures.sort_unstable_by(|a, b| b.cmp(a));
            for p in peers
                .iter_mut()
                .filter(|p| p.room == room && p.slot != slot)
            {
                let Some(access) = p.lease.upgrade() else {
                    continue;
                };
                match &event {
                    Event::MediaData(d) => {
                        let quality = access.load(Relaxed) & 3;
                        let video = d.mid == mid(slot * 2 + 1);
                        let limit = if video {
                            [0, 0, 2, LIMIT][quality as usize]
                        } else {
                            [1, 2, 3, LIMIT][quality as usize]
                        };
                        if video {
                            if !pictures
                                .iter()
                                .filter(|(_, _, s)| *s != p.slot)
                                .take(limit)
                                .any(|(_, _, s)| *s == slot)
                            {
                                continue;
                            }
                        } else if !speakers
                            .iter()
                            .filter(|(_, s)| *s != p.slot)
                            .take(limit)
                            .any(|(_, s)| *s == slot)
                        {
                            continue;
                        }
                        if let Some(w) = p.rtc.writer(d.mid)
                            && let Some(pt) = w.match_params(d.params)
                        {
                            let _ = w.write(pt, d.network_time, d.time, d.data.clone());
                        }
                    }
                    Event::KeyframeRequest(req)
                        if req.mid == mid(p.slot * 2 + 1) && p.pli.elapsed().as_millis() > 250 =>
                    {
                        if let Some(mut w) = p.rtc.writer(req.mid) {
                            let _ = w.request_keyframe(None, KeyframeRequestKind::Pli);
                            p.pli = Instant::now()
                        }
                    }
                    _ => continue,
                }
                p.drain(&socket, &mut events);
            }
        }
        if idle {
            std::thread::sleep(Duration::from_millis(if peers.is_empty() { 15 } else { 1 }))
        }
    }
}

// Проверяем итоговый SDP после сериализации str0m, включая конференцию.
#[test]
fn public_and_lan_candidates() {
    use std::sync::Arc;
    use str0m::media::{Direction, MediaKind};
    for slots in [2, LIMIT] {
        let mut rtc = Rtc::builder().build(Instant::now());
        let mut change = rtc.sdp_api();
        let mut mids = Vec::new();
        for _ in 0..slots {
            for kind in [MediaKind::Audio, MediaKind::Video] {
                mids.push(
                    change
                        .add_media(kind, Direction::SendRecv, None, None, None)
                        .to_string(),
                );
            }
        }
        let mut offer = change.apply().unwrap().0.to_sdp_string();
        for (i, key) in mids.iter().enumerate() {
            offer = offer.replace(key, &i.to_string());
        }
        let lease = Arc::new(AtomicU8::new(2));
        for (external, expected) in [
            ("", None),
            ("203.0.113.8", Some(8941)),
            ("203.0.113.8:40000", Some(40000)),
        ] {
            let (_, answer) = Peer::new(
                Uuid::new_v4(),
                0,
                slots,
                "192.168.1.5:8941".parse().unwrap(),
                crate::webrtc::Endpoint::parse(external).unwrap(),
                &offer,
                Arc::downgrade(&lease),
            )
            .unwrap_or_else(|| panic!("slots {slots} external {external} {mids:?}"));
            assert!(answer.contains("192.168.1.5 8941 typ host"));
            assert_eq!(answer.contains("203.0.113.8 "), expected.is_some());
            if let Some(port) = expected {
                assert!(answer.contains(&format!("203.0.113.8 {port} typ host")));
            }
        }
    }
}
