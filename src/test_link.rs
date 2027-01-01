//! Локальная модель двух независимых направлений UDP для теста браузера.
// Для каждой стороны учитываем IP/UDP, очередь до 180 мс, задержку и заданные потери.
use std::{
    collections::VecDeque,
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};
pub fn link(server: SocketAddr, kbps: u64, loss: u64, delay: u64) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    socket.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let mut client = None;
        let mut first_packet = None;
        let mut buf = [0; 65536];
        let mut queues = [VecDeque::new(), VecDeque::new()];
        let start = Instant::now();
        let mut next = [start; 2];
        let mut count = [0u64; 2];
        while start.elapsed().as_secs() < 90 {
            let now = Instant::now();
            for queue in &mut queues {
                while queue
                    .front()
                    .is_some_and(|(due, _, _): &(Instant, SocketAddr, Vec<u8>)| *due <= now)
                {
                    let (_, to, data) = queue.pop_front().unwrap();
                    let _ = socket.send_to(&data, to);
                }
            }
            if let Ok((n, source)) = socket.recv_from(&mut buf) {
                let i = usize::from(source == server);
                let to = if i == 0 {
                    client = Some(source);
                    server
                } else if let Some(c) = client {
                    c
                } else {
                    continue;
                };
                // Даём завершить ICE/DTLS, затем ограничиваем канал с учётом сетевых заголовков.
                let first = first_packet.get_or_insert(now);
                if (loss == 100 && first.elapsed().as_secs() < 7) || start.elapsed().as_secs() < 4 {
                    let _ = socket.send_to(&buf[..n], to);
                    continue;
                }
                count[i] += 1;
                if (count[i] * 37) % 100 < loss || next[i] > now + Duration::from_millis(180) {
                    continue;
                }
                next[i] = next[i].max(now) + Duration::from_micros((n as u64 + 28) * 8000 / kbps);
                queues[i].push_back((
                    next[i] + Duration::from_millis(delay),
                    to,
                    buf[..n].to_vec(),
                ))
            } else {
                std::thread::sleep(Duration::from_millis(1))
            }
        }
    });
    port
}
