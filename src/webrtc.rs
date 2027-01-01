//! Публичная точка входа для статического проброса UDP хранится рядом с
//! настройками службы. Она не зависит от базы переписки и ключей HTTPS.
use std::{
    fs,
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    path::Path,
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Endpoint {
    ip: IpAddr,
    port: Option<u16>,
}

impl Endpoint {
    // Только стенд: закрытый порт на loopback заменяет недоступный адрес SFU.
    #[cfg(test)]
    pub fn lab(port: u16) -> Self {
        Self {
            ip: std::net::Ipv4Addr::LOCALHOST.into(),
            port: Some(port),
        }
    }
    pub fn parse(text: &str) -> Result<Option<Self>, &'static str> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        let (ip, port) = if let Ok(ip) = text.parse::<IpAddr>() {
            (ip, None)
        } else {
            let socket = text
                .parse::<SocketAddr>()
                .map_err(|_| "Укажите IP или IP:порт без https://")?;
            (socket.ip(), Some(socket.port()))
        };
        let invalid = match ip {
            IpAddr::V4(v) => {
                v.is_private()
                    || v.is_link_local()
                    || v.is_broadcast()
                    || v.octets()[0] == 0
                    || v.octets()[0] >= 240
                    || (v.octets()[0] == 100 && (64..128).contains(&v.octets()[1]))
            }
            IpAddr::V6(v) => {
                v.is_unique_local() || v.is_unicast_link_local() || v.to_ipv4_mapped().is_some()
            }
        };
        if invalid
            || ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || port == Some(0)
        {
            return Err(
                "Нужен внешний IP и UDP-порт от 1 до 65535. Для локальной сети оставьте поле пустым",
            );
        }
        Ok(Some(Self { ip, port }))
    }
    // Без явного порта следуем за портом активного API, включая HTTPS.
    pub fn candidate(self, local: SocketAddr) -> Option<SocketAddr> {
        let public = SocketAddr::new(self.ip, self.port.unwrap_or(local.port()));
        (public != local && public.is_ipv4() == local.is_ipv4()).then_some(public)
    }
    pub fn ipv4(self) -> bool {
        self.ip.is_ipv4()
    }
    pub fn text(self) -> String {
        self.port
            .map(|p| SocketAddr::new(self.ip, p).to_string())
            .unwrap_or_else(|| self.ip.to_string())
    }
}

pub fn load(dir: &Path) -> io::Result<Option<Endpoint>> {
    match fs::read_to_string(dir.join("webrtc.txt")) {
        Ok(s) => Endpoint::parse(&s).map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

// Атомарно заменяем только этот параметр, в том числе при отключении проброса.
pub fn save(dir: &Path, endpoint: Option<Endpoint>) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(endpoint.map(Endpoint::text).unwrap_or_default().as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join("webrtc.txt")).map_err(|e| e.error)?;
    Ok(())
}

#[test]
fn settings_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(load(dir.path()).unwrap(), None);
    for s in ["203.0.113.8", "203.0.113.8:40000", "[2001:db8::8]:8941", ""] {
        let e = Endpoint::parse(s).unwrap();
        save(dir.path(), e).unwrap();
        assert_eq!(load(dir.path()).unwrap(), e);
    }
    for s in [
        "http://example.org",
        "127.0.0.1",
        "192.168.1.1",
        "0.0.0.0",
        "::",
        "203.0.113.8:0",
        "203.0.113.8:65536",
        "100.65.0.1",
    ] {
        assert!(Endpoint::parse(s).is_err());
    }
}
