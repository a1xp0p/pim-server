//! Закрытые ключи доступны только учётной записи службы. Профиль для клиентов
//! содержит лишь открытый корень, имя и порт. Перевыпуск не меняет корень.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use std::{io::Write, path::Path, time::Duration};
use tokio::net::TcpListener;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
fn bad(_: impl std::fmt::Debug) -> io::Error {
    io::Error::other("Проверьте сертификат, закрытый ключ, пароль и срок действия")
}
#[derive(Serialize, Deserialize, Clone)]
pub struct Config {
    pub port: u16,
    pub http: bool,
    pub admin: bool,
    names: Vec<String>,
    ca: String,
    signer: String,
    chain: Vec<String>,
    key: String,
}
#[derive(Serialize, Deserialize)]
pub struct Input {
    pub action: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub http: bool,
    #[serde(default)]
    pub admin: bool,
    #[serde(default)]
    names: String,
    #[serde(default)]
    cert: String,
    #[serde(default)]
    key: String,
    #[serde(default)]
    password: String,
}
#[cfg(windows)]
fn protect(data: &[u8], save: bool) -> io::Result<Vec<u8>> {
    use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as _,
    };
    // DPAPI выделяет память, её освобождаем после копирования.
    unsafe {
        let mut out = std::mem::zeroed();
        let ok = if save {
            CryptProtectData(
                &input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let result = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData.cast());
        Ok(result)
    }
}
#[cfg(not(windows))]
fn protect(_: &[u8], _: bool) -> io::Result<Vec<u8>> {
    Err(io::Error::other(
        "Для хранения ключей требуется Windows DPAPI",
    ))
}

pub fn load(dir: &Path) -> io::Result<Option<Config>> {
    let path = dir.join("https.dpapi");
    if !path.try_exists()? {
        if dir.join("https.required").try_exists()? {
            return Err(io::Error::other(
                "Отсутствуют ключи HTTPS. Восстановите архив.",
            ));
        }
        return Ok(None);
    }
    let data = protect(&fs::read(path)?, false)?;
    Ok(Some(serde_json::from_slice(&data)?))
}
fn save(dir: &Path, c: &Config) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let mut f = tempfile::NamedTempFile::new_in(dir)?;
    f.write_all(&protect(&serde_json::to_vec(c)?, true)?)?;
    f.as_file().sync_all()?;
    fs::write(dir.join("https.required"), b"PIM HTTPS")?;
    f.persist(dir.join("https.dpapi")).map_err(|e| e.error)?;
    Ok(())
}
// Переносимый архив защищён отдельной парольной фразой. Формат версии 1
// содержит случайную соль и nonce, затем шифротекст с тегом GCM.
fn archive(data: &[u8], pass: &str, save: bool) -> io::Result<Vec<u8>> {
    if pass.chars().count() < 12 {
        return Err(io::Error::other("Для архива нужно не менее 12 символов"));
    }
    let mut header = [0u8; 28];
    if save {
        SystemRandom::new().fill(&mut header).map_err(bad)?
    } else {
        header.copy_from_slice(data.get(..28).ok_or_else(|| bad(()))?)
    }
    let mut key = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(600000).unwrap(),
        &header[..16],
        pass.as_bytes(),
        &mut key,
    );
    let cipher =
        aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &key).map_err(bad)?);
    let nonce = aead::Nonce::try_assume_unique_for_key(&header[16..]).map_err(bad)?;
    let aad = aead::Aad::from(b"PIM TLS v1");
    if save {
        let mut buf = data.to_vec();
        cipher
            .seal_in_place_append_tag(nonce, aad, &mut buf)
            .map_err(bad)?;
        Ok([header.as_slice(), &buf].concat())
    } else {
        let mut buf = data[28..].to_vec();
        Ok(cipher
            .open_in_place(nonce, aad, &mut buf)
            .map_err(bad)?
            .to_vec())
    }
}

// Эфемерный сертификат исключительно для изолированного Chromium-стенда.
#[cfg(test)]
pub fn lab_config(port: u16) -> Config {
    let mut c = Config {
        port,
        http: false,
        admin: false,
        names: vec!["127.0.0.1".into()],
        ca: String::new(),
        signer: String::new(),
        chain: vec![],
        key: String::new(),
    };
    c.issue().unwrap();
    let der = B64.decode(&c.chain[0]).unwrap();
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    println!(
        "LAB SPKI {}",
        B64.encode(ring::digest::digest(
            &ring::digest::SHA256,
            cert.public_key().raw
        ))
    );
    c
}
impl Config {
    fn issue(&mut self) -> io::Result<()> {
        let now = time::OffsetDateTime::now_utc();
        if self.ca.is_empty() {
            let key = KeyPair::generate().map_err(bad)?;
            let mut params = CertificateParams::default();
            params
                .distinguished_name
                .push(DnType::CommonName, format!("PIM CA {}", Uuid::new_v4()));
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            params.not_before = now - time::Duration::days(1);
            params.not_after = now + time::Duration::days(3650);
            self.ca = B64.encode(params.self_signed(&key).map_err(bad)?.der());
            self.signer = key.serialize_pem();
        }
        let root = CertificateDer::from(B64.decode(&self.ca).map_err(bad)?);
        let issuer = Issuer::from_ca_cert_der(&root, KeyPair::from_pem(&self.signer).map_err(bad)?)
            .map_err(bad)?;
        let key = KeyPair::generate().map_err(bad)?;
        let mut leaf = CertificateParams::new(self.names.clone()).map_err(bad)?;
        leaf.not_before = now - time::Duration::hours(1);
        leaf.not_after = now + time::Duration::days(365);
        leaf.distinguished_name
            .push(DnType::CommonName, "PIM Server");
        leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        self.chain = vec![B64.encode(leaf.signed_by(&key, &issuer).map_err(bad)?.der())];
        self.key = B64.encode(key.serialize_der());
        Ok(())
    }
    fn expires(&self) -> io::Result<i64> {
        let der = B64
            .decode(self.chain.first().ok_or_else(|| bad(()))?)
            .map_err(bad)?;
        let (_, x) = x509_parser::parse_x509_certificate(&der).map_err(bad)?;
        Ok(x.validity().not_after.timestamp())
    }
    pub fn acceptor(&self) -> io::Result<TlsAcceptor> {
        let chain: Vec<_> = self
            .chain
            .iter()
            .map(|s| B64.decode(s).map(CertificateDer::from).map_err(bad))
            .collect::<io::Result<_>>()?;
        let key = PrivateKeyDer::try_from(B64.decode(&self.key).map_err(bad)?).map_err(bad)?;
        let leaf = chain.first().ok_or_else(|| bad(()))?;
        let (_, x) = x509_parser::parse_x509_certificate(leaf).map_err(bad)?;
        if !x.validity().is_valid() || x.is_ca() {
            return Err(bad(()));
        }
        for name in &self.names {
            let host = tokio_rustls::rustls::pki_types::ServerName::try_from(name.as_str())
                .map_err(bad)?;
            tokio_rustls::rustls::client::verify_server_name(
                &tokio_rustls::rustls::server::ParsedCertificate::try_from(leaf).map_err(bad)?,
                &host,
            )
            .map_err(bad)?;
        }
        let conf = ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(bad)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(bad)?;
        Ok(TlsAcceptor::from(Arc::new(conf)))
    }
    fn profile(&self) -> Value {
        json!({"host":self.names[0],"port":self.port,"ca":self.ca})
    }
    pub fn status(&self) -> Value {
        let hash = if self.ca.is_empty() {
            String::new()
        } else {
            ring::digest::digest(
                &ring::digest::SHA256,
                &B64.decode(&self.ca).unwrap_or_default(),
            )
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
        };
        json!({"port":self.port,"http":self.http,"admin":self.admin,"names":self.names,"expires":self.expires().ok(),"hash":hash})
    }
}
pub fn configure(dir: &Path, i: Input, legacy: u16) -> io::Result<Value> {
    let old = if i.action == "restore" {
        None
    } else {
        load(dir)?
    };
    if i.action == "profile" || i.action == "backup" {
        let c = old.ok_or_else(|| bad(()))?;
        if i.action == "backup" {
            return Ok(
                json!({"backup":B64.encode(archive(&serde_json::to_vec(&c)?,&i.password,true)?)}),
            );
        }
        let profile = c.profile();
        let code = qrcode::QrCode::new(profile.to_string()).map_err(bad)?;
        return Ok(
            json!({"profile":profile,"pixels":code.to_colors().iter().map(|v|*v==qrcode::Color::Dark).collect::<Vec<_>>()}),
        );
    }
    let mut c = Config {
        port: i.port,
        http: i.http,
        admin: i.admin,
        names: i
            .names
            .split(|ch: char| ch == ',' || ch.is_whitespace())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        ca: String::new(),
        signer: String::new(),
        chain: vec![],
        key: String::new(),
    };
    match i.action.as_str() {
        "restore" => {
            c = serde_json::from_slice(&archive(
                &B64.decode(i.cert).map_err(bad)?,
                &i.password,
                false,
            )?)?;
            if !c.ca.is_empty() {
                c.issue()?
            }
        }
        "issue" => {
            if let Some(prev) = old {
                c.ca = prev.ca;
                c.signer = prev.signer
            }
            c.issue()?
        }
        "settings" => {
            let prev = old.ok_or_else(|| bad(()))?;
            c.chain = prev.chain;
            c.key = prev.key;
            c.ca = prev.ca;
            c.signer = prev.signer;
        }
        "pem" => {
            let cert = B64.decode(i.cert).map_err(bad)?;
            c.chain = CertificateDer::pem_slice_iter(&cert)
                .map(|d| d.map(|v| B64.encode(v)).map_err(bad))
                .collect::<io::Result<_>>()?;
            if c.chain.is_empty() {
                c.chain.push(B64.encode(cert))
            }
            let bytes = B64.decode(i.key).map_err(bad)?;
            let key = PrivateKeyDer::from_pem_slice(&bytes).map_err(bad)?;
            c.key = B64.encode(key.secret_der());
        }
        "pfx" => {
            let store =
                p12_keystore::KeyStore::from_pkcs12(&B64.decode(i.cert).map_err(bad)?, &i.password)
                    .map_err(bad)?;
            let (_, key) = store.private_key_chain().ok_or_else(|| bad(()))?;
            c.key = B64.encode(key.key());
            c.chain = key.chain().iter().map(|v| B64.encode(v.as_der())).collect();
        }
        _ => return Err(bad(())),
    }
    if c.names
        .iter()
        .any(|name| name == "0.0.0.0" || name.contains(':'))
    {
        return Err(io::Error::other("Укажите фактическое имя сервера или IPv4"));
    }
    if c.port == 0
        || [legacy, 48884, 48885].contains(&c.port)
        || c.names.is_empty()
        || c.names.len() > 32
    {
        return Err(io::Error::other(
            "Укажите адреса и свободный порт HTTPS, отличный от HTTP и 48884–48885",
        ));
    }
    c.acceptor()?;
    save(dir, &c)?;
    Ok(c.status())
}

pub async fn listen(
    listener: TcpListener,
    app: Router,
    mut config: Option<Config>,
    mut stop: tokio::sync::oneshot::Receiver<()>,
    admin: bool,
    monitor: Option<Shared>,
) -> io::Result<()> {
    let mut acceptor = config.as_ref().map(Config::acceptor).transpose()?;
    let _media = monitor
        .as_ref()
        .filter(|_| !admin)
        .map(|s| crate::calls::start(s, listener.local_addr().ok()));
    // При остановке API освобождаем слушатели TURN и все дочерние соединения.
    let _turn = if let Some(state) = monitor.as_ref().filter(|_| !admin) {
        Some(crate::turn::start(state, listener.local_addr()?, acceptor.clone()).await)
    } else {
        None
    };
    let mut tasks = tokio::task::JoinSet::new();
    let mut check = tokio::time::interval(Duration::from_secs(3600));
    let (end, _) = tokio::sync::watch::channel(false);
    let limit = if admin { 16 } else { 128 };
    loop {
        tokio::select! {
            _ = &mut stop => break,
            _ = check.tick() => {
                // На действующих соединениях оставляем прежний контекст TLS.
                if let Some(c) = config.as_mut()
                    && !c.ca.is_empty() && c.expires()? < now() as i64 + 30*86400
                {
                    let mut next = c.clone();
                    if next.issue().is_ok() && let Ok(tls) = next.acceptor() {
                        if let Some(state)=&monitor {state.lock().unwrap().calls.turn.renew(tls.clone());}
                        acceptor = Some(tls);
                        *c = next;
                    }
                }
            },
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            result = listener.accept(), if tasks.len() < limit => {
                let (socket, addr) = match result {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        continue
                    }
                };
                let tls = acceptor.clone();
                let monitor = monitor.clone();
                let local=crate::calls::Local(socket.local_addr().ok());
                let service = TowerToHyperService::new(app.clone().layer(axum::Extension(addr)).layer(axum::Extension(local)));
                let mut done = end.subscribe();
                tasks.spawn(async move {
                    let stream: Box<dyn Wire> = if let Some(tls) = tls {
                        match tokio::time::timeout(Duration::from_secs(10),tls.accept(socket)).await {
                            Ok(Ok(s)) => Box::new(s),
                            _ => {
                                if let Some(state) = monitor && let Ok(mut server) = state.try_lock() {
                                    server.monitor.event("Ошибка установки TLS", &addr.ip().to_string());
                                }
                                return
                            }
                        }
                    } else { Box::new(socket) };
                    let mut builder = hyper::server::conn::http1::Builder::new();
                    builder.timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(12));
                    let conn = builder.serve_connection(TokioIo::new(stream),service);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = &mut conn => {},
                        _ = done.changed() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        },
                        _ = tokio::time::sleep(Duration::from_secs(180)) => {}
                    }
                });
            }
        }
    }
    let _ = end.send(true);
    while tasks.join_next().await.is_some() {}
    Ok(())
}
trait Wire: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Wire for T {}

// Сохраняем новое удостоверение и для последующих запусков. Обновление
// слушателя выполняется независимо, в том числе при закрытой панели.
pub fn status(dir: &Path) -> io::Result<Option<Value>> {
    let Some(c) = load(dir)? else { return Ok(None) };
    if !c.ca.is_empty() && c.expires()? < now() as i64 + 30 * 86400 {
        return Ok(startup(dir)?.map(|next| next.status()));
    }
    Ok(Some(c.status()))
}

// При ошибке расшифровки запуск в открытом режиме запрещён.
pub fn startup(dir: &Path) -> io::Result<Option<Config>> {
    let mut c = load(dir)?;
    if let Some(v) = c.as_mut() {
        if !v.ca.is_empty() && v.expires()? < now() as i64 + 30 * 86400 {
            v.issue()?;
            save(dir, v)?
        }
        v.acceptor()?;
    }
    Ok(c)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    fn input(action: &str) -> Input {
        serde_json::from_value(json!({"action":action,"names":"127.0.0.1, localhost","port":8941,"password":"temporary test only"})).unwrap()
    }
    #[test]
    fn protected_profile_and_restore() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        configure(dir, input("issue"), 8940).unwrap();
        let cfg = startup(dir).unwrap().unwrap();
        let p = configure(dir, input("profile"), 8940).unwrap();
        assert_eq!(p["profile"]["ca"], cfg.ca);
        assert!(!p.to_string().contains(&cfg.key));
        assert!(
            !String::from_utf8_lossy(&fs::read(dir.join("https.dpapi")).unwrap())
                .contains(&cfg.signer)
        );
        let mut invalid = input("settings");
        invalid.names = "other.example".into();
        assert!(configure(dir, invalid, 8940).is_err());
        configure(dir, input("issue"), 8940).unwrap();
        let second = startup(dir).unwrap().unwrap();
        assert_eq!(cfg.ca, second.ca);
        assert_ne!(cfg.key, second.key);
        let data = configure(dir, input("backup"), 8940).unwrap();
        let mut restore = input("restore");
        restore.cert = data["backup"].as_str().unwrap().into();
        let target = tempfile::tempdir().unwrap();
        configure(target.path(), restore, 8940).unwrap();
        assert_eq!(startup(target.path()).unwrap().unwrap().ca, cfg.ca);
        let mut damaged = fs::read(dir.join("https.dpapi")).unwrap();
        damaged[20] ^= 1;
        fs::write(dir.join("https.dpapi"), damaged).unwrap();
        assert!(startup(dir).is_err());
    }
    #[test]
    fn external_pem_and_wrong_key() {
        let dir = tempfile::tempdir().unwrap();
        let kp = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["127.0.0.1".into(), "localhost".into()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        let mut i = input("pem");
        i.cert = B64.encode(cert.pem());
        i.key = B64.encode(KeyPair::generate().unwrap().serialize_pem());
        assert!(configure(dir.path(), i, 8940).is_err());
        let mut i = input("pem");
        i.cert = B64.encode(cert.pem());
        i.key = B64.encode(kp.serialize_pem());
        configure(dir.path(), i, 8940).unwrap();
        assert!(startup(dir.path()).unwrap().unwrap().ca.is_empty());
    }
    #[tokio::test]
    async fn real_https_login() {
        let tmp = tempfile::tempdir().unwrap();
        configure(tmp.path(), input("issue"), 8940).unwrap();
        let c = startup(tmp.path()).unwrap().unwrap();
        let mut s = Server::open(tmp.path().join("data")).unwrap();
        s.account("alice".into(), "test".into()).unwrap();
        let server = Arc::new(Mutex::new(s));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/v1", l.local_addr().unwrap());
        let (tx, rx) = tokio::sync::oneshot::channel();
        let root = reqwest::Certificate::from_der(&B64.decode(&c.ca).unwrap()).unwrap();
        let task = tokio::spawn(listen(
            l,
            client_api(server.clone()),
            Some(c),
            rx,
            false,
            Some(server.clone()),
        ));
        let client = reqwest::Client::builder()
            .no_proxy()
            .tls_certs_only([root])
            .build()
            .unwrap();
        let login = json!({"op":"login","user":"alice","password":"test"}).to_string();
        let post = |data: String| {
            client
                .post(&url)
                .header("content-type", "application/json")
                .body(data)
                .send()
        };
        assert!(
            reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap()
                .get(&url)
                .send()
                .await
                .is_err()
        );
        let response = post(login).await.unwrap();
        assert_eq!(response.status(), 200);
        let v: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        assert!(v["token"].is_string());
        // Один код даёт право на один снимок, но не открывает историю.
        let id = uuid::Uuid::new_v4();
        let pair = json!({"op":"itpair","token":v["token"],"id":id});
        let resp = post(pair.to_string()).await.unwrap();
        let permit: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        let push = json!({"op":"itpush","code":permit["code"],"report":{"schema":1,"host":"demo","facts":{"OS":[]}}});
        assert_eq!(post(push.to_string()).await.unwrap().status(), 200);
        assert_eq!(post(push.to_string()).await.unwrap().status(), 401);
        let history = json!({"op":"ithistory","id":id,"token":v["token"]});
        let resp = post(history.to_string()).await.unwrap();
        let rows: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(rows[0]["report"]["host"], "demo");

        let sync = json!({"op":"sync","token":v["token"],"after":0});
        assert_eq!(post(sync.to_string()).await.unwrap().status(), 200);
        for _ in 0..8 {
            assert_eq!(
                post(json!({"op":"login","user":"alice","password":"bad"}).to_string())
                    .await
                    .unwrap()
                    .status(),
                401
            )
        }
        assert_eq!(
            post(json!({"op":"login","user":"alice","password":"bad"}).to_string())
                .await
                .unwrap()
                .status(),
            429
        );
        drop(client);
        tx.send(()).unwrap();
        task.await.unwrap().unwrap();
    }
}
