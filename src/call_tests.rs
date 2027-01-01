use super::*;
#[test]
fn android_call_log() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::open(dir.path().into()).unwrap();
    s.account("alice".into(), "test".into()).unwrap();
    let token = Uuid::new_v4();
    s.sessions.insert(token, ("alice".into(), now() + 100));
    let report = |events: Value| serde_json::from_value(json!({"op":"calllog","events":events}));
    let valid = || report(json!([[0, "Audio", 0], [345, "StunSent", 3]])).unwrap();
    assert_eq!(s.handle(None, valid()), Err(AUTH));
    assert!(report(json!([[0, "secret", 1]])).is_err());
    let large = report(json!(vec![(0, "Audio", 0); 65])).unwrap();
    assert_eq!(s.handle(Some(token), large), Err(BAD));
    assert_eq!(s.tracked(Some(token), valid()).unwrap()["received"], true);
    let entry = &s.monitor.events[0];
    assert_eq!(entry["user"], "alice");
    assert!(entry["kind"].as_str().unwrap().contains("345мс StunSent=3"));
    assert!(s.data.messages.is_empty());
}

// Проверка авторизации без внешнего сервера и без доступа к рабочему каталогу.
#[test]
fn permissions_and_history() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::open(dir.path().into()).unwrap();
    let (tx, _rx) = std::sync::mpsc::sync_channel(1);
    s.calls.tx = Some(tx);
    let [a, b, c, b2] = std::array::from_fn(|_| Uuid::new_v4());
    for (k, n) in [(a, "a"), (b, "b"), (c, "c"), (b2, "b")] {
        if !s.data.users.contains_key(n) {
            s.account(n.into(), "test".into()).unwrap()
        }
        s.sessions.insert(k, (n.into(), now() + 100));
    }
    let call = |s: &mut Server, k, v: Value| {
        s.handle(
            Some(k),
            serde_json::from_value(json!({"op":"call","command":v})).unwrap(),
        )
    };
    assert!(call(&mut s, a, json!({"action":"start","to":"x"})).is_err());
    let id = call(&mut s, a, json!({"action":"start","to":"b"})).unwrap()["id"].clone();
    let join = json!({"action":"join","id":id});
    assert_eq!(call(&mut s, c, join.clone()).unwrap()["ended"], true);
    assert_eq!(call(&mut s, b, join.clone()).unwrap()["slot"], 1);
    assert!(call(&mut s, b2, join).is_err());
    assert_eq!(s.calls.list("b", b2), json!([]));
    assert!(call(&mut s, b, json!({"action":"remove","target":"a","id":id})).is_err());
    s.sessions.remove(&a);
    s.sweep();
    assert!(s.calls.rooms_empty());
    assert_eq!(s.data.messages.len(), 1);
    assert!(s.channel(&s.data.messages[0], "c").is_none());
    drop(s);
    assert_eq!(
        Server::open(dir.path().into()).unwrap().data.messages.len(),
        1
    );
}

#[test]
fn conference_removal_and_decline() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::open(dir.path().into()).unwrap();
    let (tx, _rx) = std::sync::mpsc::sync_channel(1);
    s.calls.tx = Some(tx);
    let [a, b, c] = std::array::from_fn(|_| Uuid::new_v4());
    for (key, n) in [(a, "host"), (b, "guest"), (c, "other")] {
        s.account(n.into(), "test".into()).unwrap();
        s.sessions.insert(key, (n.into(), now() + 100));
    }
    let id = Uuid::new_v4();
    s.handle(
        Some(a),
        Request::Group {
            id,
            name: "team".into(),
            members: vec!["guest".into(), "other".into()],
        },
    )
    .unwrap();
    let call = |s: &mut Server, key, cmd: Value| {
        s.handle(
            Some(key),
            serde_json::from_value(json!({"op":"call","command":cmd})).unwrap(),
        )
    };
    assert_eq!(
        call(&mut s, Uuid::new_v4(), json!({"action":"list"})),
        Err(AUTH)
    );
    let start = json!({"action":"start","to":format!("@{id}")});
    let room = call(&mut s, a, start.clone()).unwrap()["id"].clone();
    assert!(call(&mut s, c, start.clone()).is_err());
    let join = json!({"action":"join","id":room});
    call(&mut s, b, join.clone()).unwrap();
    call(&mut s, c, join.clone()).unwrap();
    s.data
        .groups
        .get_mut(&id)
        .unwrap()
        .members
        .retain(|n| n != "guest");
    let sync = s.handle(Some(b), Request::Sync { after: 0 }).unwrap();
    assert_eq!(sync["calls"], json!([]));
    assert_eq!(call(&mut s, b, join.clone()).unwrap()["ended"], true);
    call(
        &mut s,
        a,
        json!({"action":"remove","id":room,"target":"other"}),
    )
    .unwrap();
    assert_eq!(call(&mut s, c, join).unwrap()["ended"], true);
    assert_eq!(s.data.messages.len(), 1);
    let direct = call(&mut s, a, json!({"action":"start","to":"guest"})).unwrap();
    call(&mut s, b, json!({"action":"decline","id":direct["id"]})).unwrap();
    assert_eq!(s.data.messages[1].text, "Вызов отклонён");
    assert!(s.calls.rooms_empty());
}

// Ручной стенд запускается только по явной команде. Никаких маршрутов теста в обычной сборке.
#[tokio::test]
#[ignore]
async fn browser_lab() {
    use axum::{response::Html, routing::get};
    let path = std::env::var("PIM_LAB").unwrap();
    let page = fs::read_to_string(format!("{path}/lab.html")).unwrap();
    let js = fs::read_to_string(format!("{path}/calls.js")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::open(dir.path().into()).unwrap();
    for name in ["alice", "bob", "eve", "dave", "irene", "fred"] {
        s.account(name.into(), "lab".into()).unwrap()
    }
    let state = Arc::new(Mutex::new(s));
    let port = std::env::var("PIM_PORT").unwrap_or("39472".into());
    let l = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}"))
        .await
        .unwrap();
    let addr = l.local_addr().unwrap();
    let number = |key: &str, default: u64| {
        std::env::var(key)
            .ok()
            .and_then(|x| x.parse().ok())
            .unwrap_or(default)
    };
    let kbps = number("PIM_KBPS", 0);
    let loss = number("PIM_LOSS", 0);
    let delay = number("PIM_DELAY", 0);
    let ports: Vec<_> = if kbps > 0 {
        (0..2)
            .map(|_| crate::test_link::link(addr, kbps, loss, delay))
            .collect()
    } else {
        vec![]
    };
    let count = number("PIM_COUNT", 3).clamp(2, 6);
    let tcp = number("PIM_TURN", 0) as u16;
    let secure = number("PIM_TURNS", 0) > 0;
    let switch = number("PIM_SWITCH", 0) > 0;
    let config = secure.then(|| tls::lab_config(addr.port()));
    let _blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    if tcp > 0 {
        let mut s = state.lock().unwrap();
        s.calls.turn.settings = turn::Settings {
            host: "127.0.0.1".into(),
            tcp: if secure { 0 } else { tcp },
            tls: if secure { tcp } else { 0 },
            limit: 64,
            kbps: 10000,
        };
        let port = if switch {
            crate::test_link::link(addr, 10000, 100, 0)
        } else {
            _blackhole.local_addr().unwrap().port()
        };
        s.calls.external = Some(webrtc::Endpoint::lab(port));
    }
    // Стенд передаёт сценарий отдельно от кода клиентов.
    let route = if secure {
        "TURN TLS"
    } else if tcp > 0 {
        "TURN TCP"
    } else {
        ""
    };
    let page = page.replace(
        "/*route*/",
        &format!("expected={route:?};switching={switch};"),
    );
    let page = page.replace("/*ports*/", &format!("ports={ports:?};count={count};"));
    // Для Алисы имитируем недоступную LAN и проброс второго порта.
    // Остальные участники видят оба кандидата и могут идти напрямую.
    let page = if number("PIM_TEST_NAT", 0) == 1 {
        let proxy = crate::test_link::link(addr, 100000, 0, 0);
        state.lock().unwrap().calls.external =
            webrtc::Endpoint::parse(&format!("203.0.113.8:{proxy}")).unwrap();
        page.replace(
            "return reply",
            r#"
          if(reply.sdp){
            if(!reply.sdp.includes('203.0.113.8 PROXY typ host'))throw Error('missing WAN');
            if(user==='alice')reply.sdp=reply.sdp.split('\r\n')
              .filter(line=>!line.startsWith('a=candidate:')||line.includes('203.0.113.8 PROXY '))
              .join('\r\n').replaceAll('203.0.113.8 PROXY ','127.0.0.1 PROXY ');
          }
          return reply"#
                .replace("PROXY", &proxy.to_string())
                .as_str(),
        )
    } else {
        page
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    let tx = Arc::new(Mutex::new(Some(tx)));
    let app = client_api(state.clone())
        .route(
            "/",
            get(move || async move { Html(page.replace("/*client*/", &js)) }),
        )
        .route(
            "/done",
            post(move |body: String| async move {
                println!("RESULT {body}");
                if let Some(tx) = tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                "ok"
            }),
        );
    println!("LAB READY");
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        tls::listen(l, app, config, rx, false, Some(state)),
    )
    .await
    .unwrap()
    .unwrap();
}
