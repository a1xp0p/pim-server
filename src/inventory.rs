use super::*;

// Код действует только для одной карточки и пока жив исходный сеанс.
pub(super) struct Permit {
    session: Uuid,
    service: Uuid,
    until: u64,
}

impl Server {
    pub(super) fn issue(&mut self, session: Uuid, service: Uuid) -> Result<Value, Error> {
        self.permits
            .retain(|_, p| p.until > now() && !(p.session == session && p.service == service));
        if self.permits.len() >= 1024 {
            return Err(BAD);
        }
        let code = Uuid::new_v4();
        self.permits.insert(
            code,
            Permit {
                session,
                service,
                until: now() + 600,
            },
        );
        Ok(json!({"code":code}))
    }
    fn inventory_path(&self, owner: Uuid, service: Uuid) -> PathBuf {
        self.file
            .with_file_name("inventory")
            .join(owner.to_string())
            .join(format!("{service}.json"))
    }
    pub(super) fn snapshots(&self, owner: Uuid, service: Uuid) -> Result<Value, Error> {
        match fs::read(self.inventory_path(owner, service)) {
            Ok(b) => serde_json::from_slice::<Vec<Value>>(&b)
                .map(Value::Array)
                .map_err(|_| DISK),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(json!([])),
            Err(_) => Err(DISK),
        }
    }
    pub(super) fn receive(&mut self, code: Uuid, report: &Value) -> Result<Value, Error> {
        let p = self
            .permits
            .get(&code)
            .filter(|p| p.until > now())
            .ok_or(AUTH)?;
        let (login, until) = self.sessions.get(&p.session).ok_or(AUTH)?;
        let owner = self
            .data
            .users
            .get(login)
            .filter(|a| {
                !a.blocked && *until > now() && !self.monitor.revoked.contains_key(&p.session)
            })
            .ok_or(AUTH)?
            .id;
        let service = p.service;
        if report["schema"] != 1
            || !report["host"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty() && s.len() <= 128)
            || !report["facts"].is_object()
            || report.to_string().len() > 131072
        {
            return Err(BAD);
        }
        let mut history = self.snapshots(owner, service)?;
        let rows = history.as_array_mut().ok_or(DISK)?;
        rows.insert(0, json!({"received":now(),"report":report}));
        rows.truncate(10);
        let path = self.inventory_path(owner, service);
        let dir = path.parent().unwrap();
        fs::create_dir_all(dir).map_err(|_| DISK)?;
        // Ограничиваем число карточек на аккаунт, включая удалённые на клиенте.
        if !path.try_exists().map_err(|_| DISK)?
            && fs::read_dir(dir).map_err(|_| DISK)?.take(256).count() >= 256
        {
            return Err(BAD);
        }
        let mut temp = tempfile::NamedTempFile::new_in(dir).map_err(|_| DISK)?;
        serde_json::to_writer(&mut temp, &history).map_err(|_| DISK)?;
        temp.as_file().sync_all().map_err(|_| DISK)?;
        temp.persist(path).map_err(|_| DISK)?;
        self.permits.remove(&code);
        Ok(json!({"accepted":true}))
    }
}
#[test]
fn isolated_history() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::open(dir.path().into()).unwrap();
    s.account("a".into(), "test".into()).unwrap();
    let owner = s.data.users["a"].id;
    let key = Uuid::new_v4();
    let id = Uuid::new_v4();
    s.sessions.insert(key, ("a".into(), now() + 90));
    let issue = |s: &mut Server| {
        serde_json::from_value::<Uuid>(
            s.handle(Some(key), Request::ItPair { id }).unwrap()["code"].clone(),
        )
        .unwrap()
    };
    let report = json!({"schema":1,"host":"test","facts":{}});
    for _ in 0..11 {
        let code = issue(&mut s);
        assert_eq!(s.receive(code, &json!({})), Err(BAD));
        let req =
            serde_json::from_value(json!({"op":"itpush","code":code,"report":report})).unwrap();
        assert!(s.from_peer(String::new(), None, req).is_ok());
        assert_eq!(s.receive(code, &report), Err(AUTH));
    }
    let code = issue(&mut s);
    s.permits.get_mut(&code).unwrap().until = 0;
    assert_eq!(s.receive(code, &report), Err(AUTH));
    let code = issue(&mut s);
    s.sessions.clear();
    assert_eq!(s.receive(code, &report), Err(AUTH));
    drop(s);
    let s = Server::open(dir.path().into()).unwrap();
    assert_eq!(
        s.snapshots(owner, id).unwrap().as_array().unwrap().len(),
        10
    );
    assert_eq!(s.snapshots(Uuid::new_v4(), id).unwrap(), json!([]));
}
