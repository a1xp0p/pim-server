use super::*;

// Один последовательный диалог на UUID учётной записи. Все переходы под блокировкой Server.
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
pub(super) enum Command {
    List {
        known: Option<String>,
    },
    New {
        last: Uuid,
    },
    Send {
        id: Uuid,
        prompt: String,
    },
    Take {
        owner: Uuid,
        ticket: Uuid,
    },
    Finish {
        id: Uuid,
        ticket: Uuid,
        answer: String,
        failed: bool,
    },
}

#[derive(Serialize, Deserialize)]
struct Turn {
    id: Uuid,
    prompt: String,
    at: u64,
    until: u64,
    ticket: Option<Uuid>,
    answer: Option<String>,
    failed: bool,
    #[serde(default)]
    ended: bool,
}

impl Server {
    pub(super) fn assistant(&self, owner: Uuid, cmd: Command) -> Result<Value, Error> {
        let dir = self.file.with_file_name("assistant");
        let path = dir.join(format!("{owner}.json"));
        let mut rows: Vec<Turn> = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| DISK)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => vec![],
            _ => return Err(DISK),
        };
        let t = now();
        let mut dirty = false;
        // После потери исполнителя не повторяем платный вызов с неизвестным результатом.
        if let Some(r) = rows
            .last_mut()
            .filter(|r| r.answer.is_none() && r.until <= t)
        {
            r.failed = true;
            r.answer = Some(
                if r.ticket.is_some() {
                    "Desktop не вернул результат за 15 минут. Проверьте подключение."
                } else {
                    "Desktop не забрал запрос за сутки."
                }
                .into(),
            );
            dirty = true;
        }
        let mut reply = json!({});
        // Граница сохраняется вместе с ответом. Старые запросы остаются для
        // распознавания повторов, но больше не попадают в контекст модели.
        let start = rows.iter().rposition(|r| r.ended).map_or(0, |i| i + 1);
        match cmd {
            Command::New { last } => {
                let r = rows.last_mut().ok_or(BAD)?;
                if r.id != last || r.answer.is_none() {
                    return Err(BAD);
                }
                r.ended = true;
                dirty = true;
                reply = json!({"started":true});
            }
            Command::List { known } => {
                // История дополняется только с конца. Не передаём весь диалог каждые четыре секунды.
                let version = rows[start..]
                    .last()
                    .map(|r| format!("{}-{}-{}", r.id, r.ticket.is_some(), r.answer.is_some()))
                    .unwrap_or_default();
                if !dirty && known.as_ref() == Some(&version) {
                    return Ok(json!({"unchanged":true}));
                }
                reply = json!({"version":version,"rows":rows[start..].iter().map(|r|json!({"id":r.id,"prompt":r.prompt,"at":r.at,"running":r.ticket.is_some(),"answer":r.answer,"failed":r.failed})).collect::<Vec<_>>()});
            }
            Command::Send { id, prompt } => {
                if prompt.trim().is_empty() || prompt.len() > 16384 {
                    return Err(BAD);
                }
                if let Some(old) = rows.iter().find(|r| r.id == id) {
                    if old.prompt != prompt {
                        return Err(BAD);
                    }
                } else {
                    if rows.last().is_some_and(|r| r.answer.is_none()) {
                        return Err(BAD);
                    }
                    if rows.len() >= 24 {
                        rows.remove(0);
                    }
                    rows.push(Turn {
                        id,
                        prompt,
                        at: t,
                        until: t + 86400,
                        ticket: None,
                        answer: None,
                        failed: false,
                        ended: false,
                    });
                    dirty = true;
                }
            }
            Command::Take {
                owner: expected,
                ticket,
            } => {
                if owner != expected || ticket.is_nil() {
                    return Err(AUTH);
                }
                if let Some(r) = rows.last_mut().filter(|r| {
                    r.answer.is_none() && (r.ticket.is_none() || r.ticket == Some(ticket))
                }) {
                    // Если ответ на take пропал по дороге, тот же исполнитель повторяет получение до запуска ИИ.
                    if r.ticket.is_none() {
                        r.ticket = Some(ticket);
                        r.until = t + 900;
                    }
                    dirty = true;
                    reply = json!({"id":r.id,"prompt":r.prompt});
                    let mut history = vec![];
                    let mut budget = 32000;
                    for prev in rows[start..]
                        .iter()
                        .rev()
                        .skip(1)
                        .filter(|r| !r.failed)
                        .take(8)
                    {
                        let Some(answer) = &prev.answer else { continue };
                        let size = prev.prompt.len() + answer.len();
                        if size > budget {
                            break;
                        }
                        budget -= size;
                        history.push(json!({"prompt":prev.prompt,"answer":answer}));
                    }
                    history.reverse();
                    reply["history"] = json!(history);
                }
            }
            Command::Finish {
                id,
                ticket,
                answer,
                failed,
            } => {
                if answer.trim().is_empty() || answer.len() > 64000 {
                    return Err(BAD);
                }
                let r = rows
                    .iter_mut()
                    .find(|r| r.id == id && r.ticket == Some(ticket))
                    .ok_or(AUTH)?;
                if let Some(old) = &r.answer {
                    if old != &answer || failed != r.failed {
                        return Err(BAD);
                    }
                } else {
                    r.answer = Some(answer);
                    r.failed = failed;
                    dirty = true;
                }
            }
        }
        if dirty {
            fs::create_dir_all(&dir).map_err(|_| DISK)?;
            let mut tmp = tempfile::NamedTempFile::new_in(&dir).map_err(|_| DISK)?;
            serde_json::to_writer(&mut tmp, &rows).map_err(|_| DISK)?;
            tmp.as_file().sync_all().map_err(|_| DISK)?;
            tmp.persist(path).map_err(|_| DISK)?;
        }
        Ok(reply)
    }
}

#[test]
fn private_dialog() {
    use Command::*;
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::open(dir.path().into()).unwrap();
    s.account("a".into(), "test".into()).unwrap();
    let owner = s.data.users["a"].id;
    let other = Uuid::new_v4();
    let id = Uuid::new_v4();
    let ticket = Uuid::new_v4();
    let send = || Send {
        id,
        prompt: "Вопрос".into(),
    };
    assert!(
        s.handle(None, Request::Assistant { command: send() })
            .is_err()
    );
    s.assistant(owner, send()).unwrap();
    s.assistant(owner, send()).unwrap();
    assert_eq!(
        s.assistant(other, List { known: None }).unwrap()["rows"],
        json!([])
    );
    assert!(s.assistant(other, Take { owner, ticket }).is_err());
    assert_eq!(
        s.assistant(owner, Take { owner, ticket }).unwrap()["id"],
        json!(id)
    );
    assert_eq!(
        s.assistant(owner, Take { owner, ticket }).unwrap()["id"],
        json!(id)
    );
    drop(s);
    let s = Server::open(dir.path().into()).unwrap();
    assert_eq!(
        s.assistant(
            owner,
            Take {
                owner,
                ticket: other
            }
        )
        .unwrap(),
        json!({})
    );
    assert!(
        s.assistant(
            owner,
            Send {
                id: other,
                prompt: "2".into()
            }
        )
        .is_err()
    );
    let finish = |ticket| Finish {
        id,
        ticket,
        answer: "Ответ".into(),
        failed: false,
    };
    assert!(s.assistant(owner, finish(other)).is_err());
    assert!(s.assistant(other, finish(ticket)).is_err());
    s.assistant(owner, finish(ticket)).unwrap();
    s.assistant(owner, finish(ticket)).unwrap();
    let list = s.assistant(owner, List { known: None }).unwrap();
    assert!(!list.to_string().contains(&ticket.to_string()));
    assert_eq!(list["rows"][0]["answer"], "Ответ");
    assert_eq!(
        s.assistant(
            owner,
            List {
                known: Some(list["version"].as_str().unwrap().into())
            }
        )
        .unwrap()["unchanged"],
        true
    );
    s.assistant(
        owner,
        Send {
            id: other,
            prompt: "2".into(),
        },
    )
    .unwrap();
    assert_eq!(
        s.assistant(
            owner,
            Take {
                owner,
                ticket: other
            }
        )
        .unwrap()["history"][0]["answer"],
        "Ответ"
    );
    assert!(s.assistant(owner, New { last: other }).is_err());
    s.assistant(
        owner,
        Finish {
            id: other,
            ticket: other,
            answer: "2".into(),
            failed: false,
        },
    )
    .unwrap();
    assert!(s.assistant(owner, New { last: id }).is_err());
    s.assistant(owner, New { last: other }).unwrap();
    assert_eq!(
        s.assistant(owner, List { known: None }).unwrap()["rows"],
        json!([])
    );
    s.assistant(
        owner,
        Send {
            id: Uuid::new_v4(),
            prompt: "Новый".into(),
        },
    )
    .unwrap();
    assert_eq!(
        s.assistant(owner, Take { owner, ticket }).unwrap()["history"],
        json!([])
    );
}

#[test]
fn mobile_protocol_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::open(dir.path().into()).unwrap();
    s.account("one".into(), "test".into()).unwrap();
    let owner = s.data.users["one"].id;
    let token = Uuid::new_v4();
    s.sessions.insert(token, ("one".into(), now() + 90));
    let call = |s: &mut Server, command: Value| {
        let e: Envelope =
            serde_json::from_value(json!({"op":"assistant","token":token,"command":command}))
                .unwrap();
        s.from_peer("127.0.0.1".into(), e.token, e.request)
    };
    let id = Uuid::new_v4();
    call(&mut s, json!({"action":"send","id":id,"prompt":"Тест"})).unwrap();
    let ticket = Uuid::new_v4();
    let task = call(
        &mut s,
        json!({"action":"take","owner":owner,"ticket":ticket}),
    )
    .unwrap();
    assert_eq!(task["prompt"], "Тест");
    let path = s
        .file
        .with_file_name("assistant")
        .join(format!("{owner}.json"));
    let mut rows: Vec<Turn> = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    rows[0].until = 0;
    fs::write(&path, serde_json::to_vec(&rows).unwrap()).unwrap();
    let result = call(&mut s, json!({"action":"list"})).unwrap();
    assert_eq!(result["rows"][0]["failed"], true);
    assert!(call(&mut s,json!({"action":"finish","id":id,"ticket":ticket,"answer":"Поздний ответ","failed":false})).is_err());
}
