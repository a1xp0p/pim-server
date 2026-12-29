//! Хранилище общих задач. Проверка ревизии и замена файла идут под блокировкой Server.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::io::Write;

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub(super) struct Blob {
    owner: Uuid,
    id: Uuid,
}
#[derive(Clone, Serialize, Deserialize, PartialEq)]
struct Part {
    file: Blob,
    name: String,
    size: u64,
    image: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    requester: Uuid,
    assignee: Uuid,
    name: String,
    description: String,
    rich: String,
    due: String,
    priority: u8,
    state: u8,
    phase: String,
    wait: String,
    result: String,
    files: Vec<Part>,
}
impl Body {
    fn member(&self, id: Uuid) -> bool {
        self.requester == id || self.assignee == id
    }
    fn valid(&self) -> bool {
        self.requester != self.assignee
            && !self.name.trim().is_empty()
            && self.name.chars().count() <= 200
            && self.priority <= 2
            && self.state <= 6
            && self.files.len() <= 100
            && (self.due.is_empty()
                || time::Date::parse(
                    &self.due,
                    time::macros::format_description!("[year]-[month]-[day]"),
                )
                .is_ok())
            && matches!(
                (self.phase.as_str(), self.state),
                ("assigned", 3)
                    | ("review", 4)
                    | ("accepted", 5)
                    | ("returned", 2)
                    | ("rejected" | "cancelled", 6)
                    | ("active", 0..=4)
            )
    }
}
#[derive(Deserialize)]
pub(super) struct Edit {
    base: usize,
    op: Uuid,
    body: Body,
    comment: String,
}
#[derive(Serialize, Deserialize, Clone)]
struct Event {
    at: u64,
    user: String,
    actor: Uuid,
    op: Uuid,
    changes: Map<String, Value>,
    comment: String,
}
#[derive(Serialize, Deserialize)]
pub(super) struct Record {
    id: Uuid,
    body: Body,
    history: Vec<Event>,
}
impl Record {
    pub(super) fn member(&self, user: Uuid) -> bool {
        self.body.member(user)
    }
    pub(super) fn revision(&self) -> usize {
        self.history.len()
    }
    // Полные изменения остаются на диске. Клиенту не дублируем HTML каждой редакции.
    fn view(&self) -> Value {
        let history: Vec<_> = self
            .history
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let mut changes = Map::new();
                for (k, v) in &e.changes {
                    let short = match k.as_str() {
                        "rich" => json!("форматирование"),
                        "files" => json!(v.as_array().map(Vec::len)),
                        _ => {
                            if let Some(s) = v.as_str() {
                                json!(s.chars().take(240).collect::<String>())
                            } else {
                                v.clone()
                            }
                        }
                    };
                    changes.insert(k, short);
                }
                json!({"revision":i+1,"at":e.at,"actor":e.actor,"user":e.user,
                "op":e.op,"changes":changes,"comment":e.comment})
            })
            .collect();
        json!({"id":self.id,"body":self.body,"revision":self.revision(),"history":history})
    }
}
// Не начинаем работу с неполной базой при повреждении любой записи.
pub(super) fn load(dir: &std::path::Path) -> io::Result<Map<Uuid, Record>> {
    let path = dir.join("tasks");
    fs::create_dir_all(&path)?;
    let mut records = Map::new();
    for item in fs::read_dir(path)? {
        let file = item?.path();
        if file.extension().is_none_or(|s| s != "json") {
            continue;
        }
        let record: Record = serde_json::from_reader(File::open(&file)?)?;
        if file.file_name() != Some(std::ffi::OsStr::new(&format!("{}.json", record.id)))
            || record.history.is_empty()
            || !record.body.valid()
        {
            return Err(io::Error::other("Повреждена задача"));
        }
        records.insert(record.id, record);
    }
    Ok(records)
}
impl Server {
    fn blob_path(&self, id: Uuid, file: &Blob) -> PathBuf {
        self.file
            .parent()
            .unwrap()
            .join("attachments")
            .join(id.to_string())
            .join(file.owner.to_string())
            .join(file.id.to_string())
    }
    // Загруженный файл сам по себе не даёт прав на задачу. Доступ появляется после записи ссылки.
    pub(super) fn upload(&self, actor: Uuid, id: Uuid, bytes: String) -> Result<Value, Error> {
        if self.tasks.get(&id).is_some_and(|r| !r.member(actor)) {
            return Err(BAD);
        }
        let data = STANDARD.decode(bytes).map_err(|_| BAD)?;
        if data.len() > 64 * 1024 * 1024 {
            return Err(BAD);
        }
        let file = Blob {
            owner: actor,
            id: Uuid::new_v4(),
        };
        let path = self.blob_path(id, &file);
        let dir = path.parent().unwrap();
        fs::create_dir_all(dir).map_err(|_| DISK)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|_| DISK)?;
        tmp.write_all(&data).map_err(|_| DISK)?;
        tmp.as_file().sync_all().map_err(|_| DISK)?;
        tmp.persist_noclobber(path).map_err(|_| DISK)?;
        Ok(json!(file))
    }
    pub(super) fn download(&self, actor: Uuid, id: Uuid, file: Blob) -> Result<Value, Error> {
        let r = self.tasks.get(&id).ok_or(BAD)?;
        if !r.member(actor) || !r.body.files.iter().any(|f| f.file == file) {
            return Err(BAD);
        }
        Ok(json!({"bytes":STANDARD.encode(fs::read(self.blob_path(id,&file)).map_err(|_|DISK)?)}))
    }
    pub(super) fn task(
        &mut self,
        user: &str,
        actor: Uuid,
        id: Uuid,
        edit: Option<Box<Edit>>,
    ) -> Result<Value, Error> {
        let old = self.tasks.get(&id);
        if old.is_some_and(|r| !r.member(actor)) {
            return Ok(json!({"removed":true}));
        }
        let Some(edit) = edit else {
            return old.map(Record::view).ok_or(BAD);
        };
        let Edit {
            base,
            op,
            body,
            comment,
        } = *edit;
        // Повтор после потери ответа не создаёт вторую запись истории.
        if let Some(r) = old {
            if r.history.iter().any(|e| e.op == op && e.actor == actor) {
                return Ok(r.view());
            }
            if base != r.revision() {
                return Ok(json!({"conflict":r.view()}));
            }
        } else if base != 0 || !body.member(actor) {
            return Err(BAD);
        }
        if !body.valid()
            || comment.len() > 8192
            || ![body.assignee, body.requester]
                .iter()
                .all(|id| self.data.users.values().any(|a| a.id == *id))
        {
            return Err(BAD);
        }
        for part in &body.files {
            if part.name.len() > 1024
                || (!part.image && part.size > 25 * 1024 * 1024)
                || (part.file.owner != actor && !old.is_some_and(|r| r.body.files.contains(part)))
                || fs::metadata(self.blob_path(id, &part.file))
                    .map_err(|_| BAD)?
                    .len()
                    != part.size
            {
                return Err(BAD);
            }
        }
        let previous = old.map(|r| json!(r.body)).unwrap_or(Value::Null);
        let changes = json!(body)
            .as_object()
            .unwrap()
            .iter()
            .filter(|(k, v)| previous[k] != **v)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut history = old.map(|r| r.history.clone()).unwrap_or_default();
        history.push(Event {
            at: now(),
            user: user.into(),
            actor,
            op,
            changes,
            comment,
        });
        let record = Record { id, body, history };
        let dir = self.file.parent().unwrap().join("tasks");
        let mut tmp = tempfile::NamedTempFile::new_in(&dir).map_err(|_| DISK)?;
        serde_json::to_writer(&mut tmp, &record).map_err(|_| DISK)?;
        tmp.as_file().sync_all().map_err(|_| DISK)?;
        tmp.persist(dir.join(format!("{id}.json")))
            .map_err(|_| DISK)?;
        let reply = if record.member(actor) {
            record.view()
        } else {
            json!({"removed":true})
        };
        self.tasks.insert(id, record);
        Ok(reply)
    }
}
