//! Права проверяются по текущему составу при каждом чтении, включая повторные запросы.
use super::*;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Change {
    id: Uuid,
    guest: String,
    remove: bool,
    at: u64,
    until: usize,
}
#[derive(Serialize, Deserialize)]
pub(super) struct Invite {
    from: String,
    pub(super) peer: String,
    guest: String,
    until: usize,
    pub(super) accepted: Option<bool>,
}
impl Server {
    // Курсор общего журнала уже мог пройти переписку до приглашения.
    // Догружаем страницы только этой группы до границы, зафиксированной при вступлении.
    pub(super) fn history(
        &self,
        user: &str,
        id: Uuid,
        after: usize,
        until: usize,
    ) -> Result<Value, Error> {
        let to = format!("@{id}");
        if !self.group_member(&to, user) {
            return Err(BAD);
        }
        let rows: Vec<_> = self
            .data
            .messages
            .get(after..until)
            .ok_or(BAD)?
            .iter()
            .filter(|m| m.to == to)
            .take(100)
            .collect();
        let cursor = if rows.len() == 100 {
            rows.last().unwrap().seq
        } else {
            until
        };
        Ok(json!({"messages":rows,"cursor":cursor}))
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn member_change(
        &mut self,
        user: &str,
        id: Uuid,
        guest: String,
        revision: usize,
        change: Uuid,
        remove: bool,
    ) -> Result<Value, Error> {
        let g = self.data.groups.get(&id).ok_or(BAD)?;
        if g.owner != user || guest == user || !self.data.users.contains_key(&guest) {
            return Err(BAD);
        }
        if let Some(old) = g.changes.iter().find(|c| c.id == change) {
            return if old.guest == guest && old.remove == remove {
                Ok(json!({}))
            } else {
                Err(BAD)
            };
        }
        if g.changes.len() != revision || g.members.contains(&guest) != remove {
            return Err(BAD);
        }
        let mut next = g.clone();
        if remove {
            next.members.retain(|u| u != &guest)
        } else {
            next.members.push(guest.clone());
            next.members.sort()
        }
        let until = self.data.messages.len();
        next.changes.push(Change {
            id: change,
            guest: guest.clone(),
            remove,
            at: now(),
            until,
        });
        let old = self.data.groups.insert(id, next).unwrap();
        let key = format!("@{id}");
        let read = self
            .data
            .users
            .get_mut(&guest)
            .unwrap()
            .read
            .insert(key.clone(), until);
        if self.save().is_err() {
            self.data.groups.insert(id, old);
            let map = &mut self.data.users.get_mut(&guest).unwrap().read;
            if let Some(v) = read {
                map.insert(key, v);
            } else {
                map.remove(&key);
            }
            return Err(DISK);
        }
        Ok(json!({}))
    }
    // Автор подтверждает видимую ему границу. Более поздние личные сообщения
    // не попадут в группу, даже если согласие пришло через несколько дней.
    pub(super) fn invite(
        &mut self,
        from: String,
        id: Uuid,
        peer: String,
        guest: String,
        until: usize,
    ) -> Result<Value, Error> {
        let d = &self.data;
        if let Some(old) = d.invitations.get(&id) {
            return if old.from == from
                && old.peer == peer
                && old.guest == guest
                && old.until == until
            {
                Ok(json!({}))
            } else {
                Err(BAD)
            };
        }
        if peer == from
            || guest == peer
            || guest == from
            || !d.users.contains_key(&peer)
            || !d.users.contains_key(&guest)
            || d.groups.contains_key(&id)
            || until > d.messages.len()
        {
            return Err(BAD);
        }
        self.data.invitations.insert(
            id,
            Invite {
                from,
                peer,
                guest,
                until,
                accepted: None,
            },
        );
        if self.save().is_err() {
            self.data.invitations.remove(&id);
            return Err(DISK);
        }
        Ok(json!({}))
    }
    pub(super) fn decide(&mut self, user: &str, id: Uuid, accept: bool) -> Result<Value, Error> {
        let d = &mut self.data;
        let v = d.invitations.get_mut(&id).ok_or(BAD)?;
        if v.peer != user {
            return Err(BAD);
        }
        if let Some(prev) = v.accepted {
            return if prev == accept {
                Ok(json!({}))
            } else {
                Err(BAD)
            };
        }
        if d.groups.contains_key(&id) {
            return Err(BAD);
        }
        let start = d.messages.len();
        let key = format!("@{id}");
        let mut previous = Vec::new();
        if accept {
            let mut members = vec![v.from.clone(), v.peer.clone(), v.guest.clone()];
            members.sort();
            // Сохраняем авторов, время и ссылки на неизменяемые файлы. Личные темы задач не копируем.
            let rows: Vec<_> = d
                .messages
                .get(..v.until)
                .ok_or(BAD)?
                .iter()
                .filter(|m| {
                    (m.from == v.from && m.to == v.peer) || (m.from == v.peer && m.to == v.from)
                })
                .enumerate()
                .map(|(i, m)| Message {
                    id: Uuid::new_v4(),
                    seq: start + i + 1,
                    at: m.at,
                    from: m.from.clone(),
                    to: key.clone(),
                    text: m.text.clone(),
                    task: None,
                    file: m.file.clone(),
                })
                .collect();
            d.messages.extend(rows);
            for name in &members {
                previous.push((
                    name.clone(),
                    d.users
                        .get_mut(name)
                        .unwrap()
                        .read
                        .insert(key.clone(), d.messages.len()),
                ));
            }
            d.groups.insert(
                id,
                Group {
                    name: members.join(" · "),
                    owner: v.from.clone(),
                    members,
                    changes: vec![],
                },
            );
        }
        v.accepted = Some(accept);
        if self.save().is_err() {
            let d = &mut self.data;
            d.invitations.get_mut(&id).unwrap().accepted = None;
            d.messages.truncate(start);
            d.groups.remove(&id);
            for (name, old) in previous {
                let map = &mut d.users.get_mut(&name).unwrap().read;
                if let Some(n) = old {
                    map.insert(key.clone(), n);
                } else {
                    map.remove(&key);
                }
            }
            return Err(DISK);
        }
        Ok(json!({}))
    }
}
