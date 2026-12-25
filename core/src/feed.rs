//! The change feed: every write to synced data, one row per change, in the order it happened. Only
//! orders are folded: a lane's order lists all its tasks, so a new one takes the place of the last one
//! as long as nobody read that (`take_unread_order`).
//!
//! Connectors and device sync read it with `openboard changes`. The store's write helpers in `db`
//! record into it, so no write path can leave it out. Each row carries this device, a clock (see
//! `clock`), the actor, and raw values (ids, enum names), in the export file's field names. Claims
//! (`agent`, `agent_session`, `agent_claim`), repository paths, and History are never in it.

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::db;
use crate::error::CoreError;

/// Fields that belong to one device and never sync: who holds a task right now.
const LOCAL_FIELDS: [&str; 3] = ["agent", "agent_session", "agent_claim"];

pub(crate) fn create_table(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch(
        r"
        CREATE TABLE IF NOT EXISTS change_feed (
            seq        INTEGER PRIMARY KEY AUTOINCREMENT,
            origin     TEXT NOT NULL DEFAULT '',
            clock      TEXT NOT NULL,
            at         INTEGER NOT NULL,
            device     TEXT NOT NULL,
            actor      TEXT NOT NULL DEFAULT '',
            entity     TEXT NOT NULL,
            entity_id  TEXT NOT NULL,
            project_id TEXT NOT NULL DEFAULT '',
            op         TEXT NOT NULL,
            field      TEXT NOT NULL DEFAULT '',
            old        TEXT NOT NULL DEFAULT 'null',
            new        TEXT NOT NULL DEFAULT 'null'
        );
        ",
    )?;
    Ok(())
}

/// Who the connection writes for (the app, `cli`, an MCP client's name). Kept in a table of the
/// connection's own, so the write helpers can read it without passing it down every call.
pub(crate) fn prepare_session(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS session (actor TEXT NOT NULL);
         INSERT INTO temp.session (actor) SELECT '' WHERE NOT EXISTS (SELECT 1 FROM temp.session);",
    )?;
    Ok(())
}

pub(crate) fn set_actor(conn: &Connection, actor: &str) -> Result<(), CoreError> {
    conn.execute("UPDATE temp.session SET actor = ?1", [actor])?;
    Ok(())
}

/// The connection's actor, or `None` while the store is still being set up: migrations write
/// through the same helpers before the feed and the device exist, and that isn't a change to sync.
pub(crate) fn actor(conn: &Connection) -> Option<String> {
    conn.prepare_cached("SELECT actor FROM temp.session").ok()?.query_row([], |row| row.get(0)).ok()
}

/// One row: what it is, where it belongs, what changed.
pub(crate) struct Target<'a> {
    pub entity: &'a str,
    pub id: &'a str,
    pub project_id: &'a str,
}

/// Folds the feed's old orders, and keeps how far it was read from now on. A store with a connector or
/// changes from another device keeps all of it: any row may be the place one of them stopped at.
pub(crate) fn fold_orders(conn: &Connection) -> Result<(), CoreError> {
    db::add_column(conn, "device", "feed_read", "INTEGER NOT NULL DEFAULT 0")?;
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS change_feed_order ON change_feed (entity, entity_id, field) WHERE op = 'order'",
    )?;
    let was_read: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM connector_state) OR EXISTS (SELECT 1 FROM change_feed WHERE origin != '')",
        [],
        |row| row.get(0),
    )?;
    if was_read {
        conn.execute("UPDATE device SET feed_read = (SELECT COALESCE(MAX(seq), 0) FROM change_feed)", [])?;
        return Ok(());
    }
    conn.execute_batch(
        "CREATE TEMP TABLE folded AS SELECT MIN(seq) AS first, MAX(seq) AS last FROM change_feed
             WHERE op = 'order' GROUP BY entity, entity_id, field;
         UPDATE change_feed SET old = (SELECT f.old FROM change_feed f JOIN temp.folded ON f.seq = first WHERE last = change_feed.seq)
             WHERE seq IN (SELECT last FROM temp.folded WHERE first != last);
         DELETE FROM change_feed WHERE op = 'order' AND seq NOT IN (SELECT last FROM temp.folded);
         DROP TABLE temp.folded;",
    )?;
    Ok(())
}

/// Takes the last order of `field` on `target` out of the feed and returns its old value, for the new
/// order to go on from. Only when it's this actor's own (a connector doesn't get what it made itself),
/// made here, and not read yet: whoever read it may go on from it, or discard what came after it.
fn take_unread_order(
    conn: &Connection,
    target: &Target,
    field: &str,
    device: &str,
    actor: &str,
) -> Result<Option<String>, CoreError> {
    let last = conn
        .prepare_cached(
            "SELECT seq, old, origin = '' AND device = ?4 AND actor = ?5 AND seq > (SELECT feed_read FROM device)
             FROM change_feed WHERE op = 'order' AND entity = ?1 AND entity_id = ?2 AND field = ?3
             ORDER BY seq DESC LIMIT 1",
        )?
        .query_row(params![target.entity, target.id, field, device, actor], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, bool>(2)?))
        })
        .optional()?;
    let Some((seq, old, true)) = last else { return Ok(None) };
    conn.prepare_cached("DELETE FROM change_feed WHERE seq = ?1")?.execute([seq])?;
    Ok(Some(old))
}

fn insert(
    conn: &Connection,
    target: &Target,
    op: &str,
    field: &str,
    old: &Value,
    new: &Value,
) -> Result<(), CoreError> {
    let Some(actor) = actor(conn) else { return Ok(()) };
    let device = db::device_id(conn)?;
    let unread = if op == "order" { take_unread_order(conn, target, field, &device, &actor)? } else { None };
    let clock = db::next_clock(conn)?;
    conn.prepare_cached(
        "INSERT INTO change_feed (clock, at, device, actor, entity, entity_id, project_id, op, field, old, new)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?
    .execute(params![
        clock,
        db::now_millis(),
        device,
        actor,
        target.entity,
        target.id,
        target.project_id,
        op,
        field,
        unread.unwrap_or_else(|| old.to_string()),
        new.to_string()
    ])?;
    bump_clock(conn, target.entity, target.id, &clock_key(op, field), &clock)
}

/// The field whose clock a row moves: the field itself, `archived` for archive and restore, and the
/// whole row (`""`) for create and delete.
pub(crate) fn clock_key(op: &str, field: &str) -> String {
    match op {
        "set" | "order" => field.to_string(),
        "archive" | "restore" => "archived".into(),
        _ => String::new(),
    }
}

pub(crate) fn bump_clock(conn: &Connection, entity: &str, id: &str, key: &str, clock: &str) -> Result<(), CoreError> {
    conn.prepare_cached(
        "INSERT INTO field_clock (entity, entity_id, field, clock) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (entity, entity_id, field) DO UPDATE SET clock = MAX(clock, excluded.clock)",
    )?
    .execute(params![entity, id, key, clock])?;
    Ok(())
}

/// The newest clock that set `key` on the row, counting its create; `""` when none did.
pub(crate) fn current_clock(conn: &Connection, entity: &str, id: &str, key: &str) -> Result<String, CoreError> {
    let sql = if key.is_empty() {
        "SELECT COALESCE(MAX(clock), '') FROM field_clock WHERE entity = ?1 AND entity_id = ?2 AND ?3 = ?3"
    } else {
        "SELECT COALESCE(MAX(clock), '') FROM field_clock WHERE entity = ?1 AND entity_id = ?2 AND field IN (?3, '')"
    };
    Ok(conn.prepare_cached(sql)?.query_row(params![entity, id, key], |row| row.get(0))?)
}

/// A change line from another device, kept as it came (its id as `origin`, its device, clock, and
/// actor), so it goes on to the next device unchanged. Moves the field's clock if it's newer.
pub(crate) fn insert_line(conn: &Connection, line: &crate::apply::Line) -> Result<(), CoreError> {
    conn.prepare_cached(
        "INSERT INTO change_feed (origin, clock, at, device, actor, entity, entity_id, project_id, op, field, old, new)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?
    .execute(params![
        line.id,
        line.clock,
        line.at,
        line.device,
        line.actor,
        line.entity,
        line.entity_id,
        line.project_id,
        line.op,
        line.field,
        line.old.to_string(),
        line.new.to_string()
    ])?;
    bump_clock(conn, &line.entity, &line.entity_id, &clock_key(&line.op, &line.field), &line.clock)
}

/// Whether a change with this id is in the feed already, made here or brought in before.
pub(crate) fn has_line(conn: &Connection, id: &str, device: &str) -> Result<bool, CoreError> {
    let local_seq = id.strip_prefix(&format!("{device}:")).and_then(|seq| seq.parse::<i64>().ok());
    let found: i64 = conn
        .prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM change_feed WHERE origin = ?1)
             OR EXISTS (SELECT 1 FROM change_feed WHERE seq = ?2 AND origin = '' AND device = ?3)",
        )?
        .query_row(params![id, local_seq, device], |row| row.get(0))?;
    Ok(found != 0)
}

fn fields<T: Serialize>(row: &T) -> Result<Map<String, Value>, CoreError> {
    match serde_json::to_value(row).map_err(|error| CoreError::invalid(error.to_string()))? {
        Value::Object(mut map) => {
            for field in LOCAL_FIELDS {
                map.remove(field);
            }
            Ok(map)
        }
        _ => Ok(Map::new()),
    }
}

/// Records a row as written: `create` with the whole row when there was none `before`, otherwise
/// one `set` per field that changed. Fields in `apart` are recorded another way (order, labels).
/// Archiving and restoring are their own ops (`archived_at` on tasks, `archived` on projects and modules).
pub(crate) fn record_row<T: Serialize>(
    conn: &Connection,
    target: &Target,
    before: Option<&T>,
    after: &T,
    apart: &[&str],
) -> Result<(), CoreError> {
    let mut after = fields(after)?;
    let Some(before) = before else {
        // Labels come as their own change right after a task is created.
        after.remove("label_ids");
        return insert(conn, target, "create", "", &Value::Null, &Value::Object(after));
    };
    let before = fields(before)?;
    for (field, new) in &after {
        if apart.contains(&field.as_str()) {
            continue;
        }
        let old = before.get(field).unwrap_or(&Value::Null);
        if old == new {
            continue;
        }
        match field.as_str() {
            "archived_at" | "archived" => {
                let archived = !new.is_null() && *new != Value::Bool(false);
                insert(conn, target, if archived { "archive" } else { "restore" }, "", &Value::Null, &Value::Null)?;
            }
            _ => insert(conn, target, "set", field, old, new)?,
        }
    }
    Ok(())
}

pub(crate) fn record_delete(conn: &Connection, target: &Target) -> Result<(), CoreError> {
    insert(conn, target, "delete", "", &Value::Null, &Value::Null)
}

/// Records a new order of `field` (`projects`, `lanes`, `tasks`, `pins`) on `target`. Unchanged
/// orders are left out unless `always`: a task that moved into a lane already counts in its `before`,
/// at a place its old lane gave it, so only the new order says where it went.
pub(crate) fn record_order(
    conn: &Connection,
    target: &Target,
    field: &str,
    before: &[String],
    after: &[String],
    always: bool,
) -> Result<(), CoreError> {
    if before == after && !always {
        return Ok(());
    }
    insert(conn, target, "order", field, &json!(before), &json!(after))
}

/// A task's labels, as one set of ids.
pub(crate) fn record_labels(
    conn: &Connection,
    target: &Target,
    mut before: Vec<String>,
    mut after: Vec<String>,
) -> Result<(), CoreError> {
    before.sort();
    before.dedup();
    after.sort();
    after.dedup();
    if before == after {
        return Ok(());
    }
    insert(conn, target, "set", "label_ids", &json!(before), &json!(after))
}

/// Feed rows after `since`, oldest first, as change lines (see `CONNECTORS.md` section 17).
/// Rows made on `skip_device` are left out, so a device's own changes aren't sent back to it.
/// Remembers how far the feed was read, in the same transaction, so no order is folded meanwhile.
pub(crate) fn since(
    conn: &Connection,
    since: i64,
    limit: u32,
    skip_device: &str,
    skip_actor: &str,
) -> Result<Vec<Value>, CoreError> {
    let has_unread: bool = conn
        .prepare_cached("SELECT COALESCE((SELECT MAX(seq) FROM change_feed), 0) > feed_read FROM device")?
        .query_row([], |row| row.get(0))?;
    if !has_unread {
        return read(conn, since, limit, skip_device, skip_actor);
    }
    db::in_write(conn, || {
        let lines = read(conn, since, limit, skip_device, skip_actor)?;
        if let Some(last) = lines.last().and_then(|line| line["seq"].as_i64()) {
            conn.prepare_cached("UPDATE device SET feed_read = ?1 WHERE feed_read < ?1")?.execute([last])?;
        }
        Ok(lines)
    })
}

fn read(
    conn: &Connection,
    since: i64,
    limit: u32,
    skip_device: &str,
    skip_actor: &str,
) -> Result<Vec<Value>, CoreError> {
    let mut statement = conn.prepare_cached(
        "SELECT seq, origin, clock, at, device, actor, entity, entity_id, project_id, op, field, old, new
         FROM change_feed WHERE seq > ?1 AND device != ?3 AND (?4 = '' OR lower(actor) != ?4) ORDER BY seq LIMIT ?2",
    )?;
    let rows = statement.query_map(params![since, limit, skip_device, skip_actor], |row| {
        let seq: i64 = row.get(0)?;
        let origin: String = row.get(1)?;
        let device: String = row.get(4)?;
        let value = |text: String| serde_json::from_str::<Value>(&text).unwrap_or(Value::Null);
        let mut line = json!({
            "id": if origin.is_empty() { format!("{device}:{seq}") } else { origin.clone() },
            "seq": seq,
            "clock": row.get::<_, String>(2)?,
            "at": row.get::<_, i64>(3)?,
            "device": device,
            "actor": row.get::<_, String>(5)?,
            "origin": origin,
            "entity": row.get::<_, String>(6)?,
            "entity_id": row.get::<_, String>(7)?,
            "project_id": row.get::<_, String>(8)?,
            "op": row.get::<_, String>(9)?,
        });
        let field: String = row.get(10)?;
        if !field.is_empty() {
            line["field"] = json!(field);
        }
        let (old, new) = (value(row.get(11)?), value(row.get(12)?));
        let op = line["op"].as_str().unwrap_or_default().to_string();
        if op == "set" || op == "order" {
            line["old"] = old;
        }
        if op == "set" || op == "order" || op == "create" {
            line["new"] = new;
        }
        Ok(line)
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::model::{TaskItem, TaskStatus};
    use crate::store::{IN_MEMORY, ProjectStore};

    struct Board {
        store: Arc<ProjectStore>,
        project: String,
        todo: String,
        doing: String,
    }

    impl Board {
        fn new(tasks: usize) -> Self {
            let store = ProjectStore::open(IN_MEMORY.into()).unwrap();
            store.set_actor("cli");
            let project = store.create_project("Web".into()).unwrap().id;
            let lanes = store.lanes(project.clone()).unwrap();
            let lane = |status| lanes.iter().find(|lane| lane.status == status).unwrap().id.clone();
            let (todo, doing) = (lane(TaskStatus::Todo), lane(TaskStatus::Doing));
            for number in 0..tasks {
                store.create_task(todo.clone(), format!("Task {number}"), false).unwrap();
            }
            Self { store, project, todo, doing }
        }

        fn tasks(&self) -> Vec<TaskItem> {
            self.store.tasks(self.project.clone()).unwrap()
        }

        fn ids(&self, lane: &str) -> Vec<String> {
            crate::db::task_ids_in_lane(&self.store.tests_connection(), lane).unwrap()
        }

        fn orders(&self, lane: &str) -> i64 {
            let sql = "SELECT count(*) FROM change_feed WHERE op = 'order' AND entity_id = ?1";
            self.store.tests_connection().query_row(sql, [lane], |row| row.get(0)).unwrap()
        }

        fn read(&self) -> Vec<Value> {
            self.store.changes_since(0, 100_000).unwrap()
        }

        fn last_order(&self, lane: &str) -> Value {
            self.read().into_iter().rfind(|line| line["op"] == "order" && line["entity_id"] == lane).unwrap()
        }
    }

    #[test]
    fn moving_many_tasks_keeps_one_order_per_lane() {
        let board = Board::new(30);
        for id in board.ids(&board.todo) {
            board.store.move_task(id, board.doing.clone(), 0).unwrap();
        }
        assert!(board.orders(&board.doing) == 1 && board.orders(&board.todo) <= 1);
        assert_eq!(board.last_order(&board.doing)["new"], json!(board.ids(&board.doing)));
    }

    #[test]
    fn an_order_someone_read_stays_and_the_next_one_starts_from_it() {
        let board = Board::new(4);
        let ids = board.ids(&board.todo);
        board.store.move_task(ids[0].clone(), board.todo.clone(), 2).unwrap();
        let read = board.last_order(&board.todo);
        board.store.move_task(ids[1].clone(), board.todo.clone(), 3).unwrap();
        board.store.move_task(ids[2].clone(), board.todo.clone(), 3).unwrap();
        assert!(board.read().contains(&read));
        let next = board.last_order(&board.todo);
        assert_eq!((&next["old"], &next["new"]), (&read["new"], &json!(board.ids(&board.todo))));
        assert_eq!(board.orders(&board.todo), 2);
    }

    #[test]
    fn an_order_someone_else_made_stays() {
        // A connector doesn't get its own changes, so its order can't take in the person's.
        let board = Board::new(3);
        let ids = board.ids(&board.todo);
        board.store.move_task(ids[0].clone(), board.todo.clone(), 2).unwrap();
        board.store.set_actor("github");
        board.store.move_task(ids[1].clone(), board.todo.clone(), 2).unwrap();
        let for_github = board.store.changes_for(0, 1000, "", "github").unwrap();
        assert!(for_github.iter().any(|line| line["op"] == "order" && line["entity_id"] == board.todo.as_str()));
    }

    #[test]
    fn many_moves_are_discarded_back_to_what_was_read() {
        let board = Board::new(6);
        let ids = board.ids(&board.todo);
        board.store.move_task(ids[4].clone(), board.doing.clone(), 0).unwrap();
        board.store.move_task(ids[5].clone(), board.doing.clone(), 1).unwrap();
        board.store.move_task(ids[2].clone(), board.todo.clone(), 0).unwrap();
        let after = board.read().last().unwrap()["seq"].as_i64().unwrap();
        let before = board.tasks();
        for (task, lane, place) in [(1, 1, 1), (0, 1, 0), (4, 0, 1), (3, 0, 0), (1, 0, 2), (5, 0, 0), (2, 1, 0)] {
            let lane = if lane == 1 { &board.doing } else { &board.todo };
            board.store.move_task(ids[task].clone(), lane.clone(), place).unwrap();
        }
        let result = board.store.discard_changes(after).unwrap();
        assert_eq!(result.not_restored, 0, "{result:?}");
        assert_eq!(board.tasks(), before);
    }

    #[test]
    fn an_older_store_loses_the_orders_nobody_needs() {
        let folder = std::env::temp_dir().join(format!("openboard-feed-{}", uuid::Uuid::new_v4()));
        let path = folder.join("OpenBoard.sqlite").to_string_lossy().into_owned();
        let open = || ProjectStore::open(path.clone()).unwrap();
        // As the version before kept them: every order, whole.
        let age = |store: &ProjectStore| {
            let conn = store.tests_connection();
            conn.execute_batch("DROP INDEX change_feed_order; ALTER TABLE device DROP COLUMN feed_read;").unwrap();
            for number in 0..50 {
                conn.execute(
                    "INSERT INTO change_feed (clock, at, device, entity, entity_id, op, field, old, new)
                     SELECT clock, 0, id, 'lane', 'big', 'order', 'tasks', ?1, ?2 FROM device",
                    params![format!("[\"{number}\"]"), format!("[\"{}\", \"{}\"]", number + 1, "x".repeat(400_000))],
                )
                .unwrap();
            }
            conn.pragma_update(None, "user_version", crate::db::MIGRATIONS.len() as i64 - 1).unwrap();
        };
        let kept = |store: &ProjectStore| -> (i64, String, String) {
            let sql = "SELECT count(*), min(old), max(substr(new, 1, 5)) FROM change_feed WHERE entity_id = 'big'";
            store.tests_connection().query_row(sql, [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).unwrap()
        };
        let size = || std::fs::metadata(&path).unwrap().len();

        age(&open());
        assert!(size() > 20_000_000);
        assert_eq!(kept(&open()), (1, "[\"0\"]".into(), "[\"50\"".into()));
        assert!(size() < 2_000_000, "the file shrinks too: {}", size());

        // With a connector there, any of them may be the place it stopped at.
        let store = open();
        let state = "INSERT INTO connector_state (connector, key, value, updated_at) VALUES ('github', 'a', 'b', 0)";
        store.tests_connection().execute(state, []).unwrap();
        age(&store);
        drop(store);
        assert_eq!(kept(&open()).0, 51);
        std::fs::remove_dir_all(folder).unwrap();
    }
}
