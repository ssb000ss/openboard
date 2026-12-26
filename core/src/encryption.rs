//! Encrypting the store. SQLCipher encrypts every page of the file and its WAL with one 256-bit key;
//! where that key is kept, and what unlocks it, is up to the caller.
//!
//! Never open the store's file here with `std::fs`: closing any handle to it drops the POSIX locks
//! that SQLite connections in this process hold on it. SQLite and `stat` are safe.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, ErrorCode};
use zeroize::Zeroizing;

use crate::db;
use crate::error::CoreError;

const KEY_BYTES: usize = 32;
/// How long to wait for another process that has the file locked.
const WAIT: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_millis(10);

/// The key a store is encrypted with. Wiped from memory when dropped, and never printed.
#[derive(Clone)]
pub struct StoreKey(Zeroizing<[u8; KEY_BYTES]>);

impl StoreKey {
    /// A new key from the system's random generator.
    pub fn generate() -> Result<Self, CoreError> {
        let mut key = Self(Zeroizing::new([0; KEY_BYTES]));
        getrandom::fill(key.0.as_mut_slice())
            .map_err(|error| CoreError::Storage { message: format!("Couldn't make a key: {error}") })?;
        Ok(key)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        let bytes = bytes.try_into().map_err(|_| CoreError::invalid("The key must be 32 bytes long."))?;
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }

    /// SQLCipher's form for a key used as it is, with no password derivation.
    fn literal(&self) -> Zeroizing<String> {
        // Reserved up front, so growing it leaves no copy of the key behind.
        let mut text = Zeroizing::new(String::with_capacity(KEY_BYTES * 2 + 3));
        text.push_str("x'");
        for byte in self.0.iter() {
            for digit in [byte >> 4, byte & 0xf] {
                text.push(char::from_digit(u32::from(digit), 16).unwrap_or_default());
            }
        }
        text.push('\'');
        text
    }
}

impl std::fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoreKey(..)")
    }
}

/// Gives a new connection its key and checks that it can read the file: [`CoreError::Locked`] for an
/// encrypted file and no key.
pub(crate) fn unlock(connection: &Connection, key: Option<&StoreKey>) -> Result<(), CoreError> {
    if let Some(key) = key {
        connection.pragma_update(None, "key", key.literal().as_str())?;
    }
    match connection.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(())) {
        Err(error) if error.sqlite_error_code() == Some(ErrorCode::NotADatabase) => Err(match key {
            Some(_) => CoreError::invalid("This key doesn't open the data file."),
            None => CoreError::Locked,
        }),
        result => Ok(result?),
    }
}

pub(crate) fn is_encrypted(path: &str) -> Result<bool, CoreError> {
    // Before the first start there is no store, and maybe no folder for one.
    if !Path::new(path).try_exists()? {
        return Ok(false);
    }
    match unlock(&Connection::open(path)?, None) {
        Ok(()) => Ok(false),
        Err(CoreError::Locked) => Ok(true),
        Err(error) => Err(error),
    }
}

/// Whether `key` opens the store at `path`.
pub(crate) fn opens(path: &str, key: &StoreKey) -> Result<bool, CoreError> {
    match unlock(&Connection::open(path)?, Some(key)) {
        Ok(()) => Ok(true),
        Err(CoreError::InvalidInput { .. }) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Which file is at `path` now, to notice that another process replaced it. Windows refuses to
/// replace a file that is open; there [`Replacing`] says that it's about to happen.
#[cfg(unix)]
pub(crate) fn file_id(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|file| (file.dev(), file.ino()))
}

#[cfg(not(unix))]
pub(crate) fn file_id(_path: &str) -> Option<(u64, u64)> {
    None
}

/// Fails when the file at `path` isn't the one that was opened. Encrypting replaces the file, and what
/// a process that still has the old one writes there would be lost.
pub(crate) fn still_there(path: &str, opened: Option<(u64, u64)>) -> Result<(), CoreError> {
    #[cfg(windows)]
    let replaced = Replacing::is_on(Path::new(path));
    #[cfg(not(windows))]
    let replaced = false;
    if replaced || (opened.is_some() && opened != file_id(path)) {
        return Err(CoreError::Storage {
            message: "The data file was replaced while it was being opened. Try again.".to_string(),
        });
    }
    Ok(())
}

/// Turns on WAL mode. While the store is being encrypted this waits like any other statement, but looks
/// at the file before each try: a WAL started for the replaced file would sit where the new one's goes.
pub(crate) fn enter_wal(connection: &Connection, path: &str, opened: Option<(u64, u64)>) -> Result<(), CoreError> {
    let started = Instant::now();
    connection.busy_timeout(Duration::ZERO)?;
    loop {
        still_there(path, opened)?;
        match connection.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(())) {
            Err(error) if is_busy(&error) && started.elapsed() < WAIT => std::thread::sleep(RETRY),
            result => {
                result?;
                return Ok(connection.busy_timeout(WAIT)?);
            }
        }
    }
}

fn is_busy(error: &rusqlite::Error) -> bool {
    matches!(error.sqlite_error_code(), Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked))
}

/// Encrypts the store at `path` with `key` and returns where the unencrypted original was copied to;
/// removing that copy is the caller's decision. Every other connection to the store must be closed,
/// this process's too: with one open it is refused. The store is replaced in one step, after the
/// encrypted copy was compared with it row by row, so a failure at any point leaves it as it was.
pub fn encrypt_store(path: &str, key: &StoreKey) -> Result<PathBuf, CoreError> {
    let store = Path::new(path);
    if !store.exists() {
        return Err(CoreError::invalid(format!("No OpenBoard data at {path}.")));
    }
    let working = beside(store, "encrypting");
    let backup = beside(store, &format!("unencrypted-{}", db::now_millis()));
    remove_with_journal(&working)?;
    let result = encrypt_into_place(store, &working, &backup, key);
    if result.is_err() {
        // The first error is the one to report; what's left is removed again on the next try.
        let _ = remove_with_journal(&working);
        let _ = remove_with_journal(&backup);
    }
    result.map(|()| backup)
}

/// Removes what a conversion that was cut off left beside the store. The caller makes sure none is running.
pub(crate) fn remove_unfinished(path: &str) -> Result<(), CoreError> {
    for ending in ["encrypting", "decrypting"] {
        remove_with_journal(&beside(Path::new(path), ending))?;
    }
    Ok(())
}

/// The unencrypted copies [`encrypt_store`] made that are still beside the store.
pub(crate) fn unencrypted_copies(path: &str) -> Result<Vec<PathBuf>, CoreError> {
    let prefix = beside(Path::new(path), "unencrypted-");
    let (Some(folder), Some(prefix)) = (prefix.parent(), prefix.file_name().and_then(|name| name.to_str())) else {
        return Ok(Vec::new());
    };
    let mut copies = Vec::new();
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        let is_copy = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix(prefix))
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit()));
        if is_copy {
            copies.push(entry.path());
        }
    }
    copies.sort();
    Ok(copies)
}

/// Turns the encrypted store at `path` back into an unencrypted one, with the same care as
/// [`encrypt_store`]. No copy is left: the encrypted original goes with the rename.
pub fn decrypt_store(path: &str, key: &StoreKey) -> Result<(), CoreError> {
    let store = Path::new(path);
    if !store.exists() {
        return Err(CoreError::invalid(format!("No OpenBoard data at {path}.")));
    }
    let working = beside(store, "decrypting");
    remove_with_journal(&working)?;
    let result = decrypt_into_place(store, &working, key);
    if result.is_err() {
        let _ = remove_with_journal(&working);
    }
    result
}

fn decrypt_into_place(store: &Path, working: &Path, key: &StoreKey) -> Result<(), CoreError> {
    let source = Connection::open(store)?;
    unlock(&source, Some(key))?;
    take_over(&source)?;
    // An empty key is SQLCipher's way to say "not encrypted".
    let version = copy_into(&source, working, "")?;
    let plain = Connection::open(working)?;
    check(&plain, version)?;
    plain.close().map_err(|(_, error)| error)?;
    replace(store, working, source)
}

fn encrypt_into_place(store: &Path, working: &Path, backup: &Path, key: &StoreKey) -> Result<(), CoreError> {
    let source = Connection::open(store)?;
    unlock(&source, None).map_err(|error| match error {
        CoreError::Locked => CoreError::invalid("The data file is already encrypted."),
        other => other,
    })?;
    take_over(&source)?;
    let version = copy_into(&source, working, key.literal().as_str())?;

    source.execute("VACUUM main INTO ?1", [text(backup)?])?;
    check(&Connection::open(backup)?, version)?;
    let encrypted = Connection::open(working)?;
    unlock(&encrypted, Some(key))?;
    check(&encrypted, version)?;
    // Lists damaged pages; an intact file has none.
    if encrypted.prepare("PRAGMA cipher_integrity_check")?.exists([])? {
        return Err(not_the_same("a page can't be read back"));
    }
    encrypted.close().map_err(|(_, error)| error)?;

    replace(store, working, source)
}

/// Copies everything in `source` to a new file with the key `key`, compares the two, and returns the
/// schema version.
fn copy_into(source: &Connection, working: &Path, key: &str) -> Result<i64, CoreError> {
    source.execute("ATTACH DATABASE ?1 AS copy KEY ?2", (text(working)?, key))?;
    source.execute_batch("BEGIN EXCLUSIVE")?;
    source.query_row("SELECT sqlcipher_export('copy')", [], |_| Ok(()))?;
    // Not part of the export, and without it every migration would run again.
    let version: i64 = source.query_row("PRAGMA main.user_version", [], |row| row.get(0))?;
    source.pragma_update(Some("copy"), "user_version", version)?;
    compare(source)?;
    source.execute_batch("COMMIT; DETACH DATABASE copy")?;
    Ok(version)
}

/// Puts the file at `working` in the store's place in one step. The lock is kept until the new file is
/// there, so no process can write to the old one in between.
#[cfg(not(windows))]
fn replace(store: &Path, working: &Path, source: Connection) -> Result<(), CoreError> {
    std::fs::rename(working, store)?;
    drop(source);
    Ok(())
}

/// Puts the file at `working` in the store's place in one step. Windows can't replace a file that SQLite
/// has open, so the lock has to go first. Whoever waited for it is told to leave, and the file is
/// replaced only if nobody wrote to it since.
#[cfg(windows)]
fn replace(store: &Path, working: &Path, source: Connection) -> Result<(), CoreError> {
    let _replacing = Replacing::start(store)?;
    let copied = first_page(&mut std::fs::File::open(store)?)?;
    source.close().map_err(|(_, error)| error)?;
    swap_if_unchanged(store, working, &copied)
}

/// Replaces the file at `store` if its first page still is `copied`: every commit changes that page, and
/// so does turning on WAL mode.
#[cfg(windows)]
fn swap_if_unchanged(store: &Path, working: &Path, copied: &[u8]) -> Result<(), CoreError> {
    use std::os::windows::fs::OpenOptionsExt;
    const SHARE_READ_AND_DELETE: u32 = 0x1 | 0x4;
    // While this is open nobody can open the file to write, and it can still be replaced.
    let mut held = retry(|| std::fs::OpenOptions::new().read(true).share_mode(SHARE_READ_AND_DELETE).open(store))?;
    if first_page(&mut held)? != copied {
        return Err(CoreError::invalid("The data file was changed meanwhile. Try again."));
    }
    Ok(retry(|| std::fs::rename(working, store))?)
}

/// Tries again while another process has the file open.
#[cfg(windows)]
fn retry<T>(action: impl Fn() -> std::io::Result<T>) -> std::io::Result<T> {
    let started = Instant::now();
    loop {
        match action() {
            Err(error) if is_in_use(&error) && started.elapsed() < WAIT => std::thread::sleep(RETRY),
            result => return result,
        }
    }
}

/// `ERROR_ACCESS_DENIED` (what replacing an open file answers) and `ERROR_SHARING_VIOLATION`.
#[cfg(windows)]
fn is_in_use(error: &std::io::Error) -> bool {
    matches!(error.raw_os_error(), Some(5 | 32))
}

#[cfg(windows)]
fn first_page(file: &mut std::fs::File) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    const PAGE_BYTES: u64 = 4096;
    let mut page = Vec::new();
    file.take(PAGE_BYTES).read_to_end(&mut page)?;
    Ok(page)
}

/// Says that the store is about to be replaced: a file beside it that is kept open. One left by a crash
/// isn't open, so it means nothing and is removed.
#[cfg(windows)]
struct Replacing {
    file: Option<std::fs::File>,
    path: PathBuf,
}

#[cfg(windows)]
impl Replacing {
    fn start(store: &Path) -> Result<Self, CoreError> {
        use std::os::windows::fs::OpenOptionsExt;
        let path = beside(store, "replacing");
        let file =
            retry(|| std::fs::OpenOptions::new().write(true).create(true).truncate(true).share_mode(0).open(&path))?;
        Ok(Self { file: Some(file), path })
    }

    fn is_on(store: &Path) -> bool {
        std::fs::remove_file(beside(store, "replacing")).is_err_and(|error| is_in_use(&error))
    }
}

#[cfg(windows)]
impl Drop for Replacing {
    fn drop(&mut self) {
        // Closed first: an open file can't be removed. One that stays means nothing.
        self.file = None;
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Makes `source` the only connection to its file, and keeps it so. Leaving WAL mode needs that, and
/// moves what is still in the WAL into the file.
fn take_over(source: &Connection) -> Result<(), CoreError> {
    source.busy_timeout(Duration::from_secs(1))?;
    let mode = source.query_row("PRAGMA main.journal_mode = DELETE", [], |row| row.get::<_, String>(0));
    match mode {
        Ok(mode) if mode == "delete" => {}
        Err(error) if !is_busy(&error) => return Err(error.into()),
        _ => {
            return Err(CoreError::invalid(
                "Something else is using the data file. Close agents and other OpenBoard windows, then try again.",
            ));
        }
    }
    source.query_row("PRAGMA main.locking_mode = EXCLUSIVE", [], |_| Ok(()))?;
    Ok(())
}

/// Fails unless `copy` holds the same schema and the same rows as `main`.
fn compare(source: &Connection) -> Result<(), CoreError> {
    // Planner statistics (`sqlite_stat1`) aren't data and aren't copied.
    let schema = |name: &str| {
        format!("SELECT type, name, tbl_name, sql FROM {name}.sqlite_master WHERE name NOT LIKE 'sqlite_stat%'")
    };
    if differs(source, &schema("main"), &schema("copy"))? {
        return Err(not_the_same("the tables differ"));
    }
    let tables = source
        .prepare(
            "SELECT name FROM main.sqlite_master \
             WHERE type = 'table' AND rootpage > 0 AND name NOT LIKE 'sqlite_stat%'",
        )?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for table in tables {
        let rows = |name: &str| format!("SELECT * FROM {name}.\"{}\"", table.replace('"', "\"\""));
        if differs(source, &rows("main"), &rows("copy"))? {
            return Err(not_the_same(&format!("{table} differs")));
        }
    }
    Ok(())
}

fn differs(source: &Connection, left: &str, right: &str) -> Result<bool, CoreError> {
    let query = format!(
        "SELECT (SELECT count(*) FROM ({left})) <> (SELECT count(*) FROM ({right})) \
         OR EXISTS ({left} EXCEPT {right}) OR EXISTS ({right} EXCEPT {left})"
    );
    Ok(source.query_row(&query, [], |row| row.get(0))?)
}

fn check(copy: &Connection, version: i64) -> Result<(), CoreError> {
    let state: String = copy.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    let copied: i64 = copy.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if state != "ok" || copied != version {
        return Err(not_the_same(&state));
    }
    Ok(())
}

fn not_the_same(detail: &str) -> CoreError {
    CoreError::Storage { message: format!("The copy isn't the same as the data file ({detail}). Nothing was changed.") }
}

/// `OpenBoard.sqlite` → `OpenBoard.sqlite.<suffix>`: the same folder, so a rename replaces the file in one step.
fn beside(store: &Path, suffix: &str) -> PathBuf {
    let mut name = store.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    PathBuf::from(name)
}

fn text(path: &Path) -> Result<&str, CoreError> {
    path.to_str().ok_or_else(|| CoreError::invalid("The data file's path isn't valid text."))
}

fn remove_with_journal(path: &Path) -> Result<(), CoreError> {
    for file in [path.to_path_buf(), beside_journal(path)] {
        match std::fs::remove_file(&file) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
    }
    Ok(())
}

fn beside_journal(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push("-journal");
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{ImportMode, ProjectStore};

    const SAMPLE: &str = include_str!("../../samples/sample-data.json");
    const SECRET: &str = "Zebra-Quartz-7741";

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("openboard-encrypt-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        fn store(&self) -> String {
            self.0.join("OpenBoard.sqlite").to_string_lossy().into_owned()
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }

        fn has_secret(&self, name: &str) -> bool {
            let bytes = std::fs::read(self.0.join(name)).unwrap();
            bytes.windows(SECRET.len()).any(|window| window == SECRET.as_bytes())
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fill(store: &Arc<ProjectStore>) {
        store.import_json(SAMPLE.to_string(), ImportMode::Merge).unwrap();
        store.create_project(SECRET.to_string()).unwrap();
    }

    #[test]
    fn an_encrypted_store_keeps_nothing_readable_on_disk() {
        let folder = Folder::new();
        let key = StoreKey::generate().unwrap();
        let store = ProjectStore::open_encrypted(&folder.store(), &key).unwrap();
        fill(&store);
        // The WAL exists while the store is open, and holds what was just written.
        assert!(folder.names().contains(&"OpenBoard.sqlite-wal".to_string()));
        for name in folder.names() {
            assert!(!folder.has_secret(&name), "{name}");
        }
        drop(store);
        assert!(!folder.has_secret("OpenBoard.sqlite"));
        let reopened = ProjectStore::open_encrypted(&folder.store(), &key).unwrap();
        assert!(reopened.projects(true).unwrap().iter().any(|project| project.name == SECRET));
    }

    #[test]
    fn an_encrypted_store_gives_back_the_disk_it_no_longer_uses() {
        let folder = Folder::new();
        let key = StoreKey::generate().unwrap();
        let store = ProjectStore::open_encrypted(&folder.store(), &key).unwrap();
        fill(&store);
        store
            .tests_connection()
            .execute_batch("CREATE TABLE big AS SELECT zeroblob(20000000) AS data; DROP TABLE big;")
            .unwrap();
        drop(store);
        let size = || std::fs::metadata(folder.store()).unwrap().len();
        assert!(size() > 20_000_000);
        let store = ProjectStore::open_encrypted(&folder.store(), &key).unwrap();
        assert!(size() < 2_000_000, "{}", size());
        assert!(store.projects(true).unwrap().iter().any(|project| project.name == SECRET));
        assert!(!folder.has_secret("OpenBoard.sqlite"));
    }

    #[test]
    fn an_encrypted_store_is_locked_without_its_key() {
        let folder = Folder::new();
        drop(ProjectStore::open_encrypted(&folder.store(), &StoreKey::generate().unwrap()).unwrap());
        assert!(matches!(ProjectStore::open(folder.store()).err(), Some(CoreError::Locked)));
        let wrong = ProjectStore::open_encrypted(&folder.store(), &StoreKey::generate().unwrap());
        assert!(matches!(wrong.err(), Some(CoreError::InvalidInput { .. })));
    }

    #[test]
    fn a_key_never_opens_an_unencrypted_store() {
        let folder = Folder::new();
        drop(ProjectStore::open(folder.store()).unwrap());
        let opened = ProjectStore::open_encrypted(&folder.store(), &StoreKey::generate().unwrap());
        assert!(matches!(opened.err(), Some(CoreError::InvalidInput { .. })));
        assert!(ProjectStore::open(folder.store()).is_ok());
    }

    #[test]
    fn encrypting_keeps_everything_and_a_copy_of_the_original() {
        let folder = Folder::new();
        let key = StoreKey::generate().unwrap();
        let store = ProjectStore::open(folder.store()).unwrap();
        fill(&store);
        let before = store.export_json().unwrap();
        drop(store);

        let backup = encrypt_store(&folder.store(), &key).unwrap();

        assert_eq!(folder.names().len(), 2, "{:?}", folder.names());
        assert!(!folder.has_secret("OpenBoard.sqlite"));
        let encrypted = ProjectStore::open_encrypted(&folder.store(), &key).unwrap();
        let original = ProjectStore::open(backup.to_string_lossy().into_owned()).unwrap();
        assert_eq!(without_date(&encrypted.export_json().unwrap()), without_date(&before));
        assert_eq!(without_date(&original.export_json().unwrap()), without_date(&before));
        encrypted.create_project("After".to_string()).unwrap();
    }

    #[test]
    fn encrypting_is_refused_while_the_store_is_open() {
        let folder = Folder::new();
        let key = StoreKey::generate().unwrap();
        let store = ProjectStore::open(folder.store()).unwrap();
        fill(&store);
        assert!(matches!(encrypt_store(&folder.store(), &key), Err(CoreError::InvalidInput { .. })));
        // The open store goes on, and nothing half-done is left.
        store.create_project("Still here".to_string()).unwrap();
        drop(store);
        assert_eq!(folder.names(), ["OpenBoard.sqlite"]);
        let reopened = ProjectStore::open(folder.store()).unwrap();
        assert!(reopened.projects(true).unwrap().iter().any(|project| project.name == "Still here"));
    }

    #[test]
    fn encrypting_twice_is_refused_and_changes_nothing() {
        let folder = Folder::new();
        let key = StoreKey::generate().unwrap();
        drop(ProjectStore::open_encrypted(&folder.store(), &key).unwrap());
        let error = encrypt_store(&folder.store(), &StoreKey::generate().unwrap()).unwrap_err();
        assert!(error.to_string().contains("already encrypted"), "{error}");
        assert!(ProjectStore::open_encrypted(&folder.store(), &key).is_ok());
    }

    #[test]
    fn what_an_interrupted_try_left_is_replaced() {
        let folder = Folder::new();
        let key = StoreKey::generate().unwrap();
        drop(ProjectStore::open(folder.store()).unwrap());
        std::fs::write(folder.0.join("OpenBoard.sqlite.encrypting"), "half a file").unwrap();
        encrypt_store(&folder.store(), &key).unwrap();
        assert!(ProjectStore::open_encrypted(&folder.store(), &key).is_ok());
    }

    #[test]
    fn a_missing_store_is_not_created() {
        let folder = Folder::new();
        assert!(encrypt_store(&folder.store(), &StoreKey::generate().unwrap()).is_err());
        assert!(folder.names().is_empty());
    }

    #[test]
    fn a_different_copy_is_noticed() {
        let source = Connection::open_in_memory().unwrap();
        source
            .execute_batch(
                "CREATE TABLE item (name TEXT); INSERT INTO item VALUES ('a'), ('b'); \
                 ATTACH ':memory:' AS copy; CREATE TABLE copy.item (name TEXT);",
            )
            .unwrap();
        assert!(compare(&source).is_err());
        source.execute_batch("INSERT INTO copy.item VALUES ('a'), ('c')").unwrap();
        assert!(compare(&source).is_err());
        source.execute_batch("UPDATE copy.item SET name = 'b' WHERE name = 'c'").unwrap();
        assert!(compare(&source).is_ok());
    }

    /// Agents open the store all the time. Whatever one saved must be in the store afterwards, and
    /// not only in the copy of the original.
    #[test]
    fn nothing_saved_while_encrypting_is_lost() {
        for _ in 0..5 {
            let folder = Folder::new();
            let key = StoreKey::generate().unwrap();
            fill(&ProjectStore::open(folder.store()).unwrap());
            let path = folder.store();
            let writer = std::thread::spawn(move || {
                let mut saved = Vec::new();
                for number in 0..10_000 {
                    let name = format!("Agent {number}");
                    match ProjectStore::open(path.clone()) {
                        Ok(store) => {
                            if store.create_project(name.clone()).is_ok() {
                                saved.push(name);
                            }
                        }
                        Err(CoreError::Locked) => return saved,
                        Err(_) => {}
                    }
                    // Agents pause between calls. Without that a slow machine may never find the store
                    // free, and encrypting it is refused, as it should be, until the test gives up.
                    std::thread::sleep(Duration::from_millis(5));
                }
                panic!("The store was never encrypted.");
            });
            let started = Instant::now();
            while let Err(error) = encrypt_store(&folder.store(), &key) {
                assert!(started.elapsed() < Duration::from_secs(20), "{error}");
                std::thread::yield_now();
            }
            let saved = writer.join().unwrap();
            let store = ProjectStore::open_encrypted(&folder.store(), &key).unwrap();
            let names: Vec<String> = store.projects(true).unwrap().into_iter().map(|project| project.name).collect();
            for name in &saved {
                assert!(names.contains(name), "{name} is lost");
            }
        }
    }

    /// The moment the test above can only hit by chance: the file is replaced while a process waits to
    /// read it. It must not go on with the old file.
    #[cfg(unix)]
    #[test]
    fn a_process_that_waited_does_not_go_on_with_the_replaced_file() {
        let folder = Folder::new();
        drop(ProjectStore::open(folder.store()).unwrap());
        let replacement = beside(Path::new(&folder.store()), "new");
        let holder = Connection::open(folder.store()).unwrap();
        take_over(&holder).unwrap();
        holder.execute("VACUUM INTO ?1", [text(&replacement).unwrap()]).unwrap();
        holder.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let path = folder.store();
        let waiting = std::thread::spawn(move || ProjectStore::open(path).err());
        std::thread::sleep(Duration::from_millis(300));
        assert!(!waiting.is_finished());

        std::fs::rename(&replacement, folder.store()).unwrap();
        drop(holder);

        let error = waiting.join().unwrap().expect("It opened the replaced file.");
        assert!(error.to_string().contains("replaced"), "{error}");
        assert_eq!(folder.names(), ["OpenBoard.sqlite"]);
    }

    /// Windows has to let go of the file before it can be replaced. What was saved in that moment stays.
    #[cfg(windows)]
    #[test]
    fn a_store_that_was_written_to_is_not_replaced() {
        let folder = Folder::new();
        let path = folder.store();
        drop(ProjectStore::open(path.clone()).unwrap());
        let working = beside(Path::new(&path), "encrypting");
        std::fs::write(&working, "the copy").unwrap();
        let source = Connection::open(&path).unwrap();
        take_over(&source).unwrap();
        let copied = first_page(&mut std::fs::File::open(&path).unwrap()).unwrap();
        drop(source);
        ProjectStore::open(path.clone()).unwrap().create_project("Late".to_string()).unwrap();

        let error = swap_if_unchanged(Path::new(&path), &working, &copied).unwrap_err();
        assert!(error.to_string().contains("changed meanwhile"), "{error}");
        assert_eq!(ProjectStore::open(path.clone()).unwrap().projects(true).unwrap()[0].name, "Late");

        let now = first_page(&mut std::fs::File::open(&path).unwrap()).unwrap();
        swap_if_unchanged(Path::new(&path), &working, &now).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"the copy");
    }

    #[cfg(windows)]
    #[test]
    fn nobody_opens_a_store_that_is_being_replaced() {
        let folder = Folder::new();
        drop(ProjectStore::open(folder.store()).unwrap());
        let replacing = Replacing::start(Path::new(&folder.store())).unwrap();
        let error = ProjectStore::open(folder.store()).err().expect("It opened.");
        assert!(error.to_string().contains("replaced"), "{error}");
        drop(replacing);
        // What a crash leaves doesn't lock anyone out.
        std::fs::write(beside(Path::new(&folder.store()), "replacing"), "").unwrap();
        drop(ProjectStore::open(folder.store()).unwrap());
        assert_eq!(folder.names(), ["OpenBoard.sqlite"]);
    }

    #[test]
    fn a_key_is_never_printed() {
        let key = StoreKey::from_bytes(&[0xab; 32]).unwrap();
        assert_eq!(format!("{key:?}"), "StoreKey(..)");
        assert_eq!(key.literal().as_str(), format!("x'{}'", "ab".repeat(32)));
        assert!(StoreKey::from_bytes(&[1; 31]).is_err());
    }

    fn without_date(json: &str) -> serde_json::Value {
        let mut value: serde_json::Value = serde_json::from_str(json).unwrap();
        value.as_object_mut().unwrap().remove("exported_at");
        value
    }
}
