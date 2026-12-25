//! Locking the app. `StoreLock` holds the open store and its key, so the key never leaves the core:
//! the app only asks to unlock, to lock, and to turn protection on or off.
//!
//! The `openboard` command and agents work only while the app is unlocked. The app shows that by holding
//! a lock on `OpenBoard.sqlite.unlocked`, which the system frees when the app quits or crashes, and
//! leaves the key in the system's password store for as long.

use std::fs::{File, TryLockError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use crate::ProjectStore;
use crate::encryption::{self, StoreKey, decrypt_store};
use crate::error::CoreError;
use crate::keychain::{self, Items, Slot, SystemItems};
use crate::keys::{change_password, forget_password, protect_store, recover_store, unlock_store};

/// What turning protection on leaves for the person to deal with.
#[derive(uniffi::Record)]
pub struct Protection {
    /// To show once: it is saved nowhere.
    pub recovery_key: String,
    /// The data as it was before, unencrypted. Delete it once the person agrees.
    pub unencrypted_copy: String,
}

#[derive(uniffi::Object)]
pub struct StoreLock {
    path: String,
    items: Box<dyn Items>,
    open: Mutex<Option<Open>>,
}

struct Open {
    store: Arc<ProjectStore>,
    /// `None` for a store that isn't protected.
    key: Option<StoreKey>,
    /// Lets the command and agents in while it is held.
    marker: Option<File>,
    /// Why they can't get in although the app is unlocked.
    agents_error: Option<String>,
}

#[uniffi::export]
impl StoreLock {
    #[uniffi::constructor]
    pub fn new(path: String) -> Arc<Self> {
        Self::with_items(path, Box::new(SystemItems))
    }

    /// The open store. Opens one that isn't protected; a protected one is [`CoreError::Locked`] until
    /// it is unlocked.
    pub fn open(&self) -> Result<Arc<ProjectStore>, CoreError> {
        let mut open = self.state();
        if let Some(open) = &*open {
            return Ok(Arc::clone(&open.store));
        }
        let store = ProjectStore::open(self.path.clone())?;
        *open = Some(Open { store: Arc::clone(&store), key: None, marker: None, agents_error: None });
        Ok(store)
    }

    pub fn is_protected(&self) -> Result<bool, CoreError> {
        match &*self.state() {
            Some(open) => Ok(open.key.is_some()),
            None => encryption::is_encrypted(&self.path),
        }
    }

    pub fn unlock(&self, password: String) -> Result<Arc<ProjectStore>, CoreError> {
        self.open_with(unlock_store(&self.path, &password)?)
    }

    /// Unlocks with the remembered key, or answers `None` when there is none this build can read. The
    /// caller checks who is asking (Touch ID) first.
    pub fn unlock_remembered(&self) -> Result<Option<Arc<ProjectStore>>, CoreError> {
        let key = keychain::read(&*self.items, Slot::Remembered, &self.path)?;
        key.map(|key| self.open_with(key)).transpose()
    }

    /// Unlocks with the recovery key and sets a new password.
    pub fn recover(&self, recovery_key: String, new_password: String) -> Result<Arc<ProjectStore>, CoreError> {
        self.open_with(recover_store(&self.path, &recovery_key, &new_password)?)
    }

    /// Closes the store and wipes its key. Whatever still holds the store can't read it any more.
    pub fn lock(&self) -> Result<(), CoreError> {
        // Held to the end: a second call, as when the app quits meanwhile, waits until this one is done.
        let mut state = self.state();
        let Some(open) = state.take() else { return Ok(()) };
        // The key goes while the marker is still held, so it can't be one another app just wrote. Without
        // the marker it was never this app's.
        let removed = match &open.marker {
            Some(_) => keychain::delete(&*self.items, Slot::Unlocked, &self.path),
            None => Ok(()),
        };
        // From here on agents are refused, even when the key is still there.
        drop(open.marker);
        open.store.close()?;
        removed
    }

    /// To call when the app starts: removes what a crash left behind, which is the key agents used and
    /// a half-converted copy of the data. Does nothing while another app has the store unlocked.
    pub fn clean_up(&self) -> Result<(), CoreError> {
        let state = self.state();
        if state.is_some() || !encryption::is_encrypted(&self.path)? {
            return Ok(());
        }
        let Some(_marker) = take_marker(&self.path)? else { return Ok(()) };
        keychain::delete(&*self.items, Slot::Unlocked, &self.path)?;
        encryption::remove_unfinished(&self.path)
    }

    /// Unencrypted copies from turning protection on that nobody deleted yet.
    pub fn unencrypted_copies(&self) -> Result<Vec<String>, CoreError> {
        let copies = encryption::unencrypted_copies(&self.path)?;
        Ok(copies.into_iter().map(|copy| copy.to_string_lossy().into_owned()).collect())
    }

    /// Encrypts the store. It closes the store first and leaves it closed, so on success unlock it with
    /// the password, and after an error open it again.
    pub fn protect(&self, password: String) -> Result<Protection, CoreError> {
        self.lock()?;
        let _marker = take_marker(&self.path)?.ok_or_else(in_use)?;
        let protected = protect_store(&self.path, &password)?;
        Ok(Protection {
            recovery_key: protected.recovery.to_text().to_string(),
            unencrypted_copy: protected.unencrypted_copy.to_string_lossy().into_owned(),
        })
    }

    /// Turns protection off: the store is unencrypted again. Leaves it closed, like `protect`.
    pub fn unprotect(&self, password: String) -> Result<(), CoreError> {
        let key = unlock_store(&self.path, &password)?;
        self.lock()?;
        let _marker = take_marker(&self.path)?.ok_or_else(in_use)?;
        keychain::delete(&*self.items, Slot::Remembered, &self.path)?;
        decrypt_store(&self.path, &key)?;
        forget_password(&self.path)
    }

    pub fn change_password(&self, old: String, new: String) -> Result<(), CoreError> {
        change_password(&self.path, &old, &new)
    }

    /// Keeps the key for `unlock_remembered`.
    pub fn remember(&self) -> Result<(), CoreError> {
        match self.state().as_ref().and_then(|open| open.key.as_ref()) {
            Some(key) => keychain::write(&*self.items, Slot::Remembered, &self.path, key),
            None => Err(CoreError::Locked),
        }
    }

    pub fn forget(&self) -> Result<(), CoreError> {
        keychain::delete(&*self.items, Slot::Remembered, &self.path)
    }

    /// Whether `unlock_remembered` would work. After an update it doesn't, until the key is saved again.
    pub fn is_remembered(&self) -> bool {
        matches!(keychain::read(&*self.items, Slot::Remembered, &self.path), Ok(Some(_)))
    }

    /// Why the command and agents can't get in although the app is unlocked, if they can't.
    pub fn agents_error(&self) -> Option<String> {
        self.state().as_ref().and_then(|open| open.agents_error.clone())
    }
}

impl StoreLock {
    fn with_items(path: String, items: Box<dyn Items>) -> Arc<Self> {
        Arc::new(Self { path, items, open: Mutex::new(None) })
    }

    fn state(&self) -> MutexGuard<'_, Option<Open>> {
        self.open.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn open_with(&self, key: StoreKey) -> Result<Arc<ProjectStore>, CoreError> {
        let mut open = self.state();
        if let Some(open) = &*open {
            return Ok(Arc::clone(&open.store));
        }
        let store = ProjectStore::open_encrypted(&self.path, &key)?;
        // The app works without this, so a failure here is told in Settings instead of keeping it locked.
        let (marker, agents_error) = match self.let_agents_in(&key) {
            Ok(marker) => (Some(marker), None),
            Err(error) => (None, Some(error.to_string())),
        };
        *open = Some(Open { store: Arc::clone(&store), key: Some(key), marker, agents_error });
        Ok(store)
    }

    fn let_agents_in(&self, key: &StoreKey) -> Result<File, CoreError> {
        let marker = take_marker(&self.path)?.ok_or_else(in_use)?;
        keychain::write(&*self.items, Slot::Unlocked, &self.path, key)?;
        Ok(marker)
    }
}

/// Takes the lock that says "unlocked here", or answers `None` when another app holds it.
fn take_marker(path: &str) -> Result<Option<File>, CoreError> {
    const TRIES: usize = 50;
    let marker = File::options().write(true).create(true).truncate(false).open(marker_path(path))?;
    for _ in 0..TRIES {
        match marker.try_lock() {
            Ok(()) => return Ok(Some(marker)),
            // A command looking at the marker holds it for a moment.
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(10)),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
    }
    Ok(None)
}

fn in_use() -> CoreError {
    CoreError::invalid("Another OpenBoard already has this data unlocked.")
}

/// A store as the command and agents open it.
pub(crate) struct Access {
    pub store: Arc<ProjectStore>,
    path: String,
    is_protected: bool,
}

impl Access {
    /// Fails with [`CoreError::Locked`] for a protected store unless the app has it unlocked.
    pub fn open(path: &str) -> Result<Self, CoreError> {
        Self::open_with(&SystemItems, path)
    }

    fn open_with(items: &dyn Items, path: &str) -> Result<Self, CoreError> {
        let (store, is_protected) = match ProjectStore::open(path.to_string()) {
            Err(CoreError::Locked) if is_unlocked(path)? => {
                let key = keychain::read(items, Slot::Unlocked, path)?.ok_or(CoreError::Locked)?;
                (ProjectStore::open_encrypted(path, &key)?, true)
            }
            opened => (opened?, false),
        };
        Ok(Self { store, path: path.to_string(), is_protected })
    }

    /// For commands that keep running: fails once the app was locked.
    pub fn check(&self) -> Result<(), CoreError> {
        if self.is_protected && !is_unlocked(&self.path)? { Err(CoreError::Locked) } else { Ok(()) }
    }
}

fn is_unlocked(path: &str) -> Result<bool, CoreError> {
    let marker = match File::open(marker_path(path)) {
        Ok(marker) => marker,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    match marker.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

fn marker_path(path: &str) -> String {
    format!("{path}.unlocked")
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::keychain::FakeItems;

    const PASSWORD: &str = "correct horse";

    struct Fixture {
        folder: PathBuf,
        items: FakeItems,
        lock: Arc<StoreLock>,
    }

    impl Fixture {
        fn new() -> Self {
            let folder = std::env::temp_dir().join(format!("openboard-lock-{}", uuid::Uuid::new_v4()));
            let items = FakeItems::default();
            let path = folder.join("OpenBoard.sqlite").to_string_lossy().into_owned();
            let lock = StoreLock::with_items(path, Box::new(items.clone()));
            lock.open().unwrap().create_project("Kept".to_string()).unwrap();
            Self { folder, items, lock }
        }

        fn protected() -> (Self, Protection) {
            let fixture = Self::new();
            let protection = fixture.lock.protect(PASSWORD.to_string()).unwrap();
            (fixture, protection)
        }

        fn agent(&self) -> Result<Access, CoreError> {
            Access::open_with(&self.items, &self.lock.path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }

    fn has_data(store: &ProjectStore) -> bool {
        store.projects(true).is_ok_and(|projects| projects.iter().any(|project| project.name == "Kept"))
    }

    #[test]
    fn agents_get_in_only_while_the_app_is_unlocked() {
        let (fixture, _) = Fixture::protected();
        assert!(matches!(fixture.agent().err(), Some(CoreError::Locked)));

        let store = fixture.lock.unlock(PASSWORD.to_string()).unwrap();
        assert!(has_data(&store));
        assert_eq!(fixture.lock.agents_error(), None);
        let agent = fixture.agent().unwrap();
        assert!(has_data(&agent.store));
        agent.check().unwrap();

        fixture.lock.lock().unwrap();
        assert!(matches!(agent.check().err(), Some(CoreError::Locked)));
        assert!(matches!(fixture.agent().err(), Some(CoreError::Locked)));
        assert!(fixture.items.is_empty());
    }

    #[test]
    fn a_locked_store_cannot_be_read_through_an_old_handle() {
        let (fixture, _) = Fixture::protected();
        let store = fixture.lock.unlock(PASSWORD.to_string()).unwrap();
        fixture.lock.lock().unwrap();
        assert!(store.projects(true).is_err());
        assert!(matches!(fixture.lock.open().err(), Some(CoreError::Locked)));
    }

    /// A crash leaves the key behind but not the marker's lock.
    #[test]
    fn a_key_left_by_a_crash_lets_no_agent_in() {
        let (fixture, _) = Fixture::protected();
        fixture.lock.unlock(PASSWORD.to_string()).unwrap();
        drop(fixture.lock.state().as_mut().unwrap().marker.take());
        assert!(!fixture.items.is_empty());
        assert!(matches!(fixture.agent().err(), Some(CoreError::Locked)));
    }

    #[test]
    fn the_next_start_removes_what_a_crash_left() {
        let (fixture, _) = Fixture::protected();
        fixture.lock.unlock(PASSWORD.to_string()).unwrap();
        let unfinished = format!("{}.decrypting", fixture.lock.path);
        std::fs::write(&unfinished, "plain").unwrap();

        // Another app that has it unlocked keeps its key.
        let next = StoreLock::with_items(fixture.lock.path.clone(), Box::new(fixture.items.clone()));
        next.clean_up().unwrap();
        assert!(fixture.agent().is_ok());
        assert!(std::fs::exists(&unfinished).unwrap());

        drop(fixture.lock.state().as_mut().unwrap().marker.take());
        next.clean_up().unwrap();
        assert!(fixture.items.is_empty());
        assert!(!std::fs::exists(&unfinished).unwrap());
        assert!(has_data(&next.unlock(PASSWORD.to_string()).unwrap()));
    }

    #[test]
    fn a_second_app_locking_leaves_the_first_ones_agents_alone() {
        let (fixture, _) = Fixture::protected();
        fixture.lock.unlock(PASSWORD.to_string()).unwrap();
        let second = StoreLock::with_items(fixture.lock.path.clone(), Box::new(fixture.items.clone()));
        second.unlock(PASSWORD.to_string()).unwrap();
        assert!(second.agents_error().is_some());
        second.lock().unwrap();
        assert!(fixture.agent().is_ok());
    }

    #[test]
    fn the_unencrypted_copy_is_listed_until_it_is_deleted() {
        let (fixture, protection) = Fixture::protected();
        assert_eq!(fixture.lock.unencrypted_copies().unwrap(), std::slice::from_ref(&protection.unencrypted_copy));
        std::fs::remove_file(protection.unencrypted_copy).unwrap();
        assert!(fixture.lock.unencrypted_copies().unwrap().is_empty());
    }

    /// Locks the app when its input is read, like a batch that waited for it.
    struct LocksWhenRead(Arc<StoreLock>, std::io::Cursor<&'static str>);

    impl std::io::Read for LocksWhenRead {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap();
            self.1.read(buffer)
        }
    }

    #[test]
    fn a_batch_that_waited_past_the_lock_does_nothing() {
        const CALL: &str = r#"{"tool": "create_task", "args": {"project": "Kept", "title": "Late"}}"#;
        let (fixture, _) = Fixture::protected();
        fixture.lock.unlock(PASSWORD.to_string()).unwrap();
        assert_eq!(crate::cli::batch_from(&fixture.agent().unwrap(), None, CALL.as_bytes()), 0);

        let agent = fixture.agent().unwrap();
        let input = LocksWhenRead(Arc::clone(&fixture.lock), std::io::Cursor::new(CALL));
        assert_eq!(crate::cli::batch_from(&agent, None, std::io::BufReader::new(input)), 1);
        let store = fixture.lock.unlock(PASSWORD.to_string()).unwrap();
        assert_eq!(store.search_tasks("Late".to_string(), 10).unwrap().len(), 1);
    }

    #[test]
    fn a_wrong_password_unlocks_nothing() {
        let (fixture, _) = Fixture::protected();
        assert!(fixture.lock.unlock("wrong password".to_string()).is_err());
        assert!(matches!(fixture.lock.open().err(), Some(CoreError::Locked)));
        assert!(matches!(fixture.agent().err(), Some(CoreError::Locked)));
    }

    #[test]
    fn the_remembered_key_unlocks_until_it_is_forgotten() {
        let (fixture, _) = Fixture::protected();
        assert!(fixture.lock.remember().is_err());
        assert!(fixture.lock.unlock_remembered().unwrap().is_none());
        fixture.lock.unlock(PASSWORD.to_string()).unwrap();
        fixture.lock.remember().unwrap();
        fixture.lock.lock().unwrap();

        // Remembered isn't unlocked: agents still wait.
        assert!(fixture.lock.is_remembered());
        assert!(matches!(fixture.agent().err(), Some(CoreError::Locked)));
        assert!(has_data(&fixture.lock.unlock_remembered().unwrap().unwrap()));

        fixture.lock.forget().unwrap();
        fixture.lock.lock().unwrap();
        assert!(fixture.lock.unlock_remembered().unwrap().is_none());
    }

    #[test]
    fn the_recovery_key_sets_a_new_password() {
        let (fixture, protection) = Fixture::protected();
        fixture.lock.recover(protection.recovery_key, "new password".to_string()).unwrap();
        fixture.lock.lock().unwrap();
        assert!(fixture.lock.unlock(PASSWORD.to_string()).is_err());
        assert!(has_data(&fixture.lock.unlock("new password".to_string()).unwrap()));
    }

    #[test]
    fn turning_protection_off_gives_back_a_plain_store() {
        let (fixture, _) = Fixture::protected();
        fixture.lock.unlock(PASSWORD.to_string()).unwrap();
        fixture.lock.remember().unwrap();
        assert!(fixture.lock.unprotect("wrong password".to_string()).is_err());
        assert!(fixture.lock.is_protected().unwrap());

        fixture.lock.unprotect(PASSWORD.to_string()).unwrap();
        assert!(!fixture.lock.is_protected().unwrap());
        assert!(has_data(&fixture.lock.open().unwrap()));
        assert!(has_data(&fixture.agent().unwrap().store));
        assert!(fixture.items.is_empty());
        // And it can be protected again.
        fixture.lock.protect(PASSWORD.to_string()).unwrap();
        assert!(fixture.lock.is_protected().unwrap());
    }

    #[test]
    fn a_refused_password_leaves_the_data_open_to_use() {
        let fixture = Fixture::new();
        assert!(fixture.lock.protect("short".to_string()).is_err());
        assert!(!fixture.lock.is_protected().unwrap());
        assert!(has_data(&fixture.lock.open().unwrap()));
    }
}
