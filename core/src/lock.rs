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
use crate::attachments;
use crate::convert::{self, Originals};
use crate::encryption::{self, StoreKey, decrypt_store};
use crate::error::CoreError;
use crate::keychain::{self, Found, Items, Slot, SystemItems};
use crate::keys::{change_password, forget_password, protect_store, recover_store, unlock_store};
use crate::sealed::FileKey;

/// What turning protection on leaves for the person to deal with.
#[derive(uniffi::Record)]
pub struct Protection {
    /// To show once: it is saved nowhere.
    pub recovery_key: String,
    /// The data and its files as they were before, unencrypted. Delete them once the person agrees.
    pub unencrypted_copies: Vec<String>,
}

#[derive(uniffi::Object)]
pub struct StoreLock {
    path: String,
    items: Box<dyn Items>,
    open: Mutex<Option<Open>>,
    /// What went wrong with the files beside the store, for the app to show.
    files_error: Mutex<Option<String>>,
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
        let closed = open.store.close();
        let forgotten = match open.key {
            Some(_) => attachments::remove_opened(&self.path),
            None => Ok(()),
        };
        closed.and(forgotten).and(removed)
    }

    /// To call when the app starts: removes what a crash left behind, which is the key agents used,
    /// attachments that were opened, and a half-converted copy of the data. Does nothing while another app
    /// has the store unlocked.
    pub fn clean_up(&self) -> Result<(), CoreError> {
        let state = self.state();
        if state.is_some() || !encryption::is_encrypted(&self.path)? {
            return Ok(());
        }
        let Some(_marker) = take_marker(&self.path)? else { return Ok(()) };
        keychain::delete(&*self.items, Slot::Unlocked, &self.path)?;
        attachments::remove_opened(&self.path)?;
        encryption::remove_unfinished(&self.path)
    }

    /// Unencrypted copies from turning protection on that nobody deleted yet: of the data, and the folder
    /// with its files.
    pub fn unencrypted_copies(&self) -> Result<Vec<String>, CoreError> {
        let mut copies = encryption::unencrypted_copies(&self.path)?;
        copies.extend(Some(convert::unencrypted_files(&self.path)).filter(|folder| folder.exists()));
        Ok(copies.into_iter().map(|copy| copy.to_string_lossy().into_owned()).collect())
    }

    /// Encrypts the store and the files beside it. It closes the store first and leaves it closed, so on
    /// success unlock it with the password, and after an error open it again.
    pub fn protect(&self, password: String) -> Result<Protection, CoreError> {
        self.lock()?;
        let _marker = take_marker(&self.path)?.ok_or_else(in_use)?;
        let protected = protect_store(&self.path, &password)?;
        // From here on only the recovery key can go wrong, so it must be returned: what is left of the
        // files is done, and reported, when the store is unlocked.
        self.seal_files(&protected.key);
        let files = Some(convert::unencrypted_files(&self.path)).filter(|folder| folder.exists());
        let copies = std::iter::once(protected.unencrypted_copy).chain(files);
        Ok(Protection {
            recovery_key: protected.recovery.to_text().to_string(),
            unencrypted_copies: copies.map(|copy| copy.to_string_lossy().into_owned()).collect(),
        })
    }

    /// Turns protection off: the store is unencrypted again. Leaves it closed, like `protect`.
    pub fn unprotect(&self, password: String) -> Result<(), CoreError> {
        let key = unlock_store(&self.path, &password)?;
        self.lock()?;
        let _marker = take_marker(&self.path)?.ok_or_else(in_use)?;
        let file_key = FileKey::of(&key)?;
        // The files first: a crash in between leaves a store that still has its key.
        let opened = convert::open_all(&self.path, &file_key)
            .and_then(|_| keychain::delete(&*self.items, Slot::Remembered, &self.path))
            .and_then(|()| decrypt_store(&self.path, &key));
        if let Err(error) = opened {
            // Still protected, so its files must be too.
            if encryption::is_encrypted(&self.path)? {
                let sealed = convert::seal_all(&self.path, &file_key, Originals::Remove);
                *self.files_error() = sealed.err().map(|error| not_encrypted(&error));
            }
            return Err(error);
        }
        // Again for what an agent wrote meanwhile. By now nothing has the encrypted store open any more.
        match convert::open_all(&self.path, &file_key) {
            Ok(damaged) => {
                *self.files_error() = damaged.first().map(|file| {
                    format!("Damaged encrypted files stay as they are: {}, like {}.", damaged.len(), file.display())
                });
                forget_password(&self.path)
            }
            // The key file stays, since the files left still need it.
            Err(error) => {
                *self.files_error() = Some(format!("Some files are still encrypted: {error}"));
                Ok(())
            }
        }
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

    /// What went wrong with the files beside the store when protection was turned on or off, or when it
    /// was unlocked. Tells it once.
    pub fn take_files_error(&self) -> Option<String> {
        self.files_error().take()
    }

    /// The folder with unencrypted copies of attachments someone opened. It's there while a protected
    /// store is open, for the app to keep it out of the system's backups.
    pub fn opened_files(&self) -> Option<String> {
        let state = self.state();
        state.as_ref().and_then(|open| open.key.as_ref())?;
        Some(attachments::opened_dir(&self.path).to_string_lossy().into_owned())
    }

    /// Why the command and agents can't get in although the app is unlocked, if they can't.
    pub fn agents_error(&self) -> Option<String> {
        self.state().as_ref().and_then(|open| open.agents_error.clone())
    }
}

impl StoreLock {
    fn with_items(path: String, items: Box<dyn Items>) -> Arc<Self> {
        Arc::new(Self { path, items, open: Mutex::new(None), files_error: Mutex::new(None) })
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

    fn files_error(&self) -> MutexGuard<'_, Option<String>> {
        self.files_error.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Encrypts the files that aren't yet. The caller holds the marker, so nothing else uses them.
    fn seal_files(&self, key: &StoreKey) {
        let sealed = FileKey::of(key).and_then(|key| convert::seal_all(&self.path, &key, Originals::Keep));
        *self.files_error() = sealed.err().map(|error| not_encrypted(&error));
    }

    fn let_agents_in(&self, key: &StoreKey) -> Result<File, CoreError> {
        let marker = take_marker(&self.path)?.ok_or_else(in_use)?;
        self.seal_files(key);
        // A new folder each time: one that's already there may be a link someone put in its place.
        attachments::remove_opened(&self.path)?;
        attachments::make_private_dir(&attachments::opened_dir(&self.path))?;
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

fn not_encrypted(error: &CoreError) -> String {
    format!("Some files aren't encrypted yet: {error}")
}

fn in_use() -> CoreError {
    CoreError::invalid("Another OpenBoard already has this data unlocked.")
}

/// macOS gives the key only to the build that saved it, and an agent's MCP server from before an update
/// is still the old one.
fn from_another_build() -> CoreError {
    CoreError::invalid(
        "OpenBoard is unlocked, but this openboard command can't read its key, as happens after an update. \
         Restart the agent (or whatever started the command), then try again.",
    )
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
                let key = match keychain::find(items, Slot::Unlocked, path)? {
                    Found::Key(key) => key,
                    Found::Closed => return Err(from_another_build()),
                    Found::Nothing => return Err(CoreError::Locked),
                };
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

pub(crate) fn is_unlocked(path: &str) -> Result<bool, CoreError> {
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
    fn a_first_start_has_no_folder_yet() {
        let folder = std::env::temp_dir().join(format!("openboard-first-{}", uuid::Uuid::new_v4()));
        let lock = StoreLock::new(folder.join("OpenBoard.sqlite").to_str().unwrap().into());
        assert!(!lock.is_protected().unwrap());
        assert!(!folder.exists(), "asking makes nothing");
        lock.open().unwrap();
        lock.lock().unwrap();
        std::fs::remove_dir_all(folder).unwrap();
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
    fn an_agent_from_before_an_update_is_told_to_restart() {
        let (fixture, _) = Fixture::protected();
        fixture.lock.unlock(PASSWORD.to_string()).unwrap();
        fixture.items.close();
        let told = fixture.agent().err().unwrap();
        assert!(!matches!(told, CoreError::Locked) && told.to_string().contains("Restart"), "{told}");

        fixture.lock.lock().unwrap();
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
        assert_eq!(fixture.lock.unencrypted_copies().unwrap(), protection.unencrypted_copies);
        std::fs::remove_file(&protection.unencrypted_copies[0]).unwrap();
        assert!(fixture.lock.unencrypted_copies().unwrap().is_empty());
    }

    /// A store with a file attached to a task and a backup of both, protected and unlocked.
    fn with_files() -> (Fixture, Protection, Arc<ProjectStore>, String) {
        let fixture = Fixture::new();
        let store = fixture.lock.open().unwrap();
        let project = store.projects(false).unwrap().remove(0);
        let lane = store.lanes(project.id).unwrap().remove(0);
        let task = store.create_task(lane.id, "Secret plan".to_string(), false).unwrap();
        let source = fixture.folder.join("source.txt");
        std::fs::write(&source, "secret file").unwrap();
        let file = store.add_attachment(task.id, source.to_string_lossy().into_owned(), None).unwrap();
        std::fs::remove_file(source).unwrap();
        std::fs::create_dir_all(fixture.folder.join("Backups")).unwrap();
        store.write_export(fixture.at("Backups/OpenBoard 1.json"), None, false).unwrap();
        store.back_up_attachments(true).unwrap();
        drop(store);
        let protection = fixture.lock.protect(PASSWORD.to_string()).unwrap();
        let store = fixture.lock.unlock(PASSWORD.to_string()).unwrap();
        assert_eq!(fixture.lock.take_files_error(), None);
        (fixture, protection, store, file.id)
    }

    impl Fixture {
        fn at(&self, name: &str) -> String {
            self.folder.join(name).to_string_lossy().into_owned()
        }

        /// The files that show what was written, by their path from the folder.
        fn readable(&self) -> Vec<String> {
            let (mut found, mut folders) = (Vec::new(), vec![self.folder.clone()]);
            while let Some(folder) = folders.pop() {
                for path in std::fs::read_dir(folder).unwrap().map(|entry| entry.unwrap().path()) {
                    if path.is_dir() {
                        folders.push(path);
                        continue;
                    }
                    // Windows lets nobody read a file that is locked, and the app's marker is.
                    if cfg!(windows) && path.to_string_lossy().ends_with(".unlocked") {
                        continue;
                    }
                    let bytes = std::fs::read(&path).unwrap();
                    if ["Secret plan", "secret file"]
                        .iter()
                        .any(|text| bytes.windows(text.len()).any(|part| part == text.as_bytes()))
                    {
                        found.push(path.strip_prefix(&self.folder).unwrap().to_string_lossy().into_owned());
                    }
                }
            }
            found.sort();
            found
        }
    }

    #[test]
    fn protecting_leaves_nothing_readable_but_the_copies_it_names() {
        let (fixture, protection, store, file) = with_files();
        assert_eq!(fixture.lock.unencrypted_copies().unwrap(), protection.unencrypted_copies);
        assert_eq!(protection.unencrypted_copies.len(), 2);
        assert_eq!(
            fixture.readable().len(),
            4,
            "the data, the file, the backup, and its file: {:?}",
            fixture.readable()
        );
        std::fs::remove_file(&protection.unencrypted_copies[0]).unwrap();
        std::fs::remove_dir_all(&protection.unencrypted_copies[1]).unwrap();
        assert_eq!(fixture.readable(), Vec::<String>::new());

        // New files are encrypted too, and shown without writing them anywhere.
        let task = store.search("secret".to_string(), 1).unwrap().tasks.remove(0);
        let source = fixture.at("source.txt");
        std::fs::write(&source, "secret file").unwrap();
        let added = store.add_attachment(task.id, source.clone(), None).unwrap();
        std::fs::remove_file(source).unwrap();
        store.write_export(fixture.at("Backups/OpenBoard 2.openboard"), None, true).unwrap();
        assert_eq!(store.back_up_attachments(true).unwrap().copied, 1);
        assert_eq!(added.size_bytes, 11);
        for id in [&file, &added.id] {
            assert!(store.attachment_exists(id.clone()).unwrap());
            assert_eq!(store.attachment_data(id.clone()).unwrap(), b"secret file");
        }
        assert_eq!(fixture.readable(), Vec::<String>::new());

        // Unused copies still go, which means that encrypted backups are read.
        store.remove_attachment(added.id).unwrap();
        std::fs::remove_file(fixture.at("Backups/OpenBoard 2.openboard")).unwrap();
        store.back_up_attachments(true).unwrap();
        assert_eq!(std::fs::read_dir(fixture.at("Backups/attachments")).unwrap().count(), 1);
    }

    #[test]
    fn an_opened_attachment_is_readable_until_the_app_locks() {
        let (fixture, _, store, file) = with_files();
        let path = PathBuf::from(store.attachment_path(file.clone()).unwrap());
        assert!(path.starts_with(fixture.lock.opened_files().unwrap()));
        assert_eq!(std::fs::read(&path).unwrap(), b"secret file");
        assert_eq!(store.attachment_path(file.clone()).unwrap(), path.to_string_lossy());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&path), mode(path.parent().unwrap())), (0o400, 0o700));
        }
        fixture.lock.lock().unwrap();
        assert!(!path.parent().unwrap().exists());
        assert!(store.attachment_path(file.clone()).is_err() && store.attachment_data(file.clone()).is_err());

        // After a crash the next start removes it.
        let store = fixture.lock.unlock(PASSWORD.to_string()).unwrap();
        store.attachment_path(file.clone()).unwrap();
        drop(fixture.lock.state().as_mut().unwrap().marker.take());
        let next = StoreLock::with_items(fixture.lock.path.clone(), Box::new(fixture.items.clone()));
        next.clean_up().unwrap();
        assert!(!path.exists());

        // Deleting the attachment deletes the copy.
        store.attachment_path(file.clone()).unwrap();
        store.remove_attachment(file).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn a_backup_opens_on_another_computer_with_the_password_or_the_recovery_key() {
        let (fixture, protection, store, file) = with_files();
        let backup = fixture.at("Backups/OpenBoard 1.openboard");
        // It opens by itself where it was made.
        store.open_export(backup.clone(), None).unwrap();
        let other = Fixture::new();
        let target = other.lock.open().unwrap();
        assert!(matches!(target.open_export(backup.clone(), None).err(), Some(CoreError::NeedsPassword)));
        for wrong in ["wrong password", "0000-0000-0000-0000-0000-0000-0000-0000", ""] {
            let error = target.open_export(backup.clone(), Some(wrong.to_string())).err().unwrap();
            assert_eq!(error.to_string(), "Wrong password or recovery key.");
        }
        for secret in [PASSWORD.to_string(), protection.recovery_key] {
            let export = target.open_export(backup.clone(), Some(secret)).unwrap();
            let summary = target.import_export(Arc::clone(&export), crate::ImportMode::Replace).unwrap();
            assert_eq!(summary.tasks, 1);
            std::fs::remove_dir_all(other.at("attachments")).ok();
            assert_eq!(target.restore_exported_attachments(export).unwrap().copied, 1);
            // The other store isn't protected, so the file is there as it was.
            assert_eq!(std::fs::read(target.attachment_path(file.clone()).unwrap()).unwrap(), b"secret file");
        }

        // Into a store with a protection of its own: encrypted again, with its key.
        drop(target);
        other.lock.protect("another password".to_string()).unwrap();
        let target = other.lock.unlock("another password".to_string()).unwrap();
        std::fs::remove_dir_all(other.at("attachments")).unwrap();
        // Without the key the file is missing, and not taken for what it isn't.
        assert_eq!(target.restore_attachments(backup.clone()).unwrap().missing, 1);
        let export = target.open_export(backup, Some(PASSWORD.to_string())).unwrap();
        assert_eq!(target.restore_exported_attachments(export).unwrap().copied, 1);
        assert_eq!(target.attachment_data(file).unwrap(), b"secret file");
    }

    #[test]
    fn turning_protection_off_brings_every_file_back() {
        let (fixture, protection, store, file) = with_files();
        for copy in &protection.unencrypted_copies {
            std::fs::remove_file(copy).or_else(|_| std::fs::remove_dir_all(copy)).unwrap();
        }
        store.attachment_path(file.clone()).unwrap();
        drop(store);
        fixture.lock.unprotect(PASSWORD.to_string()).unwrap();
        let store = fixture.lock.open().unwrap();
        assert_eq!(std::fs::read(store.attachment_path(file).unwrap()).unwrap(), b"secret file");
        assert_eq!(fixture.lock.take_files_error(), None);
        assert_eq!(fixture.readable().len(), 4, "{:?}", fixture.readable());
        store.open_export(fixture.at("Backups/OpenBoard 1.json"), None).unwrap();
        assert!(store.write_export(fixture.at("no.openboard"), None, true).is_err());
    }

    #[test]
    fn when_protection_cant_be_turned_off_the_files_stay_encrypted() {
        let (fixture, protection, store, file) = with_files();
        for copy in &protection.unencrypted_copies {
            std::fs::remove_file(copy).or_else(|_| std::fs::remove_dir_all(copy)).unwrap();
        }
        drop(store);
        let agent = fixture.agent().unwrap();
        agent.store.projects(true).unwrap();
        assert!(fixture.lock.unprotect(PASSWORD.to_string()).is_err());
        assert_eq!(fixture.lock.take_files_error(), None);
        assert_eq!(fixture.readable(), Vec::<String>::new());
        assert!(fixture.lock.unencrypted_copies().unwrap().is_empty());
        drop(agent);
        let store = fixture.lock.unlock(PASSWORD.to_string()).unwrap();
        assert_eq!(store.attachment_data(file).unwrap(), b"secret file");
        drop(store);
        fixture.lock.unprotect(PASSWORD.to_string()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn opened_attachments_dont_follow_a_planted_link() {
        let (fixture, _, _, file) = with_files();
        fixture.lock.lock().unwrap();
        let elsewhere = fixture.folder.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let opened = attachments::opened_dir(&fixture.lock.path);
        std::os::unix::fs::symlink(&elsewhere, &opened).unwrap();
        let store = fixture.lock.unlock(PASSWORD.to_string()).unwrap();
        store.attachment_path(file.clone()).unwrap();
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);

        // Not when it's put there later either.
        std::fs::remove_dir_all(&opened).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &opened).unwrap();
        assert!(store.attachment_path(file).is_err());
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    }

    #[test]
    fn agents_get_a_readable_file_only_when_they_ask_for_it() {
        use serde_json::json;
        let (fixture, protection, _, file) = with_files();
        for copy in &protection.unencrypted_copies {
            std::fs::remove_file(copy).or_else(|_| std::fs::remove_dir_all(copy)).unwrap();
        }
        let agent = fixture.agent().unwrap();
        let call = |tool, args| crate::agent::call(&agent.store, tool, &args).unwrap();
        let key = agent.store.projects(false).unwrap()[0].key.clone();
        let id = format!("{key}-1");
        let listed = call("list_attachments", json!({ "id": id }));
        assert_eq!((&listed[0]["path"], &listed[0]["exists"]), (&json!(null), &json!(true)));
        assert_eq!(call("get_task", json!({ "id": id }))["attachments"], listed);
        let exported = call("export_data", json!({ "file": fixture.at("all.openboard") }));
        assert_eq!(exported["encrypted"], true);
        assert_eq!(fixture.readable(), Vec::<String>::new());
        call("import_data", json!({ "file": fixture.at("all.openboard") }));

        let opened = call("open_attachment", json!({ "id": id, "attachment_id": file }));
        assert_eq!(std::fs::read(opened["path"].as_str().unwrap()).unwrap(), b"secret file");
        call("export_data", json!({ "file": fixture.at("all.json"), "plain": true }));
        assert!(fixture.readable().contains(&"all.json".to_string()));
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
