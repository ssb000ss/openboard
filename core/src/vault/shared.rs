//! One password for the secrets of every project.
//!
//! `Vaults/all-projects.obkeys` holds a random key that the password (with a key file, if the person wants
//! one) and a recovery key open. Each project's vault still is a file of its own with a key of its own, which
//! is encrypted with the shared one. A new password makes a new shared key; the file keeps the earlier ones
//! encrypted with it, so older copies of vaults still open, but not with the old password.
//!
//! Before, each vault had a password of its own. One like that moves over when it is opened with it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::file::{self, ByPerson, Header, Key, Sealed, Secret, SharedHeader, Wrapped};
use super::{Contents, Vault, back_up, changed, check_password, is_vault, lock_file, locked, missing};
use crate::error::CoreError;
use crate::keychain::{Found, Items, Slot, SystemItems};
use crate::keys::RecoveryKey;
use crate::store::ProjectStore;

const FILE_NAME: &str = "all-projects.obkeys";
const VERSION: u32 = 1;

/// Whether there is a password for all projects' secrets.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct VaultsStatus {
    pub exists: bool,
    pub needs_key_file: bool,
}

/// What opens a vault that still has a password of its own.
#[derive(uniffi::Enum)]
pub enum VaultAccess {
    Password { password: String, key_file: Option<String> },
    RecoveryKey { recovery_key: String },
}

/// The shared key, new.
#[derive(uniffi::Record)]
pub struct NewVaults {
    pub vaults: Arc<Vaults>,
    /// To show now: it can't be shown again.
    pub recovery_key: String,
}

#[derive(Serialize, Deserialize)]
struct KeyRing {
    version: u32,
    /// Names the item in the system's password store. Stays the same with a new password.
    place: String,
    /// New with every key.
    id: String,
    #[serde(flatten)]
    opened_by: ByPerson,
    /// Opens with the shared key only, to check a remembered one.
    check: Wrapped,
    earlier: Vec<Earlier>,
}

#[derive(Serialize, Deserialize)]
struct Earlier {
    id: String,
    key: Wrapped,
}

struct Keys {
    id: String,
    key: Key,
    earlier: Vec<(String, Key)>,
}

fn about(what: &str, id: &str) -> String {
    format!("openboard shared vault key, {what}, {id}")
}

impl KeyRing {
    fn new(
        place: String,
        secret: &Secret,
        needs_key_file: bool,
        before: Option<Keys>,
    ) -> Result<(Self, Keys, RecoveryKey), CoreError> {
        let id = super::new_id();
        let key = file::new_key()?;
        let earlier: Vec<(String, Key)> =
            before.into_iter().flat_map(|keys| keys.earlier.into_iter().chain([(keys.id, keys.key)])).collect();
        let (opened_by, recovery) = ByPerson::new(&key, &id, secret, needs_key_file)?;
        let kept = earlier.iter().map(|(old, old_key)| {
            Ok(Earlier { id: old.clone(), key: Wrapped::new(old_key, &key, &about("earlier", old))? })
        });
        let ring = Self {
            version: VERSION,
            place,
            opened_by,
            check: Wrapped::new(&Key::default(), &key, &about("check", &id))?,
            earlier: kept.collect::<Result<_, CoreError>>()?,
            id: id.clone(),
        };
        Ok((ring, Keys { id, key, earlier }, recovery))
    }

    fn read(path: &Path) -> Result<Option<Self>, CoreError> {
        #[derive(Deserialize)]
        struct Version {
            version: u32,
        }
        let Some(bytes) = file::read_bytes(path)? else { return Ok(None) };
        let version: Version = serde_json::from_slice(&bytes).map_err(|_| file::damaged())?;
        if version.version > VERSION {
            return Err(file::newer());
        }
        serde_json::from_slice(&bytes).map(Some).map_err(|_| file::damaged())
    }

    fn write(&self, path: &Path) -> Result<(), CoreError> {
        file::put(path, &[&serde_json::to_vec(self).map_err(file::unwritable)?])
    }

    /// Everything `key` opens; `None` when it isn't this file's.
    fn keys(&self, key: Key) -> Result<Option<Keys>, CoreError> {
        if self.check.open(&key, &about("check", &self.id))?.is_none() {
            return Ok(None);
        }
        let earlier = self.earlier.iter().map(|old| {
            let opened = old.key.open(&key, &about("earlier", &old.id))?.ok_or_else(file::damaged)?;
            Ok((old.id.clone(), opened))
        });
        let earlier = earlier.collect::<Result<_, CoreError>>()?;
        Ok(Some(Keys { id: self.id.clone(), key, earlier }))
    }
}

impl Keys {
    fn seal(&self, path: &Path, project: &str, contents: &Contents) -> Result<Key, CoreError> {
        let (header, key) = SharedHeader::new(project, &self.id, &self.key)?;
        file::write(path, &Header::Shared(header), &key, &contents.to_bytes()?)?;
        Ok(key)
    }

    /// Opens a vault that is encrypted with the shared key, or with an earlier one: then it gets a new key.
    /// The caller holds its lock.
    fn open(&self, path: &Path, project: &str, sealed: &Sealed) -> Result<(Key, Contents), CoreError> {
        let Header::Shared(header) = &sealed.header else {
            return Err(CoreError::invalid("This project's secrets still have a password of their own."));
        };
        let is_current = header.shared == self.id;
        let earlier = || self.earlier.iter().find(|(id, _)| *id == header.shared).map(|(_, key)| key);
        let shared = if is_current { Some(&self.key) } else { earlier() };
        let key = header.open(shared.ok_or_else(changed)?)?;
        let contents = Contents::parse(&sealed.open(&key).ok_or_else(file::damaged)?)?;
        if is_current {
            return Ok((key, contents));
        }
        Ok((self.seal(path, project, &contents)?, contents))
    }
}

/// The key to every project's secrets, while the person has them open. Lock it when they are done, and the
/// vaults opened with it too.
#[derive(uniffi::Object)]
pub struct Vaults {
    folder: PathBuf,
    place: String,
    keys: Mutex<Option<Keys>>,
}

impl Vaults {
    fn new(folder: PathBuf, place: String, keys: Keys) -> Arc<Self> {
        Arc::new(Self { folder, place, keys: Mutex::new(Some(keys)) })
    }

    fn state(&self) -> MutexGuard<'_, Option<Keys>> {
        self.keys.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn remember_in(&self, items: &dyn Items) -> Result<(), CoreError> {
        items.write(Slot::Secrets, &self.place, self.state().as_ref().ok_or_else(locked)?.key.as_slice())
    }

    fn change_password_in(
        &self,
        items: &dyn Items,
        old: &Secret,
        new: &Secret,
        needs_key_file: bool,
    ) -> Result<String, CoreError> {
        let mut state = self.state();
        if state.is_none() {
            return Err(locked());
        }
        let path = self.folder.join(FILE_NAME);
        let _lock = lock_file(&path)?;
        let ring = KeyRing::read(&path)?.ok_or_else(changed)?;
        let key = ring.opened_by.open(&ring.id, old)?;
        let (keys, recovery) = renew(items, &path, &ring, key, new, needs_key_file)?;
        *state = Some(keys);
        Ok(recovery)
    }
}

/// Gives the key ring a new key for `secret`, and every vault too.
fn renew(
    items: &dyn Items,
    path: &Path,
    ring: &KeyRing,
    key: Key,
    secret: &Secret,
    needs_key_file: bool,
) -> Result<(Keys, String), CoreError> {
    let before = ring.keys(key)?.ok_or_else(file::damaged)?;
    let (ring, keys, recovery) = KeyRing::new(ring.place.clone(), secret, needs_key_file, Some(before))?;
    back_up(path)?;
    ring.write(path)?;
    // The password is a new one now: whatever fails from here, the person has to get the recovery key.
    let _ = back_up(path);
    let _ = update_remembered(items, &ring.place, &keys, needs_key_file);
    for vault in path.parent().and_then(|folder| vaults_in(folder).ok()).unwrap_or_default() {
        // One that can't be changed now opens with an earlier key, and changes then.
        let _ = renew_vault(&vault, &keys);
    }
    Ok((keys, recovery.to_text().to_string()))
}

/// Puts the new key in the place of a saved one. With a key file nothing is remembered: it would do without it.
fn update_remembered(items: &dyn Items, place: &str, keys: &Keys, needs_key_file: bool) -> Result<(), CoreError> {
    if needs_key_file {
        items.delete(Slot::Secrets, place)
    } else if matches!(items.read(Slot::Secrets, place)?, Found::Nothing) {
        Ok(())
    } else {
        items.write(Slot::Secrets, place, keys.key.as_slice())
    }
}

fn renew_vault(path: &Path, keys: &Keys) -> Result<(), CoreError> {
    let project = path.file_stem().and_then(|name| name.to_str()).ok_or_else(file::damaged)?;
    let _lock = lock_file(path)?;
    let Some(sealed) = Sealed::read(path, project)? else { return Ok(()) };
    if matches!(sealed.header, Header::Shared(_)) {
        keys.open(path, project, &sealed)?;
    }
    Ok(())
}

fn vaults_in(folder: &Path) -> Result<Vec<PathBuf>, CoreError> {
    let files = match std::fs::read_dir(folder) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        files => files?,
    };
    let paths = files.map(|file| Ok(file?.path())).collect::<Result<Vec<_>, CoreError>>()?;
    Ok(paths.into_iter().filter(|path| is_vault(path)).collect())
}

#[uniffi::export]
impl Vaults {
    /// Sets a new password and key file for every project's secrets, and returns the new recovery key.
    /// Vaults opened before have to be opened again.
    pub fn change_password(
        &self,
        old_password: String,
        old_key_file: Option<String>,
        new_password: String,
        new_key_file: Option<String>,
    ) -> Result<String, CoreError> {
        let (old, new) = (Zeroizing::new(old_password), Zeroizing::new(new_password));
        check_password(&new)?;
        let old = Secret::new(&old, old_key_file.as_deref().map(Path::new))?;
        let secret = Secret::new(&new, new_key_file.as_deref().map(Path::new))?;
        self.change_password_in(&SystemItems, &old, &secret, new_key_file.is_some())
    }

    /// Keeps the key in the system's password store, for `open_remembered_vaults`.
    pub fn remember(&self) -> Result<(), CoreError> {
        self.remember_in(&SystemItems)
    }

    /// Wipes the key from memory. Every later call is refused.
    pub fn lock(&self) {
        *self.state() = None;
    }
}

#[uniffi::export]
impl ProjectStore {
    pub fn vaults_status(&self) -> Result<VaultsStatus, CoreError> {
        let ring = self.key_ring()?;
        Ok(VaultsStatus {
            exists: ring.is_some(),
            needs_key_file: ring.is_some_and(|ring| ring.opened_by.needs_key_file),
        })
    }

    /// Sets the password for every project's secrets. `key_file` is a path to a file that is then needed too.
    pub fn create_vaults(&self, password: String, key_file: Option<String>) -> Result<NewVaults, CoreError> {
        let password = Zeroizing::new(password);
        check_password(&password)?;
        let folder = self.vaults_folder()?;
        file::make_folder(&folder)?;
        let path = folder.join(FILE_NAME);
        let _lock = lock_file(&path)?;
        if self.key_ring()?.is_some() {
            return Err(CoreError::invalid("The secrets have a password already."));
        }
        let secret = Secret::new(&password, key_file.as_deref().map(Path::new))?;
        let (ring, keys, recovery) = KeyRing::new(super::new_id(), &secret, key_file.is_some(), None)?;
        ring.write(&path)?;
        // Without this file no vault opens, so there is a second one from the start. The new recovery key has
        // to reach the person even when that fails; locking makes the copy then.
        let _ = back_up(&path);
        let recovery_key = recovery.to_text().to_string();
        Ok(NewVaults { vaults: Vaults::new(folder, ring.place, keys), recovery_key })
    }

    /// Like `create_vaults`, starting from a project whose vault has a password of its own. Nothing changes
    /// when `access` doesn't open it.
    pub fn create_vaults_from(
        &self,
        project_id: String,
        access: VaultAccess,
        password: String,
        key_file: Option<String>,
    ) -> Result<NewVaults, CoreError> {
        let key = self.own_key(&project_id, access)?;
        let new = self.create_vaults(password, key_file)?;
        // If that fails, the vault keeps its own password, and `adopt_vault` moves it later.
        let _ = self.adopt(&new.vaults, &project_id, &key);
        Ok(new)
    }

    pub fn open_vaults(&self, password: String, key_file: Option<String>) -> Result<Arc<Vaults>, CoreError> {
        let password = Zeroizing::new(password);
        let ring = self.key_ring()?.ok_or_else(missing)?;
        let key = ring.opened_by.open(&ring.id, &Secret::new(&password, key_file.as_deref().map(Path::new))?)?;
        let keys = ring.keys(key)?.ok_or_else(file::damaged)?;
        Ok(Vaults::new(self.vaults_folder()?, ring.place, keys))
    }

    /// Opens all secrets with the recovery key and sets a new password. The key file isn't needed, and there
    /// is a new recovery key.
    pub fn recover_vaults(
        &self,
        recovery_key: String,
        new_password: String,
        new_key_file: Option<String>,
    ) -> Result<NewVaults, CoreError> {
        self.recover_vaults_in(&SystemItems, recovery_key, new_password, new_key_file)
    }

    /// Whether `open_remembered_vaults` can open them, so the app can offer Touch ID.
    pub fn vaults_are_remembered(&self) -> bool {
        self.remembered_in(&SystemItems).is_ok_and(|found| found.is_some())
    }

    /// Opens all secrets with the key in the system's password store; `None` when there is none that fits.
    /// The caller makes sure first that it's the person who asks.
    pub fn open_remembered_vaults(&self) -> Result<Option<Arc<Vaults>>, CoreError> {
        self.remembered_in(&SystemItems)
    }

    /// Removes the key from the system's password store.
    pub fn forget_vaults(&self) -> Result<(), CoreError> {
        match self.key_ring()? {
            Some(ring) => SystemItems.delete(Slot::Secrets, &ring.place),
            None => Ok(()),
        }
    }

    /// Opens a project's vault, or starts one.
    pub fn project_vault(&self, vaults: Arc<Vaults>, project_id: String) -> Result<Arc<Vault>, CoreError> {
        let state = vaults.state();
        let keys = state.as_ref().ok_or_else(locked)?;
        if !self.projects(true)?.iter().any(|project| project.id == project_id) {
            return Err(CoreError::not_found(&project_id));
        }
        let path = self.vault_path(&project_id)?;
        let _lock = lock_file(&path)?;
        let (key, contents) = match Sealed::read(&path, &project_id)? {
            Some(sealed) => keys.open(&path, &project_id, &sealed)?,
            None => {
                let contents = Contents::default();
                (keys.seal(&path, &project_id, &contents)?, contents)
            }
        };
        Ok(Vault::new(path, project_id, key, contents))
    }

    /// Moves a vault that has a password of its own to the shared one, and opens it.
    pub fn adopt_vault(
        &self,
        vaults: Arc<Vaults>,
        project_id: String,
        access: VaultAccess,
    ) -> Result<Arc<Vault>, CoreError> {
        let key = self.own_key(&project_id, access)?;
        self.adopt(&vaults, &project_id, &key)
    }
}

impl ProjectStore {
    fn recover_vaults_in(
        &self,
        items: &dyn Items,
        recovery_key: String,
        new_password: String,
        new_key_file: Option<String>,
    ) -> Result<NewVaults, CoreError> {
        let (recovery_key, password) = (Zeroizing::new(recovery_key), Zeroizing::new(new_password));
        check_password(&password)?;
        let recovery = RecoveryKey::parse(&recovery_key)?;
        let secret = Secret::new(&password, new_key_file.as_deref().map(Path::new))?;
        let folder = self.vaults_folder()?;
        let path = folder.join(FILE_NAME);
        if self.key_ring()?.is_none() {
            return Err(missing());
        }
        let _lock = lock_file(&path)?;
        let ring = self.key_ring()?.ok_or_else(missing)?;
        let key = ring.opened_by.recover(&ring.id, &recovery)?;
        let (keys, recovery_key) = renew(items, &path, &ring, key, &secret, new_key_file.is_some())?;
        Ok(NewVaults { vaults: Vaults::new(folder, ring.place, keys), recovery_key })
    }

    fn key_ring(&self) -> Result<Option<KeyRing>, CoreError> {
        let folder = self.vaults_folder()?;
        let ring = KeyRing::read(&folder.join(FILE_NAME))?;
        if ring.is_none() {
            // A new one would shut out the vaults that need the lost one.
            for path in vaults_in(&folder)? {
                let project = path.file_stem().and_then(|name| name.to_str()).unwrap_or_default();
                let sealed = Sealed::read(&path, project);
                if sealed.is_ok_and(|sealed| sealed.is_some_and(|vault| matches!(vault.header, Header::Shared(_)))) {
                    return Err(CoreError::Storage {
                        message: "The file with the key to the secrets is missing. Restore all-projects.obkeys from a backup."
                            .to_string(),
                    });
                }
            }
        }
        Ok(ring)
    }

    fn remembered_in(&self, items: &dyn Items) -> Result<Option<Arc<Vaults>>, CoreError> {
        let Some(ring) = self.key_ring()? else { return Ok(None) };
        let Found::Key(saved) = items.read(Slot::Secrets, &ring.place)? else { return Ok(None) };
        let saved = Zeroizing::new(saved);
        let mut key = Key::default();
        if ring.opened_by.needs_key_file || saved.len() != key.len() {
            return Ok(None);
        }
        key.copy_from_slice(&saved);
        let Some(keys) = ring.keys(key)? else { return Ok(None) };
        Ok(Some(Vaults::new(self.vaults_folder()?, ring.place, keys)))
    }

    /// The key of a vault that has a password of its own.
    fn own_key(&self, project: &str, access: VaultAccess) -> Result<Key, CoreError> {
        let sealed = Sealed::read(&self.vault_path(project)?, project)?.ok_or_else(missing)?;
        let Header::Own(header) = &sealed.header else { return Err(changed()) };
        match access {
            VaultAccess::Password { password, key_file } => {
                let password = Zeroizing::new(password);
                header.open(&Secret::new(&password, key_file.as_deref().map(Path::new))?)
            }
            VaultAccess::RecoveryKey { recovery_key } => {
                header.recover(&RecoveryKey::parse(&Zeroizing::new(recovery_key))?)
            }
        }
    }

    fn adopt(&self, vaults: &Vaults, project: &str, key: &Key) -> Result<Arc<Vault>, CoreError> {
        let state = vaults.state();
        let keys = state.as_ref().ok_or_else(locked)?;
        let path = self.vault_path(project)?;
        let _lock = lock_file(&path)?;
        let sealed = Sealed::read(&path, project)?.ok_or_else(changed)?;
        let contents = Contents::parse(&sealed.open(key).ok_or_else(changed)?)?;
        back_up(&path)?;
        let key = keys.seal(&path, project, &contents)?;
        Ok(Vault::new(path, project.to_string(), key, contents))
    }
}

#[cfg(test)]
mod tests;
