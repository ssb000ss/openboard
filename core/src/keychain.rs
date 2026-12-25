//! The store's key in the system's password store (the Keychain, Windows Credential Manager, or Secret
//! Service), so unlocking doesn't always need the password. Each store has an item of its own, named by
//! the id in its key file. The key is never put anywhere else: without a password store there is only
//! the password.

#[cfg(target_os = "macos")]
use security_framework::{os::macos::keychain::SecKeychain, passwords};
use zeroize::Zeroizing;

use crate::encryption::StoreKey;
use crate::error::CoreError;
use crate::keys::store_id;

/// What a saved key is for. Each has an item of its own.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Slot {
    /// Kept while the app is locked, to unlock it without the password.
    Remembered,
    /// Kept only while the app is unlocked, for the `openboard` command and agents.
    Unlocked,
}

impl Slot {
    fn service(self) -> &'static str {
        match self {
            Slot::Remembered => "OpenBoard data",
            Slot::Unlocked => "OpenBoard data (unlocked)",
        }
    }
}

/// `errSecItemNotFound`, `errSecAuthFailed`, `errSecInteractionNotAllowed`, and `errSecInvalidOwnerEdit`.
#[cfg(target_os = "macos")]
const NOT_FOUND: i32 = -25300;
#[cfg(target_os = "macos")]
const AUTH_FAILED: i32 = -25293;
#[cfg(target_os = "macos")]
const WOULD_PROMPT: i32 = -25308;
#[cfg(target_os = "macos")]
const OTHER_OWNER: i32 = -25244;

/// Where the items live: the system's password store, or a stand-in in tests.
pub(crate) trait Items: Send + Sync {
    /// `None` when there is no item, or none this program may read.
    fn read(&self, slot: Slot, id: &str) -> Result<Option<Vec<u8>>, CoreError>;
    /// Replaces the item, whoever made it.
    fn write(&self, slot: Slot, id: &str, key: &[u8]) -> Result<(), CoreError>;
    fn delete(&self, slot: Slot, id: &str) -> Result<(), CoreError>;
}

pub(crate) struct SystemItems;

/// macOS lets only the program that made an item read it. Without an Apple developer certificate that
/// means this exact build: after an update the item is there but closed, and reading it would ask for
/// the login password. So prompts are off (an agent's command must never show one), a closed item
/// counts as none, and saving the key again replaces the item instead of changing it.
#[cfg(target_os = "macos")]
impl Items for SystemItems {
    fn read(&self, slot: Slot, id: &str) -> Result<Option<Vec<u8>>, CoreError> {
        let _quiet = SecKeychain::disable_user_interaction().map_err(failed)?;
        match passwords::get_generic_password(slot.service(), id) {
            Ok(key) => Ok(Some(key)),
            Err(error) if [NOT_FOUND, AUTH_FAILED, WOULD_PROMPT].contains(&error.code()) => Ok(None),
            Err(error) => Err(failed(error)),
        }
    }

    fn write(&self, slot: Slot, id: &str, key: &[u8]) -> Result<(), CoreError> {
        self.delete(slot, id)?;
        let _quiet = SecKeychain::disable_user_interaction().map_err(failed)?;
        passwords::set_generic_password(slot.service(), id, key).map_err(failed)
    }

    fn delete(&self, slot: Slot, id: &str) -> Result<(), CoreError> {
        let _quiet = SecKeychain::disable_user_interaction().map_err(failed)?;
        match passwords::delete_generic_password(slot.service(), id) {
            Err(error) if error.code() == OTHER_OWNER => delete_with_system_tool(slot, id),
            Err(error) if error.code() != NOT_FOUND => Err(failed(error)),
            _ => Ok(()),
        }
    }
}

/// An item an earlier build made can't be deleted by this one, but it can by the system's own tool.
/// It gets the item's name only.
#[cfg(target_os = "macos")]
fn delete_with_system_tool(slot: Slot, id: &str) -> Result<(), CoreError> {
    let output = std::process::Command::new("/usr/bin/security")
        .args(["delete-generic-password", "-s", slot.service(), "-a", id])
        .stdin(std::process::Stdio::null())
        .output()?;
    if output.status.success() { Ok(()) } else { Err(failed(String::from_utf8_lossy(&output.stderr).trim())) }
}

#[cfg(not(target_os = "macos"))]
impl Items for SystemItems {
    fn read(&self, slot: Slot, id: &str) -> Result<Option<Vec<u8>>, CoreError> {
        match keyring::Entry::new(slot.service(), id).and_then(|entry| entry.get_secret()) {
            Ok(key) => Ok(Some(key)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(failed(error)),
        }
    }

    fn write(&self, slot: Slot, id: &str, key: &[u8]) -> Result<(), CoreError> {
        keyring::Entry::new(slot.service(), id).and_then(|entry| entry.set_secret(key)).map_err(failed)
    }

    fn delete(&self, slot: Slot, id: &str) -> Result<(), CoreError> {
        match keyring::Entry::new(slot.service(), id).and_then(|entry| entry.delete_credential()) {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(failed(error)),
        }
    }
}

/// Saves the key of the store at `path`.
pub(crate) fn write(items: &dyn Items, slot: Slot, path: &str, key: &StoreKey) -> Result<(), CoreError> {
    items.write(slot, &store_id(path)?, key.as_bytes())
}

/// The saved key of the store at `path`, or `None` when there is none to read: ask for the password then.
pub(crate) fn read(items: &dyn Items, slot: Slot, path: &str) -> Result<Option<StoreKey>, CoreError> {
    let key = items.read(slot, &store_id(path)?)?.map(Zeroizing::new);
    key.map(|key| StoreKey::from_bytes(&key)).transpose()
}

/// Removes the saved key; the password and the recovery key still open the store.
pub(crate) fn delete(items: &dyn Items, slot: Slot, path: &str) -> Result<(), CoreError> {
    items.delete(slot, &store_id(path)?)
}

fn failed(error: impl std::fmt::Display) -> CoreError {
    CoreError::Storage { message: format!("The system's password store didn't answer: {error}") }
}

#[cfg(test)]
type Saved = std::collections::HashMap<(Slot, String), Vec<u8>>;

/// A stand-in for the system's password store. Clones share their items.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct FakeItems(std::sync::Arc<std::sync::Mutex<Saved>>);

#[cfg(test)]
impl FakeItems {
    pub fn is_empty(&self) -> bool {
        self.0.lock().unwrap().is_empty()
    }
}

#[cfg(test)]
impl Items for FakeItems {
    fn read(&self, slot: Slot, id: &str) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self.0.lock().unwrap().get(&(slot, id.to_string())).cloned())
    }

    fn write(&self, slot: Slot, id: &str, key: &[u8]) -> Result<(), CoreError> {
        self.0.lock().unwrap().insert((slot, id.to_string()), key.to_vec());
        Ok(())
    }

    fn delete(&self, slot: Slot, id: &str) -> Result<(), CoreError> {
        self.0.lock().unwrap().remove(&(slot, id.to_string()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ProjectStore, change_password, protect_store};

    #[test]
    fn a_saved_key_outlives_a_password_change_until_it_is_deleted() {
        let root = std::env::temp_dir().join(format!("openboard-keychain-{}", uuid::Uuid::new_v4()));
        let path = root.join("OpenBoard.sqlite").to_string_lossy().into_owned();
        drop(ProjectStore::open(path.clone()).unwrap());
        let items = FakeItems::default();
        // Without a key file there is no item to name.
        assert!(read(&items, Slot::Remembered, &path).is_err());
        let key = protect_store(&path, "first password").unwrap().key;

        assert!(read(&items, Slot::Remembered, &path).unwrap().is_none());
        write(&items, Slot::Remembered, &path, &key).unwrap();
        assert!(read(&items, Slot::Unlocked, &path).unwrap().is_none());
        change_password(&path, "first password", "second password").unwrap();
        let found = read(&items, Slot::Remembered, &path).unwrap().unwrap();
        assert!(ProjectStore::open_encrypted(&path, &found).is_ok());

        delete(&items, Slot::Remembered, &path).unwrap();
        delete(&items, Slot::Remembered, &path).unwrap();
        assert!(read(&items, Slot::Remembered, &path).unwrap().is_none());
        std::fs::remove_dir_all(root).unwrap();
    }
}
