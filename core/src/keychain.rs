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

const SERVICE: &str = "OpenBoard data";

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
trait Items {
    /// `None` when there is no item, or none this program may read.
    fn read(&self, id: &str) -> Result<Option<Vec<u8>>, CoreError>;
    /// Replaces the item, whoever made it.
    fn write(&self, id: &str, key: &[u8]) -> Result<(), CoreError>;
    fn delete(&self, id: &str) -> Result<(), CoreError>;
}

struct SystemItems;

/// macOS lets only the program that made an item read it. Without an Apple developer certificate that
/// means this exact build: after an update the item is there but closed, and reading it would ask for
/// the login password. So prompts are off (an agent's command must never show one), a closed item
/// counts as none, and saving the key again replaces the item instead of changing it.
#[cfg(target_os = "macos")]
impl Items for SystemItems {
    fn read(&self, id: &str) -> Result<Option<Vec<u8>>, CoreError> {
        let _quiet = SecKeychain::disable_user_interaction().map_err(failed)?;
        match passwords::get_generic_password(SERVICE, id) {
            Ok(key) => Ok(Some(key)),
            Err(error) if [NOT_FOUND, AUTH_FAILED, WOULD_PROMPT].contains(&error.code()) => Ok(None),
            Err(error) => Err(failed(error)),
        }
    }

    fn write(&self, id: &str, key: &[u8]) -> Result<(), CoreError> {
        self.delete(id)?;
        let _quiet = SecKeychain::disable_user_interaction().map_err(failed)?;
        passwords::set_generic_password(SERVICE, id, key).map_err(failed)
    }

    fn delete(&self, id: &str) -> Result<(), CoreError> {
        let _quiet = SecKeychain::disable_user_interaction().map_err(failed)?;
        match passwords::delete_generic_password(SERVICE, id) {
            Err(error) if error.code() == OTHER_OWNER => delete_with_system_tool(id),
            Err(error) if error.code() != NOT_FOUND => Err(failed(error)),
            _ => Ok(()),
        }
    }
}

/// An item an earlier build made can't be deleted by this one, but it can by the system's own tool.
/// It gets the item's name only.
#[cfg(target_os = "macos")]
fn delete_with_system_tool(id: &str) -> Result<(), CoreError> {
    let output = std::process::Command::new("/usr/bin/security")
        .args(["delete-generic-password", "-s", SERVICE, "-a", id])
        .stdin(std::process::Stdio::null())
        .output()?;
    if output.status.success() { Ok(()) } else { Err(failed(String::from_utf8_lossy(&output.stderr).trim())) }
}

#[cfg(not(target_os = "macos"))]
impl Items for SystemItems {
    fn read(&self, id: &str) -> Result<Option<Vec<u8>>, CoreError> {
        match keyring::Entry::new(SERVICE, id).and_then(|entry| entry.get_secret()) {
            Ok(key) => Ok(Some(key)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(failed(error)),
        }
    }

    fn write(&self, id: &str, key: &[u8]) -> Result<(), CoreError> {
        keyring::Entry::new(SERVICE, id).and_then(|entry| entry.set_secret(key)).map_err(failed)
    }

    fn delete(&self, id: &str) -> Result<(), CoreError> {
        match keyring::Entry::new(SERVICE, id).and_then(|entry| entry.delete_credential()) {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(failed(error)),
        }
    }
}

/// Saves the key of the store at `path`.
pub fn remember_key(path: &str, key: &StoreKey) -> Result<(), CoreError> {
    remember(&SystemItems, path, key)
}

/// The saved key of the store at `path`, or `None` when there is none to read: ask for the password then.
pub fn remembered_key(path: &str) -> Result<Option<StoreKey>, CoreError> {
    remembered(&SystemItems, path)
}

/// Removes the saved key; the password and the recovery key still open the store.
pub fn forget_key(path: &str) -> Result<(), CoreError> {
    forget(&SystemItems, path)
}

fn remember(items: &dyn Items, path: &str, key: &StoreKey) -> Result<(), CoreError> {
    items.write(&store_id(path)?, key.as_bytes())
}

fn remembered(items: &dyn Items, path: &str) -> Result<Option<StoreKey>, CoreError> {
    let key = items.read(&store_id(path)?)?.map(Zeroizing::new);
    key.map(|key| StoreKey::from_bytes(&key)).transpose()
}

fn forget(items: &dyn Items, path: &str) -> Result<(), CoreError> {
    items.delete(&store_id(path)?)
}

fn failed(error: impl std::fmt::Display) -> CoreError {
    CoreError::Storage { message: format!("The system's password store didn't answer: {error}") }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;

    use super::*;
    use crate::{ProjectStore, change_password, protect_store};

    #[derive(Default)]
    struct FakeItems(RefCell<HashMap<String, Vec<u8>>>);

    impl Items for FakeItems {
        fn read(&self, id: &str) -> Result<Option<Vec<u8>>, CoreError> {
            Ok(self.0.borrow().get(id).cloned())
        }

        fn write(&self, id: &str, key: &[u8]) -> Result<(), CoreError> {
            self.0.borrow_mut().insert(id.to_string(), key.to_vec());
            Ok(())
        }

        fn delete(&self, id: &str) -> Result<(), CoreError> {
            self.0.borrow_mut().remove(id);
            Ok(())
        }
    }

    #[test]
    fn a_remembered_key_outlives_a_password_change_until_it_is_forgotten() {
        let root = std::env::temp_dir().join(format!("openboard-keychain-{}", uuid::Uuid::new_v4()));
        let path = root.join("OpenBoard.sqlite").to_string_lossy().into_owned();
        drop(ProjectStore::open(path.clone()).unwrap());
        let items = FakeItems::default();
        // Without a key file there is no item to name.
        assert!(remembered(&items, &path).is_err());
        let key = protect_store(&path, "first password").unwrap().key;

        assert!(remembered(&items, &path).unwrap().is_none());
        remember(&items, &path, &key).unwrap();
        change_password(&path, "first password", "second password").unwrap();
        let found = remembered(&items, &path).unwrap().unwrap();
        assert!(ProjectStore::open_encrypted(&path, &found).is_ok());

        forget(&items, &path).unwrap();
        forget(&items, &path).unwrap();
        assert!(remembered(&items, &path).unwrap().is_none());
        std::fs::remove_dir_all(root).unwrap();
    }
}
