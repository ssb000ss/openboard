//! What opens an encrypted store: a password, a recovery key, or the system's password store.
//!
//! The recovery key is the root: the store's key is derived from it, so it opens the store on its own,
//! whatever else is lost. The key file beside the store (`OpenBoard.sqlite.keys`) holds the store's key
//! encrypted with one derived from the password. Changing the password rewrites only that file.

use std::fs::{File, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::encryption::{self, StoreKey, encrypt_store};
use crate::error::CoreError;

const FILE_VERSION: u32 = 1;
const SHORTEST_PASSWORD: usize = 8;

/// Argon2id's cost for new passwords, saved with each one: 64 MiB and 3 passes.
const MEMORY_KIB: u32 = 64 * 1024;
const PASSES: u32 = 3;
/// The most a key file may ask for, so a damaged one can't use up the memory.
const MOST_MEMORY_KIB: u32 = 1024 * 1024;
const MOST_PASSES: u32 = 32;
/// The same for the copy in an export, which may come from anyone.
const MOST_MEMORY_KIB_IN_COPY: u32 = 256 * 1024;
const MOST_PASSES_IN_COPY: u32 = 8;

const RECOVERY_BYTES: usize = 20;
const RECOVERY_LETTERS: usize = RECOVERY_BYTES * 8 / 5;
/// Crockford's base 32: no I, L, O, or U, so nothing is misread.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Part of how a recovery key becomes the store's key. Changing any of these makes every recovery key
/// already written down useless. The cost is low because the recovery key itself can't be guessed.
const RECOVERY_SALT: &[u8] = b"openboard recovery key 1";
const RECOVERY_MEMORY_KIB: u32 = 1024;
const RECOVERY_PASSES: u32 = 1;

/// 160 random bits, written as `XXXX-XXXX-…` (8 groups). Shown once and never saved.
pub struct RecoveryKey(Zeroizing<[u8; RECOVERY_BYTES]>);

impl RecoveryKey {
    pub(crate) fn generate() -> Result<Self, CoreError> {
        let mut key = Self(Zeroizing::new([0; RECOVERY_BYTES]));
        fill_random(key.0.as_mut_slice())?;
        Ok(key)
    }

    /// Reads a key as people type it: any case, with or without dashes, O for 0, and I or L for 1.
    pub fn parse(text: &str) -> Result<Self, CoreError> {
        let wrong = || CoreError::invalid("That isn't a recovery key. It has 8 groups of 4 letters and digits.");
        let mut key = Self(Zeroizing::new([0; RECOVERY_BYTES]));
        let mut letters = 0;
        for letter in text.chars().filter(|letter| !letter.is_whitespace() && *letter != '-') {
            let letter = match letter.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            };
            let value = ALPHABET.iter().position(|known| char::from(*known) == letter).ok_or_else(wrong)?;
            if letters == RECOVERY_LETTERS {
                return Err(wrong());
            }
            for bit in 0..5 {
                if value & (0b10000 >> bit) != 0 {
                    let at = letters * 5 + bit;
                    key.0[at / 8] |= 0b1000_0000 >> (at % 8);
                }
            }
            letters += 1;
        }
        if letters == RECOVERY_LETTERS { Ok(key) } else { Err(wrong()) }
    }

    /// The text to show and to write down.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(String::with_capacity(RECOVERY_LETTERS + RECOVERY_LETTERS / 4));
        for letter in 0..RECOVERY_LETTERS {
            if letter > 0 && letter % 4 == 0 {
                text.push('-');
            }
            let value = (letter * 5..letter * 5 + 5)
                .fold(0, |value, at| (value << 1) | usize::from((self.0[at / 8] >> (7 - at % 8)) & 1));
            text.push(char::from(ALPHABET[value]));
        }
        text
    }

    /// A key for something other than a store. `purpose` must never change for keys already written down.
    pub(crate) fn key_for(&self, purpose: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
        derive(self.0.as_slice(), purpose, RECOVERY_MEMORY_KIB, RECOVERY_PASSES)
    }

    fn store_key(&self) -> Result<StoreKey, CoreError> {
        let key = derive(self.0.as_slice(), RECOVERY_SALT, RECOVERY_MEMORY_KIB, RECOVERY_PASSES)?;
        StoreKey::from_bytes(key.as_slice())
    }
}

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryKey(..)")
    }
}

/// A store that was just protected.
#[derive(Debug)]
pub struct ProtectedStore {
    pub key: StoreKey,
    /// To show now: it can't be shown again.
    pub recovery: RecoveryKey,
    /// The unencrypted original, to delete once the user agrees.
    pub unencrypted_copy: PathBuf,
}

/// Encrypts the store at `path` and protects it with `password`.
pub fn protect_store(path: &str, password: &str) -> Result<ProtectedStore, CoreError> {
    check_password(password)?;
    let _lock = KeyLock::take(path)?;
    // Before the key file is written: the one of an encrypted store must never be replaced here.
    if encryption::is_encrypted(path)? {
        return Err(CoreError::invalid("The data file is already encrypted."));
    }
    let recovery = RecoveryKey::generate()?;
    let key = recovery.store_key()?;
    // First the key file, so there is no moment when the store is encrypted and the password isn't saved.
    KeyFile::new(&key, password)?.write(path)?;
    match encrypt_store(path, &key) {
        Ok(unencrypted_copy) => Ok(ProtectedStore { key, recovery, unencrypted_copy }),
        Err(error) => {
            if let Ok(false) = encryption::is_encrypted(path) {
                std::fs::remove_file(key_file(path))?;
            }
            Err(error)
        }
    }
}

/// The store's key, for the right password.
pub fn unlock_store(path: &str, password: &str) -> Result<StoreKey, CoreError> {
    KeyFile::read(path)?.open(password)
}

pub fn change_password(path: &str, old: &str, new: &str) -> Result<(), CoreError> {
    check_password(new)?;
    let _lock = KeyLock::take(path)?;
    let file = KeyFile::read(path)?;
    let key = file.open(old)?;
    file.with_password(&key, new)?.write(path)
}

/// Sets a new password with the recovery key, also when the key file is missing or damaged.
pub fn recover_store(path: &str, recovery: &str, new_password: &str) -> Result<StoreKey, CoreError> {
    check_password(new_password)?;
    let key = RecoveryKey::parse(recovery)?.store_key()?;
    let _lock = KeyLock::take(path)?;
    if !encryption::opens(path, &key)? {
        return Err(CoreError::invalid("This recovery key belongs to other data."));
    }
    let file = match KeyFile::read(path) {
        Ok(file) => file.with_password(&key, new_password)?,
        Err(_) => KeyFile::new(&key, new_password)?,
    };
    file.write(path)?;
    Ok(key)
}

/// Removes the key file, once the store isn't encrypted any more.
pub(crate) fn forget_password(path: &str) -> Result<(), CoreError> {
    let _lock = KeyLock::take(path)?;
    if encryption::is_encrypted(path)? {
        return Err(CoreError::invalid("The data file is still encrypted."));
    }
    Ok(std::fs::remove_file(key_file(path))?)
}

/// The name of the store's key in the system's password store. It stays when the password changes.
pub(crate) fn store_id(path: &str) -> Result<String, CoreError> {
    Ok(KeyFile::read(path)?.id)
}

#[derive(Serialize, Deserialize)]
struct KeyFile {
    version: u32,
    id: String,
    memory_kib: u32,
    passes: u32,
    salt: String,
    nonce: String,
    /// The store's key, encrypted with the one derived from the password.
    key: String,
}

impl KeyFile {
    fn new(key: &StoreKey, password: &str) -> Result<Self, CoreError> {
        Self::sealed(uuid::Uuid::new_v4().to_string(), key, password)
    }

    fn with_password(&self, key: &StoreKey, password: &str) -> Result<Self, CoreError> {
        Self::sealed(self.id.clone(), key, password)
    }

    fn sealed(id: String, key: &StoreKey, password: &str) -> Result<Self, CoreError> {
        let (mut salt, mut nonce) = ([0; 16], [0; 24]);
        fill_random(&mut salt)?;
        fill_random(&mut nonce)?;
        let wrapping = derive(password.as_bytes(), &salt, MEMORY_KIB, PASSES)?;
        let about = about(&id);
        let sealed = XChaCha20Poly1305::new((&*wrapping).into())
            .encrypt(&XNonce::from(nonce), Payload { msg: key.as_bytes(), aad: about.as_bytes() })
            .map_err(|_| CoreError::Storage { message: "Couldn't encrypt the key.".to_string() })?;
        Ok(Self {
            version: FILE_VERSION,
            id,
            memory_kib: MEMORY_KIB,
            passes: PASSES,
            salt: to_hex(&salt),
            nonce: to_hex(&nonce),
            key: to_hex(&sealed),
        })
    }

    fn open(&self, password: &str) -> Result<StoreKey, CoreError> {
        if self.memory_kib > MOST_MEMORY_KIB || self.passes > MOST_PASSES {
            return Err(damaged());
        }
        let salt = from_hex(&self.salt).filter(|salt| salt.len() == 16).ok_or_else(damaged)?;
        let nonce: [u8; 24] = from_hex(&self.nonce).and_then(|nonce| nonce.try_into().ok()).ok_or_else(damaged)?;
        let sealed = from_hex(&self.key).ok_or_else(damaged)?;
        let wrapping = derive(password.as_bytes(), &salt, self.memory_kib, self.passes)?;
        let key = XChaCha20Poly1305::new((&*wrapping).into())
            .decrypt(&XNonce::from(nonce), Payload { msg: &sealed, aad: about(&self.id).as_bytes() })
            .map_err(|_| CoreError::invalid("Wrong password."))?;
        StoreKey::from_bytes(&Zeroizing::new(key))
    }

    fn read(path: &str) -> Result<Self, CoreError> {
        let text = std::fs::read(key_file(path)).map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => {
                CoreError::Storage { message: "The key file is missing. Use the recovery key.".to_string() }
            }
            _ => error.into(),
        })?;
        let file: Self = serde_json::from_slice(&text).map_err(|_| damaged())?;
        if file.version > FILE_VERSION {
            return Err(CoreError::Storage { message: "The key file was written by a newer OpenBoard.".to_string() });
        }
        Ok(file)
    }

    /// Replaces the key file in one step: a crash leaves the old one or the new one.
    fn write(&self, path: &str) -> Result<(), CoreError> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|error| CoreError::Storage { message: format!("Couldn't write the key file: {error}") })?;
        let new = with_suffix(path, ".keys.new");
        let mut options = File::options();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&new)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&new, key_file(path))?;
        // The rename itself reaches the disk with the folder. Windows can't open one to do that.
        #[cfg(unix)]
        if let Some(folder) = Path::new(path).parent().filter(|folder| !folder.as_os_str().is_empty()) {
            File::open(folder)?.sync_all()?;
        }
        Ok(())
    }
}

/// Keeps two processes from changing the key file at once. Freed when dropped, or when the process ends.
struct KeyLock(#[allow(dead_code)] File);

impl KeyLock {
    fn take(path: &str) -> Result<Self, CoreError> {
        if !Path::new(path).exists() {
            return Err(CoreError::invalid(format!("No OpenBoard data at {path}.")));
        }
        let file = File::options().write(true).create(true).truncate(false).open(with_suffix(path, ".keys.lock"))?;
        match file.try_lock() {
            Ok(()) => Ok(Self(file)),
            Err(TryLockError::WouldBlock) => {
                Err(CoreError::invalid("Another OpenBoard is changing the password. Try again in a moment."))
            }
            Err(TryLockError::Error(error)) => Err(error.into()),
        }
    }
}

fn check_password(password: &str) -> Result<(), CoreError> {
    if password.chars().count() < SHORTEST_PASSWORD {
        return Err(CoreError::invalid(format!("The password needs at least {SHORTEST_PASSWORD} characters.")));
    }
    Ok(())
}

/// A key for another purpose, derived from the store's. The store's key is random, so this costs next to
/// nothing. `purpose` must never change for files already written.
pub(crate) fn derived(key: &StoreKey, purpose: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    derive(key.as_bytes(), purpose, Params::MIN_M_COST, 1)
}

/// The key file as an export carries it, empty when it's missing: the recovery key still opens the export.
pub(crate) fn key_file_copy(path: &str) -> Result<Vec<u8>, CoreError> {
    match std::fs::read(key_file(path)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        read => Ok(read?),
    }
}

/// The store's key from `keys`, a copy of its key file, for the password or the recovery key. `fits` says
/// whether a key is the right one.
pub(crate) fn open_key_copy(
    keys: &[u8],
    secret: &str,
    fits: impl Fn(&StoreKey) -> Result<bool, CoreError>,
) -> Result<StoreKey, CoreError> {
    if let Ok(recovery) = RecoveryKey::parse(secret) {
        let key = recovery.store_key()?;
        if fits(&key)? {
            return Ok(key);
        }
    }
    let wrong = || CoreError::invalid("Wrong password or recovery key.");
    let file: KeyFile = serde_json::from_slice(keys).map_err(|_| wrong())?;
    if file.memory_kib > MOST_MEMORY_KIB_IN_COPY || file.passes > MOST_PASSES_IN_COPY {
        return Err(CoreError::Storage { message: "The file's password asks for too much memory.".to_string() });
    }
    let key = file.open(secret).map_err(|_| wrong())?;
    if fits(&key)? { Ok(key) } else { Err(wrong()) }
}

pub(crate) fn derive(
    secret: &[u8],
    salt: &[u8],
    memory_kib: u32,
    passes: u32,
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let params = Params::new(memory_kib, passes, 1, Some(32)).map_err(|_| damaged())?;
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(secret, salt, key.as_mut_slice())
        .map_err(|error| CoreError::Storage { message: format!("Couldn't derive a key: {error}") })?;
    Ok(key)
}

/// Ties the encrypted key to its file, so one from another file or for another purpose isn't accepted.
fn about(id: &str) -> String {
    format!("openboard store key, password, {id}")
}

fn damaged() -> CoreError {
    CoreError::Storage { message: "The key file is damaged. Use the recovery key.".to_string() }
}

pub(crate) fn fill_random(bytes: &mut [u8]) -> Result<(), CoreError> {
    getrandom::fill(bytes).map_err(|error| CoreError::Storage { message: format!("Couldn't make a key: {error}") })
}

fn key_file(path: &str) -> PathBuf {
    with_suffix(path, ".keys")
}

fn with_suffix(path: &str, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{path}{suffix}"))
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.bytes().all(|byte| byte.is_ascii_hexdigit()) || !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProjectStore;

    const PASSWORD: &str = "верный пароль 1";

    struct Folder(PathBuf);

    impl Folder {
        fn with_store() -> Self {
            let folder = Self(std::env::temp_dir().join(format!("openboard-keys-{}", uuid::Uuid::new_v4())));
            ProjectStore::open(folder.store()).unwrap().create_project("Kept".to_string()).unwrap();
            folder
        }

        fn store(&self) -> String {
            self.0.join("OpenBoard.sqlite").to_string_lossy().into_owned()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn assert_opens(path: &str, key: &StoreKey) {
        let store = ProjectStore::open_encrypted(path, key).unwrap();
        assert_eq!(store.projects(true).unwrap()[0].name, "Kept");
    }

    #[test]
    fn a_protected_store_opens_with_its_password_only() {
        let folder = Folder::with_store();
        let protected = protect_store(&folder.store(), PASSWORD).unwrap();
        assert_opens(&folder.store(), &protected.key);
        assert_opens(&folder.store(), &unlock_store(&folder.store(), PASSWORD).unwrap());
        let wrong = unlock_store(&folder.store(), "неверный пароль").unwrap_err();
        assert_eq!(wrong.to_string(), "Wrong password.");
        assert!(protected.unencrypted_copy.exists());
    }

    #[test]
    fn the_key_file_gives_nothing_away() {
        let folder = Folder::with_store();
        let protected = protect_store(&folder.store(), PASSWORD).unwrap();
        let text = std::fs::read_to_string(key_file(&folder.store())).unwrap();
        assert!(!text.contains(PASSWORD));
        assert!(!text.contains(&to_hex(protected.key.as_bytes())));
        assert!(!text.contains(protected.recovery.to_text().as_str()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(key_file(&folder.store())).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn changing_the_password_keeps_the_key_and_the_id() {
        let folder = Folder::with_store();
        let protected = protect_store(&folder.store(), PASSWORD).unwrap();
        let id = store_id(&folder.store()).unwrap();
        assert!(change_password(&folder.store(), "неверный пароль", "another password").is_err());
        change_password(&folder.store(), PASSWORD, "another password").unwrap();
        assert!(unlock_store(&folder.store(), PASSWORD).is_err());
        let key = unlock_store(&folder.store(), "another password").unwrap();
        assert_eq!(key.as_bytes(), protected.key.as_bytes());
        assert_eq!(store_id(&folder.store()).unwrap(), id);
    }

    #[test]
    fn the_recovery_key_works_without_the_key_file() {
        let folder = Folder::with_store();
        let recovery = protect_store(&folder.store(), PASSWORD).unwrap().recovery.to_text();
        std::fs::remove_file(key_file(&folder.store())).unwrap();
        assert!(unlock_store(&folder.store(), PASSWORD).unwrap_err().to_string().contains("recovery key"));
        let typed = recovery.to_lowercase().replace('-', " ").replace('0', "o").replace('1', "l");
        assert_opens(&folder.store(), &recover_store(&folder.store(), &typed, "new password").unwrap());
        assert_opens(&folder.store(), &unlock_store(&folder.store(), "new password").unwrap());
    }

    #[test]
    fn another_recovery_key_changes_nothing() {
        let folder = Folder::with_store();
        protect_store(&folder.store(), PASSWORD).unwrap();
        let other = RecoveryKey::generate().unwrap().to_text();
        assert!(recover_store(&folder.store(), &other, "new password").is_err());
        assert!(recover_store(&folder.store(), "ABCD-1234", "new password").is_err());
        assert!(unlock_store(&folder.store(), PASSWORD).is_ok());
    }

    #[test]
    fn protecting_twice_keeps_the_first_password() {
        let folder = Folder::with_store();
        protect_store(&folder.store(), PASSWORD).unwrap();
        assert!(protect_store(&folder.store(), "second password").is_err());
        assert_opens(&folder.store(), &unlock_store(&folder.store(), PASSWORD).unwrap());
    }

    #[test]
    fn a_failed_try_leaves_an_unprotected_store_and_no_key_file() {
        let folder = Folder::with_store();
        let open = ProjectStore::open(folder.store()).unwrap();
        assert!(protect_store(&folder.store(), PASSWORD).is_err());
        drop(open);
        assert!(!key_file(&folder.store()).exists());
        assert!(ProjectStore::open(folder.store()).is_ok());
        assert!(protect_store(&folder.store(), "short").is_err());
    }

    #[test]
    fn a_damaged_key_file_is_reported_and_not_obeyed() {
        let folder = Folder::with_store();
        protect_store(&folder.store(), PASSWORD).unwrap();
        let text = std::fs::read_to_string(key_file(&folder.store())).unwrap();
        let huge = text.replace(&format!("\"memory_kib\": {MEMORY_KIB}"), "\"memory_kib\": 4000000000");
        assert_ne!(huge, text);
        for broken in [huge.as_str(), "{", "", &text.replace("\"nonce\": \"", "\"nonce\": \"яя")] {
            std::fs::write(key_file(&folder.store()), broken).unwrap();
            let error = unlock_store(&folder.store(), PASSWORD).unwrap_err();
            assert!(error.to_string().contains("damaged"), "{error}");
        }
    }

    #[test]
    fn only_one_process_changes_the_key_file_at_a_time() {
        let folder = Folder::with_store();
        let lock = KeyLock::take(&folder.store()).unwrap();
        assert!(protect_store(&folder.store(), PASSWORD).is_err());
        drop(lock);
        assert!(protect_store(&folder.store(), PASSWORD).is_ok());
    }

    /// Fixed values: if this fails, recovery keys people wrote down have stopped working.
    #[test]
    fn a_recovery_key_always_gives_the_same_store_key() {
        let key = RecoveryKey::parse("0123-4567-89AB-CDEF-GHJK-MNPQ-RSTV-WXYZ").unwrap();
        assert_eq!(key.to_text().as_str(), "0123-4567-89AB-CDEF-GHJK-MNPQ-RSTV-WXYZ");
        assert_eq!(
            to_hex(key.store_key().unwrap().as_bytes()),
            "d11d6dca5ee1f24ed8bcdd9de13e4ee201ec59e13c1b8b9cc8dd80d90b2020e8"
        );
    }

    #[test]
    fn keys_are_never_printed() {
        let folder = Folder::with_store();
        let protected = protect_store(&folder.store(), PASSWORD).unwrap();
        let printed = format!("{protected:?}");
        assert!(printed.contains("StoreKey(..)") && printed.contains("RecoveryKey(..)"), "{printed}");
    }
}
