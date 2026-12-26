//! The vault's file: a readable header, then everything else encrypted.
//!
//! The contents are encrypted with a random key (XChaCha20-Poly1305). The header holds that key, encrypted
//! with the one all projects share (`shared.rs`), or in older files twice: under one derived from a password
//! and a key file (Argon2id), and under one derived from a recovery key. The whole header is authenticated with the contents, so nothing in it can be changed
//! unnoticed. Contents are padded, so their size says little about them.

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::keys::{self, RecoveryKey, fill_random, from_hex, to_hex};
use crate::sealed;

const MAGIC: &[u8; 8] = b"OBVAULT1";
const VERSION: u32 = 2;
const NONCE_BYTES: usize = 24;
/// Argon2id's cost, saved with each vault: 256 MiB and 4 passes, about a second.
#[cfg(not(test))]
const MEMORY_KIB: u32 = 256 * 1024;
#[cfg(test)]
const MEMORY_KIB: u32 = 1024;
const PASSES: u32 = 4;
/// The most a file may ask for, so a damaged one can't use up the memory.
const MOST_MEMORY_KIB: u32 = 1024 * 1024;
const MOST_PASSES: u32 = 32;
const MOST_HEADER_BYTES: usize = 16 * 1024;
const MOST_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MOST_KEY_FILE_BYTES: u64 = 1024 * 1024;
const PADDING: usize = 4096;
/// Changing this makes every vault's recovery key useless.
const RECOVERY_PURPOSE: &[u8] = b"openboard vault recovery 1";

pub(super) type Key = Zeroizing<[u8; 32]>;

/// What a person opens a vault with.
pub(super) struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    /// The password's length goes first, so no other split of the same bytes gives the same secret.
    pub fn new(password: &str, key_file: Option<&Path>) -> Result<Self, CoreError> {
        let key_file = key_file.map(read_key_file).transpose()?.unwrap_or_default();
        let mut secret = Zeroizing::new(Vec::with_capacity(8 + password.len() + key_file.len()));
        secret.extend_from_slice(&(password.len() as u64).to_le_bytes());
        secret.extend_from_slice(password.as_bytes());
        secret.extend_from_slice(&key_file);
        Ok(Self(secret))
    }
}

fn read_key_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let file = File::open(path).map_err(|error| match error.kind() {
        ErrorKind::NotFound => CoreError::invalid("The key file isn't there any more."),
        _ => error.into(),
    })?;
    let size = file.metadata()?.len();
    if size == 0 || size > MOST_KEY_FILE_BYTES {
        return Err(CoreError::invalid("A key file has something in it and is at most 1 MB."));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(size as usize + 1));
    file.take(MOST_KEY_FILE_BYTES).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Writes a new key file. One that is there already is never replaced: it may open another vault.
pub(super) fn write_key_file(path: &Path) -> Result<(), CoreError> {
    let mut bytes = Zeroizing::new([0; 32]);
    fill_random(bytes.as_mut_slice())?;
    let text = Zeroizing::new(to_hex(bytes.as_slice()));
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(|error| match error.kind() {
        ErrorKind::AlreadyExists => CoreError::invalid("There is a file with this name already. Choose another name."),
        _ => error.into(),
    })?;
    file.write_all(text.as_bytes())?;
    Ok(file.sync_all()?)
}

/// What a vault's file starts with, by what opens it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub(super) enum Header {
    /// A password of its own, as every vault had at first.
    Own(OwnHeader),
    /// The key all projects share (`shared.rs`).
    Shared(SharedHeader),
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct OwnHeader {
    version: u32,
    /// New with every key.
    id: String,
    project: String,
    #[serde(flatten)]
    pub opened_by: ByPerson,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct SharedHeader {
    version: u32,
    /// New with every key.
    id: String,
    project: String,
    /// The id of the shared key.
    pub shared: String,
    by_shared: Wrapped,
}

/// A key that a password, with a key file maybe, and a recovery key open.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct ByPerson {
    memory_kib: u32,
    passes: u32,
    salt: String,
    pub needs_key_file: bool,
    by_password: Wrapped,
    by_recovery: Wrapped,
}

/// The vault's key, encrypted with another one.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Wrapped {
    nonce: String,
    key: String,
}

impl Wrapped {
    pub fn new(key: &Key, with: &Key, about: &str) -> Result<Self, CoreError> {
        let (nonce, sealed) = encrypt(with, key.as_slice(), about.as_bytes())?;
        Ok(Self { nonce: to_hex(&nonce), key: to_hex(&sealed) })
    }

    /// `None` when `with` isn't the right key.
    pub fn open(&self, with: &Key, about: &str) -> Result<Option<Key>, CoreError> {
        let nonce: [u8; NONCE_BYTES] =
            from_hex(&self.nonce).and_then(|nonce| nonce.try_into().ok()).ok_or_else(damaged)?;
        let sealed = from_hex(&self.key).ok_or_else(damaged)?;
        let Some(opened) = decrypt(with, nonce, &sealed, about.as_bytes()) else { return Ok(None) };
        let mut key = Key::default();
        if opened.len() != key.len() {
            return Err(damaged());
        }
        key.copy_from_slice(&opened);
        Ok(Some(key))
    }
}

pub(super) fn new_key() -> Result<Key, CoreError> {
    let mut key = Key::default();
    fill_random(key.as_mut_slice())?;
    Ok(key)
}

impl ByPerson {
    /// Encrypts `key`, whose id is `id`, for `secret` and a new recovery key.
    pub fn new(key: &Key, id: &str, secret: &Secret, needs_key_file: bool) -> Result<(Self, RecoveryKey), CoreError> {
        let mut salt = [0; 16];
        fill_random(&mut salt)?;
        let recovery = RecoveryKey::generate()?;
        let by_password = keys::derive(&secret.0, &salt, MEMORY_KIB, PASSES)?;
        let by_recovery = recovery.key_for(RECOVERY_PURPOSE)?;
        let opened_by = Self {
            memory_kib: MEMORY_KIB,
            passes: PASSES,
            salt: to_hex(&salt),
            needs_key_file,
            by_password: Wrapped::new(key, &by_password, &about("password", id))?,
            by_recovery: Wrapped::new(key, &by_recovery, &about("recovery", id))?,
        };
        Ok((opened_by, recovery))
    }

    pub fn open(&self, id: &str, secret: &Secret) -> Result<Key, CoreError> {
        if self.memory_kib > MOST_MEMORY_KIB || self.passes > MOST_PASSES {
            return Err(damaged());
        }
        let salt = from_hex(&self.salt).filter(|salt| salt.len() == 16).ok_or_else(damaged)?;
        let with = keys::derive(&secret.0, &salt, self.memory_kib, self.passes)?;
        self.by_password.open(&with, &about("password", id))?.ok_or_else(|| {
            CoreError::invalid(if self.needs_key_file { "Wrong password or key file." } else { "Wrong password." })
        })
    }

    pub fn recover(&self, id: &str, recovery: &RecoveryKey) -> Result<Key, CoreError> {
        let with = recovery.key_for(RECOVERY_PURPOSE)?;
        self.by_recovery
            .open(&with, &about("recovery", id))?
            .ok_or_else(|| CoreError::invalid("This recovery key belongs to other data."))
    }
}

impl OwnHeader {
    /// Nothing makes these any more, but there are some on disks and in backups.
    #[cfg(test)]
    pub fn new(project: &str, secret: &Secret, needs_key_file: bool) -> Result<(Self, Key, RecoveryKey), CoreError> {
        let (id, key) = (uuid::Uuid::new_v4().to_string(), new_key()?);
        let (opened_by, recovery) = ByPerson::new(&key, &id, secret, needs_key_file)?;
        Ok((Self { version: 1, id, project: project.to_string(), opened_by }, key, recovery))
    }

    pub fn open(&self, secret: &Secret) -> Result<Key, CoreError> {
        self.opened_by.open(&self.id, secret)
    }

    pub fn recover(&self, recovery: &RecoveryKey) -> Result<Key, CoreError> {
        self.opened_by.recover(&self.id, recovery)
    }
}

impl SharedHeader {
    /// A new vault key, encrypted with the shared one.
    pub fn new(project: &str, shared: &str, with: &Key) -> Result<(Self, Key), CoreError> {
        let (id, key) = (uuid::Uuid::new_v4().to_string(), new_key()?);
        let by_shared = Wrapped::new(&key, with, &about("shared", &id))?;
        Ok((Self { version: VERSION, id, project: project.to_string(), shared: shared.to_string(), by_shared }, key))
    }

    pub fn open(&self, with: &Key) -> Result<Key, CoreError> {
        self.by_shared.open(with, &about("shared", &self.id))?.ok_or_else(damaged)
    }
}

impl Header {
    fn parse(bytes: &[u8]) -> Result<Self, CoreError> {
        #[derive(Deserialize)]
        struct Version {
            version: u32,
        }
        let version: Version = serde_json::from_slice(bytes).map_err(|_| damaged())?;
        if version.version > VERSION {
            return Err(newer());
        }
        serde_json::from_slice(bytes).map_err(|_| damaged())
    }

    fn project(&self) -> &str {
        match self {
            Self::Own(header) => &header.project,
            Self::Shared(header) => &header.project,
        }
    }
}

/// A vault's file as it is on the disk.
pub(super) struct Sealed {
    pub header: Header,
    /// The header's own bytes, which the contents are tied to.
    start: Vec<u8>,
    nonce: [u8; NONCE_BYTES],
    contents: Vec<u8>,
}

impl Sealed {
    /// `None` when there is no file.
    pub fn read(path: &Path, project: &str) -> Result<Option<Self>, CoreError> {
        read_bytes(path)?.map(|bytes| Self::parse(&bytes, project)).transpose()
    }

    fn parse(bytes: &[u8], project: &str) -> Result<Self, CoreError> {
        let rest = bytes.strip_prefix(MAGIC).ok_or_else(damaged)?;
        let (size, rest) = rest.split_first_chunk::<4>().ok_or_else(damaged)?;
        let size = u32::from_le_bytes(*size) as usize;
        if size > MOST_HEADER_BYTES {
            return Err(damaged());
        }
        let (header, rest) = rest.split_at_checked(size).ok_or_else(damaged)?;
        let (nonce, contents) = rest.split_first_chunk::<NONCE_BYTES>().ok_or_else(damaged)?;
        let header = Header::parse(header)?;
        if header.project() != project {
            return Err(CoreError::Storage { message: "These secrets belong to another project.".to_string() });
        }
        let start = bytes[..MAGIC.len() + 4 + size].to_vec();
        Ok(Self { header, start, nonce: *nonce, contents: contents.to_vec() })
    }

    /// `None` when `key` isn't this file's, or the file was changed.
    pub fn open(&self, key: &Key) -> Option<Zeroizing<Vec<u8>>> {
        decrypt(key, self.nonce, &self.contents, &self.start)
    }
}

/// A whole file; `None` when there is none.
pub(super) fn read_bytes(path: &Path) -> Result<Option<Vec<u8>>, CoreError> {
    let file = match File::open(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        file => file?,
    };
    let mut bytes = Vec::new();
    file.take(MOST_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MOST_FILE_BYTES {
        return Err(damaged());
    }
    Ok(Some(bytes))
}

/// Encrypts `contents` and puts them in the place of `path` in one step.
pub(super) fn write(path: &Path, header: &Header, key: &Key, contents: &[u8]) -> Result<(), CoreError> {
    let header = serde_json::to_vec(header).map_err(unwritable)?;
    let mut start = MAGIC.to_vec();
    start.extend_from_slice(&(header.len() as u32).to_le_bytes());
    start.extend_from_slice(&header);
    // JSON takes spaces at its end.
    let mut padded = Zeroizing::new(Vec::with_capacity(contents.len().next_multiple_of(PADDING)));
    padded.extend_from_slice(contents);
    padded.resize(contents.len().next_multiple_of(PADDING), b' ');
    let (nonce, sealed) = encrypt(key, &padded, &start)?;
    if (start.len() + nonce.len() + sealed.len()) as u64 > MOST_FILE_BYTES {
        return Err(CoreError::invalid("That's too much for a project's secrets: they take at most 64 MB."));
    }
    put(path, &[&start, &nonce, &sealed])
}

/// Writes `parts` to the file at `path` in one step, for its owner only.
pub(super) fn put(path: &Path, parts: &[&[u8]]) -> Result<(), CoreError> {
    sealed::replace(path, |file| {
        #[cfg(unix)]
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        Ok(parts.iter().try_for_each(|part| file.write_all(part))?)
    })?;
    // The rename itself reaches the disk with the folder. Windows can't open one to do that.
    #[cfg(unix)]
    if let Some(folder) = path.parent() {
        File::open(folder)?.sync_all()?;
    }
    Ok(())
}

/// The folder for vaults at `path`, which only its owner can look into.
pub(super) fn make_folder(path: &Path) -> Result<(), CoreError> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    Ok(())
}

/// Where a project's vault is. Ids can come from an imported file, so only plain ones become a name.
pub(super) fn path_in(folder: &Path, project: &str) -> Result<PathBuf, CoreError> {
    let is_plain = |letter: char| letter.is_ascii_alphanumeric() || letter == '-' || letter == '_';
    if project.is_empty() || project.len() > 100 || !project.chars().all(is_plain) {
        return Err(CoreError::invalid("This project's id can't be used for a file, so it can't keep secrets."));
    }
    Ok(folder.join(format!("{project}.obvault")))
}

fn encrypt(key: &Key, bytes: &[u8], about: &[u8]) -> Result<([u8; NONCE_BYTES], Vec<u8>), CoreError> {
    let mut nonce = [0; NONCE_BYTES];
    fill_random(&mut nonce)?;
    let sealed = XChaCha20Poly1305::new((&**key).into())
        .encrypt(&XNonce::from(nonce), Payload { msg: bytes, aad: about })
        .map_err(unwritable)?;
    Ok((nonce, sealed))
}

fn decrypt(key: &Key, nonce: [u8; NONCE_BYTES], sealed: &[u8], about: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    XChaCha20Poly1305::new((&**key).into())
        .decrypt(&XNonce::from(nonce), Payload { msg: sealed, aad: about })
        .ok()
        .map(Zeroizing::new)
}

fn about(way: &str, id: &str) -> String {
    format!("openboard vault key, {way}, {id}")
}

pub(super) fn damaged() -> CoreError {
    CoreError::Storage { message: "The file with the secrets is damaged. Restore it from a backup.".to_string() }
}

pub(super) fn newer() -> CoreError {
    CoreError::Storage { message: "The secrets were written by a newer OpenBoard.".to_string() }
}

pub(super) fn unwritable(error: impl std::fmt::Display) -> CoreError {
    CoreError::Storage { message: format!("Couldn't write the secrets: {error}") }
}
