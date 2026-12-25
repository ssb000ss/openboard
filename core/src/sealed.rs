//! Encrypted files of a protected store: attachments, backups, exports, and what connectors leave.
//!
//! A file is a header and then blocks of 64 KiB, each encrypted with XChaCha20-Poly1305 under a key
//! derived from the store's. The nonces follow the STREAM construction (a random prefix, the block's
//! number, and whether it's the last one), so blocks can't be moved, repeated, or cut off unnoticed. The
//! header and the file's purpose are authenticated with every block, so one file can't stand in for
//! another. An export also carries a copy of the store's key file: the password it had then opens it on
//! any computer, and so does the recovery key.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::encryption::StoreKey;
use crate::error::CoreError;
use crate::keys;

const MAGIC: &[u8; 8] = b"OBSEALED";
const VERSION: u8 = 1;
const ID_BYTES: usize = 16;
const PREFIX_BYTES: usize = 19;
const START_BYTES: usize = MAGIC.len() + 1 + ID_BYTES + PREFIX_BYTES + 4;
/// A key file is a few hundred bytes. More than this is a damaged header.
const MOST_KEYS_BYTES: usize = 64 * 1024;
const BLOCK_BYTES: usize = 64 * 1024;
const TAG_BYTES: usize = 16;

/// What an export or a backup is for, tied into it.
pub(crate) const EXPORT: &str = "export";

/// The most a sealed file is longer than what's in it: for size limits.
pub(crate) fn most_overhead(size: u64) -> u64 {
    (START_BYTES + MOST_KEYS_BYTES) as u64 + (size / BLOCK_BYTES as u64 + 1) * TAG_BYTES as u64
}

/// The key a store's files are encrypted with, and the name by which a file says so.
#[derive(Clone)]
pub(crate) struct FileKey {
    key: Zeroizing<[u8; 32]>,
    id: [u8; ID_BYTES],
}

impl FileKey {
    pub fn of(store: &StoreKey) -> Result<Self, CoreError> {
        let name = keys::derived(store, b"openboard file key id 1")?;
        let mut id = [0; ID_BYTES];
        id.copy_from_slice(&name[..ID_BYTES]);
        Ok(Self { key: keys::derived(store, b"openboard file key 1")?, id })
    }

    /// Whether `header` is of a file sealed with this key.
    pub fn fits(&self, header: &Header) -> bool {
        self.id == header.id
    }
}

impl std::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FileKey(..)")
    }
}

/// How a store keeps its files, shared with whatever writes files for it. Closing the store wipes the
/// key, and from then on nothing is written, least of all unencrypted.
#[derive(Debug)]
pub(crate) struct Files(Mutex<State>);

#[derive(Debug)]
enum State {
    Plain,
    Sealed(FileKey),
    Closed,
}

impl Files {
    pub fn new(key: Option<FileKey>) -> Self {
        Self(Mutex::new(key.map_or(State::Plain, State::Sealed)))
    }

    /// The key to seal files with; `None` for a store that isn't protected.
    pub fn key(&self) -> Result<Option<FileKey>, CoreError> {
        match &*self.state() {
            State::Plain => Ok(None),
            State::Sealed(key) => Ok(Some(key.clone())),
            State::Closed => Err(CoreError::Locked),
        }
    }

    pub fn close(&self) {
        *self.state() = State::Closed;
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// The start of a sealed file.
pub(crate) struct Header {
    bytes: Vec<u8>,
    id: [u8; ID_BYTES],
    prefix: [u8; PREFIX_BYTES],
}

impl Header {
    /// The header at the start of `file`, or `None` when it isn't a sealed one.
    pub fn read(file: &mut impl Read) -> Result<Option<Self>, CoreError> {
        let mut start = vec![0; START_BYTES];
        if fill(file, &mut start)? < START_BYTES || !start.starts_with(MAGIC) {
            return Ok(None);
        }
        if start[MAGIC.len()] != VERSION {
            return Err(CoreError::Storage { message: "The file was encrypted by a newer OpenBoard.".to_string() });
        }
        let mut at = MAGIC.len() + 1;
        let mut take = |count: usize| {
            at += count;
            at - count..at
        };
        let (mut id, mut prefix, mut length) = ([0; ID_BYTES], [0; PREFIX_BYTES], [0; 4]);
        id.copy_from_slice(&start[take(ID_BYTES)]);
        prefix.copy_from_slice(&start[take(PREFIX_BYTES)]);
        length.copy_from_slice(&start[take(4)]);
        let length = u32::from_le_bytes(length) as usize;
        if length > MOST_KEYS_BYTES {
            return Err(damaged().into());
        }
        start.resize(START_BYTES + length, 0);
        if fill(file, &mut start[START_BYTES..])? < length {
            return Err(damaged().into());
        }
        Ok(Some(Self { bytes: start, id, prefix }))
    }

    /// The header of the file at `path`.
    pub fn of(path: &Path) -> Result<Option<Self>, CoreError> {
        Self::read(&mut File::open(path)?)
    }

    /// The copy of the store's key file an export carries.
    pub fn keys(&self) -> &[u8] {
        &self.bytes[START_BYTES..]
    }

    fn new(key: &FileKey, keys: &[u8]) -> Result<Self, CoreError> {
        let length = u32::try_from(keys.len()).ok().filter(|length| *length as usize <= MOST_KEYS_BYTES);
        let length = length.ok_or_else(|| CoreError::Storage { message: "The key file is too long.".to_string() })?;
        let mut prefix = [0; PREFIX_BYTES];
        keys::fill_random(&mut prefix)?;
        let bytes = [MAGIC.as_slice(), &[VERSION], &key.id, &prefix, &length.to_le_bytes(), keys].concat();
        Ok(Self { bytes, id: key.id, prefix })
    }
}

/// Encrypts or decrypts one block after another.
struct Blocks {
    cipher: XChaCha20Poly1305,
    prefix: [u8; PREFIX_BYTES],
    about: Vec<u8>,
    next: Option<u32>,
}

impl Blocks {
    fn new(key: &FileKey, header: &Header, purpose: &str) -> Self {
        // The header says how long it is, so the two can't run into each other.
        let about = [header.bytes.as_slice(), purpose.as_bytes()].concat();
        Self { cipher: XChaCha20Poly1305::new((&*key.key).into()), prefix: header.prefix, about, next: Some(0) }
    }

    fn nonce(&mut self, is_last: bool) -> io::Result<XNonce> {
        let number = self.next.ok_or_else(|| io::Error::other("The file is too large to encrypt."))?;
        self.next = number.checked_add(1);
        let mut nonce = [0; 24];
        nonce[..PREFIX_BYTES].copy_from_slice(&self.prefix);
        nonce[PREFIX_BYTES..23].copy_from_slice(&number.to_be_bytes());
        nonce[23] = u8::from(is_last);
        Ok(XNonce::from(nonce))
    }

    fn seal(&mut self, block: &[u8], is_last: bool) -> io::Result<Vec<u8>> {
        let nonce = self.nonce(is_last)?;
        let payload = Payload { msg: block, aad: &self.about };
        self.cipher.encrypt(&nonce, payload).map_err(|_| io::Error::other("Couldn't encrypt the file."))
    }

    fn open(&mut self, block: &[u8], is_last: bool) -> io::Result<Zeroizing<Vec<u8>>> {
        let nonce = self.nonce(is_last)?;
        let payload = Payload { msg: block, aad: &self.about };
        self.cipher.decrypt(&nonce, payload).map(Zeroizing::new).map_err(|_| damaged())
    }
}

/// Writes everything in `source` to `out`, sealed.
pub(crate) fn seal(
    key: &FileKey,
    purpose: &str,
    keys: &[u8],
    source: &mut dyn Read,
    out: &mut dyn Write,
) -> Result<(), CoreError> {
    let header = Header::new(key, keys)?;
    out.write_all(&header.bytes)?;
    let mut blocks = Blocks::new(key, &header, purpose);
    let mut ahead = Ahead::new(source, BLOCK_BYTES);
    while let Some((block, is_last)) = ahead.next()? {
        out.write_all(&blocks.seal(&block, is_last)?)?;
    }
    Ok(())
}

/// Reads what is in a sealed file. Each block is checked before any of it is given out; that nothing
/// was cut off is known only once the end is reached without an error.
pub(crate) struct Opened<R> {
    ahead: Ahead<R>,
    blocks: Blocks,
    block: Zeroizing<Vec<u8>>,
    at: usize,
}

impl<R: Read> Opened<R> {
    /// `source` stands right after `header`.
    pub fn new(key: &FileKey, header: &Header, purpose: &str, source: R) -> Self {
        Self {
            ahead: Ahead::new(source, BLOCK_BYTES + TAG_BYTES),
            blocks: Blocks::new(key, header, purpose),
            block: Zeroizing::default(),
            at: 0,
        }
    }
}

impl<R: Read> Read for Opened<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        while self.at == self.block.len() {
            let Some((block, is_last)) = self.ahead.next()? else { return Ok(0) };
            self.block = self.blocks.open(&block, is_last)?;
            self.at = 0;
        }
        let count = buffer.len().min(self.block.len() - self.at);
        buffer[..count].copy_from_slice(&self.block[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }
}

/// Blocks of a fixed size, the last one shorter or empty, read one ahead to know which is the last.
struct Ahead<R> {
    source: R,
    size: usize,
    following: Option<Zeroizing<Vec<u8>>>,
    ended: bool,
}

impl<R: Read> Ahead<R> {
    fn new(source: R, size: usize) -> Self {
        Self { source, size, following: None, ended: false }
    }

    fn next(&mut self) -> io::Result<Option<(Zeroizing<Vec<u8>>, bool)>> {
        if self.ended {
            return Ok(None);
        }
        let block = match self.following.take() {
            Some(block) => block,
            None => self.block()?,
        };
        if block.len() == self.size {
            let following = self.block()?;
            if !following.is_empty() {
                self.following = Some(following);
                return Ok(Some((block, false)));
            }
        }
        self.ended = true;
        Ok(Some((block, true)))
    }

    fn block(&mut self) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut block = Zeroizing::new(vec![0; self.size]);
        let count = fill(&mut self.source, &mut block)?;
        block.truncate(count);
        Ok(block)
    }
}

/// Reads until `buffer` is full or the source ends, and returns how much that was.
fn fill(source: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match source.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// A file cut off or changed, or sealed for something else.
fn damaged() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "The encrypted file is damaged.")
}

#[cfg(test)]
pub(crate) fn seal_bytes(key: &FileKey, purpose: &str, keys: &[u8], bytes: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut sealed = Vec::with_capacity(bytes.len() + most_overhead(0) as usize);
    seal(key, purpose, keys, &mut &*bytes, &mut sealed)?;
    Ok(sealed)
}

/// What the file at `path` holds, opened with `key` when it is sealed with it.
pub(crate) fn read(path: &Path, purpose: &str, key: Option<&FileKey>) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader(path, purpose, key.as_slice())?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Reads the file at `path`: opened with the one of `keys` it is sealed with, else as it is.
pub(crate) fn reader(path: &Path, purpose: &str, keys: &[&FileKey]) -> Result<Box<dyn Read>, CoreError> {
    let mut file = File::open(path)?;
    // Without a key nothing is sealed here, only perhaps an export someone attached.
    let header = if keys.is_empty() { None } else { Header::read(&mut file)? };
    if let Some(header) = header
        && let Some(key) = keys.iter().find(|key| key.fits(&header))
    {
        return Ok(Box::new(Opened::new(key, &header, purpose, file)));
    }
    Ok(Box::new(File::open(path)?))
}

/// Writes the file at `path` in one step, sealed when there is a `key`: a failure or a crash leaves what
/// was there before.
pub(crate) fn write(path: &Path, purpose: &str, key: Option<&FileKey>, bytes: &[u8]) -> Result<(), CoreError> {
    replace(path, |file| match key {
        Some(key) => seal(key, purpose, &[], &mut &*bytes, file),
        None => Ok(file.write_all(bytes)?),
    })
}

/// Has `write` fill a new file beside `path`, then puts it in the place of `path`.
pub(crate) fn replace(path: &Path, write: impl FnOnce(&mut File) -> Result<(), CoreError>) -> Result<(), CoreError> {
    let new = Unfinished(beside(path, &format!(".tmp-{}", uuid::Uuid::new_v4().simple())));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&new.0)?;
    write(&mut file)?;
    file.sync_all()?;
    drop(file);
    // The guard then finds nothing to remove.
    Ok(fs::rename(&new.0, path)?)
}

/// Removes a file that is still being written when it goes, unless it was renamed by then.
pub(crate) struct Unfinished(pub PathBuf);

impl Drop for Unfinished {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn beside(path: &Path, name: &str) -> PathBuf {
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> FileKey {
        FileKey::of(&StoreKey::generate().unwrap()).unwrap()
    }

    fn open(key: &FileKey, purpose: &str, sealed: &[u8]) -> Result<Vec<u8>, CoreError> {
        let mut source = sealed;
        let header = Header::read(&mut source)?.expect("a sealed file");
        let mut bytes = Vec::new();
        Opened::new(key, &header, purpose, source).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    #[test]
    fn files_of_any_length_come_back_as_they_were() {
        let key = key();
        for length in [0, 1, BLOCK_BYTES - 1, BLOCK_BYTES, BLOCK_BYTES + 1, 3 * BLOCK_BYTES] {
            let bytes: Vec<u8> = (0..length).map(|at| (at % 251) as u8).collect();
            let sealed = seal_bytes(&key, "a", b"keys", &bytes).unwrap();
            assert_eq!(open(&key, "a", &sealed).unwrap(), bytes, "{length}");
            assert!(sealed.len() as u64 <= length as u64 + most_overhead(length as u64));
            assert_eq!(Header::read(&mut &*sealed).unwrap().unwrap().keys(), b"keys");
        }
    }

    #[test]
    fn nothing_readable_is_left_and_no_two_files_are_alike() {
        let key = key();
        let text = b"a secret plan, told twice: a secret plan";
        let (one, two) = (seal_bytes(&key, "a", b"", text).unwrap(), seal_bytes(&key, "a", b"", text).unwrap());
        assert!(!one.windows(6).any(|part| part == b"secret"));
        assert_ne!(one[START_BYTES..], two[START_BYTES..]);
    }

    #[test]
    fn a_changed_cut_reordered_or_swapped_file_is_refused() {
        let key = key();
        let sealed = seal_bytes(&key, "a", b"keys", &vec![7; 2 * BLOCK_BYTES + 5]).unwrap();
        let body = START_BYTES + 4;
        let block = BLOCK_BYTES + TAG_BYTES;
        // Every part of the header counts, the key file in it too. (The first nine bytes say what it is.)
        for at in [MAGIC.len() + 1 + ID_BYTES, START_BYTES, body, body + block, sealed.len() - 1] {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert!(open(&key, "a", &changed).is_err(), "byte {at}");
        }
        for end in [body, body + 5, body + block, body + 2 * block, sealed.len() - 1] {
            assert!(open(&key, "a", &sealed[..end]).is_err(), "cut at {end}");
        }
        let swapped = [&sealed[..body], &sealed[body + block..body + 2 * block], &sealed[body..body + block]].concat();
        assert!(open(&key, "a", &swapped).is_err());
        assert!(open(&key, "a", &[&*sealed, b"more"].concat()).is_err());
        assert!(open(&key, "b", &sealed).is_err(), "for something else");
        assert!(open(&self::key(), "a", &sealed).is_err(), "another key");
    }

    #[test]
    fn other_files_arent_taken_for_sealed_ones() {
        for bytes in [&b""[..], b"OBSEALED", b"{\"version\": 1}", &[b'x'; 200]] {
            assert!(Header::read(&mut &*bytes).unwrap().is_none());
        }
        let mut newer = seal_bytes(&key(), "a", b"", b"text").unwrap();
        newer[MAGIC.len()] = VERSION + 1;
        assert!(Header::read(&mut &*newer).is_err());
    }

    #[test]
    fn a_closed_store_gives_out_no_key() {
        let files = Files::new(Some(key()));
        assert!(files.key().unwrap().is_some());
        files.close();
        assert!(matches!(files.key(), Err(CoreError::Locked)));
        assert!(Files::new(None).key().unwrap().is_none());
    }

    #[test]
    fn a_failed_write_leaves_the_file_as_it_was() {
        let folder = std::env::temp_dir().join(format!("openboard-sealed-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&folder).unwrap();
        let path = folder.join("file");
        let key = key();
        write(&path, "a", Some(&key), b"first").unwrap();
        assert!(replace(&path, |_| Err(CoreError::invalid("no"))).is_err());
        assert_eq!(&**read(&path, "a", Some(&key)).unwrap(), b"first");
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
        fs::remove_dir_all(&folder).unwrap();
    }
}
