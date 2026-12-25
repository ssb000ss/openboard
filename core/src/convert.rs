//! Encrypts the files beside a store when protection is turned on, and decrypts them when it's turned
//! off: attachments, backups, and what connectors leave.
//!
//! Turning it on deletes nothing: each unencrypted file moves to `<store>.unencrypted-files/`, where it
//! stays until the person deletes it. A crash can come at any point: a file is replaced only once its
//! encrypted twin is complete, and unlocking goes over the folders again and does what is left. That
//! also takes care of unencrypted files someone puts there later.
//!
//! The caller makes sure nothing else uses the store meanwhile.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use crate::attachments;
use crate::connector::{self, Connectors};
use crate::error::CoreError;
use crate::exports::{self, SEALED_ENDING};
use crate::keys;
use crate::sealed::{self, FileKey, Header};

/// An encrypted file that isn't in its place yet.
const SEALING: &str = ".sealing-";
const TEMPORARY: &str = ".tmp-";

/// What happens to unencrypted files once they are encrypted.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Originals {
    /// They move to the folder for them.
    Keep,
    /// They go: they were encrypted a moment ago.
    Remove,
}

/// A folder with files to encrypt.
struct Place {
    dir: PathBuf,
    /// Where its unencrypted files go, inside the folder for them.
    kept: PathBuf,
    kind: Kind,
}

#[derive(Clone)]
enum Kind {
    Attachments,
    Backups,
    Connector(String),
}

impl Kind {
    fn has(&self, name: &str) -> bool {
        match self {
            Self::Attachments => attachments::validate_storage_key(name).is_ok(),
            Self::Backups => exports::is_backup(name),
            Self::Connector(_) => connector::OUR_FILES.contains(&name),
        }
    }

    fn purpose(&self, name: &str) -> String {
        match self {
            Self::Attachments => attachments::purpose(name),
            Self::Backups => sealed::EXPORT.to_string(),
            Self::Connector(id) => connector::purpose(id, name),
        }
    }

    /// A file's name once it's encrypted, and once it isn't. Only backups change theirs.
    fn renamed(&self, name: &str, ending: &str) -> String {
        match self {
            Self::Backups => Path::new(name).with_extension(ending).to_string_lossy().into_owned(),
            _ => name.to_string(),
        }
    }
}

impl Place {
    /// The name `name` gets with another ending, and whether the same content is already there, as after a
    /// crash. Another file of that name isn't replaced: a number is added.
    fn target(&self, name: &str, ending: &str, key: &FileKey) -> Result<(String, bool), CoreError> {
        let first = self.kind.renamed(name, ending);
        if first == name {
            return Ok((first, false));
        }
        let stem = Path::new(name).file_stem().unwrap_or_default().to_string_lossy().into_owned();
        let mut target = first;
        let mut number = 1;
        while fs::symlink_metadata(self.dir.join(&target)).is_ok() {
            if self.is_same(name, &target, key) {
                return Ok((target, true));
            }
            number += 1;
            target = format!("{stem} {number}.{ending}");
        }
        Ok((target, false))
    }

    /// Whether two files hold the same, encrypted or not. One that can't be read is different.
    fn is_same(&self, one: &str, other: &str, key: &FileKey) -> bool {
        let read = |name: &str| sealed::read(&self.dir.join(name), &self.kind.purpose(name), Some(key));
        matches!((read(one), read(other)), (Ok(one), Ok(other)) if one == other)
    }
}

fn places(store: &str) -> Result<Vec<Place>, CoreError> {
    let Some(dir) = attachments::dir_for_store(store) else { return Ok(Vec::new()) };
    let backups = attachments::backups_dir(&dir);
    let place = |dir: PathBuf, kept: &str, kind| Place { dir, kept: PathBuf::from(kept), kind };
    let mut places = vec![
        place(backups.join("attachments"), "Backups/attachments", Kind::Attachments),
        place(backups, "Backups", Kind::Backups),
        place(dir, "attachments", Kind::Attachments),
    ];
    let root = Connectors::for_store(store).root().to_path_buf();
    for id in names(&root)?.into_iter().filter(|id| connector::manifest::is_connector_id(id)) {
        let kept = format!("Connectors/{id}");
        places.push(place(root.join(&id).join(connector::OURS), &kept, Kind::Connector(id)));
    }
    Ok(places)
}

/// Where unencrypted files go when protection is turned on.
pub(crate) fn unencrypted_files(store: &str) -> PathBuf {
    PathBuf::from(format!("{store}.unencrypted-files"))
}

/// Encrypts every file beside the store that isn't yet. One that can't be doesn't stop the others; the
/// first error comes back at the end.
pub(crate) fn seal_all(store: &str, key: &FileKey, originals: Originals) -> Result<(), CoreError> {
    let keys = keys::key_file_copy(store)?;
    let mut failure = None;
    for place in places(store)? {
        finish(&place)?;
        for name in names(&place.dir)?.iter().filter(|name| place.kind.has(name)) {
            if let Err(error) = seal_one(store, &place, name, key, &keys, originals) {
                failure = failure.or(Some(error));
            }
        }
    }
    failure.map_or(Ok(()), Err)
}

fn seal_one(
    store: &str,
    place: &Place,
    name: &str,
    key: &FileKey,
    keys: &[u8],
    originals: Originals,
) -> Result<(), CoreError> {
    let source = place.dir.join(name);
    if !fs::symlink_metadata(&source)?.is_file() || Header::of(&source)?.is_some_and(|header| key.fits(&header)) {
        return Ok(());
    }
    let (sealed_name, is_there) = place.target(name, SEALED_ENDING, key)?;
    let waiting = place.dir.join(format!("{SEALING}{sealed_name}"));
    let target = place.dir.join(&sealed_name);
    if !is_there {
        let keys = if matches!(place.kind, Kind::Backups) { keys } else { &[] };
        sealed::replace(&waiting, |out| {
            sealed::seal(key, &place.kind.purpose(&sealed_name), keys, &mut File::open(&source)?, out)
        })?;
    }
    if originals == Originals::Keep {
        keep(&source, &unencrypted_files(store).join(&place.kept))?;
    }
    if !is_there {
        fs::rename(waiting, &target)?;
    }
    if originals == Originals::Remove && source != target {
        fs::remove_file(source)?;
    }
    Ok(())
}

/// Moves an unencrypted file to the folder for them, under another name when its own is taken.
fn keep(file: &Path, folder: &Path) -> Result<(), CoreError> {
    fs::create_dir_all(folder)?;
    let name = file.file_name().map(OsString::from).unwrap_or_default();
    let mut target = folder.join(&name);
    let mut number = 1;
    while fs::symlink_metadata(&target).is_ok() {
        number += 1;
        let mut other = OsString::from(format!("{number} "));
        other.push(&name);
        target = folder.join(other);
    }
    match fs::rename(file, &target) {
        // Connectors may be on another disk.
        Err(error) if error.kind() == ErrorKind::CrossesDevices => {
            fs::copy(file, &target)?;
            File::open(&target)?.sync_all()?;
            Ok(fs::remove_file(file)?)
        }
        moved => Ok(moved?),
    }
}

/// Cleans up after a crash. An encrypted file whose original already moved away takes its place; one
/// with the original still there may be incomplete, and is made again.
fn finish(place: &Place) -> Result<(), CoreError> {
    for name in names(&place.dir)? {
        let path = place.dir.join(&name);
        if name.starts_with(TEMPORARY) {
            fs::remove_file(path)?;
        } else if let Some(sealed) = name.strip_prefix(SEALING) {
            let original = place.dir.join(place.kind.renamed(sealed, "json"));
            let target = place.dir.join(sealed);
            if original.exists() || target.exists() {
                fs::remove_file(path)?;
            } else {
                fs::rename(path, target)?;
            }
        }
    }
    Ok(())
}

/// Decrypts every file sealed with `key` in place, and returns those too damaged to be read, which stay
/// as they are. Any other failure ends it, so the key isn't given up while files still need it.
pub(crate) fn open_all(store: &str, key: &FileKey) -> Result<Vec<PathBuf>, CoreError> {
    let mut damaged = Vec::new();
    for place in places(store)? {
        finish(&place)?;
        for name in names(&place.dir)?.iter().filter(|name| place.kind.has(name)) {
            let source = place.dir.join(name);
            if !fs::symlink_metadata(&source)?.is_file() {
                continue;
            }
            let is_open = match Header::of(&source) {
                Ok(Some(header)) if key.fits(&header) => open_one(&place, name, key)?,
                Ok(_) => true,
                Err(_) => {
                    // Only a file that can be read, and makes no sense, is damaged.
                    File::open(&source)?.read_to_end(&mut Vec::new())?;
                    false
                }
            };
            if !is_open {
                damaged.push(source);
            }
        }
    }
    Ok(damaged)
}

/// Decrypts one file; false when it's damaged.
fn open_one(place: &Place, name: &str, key: &FileKey) -> Result<bool, CoreError> {
    let source = place.dir.join(name);
    let (target, is_there) = place.target(name, "json", key)?;
    if is_there {
        fs::remove_file(source)?;
        return Ok(true);
    }
    let target = place.dir.join(target);
    let mut reader = sealed::reader(&source, &place.kind.purpose(name), &[key])?;
    let mut is_damaged = false;
    let opened = sealed::replace(&target, |out| {
        std::io::copy(&mut reader, out).map(|_| ()).map_err(|error| {
            is_damaged = error.kind() == ErrorKind::InvalidData;
            error.into()
        })
    });
    if is_damaged {
        return Ok(false);
    }
    opened?;
    if source != target {
        fs::remove_file(source)?;
    }
    Ok(true)
}

/// The names in `dir`; none when there is no such folder.
fn names(dir: &Path) -> Result<Vec<String>, CoreError> {
    let entries = match fs::read_dir(dir) {
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return Ok(Vec::new()),
        entries => entries?,
    };
    let mut names = Vec::new();
    for entry in entries {
        names.extend(entry?.file_name().into_string());
    }
    names.sort();
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::StoreKey;

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            let folder = std::env::temp_dir().join(format!("openboard-convert-{}", uuid::Uuid::new_v4().simple()));
            for dir in ["attachments", "Backups/attachments", &format!("{}/echo/.openboard", connectors())] {
                fs::create_dir_all(folder.join(dir)).unwrap();
            }
            Self(folder)
        }

        fn store(&self) -> String {
            self.0.join("OpenBoard.sqlite").to_string_lossy().into_owned()
        }

        fn put(&self, name: &str) {
            fs::write(self.0.join(name), format!("secret in {name}")).unwrap();
        }

        fn is_plain(&self, name: &str) -> bool {
            fs::read(self.0.join(name)).is_ok_and(|bytes| bytes == format!("secret in {name}").as_bytes())
        }

        /// Files anywhere under the folder, outside the one for unencrypted files, that can be read.
        fn readable(&self) -> Vec<PathBuf> {
            let (mut found, mut folders) = (Vec::new(), vec![self.0.clone()]);
            while let Some(folder) = folders.pop() {
                for entry in fs::read_dir(folder).unwrap().flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        if path != unencrypted_files(&self.store()) {
                            folders.push(path);
                        }
                    } else if String::from_utf8_lossy(&fs::read(&path).unwrap()).contains("secret") {
                        found.push(path);
                    }
                }
            }
            found
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn key() -> FileKey {
        FileKey::of(&StoreKey::generate().unwrap()).unwrap()
    }

    const ID: &str = "0123456789abcdef0123456789abcdef";

    /// The connectors' folder: its name on Linux differs by case.
    fn connectors() -> String {
        let folder = Connectors::for_store("/a/OpenBoard.sqlite").root().file_name().unwrap().to_owned();
        folder.into_string().unwrap()
    }

    fn everything() -> [String; 4] {
        [
            format!("attachments/{ID}.txt"),
            format!("Backups/attachments/{ID}.txt"),
            "Backups/OpenBoard 2026.json".to_string(),
            format!("{}/echo/.openboard/log.txt", connectors()),
        ]
    }

    #[test]
    fn files_are_encrypted_with_the_originals_kept_and_come_back() {
        let (folder, key) = (Folder::new(), key());
        everything().iter().for_each(|name| folder.put(name));
        folder.put("Backups/notes.txt");
        seal_all(&folder.store(), &key, Originals::Keep).unwrap();
        assert_eq!(folder.readable(), [folder.0.join("Backups/notes.txt")], "someone else's file stays");
        let kept = unencrypted_files(&folder.store());
        for name in [&everything()[0], &everything()[1], &everything()[2]] {
            assert_eq!(fs::read_to_string(kept.join(name)).unwrap(), format!("secret in {name}"));
        }
        assert!(kept.join("Connectors/echo/log.txt").is_file());
        assert!(folder.0.join("Backups/OpenBoard 2026.openboard").is_file());

        // A second time there is nothing to do, and nothing deleted comes back.
        fs::remove_file(folder.0.join(&everything()[0])).unwrap();
        seal_all(&folder.store(), &key, Originals::Keep).unwrap();
        assert!(!folder.0.join(&everything()[0]).exists());

        assert_eq!(open_all(&folder.store(), &key).unwrap(), Vec::<PathBuf>::new());
        assert!(everything()[1..].iter().all(|name| folder.is_plain(name)));
        assert!(!folder.0.join("Backups/OpenBoard 2026.openboard").exists());
    }

    #[test]
    fn a_crash_at_any_point_is_finished_the_next_time() {
        let (folder, key) = (Folder::new(), key());
        let name = everything()[0].clone();
        let backup = everything()[2].clone();
        folder.put(&name);
        folder.put(&backup);
        seal_all(&folder.store(), &key, Originals::Keep).unwrap();

        // The original moved away, and the encrypted one isn't in its place yet.
        let target = folder.0.join(&name);
        let waiting = target.with_file_name(format!("{SEALING}{ID}.txt"));
        fs::rename(&target, &waiting).unwrap();
        // Another one is incomplete, with its original still there, and something was being written.
        folder.put(&backup);
        fs::write(folder.0.join("Backups/.sealing-OpenBoard 2026.openboard"), b"half").unwrap();
        fs::write(folder.0.join("attachments/.tmp-1"), b"secret").unwrap();
        seal_all(&folder.store(), &key, Originals::Keep).unwrap();
        assert!(folder.readable().is_empty());
        assert_eq!(fs::read_dir(folder.0.join("attachments")).unwrap().count(), 1);
        open_all(&folder.store(), &key).unwrap();
        assert!(folder.is_plain(&name) && folder.is_plain(&backup));
        // The second original of the same name didn't replace the first.
        assert_eq!(fs::read_dir(unencrypted_files(&folder.store()).join("Backups")).unwrap().count(), 2);
    }

    #[test]
    fn a_backup_never_replaces_another_of_the_same_name() {
        let (folder, key) = (Folder::new(), key());
        let (backup, foreign) = (folder.0.join("Backups/A.json"), folder.0.join("Backups/A.openboard"));
        fs::write(&backup, "one").unwrap();
        fs::write(&foreign, "two").unwrap();
        seal_all(&folder.store(), &key, Originals::Remove).unwrap();
        // Unencrypted ones appear beside them: a different one, and one a crash left.
        fs::write(&backup, "three").unwrap();
        open_all(&folder.store(), &key).unwrap();
        let mut found: Vec<String> = fs::read_dir(folder.0.join("Backups"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.is_file())
            .map(|path| fs::read_to_string(path).unwrap())
            .collect();
        found.sort();
        assert_eq!(found, ["one", "three", "two"]);
    }

    #[test]
    fn a_damaged_file_is_named_and_left_and_an_attached_export_is_no_exception() {
        let (folder, key) = (Folder::new(), key());
        let name = format!("attachments/{ID}.openboard");
        // Someone attached an encrypted export from another store.
        let foreign = sealed::seal_bytes(&self::key(), sealed::EXPORT, b"", b"text").unwrap();
        fs::write(folder.0.join(&name), &foreign).unwrap();
        folder.put(&everything()[0]);
        seal_all(&folder.store(), &key, Originals::Keep).unwrap();
        let path = folder.0.join(&everything()[0]);
        let mut bytes = fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&path, &bytes).unwrap();
        assert_eq!(open_all(&folder.store(), &key).unwrap(), std::slice::from_ref(&path));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(fs::read(folder.0.join(&name)).unwrap(), foreign);

        // One whose start is damaged doesn't keep the others encrypted.
        bytes[8] = 99;
        fs::write(&path, &bytes).unwrap();
        assert_eq!(open_all(&folder.store(), &key).unwrap(), [path]);
    }
}
