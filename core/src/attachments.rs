use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::exports;
use crate::model::{Attachment, MAX_ATTACHMENT_BYTES};
use crate::sealed::{self, FileKey, Header};

const MAX_EXTENSION_LEN: usize = 16;

/// Folder beside the SQLite file where local attachment bytes live, or `None` for `:memory:`.
pub(crate) fn dir_for_store(store_path: &str) -> Option<PathBuf> {
    if store_path == crate::store::IN_MEMORY {
        return None;
    }
    let path = Path::new(store_path);
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    Some(parent.join("attachments"))
}

pub(crate) fn require_dir(dir: Option<&Path>) -> Result<&Path, CoreError> {
    dir.ok_or_else(|| CoreError::invalid("File attachments are not supported for in-memory stores."))
}

/// Validates a display filename: non-empty, no path separators, not `.` or `..`, no control characters.
pub(crate) fn validate_filename(value: &str) -> Result<String, CoreError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(CoreError::invalid("Attachment filename cannot be empty."));
    }
    if matches!(trimmed, "." | "..") || trimmed.contains(['/', '\\', '\0']) || trimmed.chars().any(char::is_control) {
        return Err(CoreError::invalid(format!("'{trimmed}' is not a valid attachment filename.")));
    }
    Ok(trimmed.to_string())
}

/// Uses `filename` when given, otherwise the basename of `source_path`.
pub(crate) fn resolve_display_name(source_path: &str, filename: Option<&str>) -> Result<String, CoreError> {
    match filename {
        Some(name) => validate_filename(name),
        None => {
            let base = Path::new(source_path)
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| CoreError::invalid("Could not determine the attachment filename."))?;
            validate_filename(base)
        }
    }
}

/// PR #90-compatible flat storage key: `<uuid32>.<ext>` (or `<uuid32>` without a valid extension).
pub(crate) fn make_storage_key(filename: &str, source_path: &str) -> String {
    let id = uuid::Uuid::new_v4().simple();
    let raw_ext = Path::new(filename).extension().or_else(|| Path::new(source_path).extension());
    match sanitize_extension(raw_ext.and_then(|ext| ext.to_str())) {
        Some(ext) => format!("{id}.{ext}"),
        None => id.to_string(),
    }
}

fn sanitize_extension(ext: Option<&str>) -> Option<String> {
    let lower = ext?.to_ascii_lowercase();
    let valid = (1..=MAX_EXTENSION_LEN).contains(&lower.len())
        && lower.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    valid.then_some(lower)
}

/// Accepts only flat `<uuid32>` or `<uuid32>.<ext>` keys with lowercase hex and alphanumeric extensions.
pub(crate) fn validate_storage_key(key: &str) -> Result<(), CoreError> {
    let invalid = || CoreError::invalid(format!("'{key}' is not a valid attachment storage key."));
    let (stem, ext) = match key.split_once('.') {
        Some((stem, ext)) => (stem, Some(ext)),
        None => (key, None),
    };
    let stem_ok = stem.len() == 32 && stem.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let ext_ok = match ext {
        None => true,
        Some(ext) => {
            (1..=MAX_EXTENSION_LEN).contains(&ext.len())
                && ext.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        }
    };
    if stem_ok && ext_ok { Ok(()) } else { Err(invalid()) }
}

/// Resolves `storage_key` strictly inside `dir`, rejecting traversal, symlinks, and non-regular files.
/// Missing files still resolve to their expected path inside `dir` so callers can report `exists: false`.
pub(crate) fn resolve_path(dir: &Path, storage_key: &str) -> Result<PathBuf, CoreError> {
    validate_storage_key(storage_key)?;
    let canon_dir = match fs::canonicalize(dir) {
        Ok(canon) => canon,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(dir.join(storage_key)),
        Err(error) => return Err(error.into()),
    };
    let candidate = canon_dir.join(storage_key);
    if candidate.parent() != Some(canon_dir.as_path()) {
        return Err(CoreError::invalid("Attachment path escapes the attachments directory."));
    }
    match fs::symlink_metadata(&candidate) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(candidate),
        Err(error) => Err(error.into()),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::invalid("Attachment path cannot be a symlink."));
            }
            if !meta.is_file() {
                return Err(CoreError::invalid("Attachment path is not a regular file."));
            }
            let canon_candidate = fs::canonicalize(&candidate)?;
            if canon_candidate.parent() != Some(canon_dir.as_path()) || !canon_candidate.starts_with(&canon_dir) {
                return Err(CoreError::invalid("Attachment path escapes the attachments directory."));
            }
            Ok(canon_candidate)
        }
    }
}

/// Validates that `source_path` exists, is a regular file, and does not exceed `MAX_ATTACHMENT_BYTES`
/// before opening it (avoiding blocking on FIFOs or wasting disk I/O).
pub(crate) fn validate_source(source_path: &str) -> Result<(), CoreError> {
    if source_path.trim().is_empty() {
        return Err(CoreError::invalid("Source file path cannot be empty."));
    }
    let meta = fs::metadata(source_path)?;
    check_source_metadata(&meta)
}

fn check_source_metadata(meta: &fs::Metadata) -> Result<(), CoreError> {
    if !meta.is_file() {
        return Err(CoreError::invalid("Only regular files can be attached."));
    }
    if meta.len() > MAX_ATTACHMENT_BYTES as u64 {
        return Err(CoreError::invalid(size_limit_message()));
    }
    Ok(())
}

fn size_limit_message() -> String {
    format!("Attachment exceeds the {} MB limit.", MAX_ATTACHMENT_BYTES / (1024 * 1024))
}

/// What a sealed attachment is for, tied into it.
pub(crate) fn purpose(storage_key: &str) -> String {
    format!("attachment/{storage_key}")
}

/// Copies `source_path` atomically into `dir/<storage_key>` via a temp file in the same directory,
/// enforcing regular-file checks and the `MAX_ATTACHMENT_BYTES` cap during both metadata inspection
/// and streaming read. With `key` the copy is encrypted.
pub(crate) fn copy_into_store(
    dir: &Path,
    source_path: &str,
    storage_key: &str,
    key: Option<&FileKey>,
) -> Result<i64, CoreError> {
    validate_storage_key(storage_key)?;
    validate_source(source_path)?;

    let mut source = File::open(source_path)?;
    // Re-check on the open descriptor to guard against a swap between metadata check and open.
    check_source_metadata(&source.metadata()?)?;
    place(dir, storage_key, &mut source, key)
}

/// Copies the stored file `storage_key` from `dir` into `to`, unencrypted.
pub(crate) fn copy_out(dir: &Path, storage_key: &str, key: Option<&FileKey>, to: &Path) -> Result<(), CoreError> {
    let path = resolve_path(dir, storage_key)?;
    check_stored_metadata(&fs::metadata(&path)?)?;
    let mut source = sealed::reader(&path, &purpose(storage_key), key.as_slice())?;
    place(to, storage_key, &mut *source, None)?;
    Ok(())
}

/// Writes what `source` gives to a new file `dir/<storage_key>` and returns its size, unencrypted.
fn place(dir: &Path, storage_key: &str, source: &mut dyn Read, key: Option<&FileKey>) -> Result<i64, CoreError> {
    fs::create_dir_all(dir)?;
    let canon_dir = fs::canonicalize(dir)?;
    let destination = canon_dir.join(storage_key);
    if destination.parent() != Some(canon_dir.as_path()) {
        return Err(CoreError::invalid("Attachment path escapes the attachments directory."));
    }
    match fs::symlink_metadata(&destination) {
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
        Ok(_) => return Err(CoreError::Storage { message: "Attachment destination already exists.".into() }),
    }
    // One byte more than allowed, to notice a file that is too large.
    let mut source = Counted { source: source.take(MAX_ATTACHMENT_BYTES as u64 + 1), count: 0 };
    sealed::replace(&destination, |file| {
        match key {
            Some(key) => sealed::seal(key, &purpose(storage_key), &[], &mut source, file)?,
            None => {
                std::io::copy(&mut source, file)?;
            }
        }
        if source.count > MAX_ATTACHMENT_BYTES as u64 {
            return Err(CoreError::invalid(size_limit_message()));
        }
        Ok(())
    })?;
    Ok(source.count as i64)
}

struct Counted<R> {
    source: R,
    count: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.source.read(buffer)?;
        self.count += count as u64;
        Ok(count)
    }
}

/// Best-effort deletion of a stored attachment file after the database commit has succeeded.
pub(crate) fn remove_file_best_effort(dir: Option<&Path>, storage_key: &str) {
    let Some(dir) = dir else { return };
    if let Ok(path) = resolve_path(dir, storage_key) {
        let _ = fs::remove_file(path);
    }
}

pub(crate) fn remove_files_best_effort(dir: Option<&Path>, storage_keys: &[String]) {
    for key in storage_keys {
        remove_file_best_effort(dir, key);
    }
}

/// What backing up or restoring attachment files did. `missing` are files found nowhere.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct AttachmentCopies {
    pub copied: u32,
    pub missing: u32,
}

/// The apps' `Backups` folder beside the store. Its JSON files share one `attachments/` in it.
pub(crate) fn backups_dir(attachments_dir: &Path) -> PathBuf {
    attachments_dir.with_file_name("Backups")
}

/// A folder of attachments and the key its files are encrypted with, if they are.
#[derive(Clone, Copy)]
pub(crate) struct Folder<'a> {
    pub dir: &'a Path,
    pub key: Option<&'a FileKey>,
}

/// Copies into `to` each file it doesn't have yet, from the first of `sources` that has it, and encrypts
/// it the way `to` has them. A file that can't be copied doesn't stop the others; the first error comes
/// back once they're done.
pub(crate) fn copy_missing(
    attachments: &[Attachment],
    sources: &[Folder],
    to: Folder,
) -> Result<AttachmentCopies, CoreError> {
    let mut copies = AttachmentCopies::default();
    let mut failure = None;
    for attachment in attachments {
        if stored_file(to.dir, &attachment.storage_key).is_some() {
            continue;
        }
        let copied = sources.iter().try_fold(
            false,
            |copied, from| {
                if copied { Ok(true) } else { copy_stored(attachment, *from, to) }
            },
        );
        match copied {
            Ok(true) => copies.copied += 1,
            Ok(false) => copies.missing += 1,
            Err(error) => failure = failure.or(Some(error)),
        }
    }
    failure.map_or(Ok(copies), Err)
}

/// Copies one file between folders; false when `from` doesn't have it, or can't open what it has.
fn copy_stored(attachment: &Attachment, from: Folder, to: Folder) -> Result<bool, CoreError> {
    let key = &attachment.storage_key;
    let Some(source) = stored_file(from.dir, key) else { return Ok(false) };
    let meta = fs::metadata(&source)?;
    let header = Header::of(&source)?;
    if header.is_some() { check_stored_metadata(&meta) } else { check_source_metadata(&meta) }?;
    let fits = |key: Option<&FileKey>| header.as_ref().is_some_and(|header| key.is_some_and(|key| key.fits(header)));
    if fits(to.key) {
        clone_file(&source, to.dir, key)?;
    } else if fits(from.key) {
        place(to.dir, key, &mut *sealed::reader(&source, &purpose(key), from.key.as_slice())?, to.key)?;
    } else if header.is_some() && meta.len() != attachment.size_bytes as u64 {
        // Encrypted with a key nobody gave. (With the size it should have, it is an encrypted export that
        // was attached, and is copied like any file.)
        return Ok(false);
    } else if to.key.is_some() {
        place(to.dir, key, &mut File::open(&source)?, to.key)?;
    } else {
        clone_file(&source, to.dir, key)?;
    }
    Ok(true)
}

fn stored_file(dir: &Path, storage_key: &str) -> Option<PathBuf> {
    resolve_path(dir, storage_key).ok().filter(|path| path.is_file())
}

/// As [`check_source_metadata`], with room for what encryption adds.
fn check_stored_metadata(meta: &fs::Metadata) -> Result<(), CoreError> {
    let most = MAX_ATTACHMENT_BYTES as u64;
    if meta.is_file() && meta.len() <= most + sealed::most_overhead(most) {
        return Ok(());
    }
    check_source_metadata(meta)
}

/// `fs::copy` lets the file system share the bytes where it can (APFS, Btrfs, ReFS), so a copy
/// takes no space until the original is deleted.
fn clone_file(source: &Path, dir: &Path, storage_key: &str) -> Result<(), CoreError> {
    fs::create_dir_all(dir)?;
    let temp = dir.join(format!(".tmp-{}", uuid::Uuid::new_v4().simple()));
    let _guard = sealed::Unfinished(temp.clone());
    fs::copy(source, &temp)?;
    // A copy cut short by a power loss would pass for a whole one from then on. A read-only file
    // can't be opened for this, and copies fine without it.
    if let Ok(file) = OpenOptions::new().append(true).open(&temp) {
        file.sync_all()?;
    }
    Ok(fs::rename(&temp, dir.join(storage_key))?)
}

/// Where a protected store puts unencrypted copies of attachments while someone looks at them. The app
/// removes the folder when it locks, quits, and starts.
pub(crate) fn opened_dir(store_path: &str) -> PathBuf {
    PathBuf::from(format!("{store_path}.opened"))
}

/// Removes the copies that were opened.
pub(crate) fn remove_opened(store_path: &str) -> Result<(), CoreError> {
    match fs::remove_dir_all(opened_dir(store_path)) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

/// An unencrypted, read-only copy of a stored file in `opened`, made unless it's there already.
pub(crate) fn open_copy(from: Folder, attachment: &Attachment, opened: &Path) -> Result<PathBuf, CoreError> {
    make_private_dir(opened)?;
    if !fs::symlink_metadata(opened)?.is_dir() {
        return Err(CoreError::Storage { message: format!("{} isn't a folder.", opened.display()) });
    }
    let key = &attachment.storage_key;
    let copy = opened.join(key);
    if fs::symlink_metadata(&copy).is_ok_and(|meta| meta.is_file() && meta.len() == attachment.size_bytes as u64) {
        return Ok(copy);
    }
    let path = resolve_path(from.dir, key)?;
    let mut source = sealed::reader(&path, &purpose(key), from.key.as_slice())?;
    sealed::replace(&copy, |file| {
        std::io::copy(&mut source, file)?;
        // Changes to the copy would be lost, so programs should say it can't be changed.
        #[cfg(unix)]
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o400))?;
        Ok(())
    })?;
    Ok(copy)
}

/// A folder only its owner can look into.
pub(crate) fn make_private_dir(dir: &Path) -> Result<(), CoreError> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    match builder.create(dir) {
        Err(error) if error.kind() != ErrorKind::AlreadyExists => Err(error.into()),
        _ => Ok(()),
    }
}

/// Deletes the copies in `<backups>/attachments/` that neither the store (`in_store`) nor a backup
/// in `backups` mentions. When one of those can't be read, everything stays.
pub(crate) fn prune_backup(backups: &Path, in_store: &HashSet<String>, key: Option<&FileKey>) -> Result<(), CoreError> {
    let copies = backups.join("attachments");
    let mut unused: HashSet<String> = file_names(&copies)?;
    unused.retain(|name| validate_storage_key(name).is_ok() && !in_store.contains(name));
    if unused.is_empty() {
        return Ok(());
    }
    for name in file_names(backups)?.iter().filter(|name| exports::is_backup(name)) {
        let listed = sealed::read(&backups.join(name), sealed::EXPORT, key)
            .ok()
            .and_then(|json| serde_json::from_slice::<Listed>(&json).ok());
        let Some(listed) = listed else { return Ok(()) };
        for attachment in listed.attachments {
            unused.remove(&attachment.storage_key);
        }
    }
    remove_files_best_effort(Some(&copies), &unused.into_iter().collect::<Vec<_>>());
    Ok(())
}

/// The part of an export file that names its attachments' files.
#[derive(Deserialize)]
struct Listed {
    #[serde(default)]
    attachments: Vec<ListedAttachment>,
}

#[derive(Deserialize)]
struct ListedAttachment {
    storage_key: String,
}

/// The names in `dir`; none when there is no such folder.
fn file_names(dir: &Path) -> Result<HashSet<String>, CoreError> {
    match fs::read_dir(dir) {
        Ok(entries) => Ok(entries.flatten().filter_map(|entry| entry.file_name().into_string().ok()).collect()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(HashSet::new()),
        Err(error) => Err(error.into()),
    }
}

/// Best-effort MIME type derived from the filename extension, falling back to `storage_key`.
pub(crate) fn mime_type_for(filename: &str, storage_key: &str) -> &'static str {
    let ext = Path::new(filename)
        .extension()
        .or_else(|| Path::new(storage_key).extension())
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("bmp") => "image/bmp",
        Some("svg") => "image/svg+xml",
        Some("ico") => "image/x-icon",
        Some("heic") => "image/heic",
        Some("heif") => "image/heif",
        Some("tif" | "tiff") => "image/tiff",
        Some("avif") => "image/avif",
        Some("pdf") => "application/pdf",
        Some("txt" | "log") => "text/plain",
        Some("md" | "markdown") => "text/markdown",
        Some("csv") => "text/csv",
        Some("tsv") => "text/tab-separated-values",
        Some("html" | "htm") => "text/html",
        Some("css") => "text/css",
        Some("xml") => "application/xml",
        Some("json") => "application/json",
        Some("yaml" | "yml") => "application/yaml",
        Some("toml") => "application/toml",
        Some("rtf") => "application/rtf",
        Some("doc") => "application/msword",
        Some("docx") => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        Some("xls") => "application/vnd.ms-excel",
        Some("xlsx") => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        Some("ppt") => "application/vnd.ms-powerpoint",
        Some("pptx") => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        Some("odt") => "application/vnd.oasis.opendocument.text",
        Some("ods") => "application/vnd.oasis.opendocument.spreadsheet",
        Some("odp") => "application/vnd.oasis.opendocument.presentation",
        Some("zip") => "application/zip",
        Some("gz") => "application/gzip",
        Some("tar") => "application/x-tar",
        Some("7z") => "application/x-7z-compressed",
        Some("rar") => "application/vnd.rar",
        Some("bz2") => "application/x-bzip2",
        Some("xz") => "application/x-xz",
        Some("mp3") => "audio/mpeg",
        Some("wav") => "audio/wav",
        Some("m4a") => "audio/mp4",
        Some("ogg") => "audio/ogg",
        Some("flac") => "audio/flac",
        Some("mp4") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("webm") => "video/webm",
        Some("mkv") => "video/x-matroska",
        Some("avi") => "video/x-msvideo",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_attachments_dir_beside_store_and_rejects_memory() {
        assert_eq!(dir_for_store(crate::store::IN_MEMORY), None);
        assert_eq!(dir_for_store("/tmp/foo/OpenBoard.sqlite"), Some(PathBuf::from("/tmp/foo/attachments")));
        assert_eq!(dir_for_store("OpenBoard.sqlite"), Some(PathBuf::from("./attachments")));
    }

    #[test]
    fn validates_storage_keys_strictly() {
        let id = "0123456789abcdef0123456789abcdef";
        for valid in [id, &format!("{id}.png"), &format!("{id}.tar"), &format!("{id}.webmanifest")] {
            assert!(validate_storage_key(valid).is_ok(), "{valid}");
        }
        for invalid in [
            "",
            "../secret.png",
            &format!("../{id}.png"),
            &format!("sub/{id}.png"),
            &format!("{id}.PNG"),
            &format!("{id}.tar.gz"),
            &format!("{id}."),
            "0123456789ABCDEF0123456789abcdef.png",
            "0123456789abcdef.png",
            &format!(".tmp-{id}"),
            &format!("{id}.a/b"),
        ] {
            assert!(validate_storage_key(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn generates_pr90_compatible_keys_and_mime_types() {
        let key = make_storage_key("SCAN.PDF", "/tmp/blob");
        assert!(validate_storage_key(&key).is_ok(), "{key}");
        assert!(key.ends_with(".pdf"), "{key}");
        assert_eq!(mime_type_for("SCAN.PDF", &key), "application/pdf");

        let fallback = make_storage_key("Screenshot", "/tmp/shot.PNG");
        assert!(fallback.ends_with(".png"), "{fallback}");
        assert_eq!(mime_type_for("Screenshot", &fallback), "image/png");

        let plain = make_storage_key("notes.a b", "/tmp/blob.bin");
        assert!(!plain.contains('.'), "{plain}");
        assert_eq!(mime_type_for("notes.a b", &plain), "application/octet-stream");
    }

    #[test]
    fn validates_filenames() {
        assert_eq!(validate_filename("  brief.pdf  ").unwrap(), "brief.pdf");
        for bad in ["", "   ", ".", "..", "a/b.pdf", "a\\b.pdf", "a\0b.pdf", "a\nb.pdf"] {
            assert!(validate_filename(bad).is_err(), "{bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_inside_attachments_dir() {
        let root = std::env::temp_dir().join(format!("openboard-attach-symlink-{}", uuid::Uuid::new_v4()));
        let dir = root.join("attachments");
        fs::create_dir_all(&dir).unwrap();
        let outside = root.join("outside.txt");
        fs::write(&outside, "secret").unwrap();
        let key = format!("{}.txt", uuid::Uuid::new_v4().simple());
        std::os::unix::fs::symlink(&outside, dir.join(&key)).unwrap();

        assert!(resolve_path(&dir, &key).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rejects_directories_and_oversized_files() {
        let root = std::env::temp_dir().join(format!("openboard-attach-src-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let dir = root.join("attachments");
        let key = format!("{}.bin", uuid::Uuid::new_v4().simple());
        assert!(copy_into_store(&dir, root.to_str().unwrap(), &key, None).is_err());

        let big = root.join("big.bin");
        let file = File::create(&big).unwrap();
        file.set_len(MAX_ATTACHMENT_BYTES as u64 + 1).unwrap();
        assert!(copy_into_store(&dir, big.to_str().unwrap(), &key, None).is_err());
        assert!(!dir.exists());

        fs::remove_dir_all(&root).unwrap();
    }
}
