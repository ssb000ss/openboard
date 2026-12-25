//! Export files and backups on the disk: JSON as it is, or encrypted for a protected store.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::keys;
use crate::sealed::{self, FileKey, Header, Opened};

/// How encrypted exports and backups end; the others end in `.json`.
pub(crate) const SEALED_ENDING: &str = "openboard";

/// Whether a file in `Backups` is a backup, by its name.
pub(crate) fn is_backup(name: &str) -> bool {
    !name.starts_with('.')
        && Path::new(name).extension().is_some_and(|ending| ending == "json" || ending == SEALED_ENDING)
}

/// Writes an export, encrypted when there is a `key`. `store_path` is where the key file is.
pub(crate) fn write(file: &Path, json: &str, key: Option<&FileKey>, store_path: &str) -> Result<(), CoreError> {
    let Some(key) = key else { return sealed::write(file, sealed::EXPORT, None, json.as_bytes()) };
    let keys = keys::key_file_copy(store_path)?;
    sealed::replace(file, |out| sealed::seal(key, sealed::EXPORT, &keys, &mut json.as_bytes(), out))
}

/// An export file or a backup that was read and, when it was encrypted, opened.
#[derive(uniffi::Object)]
pub struct ExportFile {
    path: PathBuf,
    json: Zeroizing<String>,
    /// What the attachments beside it are encrypted with too.
    key: Option<FileKey>,
}

impl ExportFile {
    pub(crate) fn open(path: &Path, own: Option<FileKey>, secret: Option<&str>) -> Result<Arc<Self>, CoreError> {
        let mut file = File::open(path)?;
        let (mut bytes, mut key) = (Zeroizing::new(Vec::new()), None);
        match Header::read(&mut file)? {
            Some(header) => {
                let own = own.filter(|own| own.fits(&header));
                let opened = own.map_or_else(|| unlock(&header, secret), Ok)?;
                Opened::new(&opened, &header, sealed::EXPORT, file).read_to_end(&mut bytes)?;
                key = Some(opened);
            }
            None => {
                File::open(path)?.read_to_end(&mut bytes)?;
            }
        }
        let json = String::from_utf8(std::mem::take(&mut *bytes))
            .map_err(|_| CoreError::import("This is not an OpenBoard export file."))?;
        Ok(Arc::new(Self { path: path.to_path_buf(), json: Zeroizing::new(json), key }))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn json(&self) -> &str {
        &self.json
    }

    pub(crate) fn key(&self) -> Option<&FileKey> {
        self.key.as_ref()
    }
}

fn unlock(header: &Header, secret: Option<&str>) -> Result<FileKey, CoreError> {
    let secret = secret.ok_or(CoreError::NeedsPassword)?;
    let fits = |key: &_| Ok(FileKey::of(key)?.fits(header));
    FileKey::of(&keys::open_key_copy(header.keys(), secret, fits)?)
}
