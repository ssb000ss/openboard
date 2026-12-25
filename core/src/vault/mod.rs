//! A project's secrets: passwords, keys, and servers, as a password manager keeps them.
//!
//! Each project has a vault of its own, a file in `Vaults/` beside the store (see `file`), with its own
//! password. It is apart from the store on purpose: the store's search, History, change feed, exports,
//! and everything agents can call read the store, so none of them can come across a secret. The command
//! and the MCP server have no way to open a vault, also when the app has it open.
//!
//! In memory, contents are wiped when the vault locks. What was handed to the app can't be.

mod code;
mod file;
mod keepass;
mod password;

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use code::VaultCode;
pub use password::{PasswordRules, generate_password};

use crate::db;
use crate::error::CoreError;
use crate::keys::RecoveryKey;
use crate::store::{IN_MEMORY, ProjectStore};
use file::{Header, Key, Sealed, Secret};

const SHORTEST_PASSWORD: usize = 12;
/// How many replaced values an entry keeps.
const KEPT_VALUES: usize = 20;
/// How many copies of a vault the backups keep.
const KEPT_COPIES: usize = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
#[serde(rename_all = "snake_case")]
pub enum VaultKind {
    Login,
    ApiKey,
    SshKey,
    Server,
    Database,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
#[serde(rename_all = "snake_case")]
pub enum VaultFieldKind {
    Text,
    Secret,
    /// The key of one-time codes.
    Code,
}

#[derive(Clone, PartialEq, uniffi::Record)]
pub struct VaultField {
    /// Empty for a new field.
    pub id: String,
    pub name: String,
    /// Empty in `Vault::entries` unless the kind is `Text`.
    pub value: String,
    pub kind: VaultFieldKind,
}

#[derive(Clone, PartialEq, uniffi::Record)]
pub struct VaultEntry {
    /// Empty for a new entry.
    pub id: String,
    pub kind: VaultKind,
    pub title: String,
    /// The group it is in, with `/` between a group and one inside it. Empty when it's in none.
    pub group: String,
    pub notes: String,
    pub fields: Vec<VaultField>,
    pub updated_at: i64,
}

/// A value that was replaced or removed.
#[derive(Clone, PartialEq, uniffi::Record)]
pub struct VaultPastValue {
    pub name: String,
    pub value: String,
    pub at: i64,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct VaultStatus {
    pub exists: bool,
    pub needs_key_file: bool,
}

/// A vault with a new key.
#[derive(uniffi::Record)]
pub struct NewVault {
    pub vault: Arc<Vault>,
    /// To show now: it can't be shown again.
    pub recovery_key: String,
}

// What is kept. Values are wiped from memory as they go.

#[derive(Default, Serialize, Deserialize)]
struct Contents {
    entries: Vec<Entry>,
    /// Groups the person made, so an empty one stays. Those of entries count too (`all_groups`).
    groups: Vec<Zeroizing<String>>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    id: String,
    kind: VaultKind,
    title: Zeroizing<String>,
    group: Zeroizing<String>,
    notes: Zeroizing<String>,
    fields: Vec<Field>,
    past: Vec<Past>,
    updated_at: i64,
}

#[derive(Clone, Serialize, Deserialize)]
struct Field {
    id: String,
    name: Zeroizing<String>,
    value: Zeroizing<String>,
    kind: VaultFieldKind,
}

#[derive(Clone, Serialize, Deserialize)]
struct Past {
    name: Zeroizing<String>,
    value: Zeroizing<String>,
    at: i64,
}

impl Contents {
    fn parse(bytes: &[u8]) -> Result<Self, CoreError> {
        serde_json::from_slice(bytes).map_err(|_| file::damaged())
    }

    fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        // Counted first: a buffer that grows leaves what it held behind in memory.
        let mut size = Counter(0);
        serde_json::to_writer(&mut size, self).map_err(file::unwritable)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(size.0));
        serde_json::to_writer(&mut *bytes, self).map_err(file::unwritable)?;
        Ok(bytes)
    }

    fn entry(&self, id: &str) -> Result<&Entry, CoreError> {
        self.entries.iter().find(|entry| entry.id == id).ok_or_else(|| CoreError::not_found(id))
    }

    fn entry_mut(&mut self, id: &str) -> Result<&mut Entry, CoreError> {
        self.entries.iter_mut().find(|entry| entry.id == id).ok_or_else(|| CoreError::not_found(id))
    }

    /// Every group, and every group one is in.
    fn all_groups(&self) -> BTreeSet<String> {
        let used = self.entries.iter().map(|entry| &entry.group).chain(&self.groups);
        used.flat_map(|path| {
            let ends = path.match_indices('/').map(|(at, _)| at).chain([path.len()]);
            ends.map(|end| path[..end].to_string()).filter(|path| !path.is_empty())
        })
        .collect()
    }

    /// Gives `from` and everything in it the path `to`.
    fn move_group(&mut self, from: &str, to: &str) {
        let paths = self.entries.iter_mut().map(|entry| &mut entry.group).chain(&mut self.groups);
        for path in paths {
            if let Some(rest) = path.strip_prefix(from).filter(|rest| rest.is_empty() || rest.starts_with('/')) {
                *path = group(&format!("{to}{rest}")).into();
            }
        }
        self.groups.retain(|path| !path.is_empty());
    }
}

struct Counter(usize);

impl std::io::Write for Counter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Entry {
    fn shown(&self, with_secrets: bool) -> VaultEntry {
        let field = |field: &Field| VaultField {
            id: field.id.clone(),
            name: field.name.to_string(),
            value: if with_secrets || field.kind == VaultFieldKind::Text {
                field.value.to_string()
            } else {
                String::new()
            },
            kind: field.kind,
        };
        VaultEntry {
            id: self.id.clone(),
            kind: self.kind,
            title: self.title.to_string(),
            group: self.group.to_string(),
            notes: self.notes.to_string(),
            fields: self.fields.iter().map(field).collect(),
            updated_at: self.updated_at,
        }
    }

    /// `edited` as it will be kept, with the secrets it replaces in `before` added to the past ones.
    fn edited(edited: VaultEntry, before: Option<&Self>, now: i64) -> Result<Self, CoreError> {
        let title = edited.title.trim();
        if title.is_empty() {
            return Err(CoreError::invalid("Give it a title."));
        }
        let mut ids = HashSet::new();
        let mut fields = Vec::with_capacity(edited.fields.len());
        for field in edited.fields {
            let value = Zeroizing::new(field.value);
            let name = field.name.trim();
            if name.is_empty() {
                return Err(CoreError::invalid("Give each field a name."));
            }
            if field.kind == VaultFieldKind::Code && !value.is_empty() {
                code::Setup::parse(&value)?;
            }
            let is_known = before.is_some_and(|entry| entry.fields.iter().any(|known| known.id == field.id));
            let id = if is_known && !ids.contains(&field.id) { field.id } else { new_id() };
            ids.insert(id.clone());
            fields.push(Field { id, name: name.to_string().into(), value, kind: field.kind });
        }
        let replaced = before.into_iter().flat_map(|entry| &entry.fields).filter(|old| {
            old.kind != VaultFieldKind::Text
                && !old.value.is_empty()
                && !fields.iter().any(|field| field.id == old.id && field.value == old.value)
        });
        let past = replaced
            .map(|old| Past { name: old.name.clone(), value: old.value.clone(), at: now })
            .chain(before.into_iter().flat_map(|entry| entry.past.iter().cloned()))
            .take(KEPT_VALUES)
            .collect();
        Ok(Self {
            id: before.map_or_else(new_id, |entry| entry.id.clone()),
            kind: edited.kind,
            title: title.to_string().into(),
            group: group(&edited.group).into(),
            notes: edited.notes.into(),
            fields,
            past,
            updated_at: now,
        })
    }
}

/// A group's path without empty steps and spaces around the names.
fn group(path: &str) -> String {
    path.split('/').map(str::trim).filter(|name| !name.is_empty()).collect::<Vec<_>>().join("/")
}

/// `path` for a new group, refused when it is empty or there already.
fn free_group(contents: &Contents, path: &str) -> Result<String, CoreError> {
    let path = group(path);
    if path.is_empty() {
        return Err(CoreError::invalid("Give the group a name."));
    }
    if contents.all_groups().contains(&path) {
        return Err(CoreError::invalid("There is a group with this name already."));
    }
    Ok(path)
}

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

struct Open {
    key: Key,
    contents: Contents,
}

/// An open vault. Lock it when the person is done; it also locks when it goes.
#[derive(uniffi::Object)]
pub struct Vault {
    path: PathBuf,
    project: String,
    open: Mutex<Option<Open>>,
}

impl Vault {
    fn new(path: PathBuf, project: String, key: Key, contents: Contents) -> Arc<Self> {
        Arc::new(Self { path, project, open: Mutex::new(Some(Open { key, contents })) })
    }

    fn state(&self) -> MutexGuard<'_, Option<Open>> {
        self.open.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn read<T>(&self, read: impl FnOnce(&Contents) -> Result<T, CoreError>) -> Result<T, CoreError> {
        read(&self.state().as_ref().ok_or_else(locked)?.contents)
    }

    /// Changes what is on the disk now, so nothing another window or process saved is lost.
    fn change<T>(&self, change: impl FnOnce(&mut Contents) -> Result<T, CoreError>) -> Result<T, CoreError> {
        let mut state = self.state();
        let open = state.as_mut().ok_or_else(locked)?;
        let _lock = lock_file(&self.path)?;
        let sealed = Sealed::read(&self.path, &self.project)?.ok_or_else(changed)?;
        let mut contents = Contents::parse(&sealed.open(&open.key).ok_or_else(changed)?)?;
        let result = change(&mut contents)?;
        file::write(&self.path, &sealed.header, &open.key, &contents.to_bytes()?)?;
        open.contents = contents;
        Ok(result)
    }
}

#[uniffi::export]
impl Vault {
    /// Every entry by title, without its secrets.
    pub fn entries(&self) -> Result<Vec<VaultEntry>, CoreError> {
        self.read(|contents| {
            let mut entries: Vec<VaultEntry> = contents.entries.iter().map(|entry| entry.shown(false)).collect();
            entries.sort_by_cached_key(|entry| (entry.title.to_lowercase(), entry.id.clone()));
            Ok(entries)
        })
    }

    /// An entry with its secrets, to edit it.
    pub fn entry(&self, id: String) -> Result<VaultEntry, CoreError> {
        self.read(|contents| Ok(contents.entry(&id)?.shown(true)))
    }

    /// One field's value, to show or copy it.
    pub fn value(&self, entry_id: String, field_id: String) -> Result<String, CoreError> {
        self.read(|contents| {
            let field = contents.entry(&entry_id)?.fields.iter().find(|field| field.id == field_id);
            Ok(field.ok_or_else(|| CoreError::not_found(&field_id))?.value.to_string())
        })
    }

    /// The one-time code of a `Code` field now.
    pub fn code(&self, entry_id: String, field_id: String) -> Result<VaultCode, CoreError> {
        let setup = Zeroizing::new(self.value(entry_id, field_id)?);
        code::Setup::parse(&setup)?.code((db::now_millis() / 1000).max(0) as u64)
    }

    /// The entry's replaced secrets, newest first.
    pub fn past_values(&self, entry_id: String) -> Result<Vec<VaultPastValue>, CoreError> {
        self.read(|contents| {
            let shown = |past: &Past| VaultPastValue {
                name: past.name.to_string(),
                value: past.value.to_string(),
                at: past.at,
            };
            Ok(contents.entry(&entry_id)?.past.iter().map(shown).collect())
        })
    }

    pub fn forget_past_values(&self, entry_id: String) -> Result<(), CoreError> {
        self.change(|contents| {
            contents.entry_mut(&entry_id)?.past.clear();
            Ok(())
        })
    }

    /// Saves a new entry (empty `id`) or a changed one, and returns its id.
    pub fn save(&self, entry: VaultEntry) -> Result<String, CoreError> {
        self.change(|contents| {
            let now = db::now_millis();
            if entry.id.is_empty() {
                let new = Entry::edited(entry, None, now)?;
                let id = new.id.clone();
                contents.entries.push(new);
                return Ok(id);
            }
            let at = contents.entries.iter().position(|known| known.id == entry.id);
            let at = at.ok_or_else(|| CoreError::not_found(&entry.id))?;
            contents.entries[at] = Entry::edited(entry, Some(&contents.entries[at]), now)?;
            Ok(contents.entries[at].id.clone())
        })
    }

    pub fn delete(&self, id: String) -> Result<(), CoreError> {
        self.change(|contents| {
            contents.entry(&id)?;
            contents.entries.retain(|entry| entry.id != id);
            Ok(())
        })
    }

    /// Every group's path, a group before those in it.
    pub fn groups(&self) -> Result<Vec<String>, CoreError> {
        self.read(|contents| {
            let mut groups: Vec<String> = contents.all_groups().into_iter().collect();
            groups.sort_by_cached_key(|path| path.split('/').map(str::to_lowercase).collect::<Vec<_>>());
            Ok(groups)
        })
    }

    pub fn add_group(&self, path: String) -> Result<(), CoreError> {
        self.change(|contents| {
            let path = free_group(contents, &path)?;
            contents.groups.push(path.into());
            Ok(())
        })
    }

    /// Renames or moves a group, with everything in it.
    pub fn move_group(&self, path: String, new_path: String) -> Result<(), CoreError> {
        self.change(|contents| {
            let to = group(&new_path);
            if to == path {
                return Ok(());
            }
            if !contents.all_groups().contains(&path) {
                return Err(CoreError::not_found(&path));
            }
            if to.strip_prefix(&path).is_some_and(|rest| rest.starts_with('/')) {
                return Err(CoreError::invalid("A group can't go into itself."));
            }
            let to = free_group(contents, &to)?;
            contents.move_group(&path, &to);
            Ok(())
        })
    }

    /// Removes a group. What was in it goes to the group it was in.
    pub fn delete_group(&self, path: String) -> Result<(), CoreError> {
        self.change(|contents| {
            if !contents.all_groups().contains(&path) {
                return Err(CoreError::not_found(&path));
            }
            let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
            if !parent.is_empty() {
                // It may have been there only through the one that goes.
                contents.groups.push(parent.to_string().into());
            }
            contents.groups.retain(|group| group.as_str() != path);
            contents.move_group(&path, parent);
            Ok(())
        })
    }

    pub fn move_entry(&self, id: String, new_group: String) -> Result<(), CoreError> {
        self.change(|contents| {
            contents.entry_mut(&id)?.group = group(&new_group).into();
            Ok(())
        })
    }

    /// Sets a new password and key file. The contents get a new key too, so whoever had the old password
    /// and an old copy of the file can't open what is saved from now on. Returns the new recovery key.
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
        let new_key_file = new_key_file.as_deref().map(Path::new);
        let mut state = self.state();
        let open = state.as_mut().ok_or_else(locked)?;
        let _lock = lock_file(&self.path)?;
        let sealed = Sealed::read(&self.path, &self.project)?.ok_or_else(changed)?;
        let contents = Contents::parse(&sealed.open(&sealed.header.open(&old)?).ok_or_else(file::damaged)?)?;
        back_up(&self.path)?;
        let (key, recovery) = seal_anew(&self.path, &self.project, &new, new_key_file, &contents)?;
        *open = Open { key, contents };
        Ok(recovery.to_text().to_string())
    }

    /// Wipes the key and the contents from memory. Every later call is refused.
    pub fn lock(&self) {
        *self.state() = None;
    }
}

#[uniffi::export]
impl ProjectStore {
    pub fn vault_status(&self, project_id: String) -> Result<VaultStatus, CoreError> {
        let sealed = Sealed::read(&self.vault_path(&project_id)?, &project_id)?;
        Ok(VaultStatus {
            exists: sealed.is_some(),
            needs_key_file: sealed.is_some_and(|sealed| sealed.header.needs_key_file),
        })
    }

    /// Starts the project's vault. `key_file` is a path to a file that is then needed with the password.
    pub fn create_vault(
        &self,
        project_id: String,
        password: String,
        key_file: Option<String>,
    ) -> Result<NewVault, CoreError> {
        let password = Zeroizing::new(password);
        check_password(&password)?;
        if !self.projects(true)?.iter().any(|project| project.id == project_id) {
            return Err(CoreError::not_found(&project_id));
        }
        let path = self.vault_path(&project_id)?;
        file::make_folder(&self.vaults_folder()?)?;
        let _lock = lock_file(&path)?;
        if path.exists() {
            return Err(CoreError::invalid("This project has secrets already."));
        }
        let contents = Contents::default();
        let (key, recovery) = seal_anew(&path, &project_id, &password, key_file.as_deref().map(Path::new), &contents)?;
        Ok(NewVault {
            vault: Vault::new(path, project_id, key, contents),
            recovery_key: recovery.to_text().to_string(),
        })
    }

    pub fn open_vault(
        &self,
        project_id: String,
        password: String,
        key_file: Option<String>,
    ) -> Result<Arc<Vault>, CoreError> {
        let password = Zeroizing::new(password);
        let path = self.vault_path(&project_id)?;
        let sealed = Sealed::read(&path, &project_id)?.ok_or_else(missing)?;
        let key = sealed.header.open(&Secret::new(&password, key_file.as_deref().map(Path::new))?)?;
        let contents = Contents::parse(&sealed.open(&key).ok_or_else(file::damaged)?)?;
        Ok(Vault::new(path, project_id, key, contents))
    }

    /// Opens the vault with its recovery key and sets a new password. The key file isn't needed, and there
    /// is a new recovery key.
    pub fn recover_vault(
        &self,
        project_id: String,
        recovery_key: String,
        new_password: String,
        new_key_file: Option<String>,
    ) -> Result<NewVault, CoreError> {
        let (recovery_key, password) = (Zeroizing::new(recovery_key), Zeroizing::new(new_password));
        check_password(&password)?;
        let recovery = RecoveryKey::parse(&recovery_key)?;
        let path = self.vault_path(&project_id)?;
        if !path.exists() {
            return Err(missing());
        }
        let _lock = lock_file(&path)?;
        let sealed = Sealed::read(&path, &project_id)?.ok_or_else(missing)?;
        let key = sealed.header.recover(&recovery)?;
        let contents = Contents::parse(&sealed.open(&key).ok_or_else(file::damaged)?)?;
        back_up(&path)?;
        let new_key_file = new_key_file.as_deref().map(Path::new);
        let (key, recovery) = seal_anew(&path, &project_id, &password, new_key_file, &contents)?;
        Ok(NewVault {
            vault: Vault::new(path, project_id, key, contents),
            recovery_key: recovery.to_text().to_string(),
        })
    }

    /// Copies every vault that changed since its last copy to `Backups/vaults/`, encrypted as it is, and
    /// drops the oldest copies.
    pub fn back_up_vaults(&self) -> Result<(), CoreError> {
        let folder = self.vaults_folder()?;
        let files = match fs::read_dir(&folder) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            files => files?,
        };
        for vault in files {
            let vault = vault?.path();
            if vault.extension().is_some_and(|ending| ending == "obvault") {
                let _lock = lock_file(&vault)?;
                back_up(&vault)?;
            }
        }
        Ok(())
    }
}

impl ProjectStore {
    fn vaults_folder(&self) -> Result<PathBuf, CoreError> {
        // Refused once the store is closed.
        self.files().key()?;
        if self.path() == IN_MEMORY {
            return Err(CoreError::invalid("Secrets need a data file on the disk."));
        }
        Ok(Path::new(self.path()).with_file_name("Vaults"))
    }

    /// Removes a deleted project's vault. Its encrypted copies in the backups stay, the last state too.
    pub(crate) fn delete_vault(&self, project: &str) -> Result<(), CoreError> {
        if self.path() == IN_MEMORY {
            return Ok(());
        }
        let path = self.vault_path(project)?;
        if !path.exists() {
            return Ok(());
        }
        let _lock = lock_file(&path)?;
        back_up(&path)?;
        fs::remove_file(&path)?;
        fs::remove_file(path.with_extension("lock"))?;
        Ok(())
    }

    fn vault_path(&self, project: &str) -> Result<PathBuf, CoreError> {
        file::path_in(&self.vaults_folder()?, project)
    }
}

/// Makes a new key file at `path`, to keep apart from the data (on a USB stick, say).
#[uniffi::export]
pub fn create_vault_key_file(path: String) -> Result<(), CoreError> {
    file::write_key_file(Path::new(&path))
}

/// Writes `contents` under a new key, for `password` and a new recovery key.
fn seal_anew(
    path: &Path,
    project: &str,
    password: &str,
    key_file: Option<&Path>,
    contents: &Contents,
) -> Result<(Key, RecoveryKey), CoreError> {
    let (header, key, recovery) = Header::new(project, &Secret::new(password, key_file)?, key_file.is_some())?;
    file::write(path, &header, &key, &contents.to_bytes()?)?;
    Ok((key, recovery))
}

/// Copies a vault to `Backups/vaults/` unless its last copy is the same, and drops the oldest copies. The
/// caller holds its lock.
fn back_up(vault: &Path) -> Result<(), CoreError> {
    let (Some(folder), Some(name)) = (vault.parent(), vault.file_stem().and_then(|name| name.to_str())) else {
        return Err(file::damaged());
    };
    let backups = folder.with_file_name("Backups").join("vaults");
    file::make_folder(&backups)?;
    let mut copies = copies_of(&backups, name)?;
    let bytes = fs::read(vault)?;
    if copies.last().is_none_or(|last| fs::read(last).map_or(true, |copy| copy != bytes)) {
        let copy = backups.join(format!("{name} {:015}.obvault", db::now_millis()));
        crate::sealed::replace(&copy, |file| Ok(std::io::Write::write_all(file, &bytes)?))?;
        copies.push(copy);
    }
    for old in &copies[..copies.len().saturating_sub(KEPT_COPIES)] {
        fs::remove_file(old)?;
    }
    Ok(())
}

/// A project's copies in the backups, oldest first.
fn copies_of(backups: &Path, name: &str) -> Result<Vec<PathBuf>, CoreError> {
    let start = format!("{name} ");
    let mut copies = Vec::new();
    for copy in fs::read_dir(backups)? {
        let copy = copy?;
        if copy.file_name().to_str().is_some_and(|name| name.starts_with(&start) && name.ends_with(".obvault")) {
            copies.push(copy.path());
        }
    }
    copies.sort();
    Ok(copies)
}

/// Keeps two processes from writing a vault at once. Freed when dropped, or when the process ends.
fn lock_file(vault: &Path) -> Result<File, CoreError> {
    let file = File::options().write(true).create(true).truncate(false).open(vault.with_extension("lock"))?;
    file.lock()?;
    Ok(file)
}

fn check_password(password: &str) -> Result<(), CoreError> {
    if password.chars().count() < SHORTEST_PASSWORD {
        return Err(CoreError::invalid(format!("The password needs at least {SHORTEST_PASSWORD} characters.")));
    }
    Ok(())
}

fn locked() -> CoreError {
    CoreError::invalid("These secrets are locked.")
}

fn missing() -> CoreError {
    CoreError::invalid("This project has no secrets yet.")
}

/// Someone changed the password, or put another file in place, since the vault was opened.
fn changed() -> CoreError {
    CoreError::invalid("The secrets changed on the disk. Lock and unlock them, then try again.")
}

#[cfg(test)]
mod tests;
