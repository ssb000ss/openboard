//! Brings a KeePass file (`.kdbx`, and `.kdb` of KeePass 1) into a project's vault. The file is only read.
//!
//! What a vault has no place for isn't lost without a word: attached files that are text become secret
//! fields, and the others are named in the result. The recycle bin stays behind.

use std::io::Read;

use ::keepass::db::{DatabaseOpenError, EntryRef, GroupRef, Value, fields};
use ::keepass::{Database, DatabaseKey};
use uuid::Uuid;

use super::*;

/// Far more than passwords take, and little enough to hold in memory.
const LARGEST_FILE: u64 = 256 * 1024 * 1024;
/// An attached text up to this size becomes a field.
const LONGEST_TEXT: usize = 64 * 1024;
/// How far fields that point to fields that point to fields are followed.
const DEEPEST_REFERENCE: usize = 5;

/// What the imported fields are called, in the person's language.
#[derive(Clone, uniffi::Record)]
pub struct KeePassNames {
    pub username: String,
    pub password: String,
    pub website: String,
    pub code: String,
    pub tags: String,
    pub expires: String,
    /// The title of an entry that has none.
    pub untitled: String,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct KeePassImport {
    pub added: u32,
    /// Entries the vault had already, just the same.
    pub known: u32,
    /// Attached files that aren't text, as `entry: file`. They aren't imported.
    pub left_out: Vec<String>,
}

#[uniffi::export]
impl Vault {
    /// Adds the entries and groups of the KeePass file at `path`. All of them are saved, or none.
    pub fn import_keepass(
        &self,
        path: String,
        password: String,
        key_file: Option<String>,
        names: KeePassNames,
    ) -> Result<KeePassImport, CoreError> {
        let password = Zeroizing::new(password);
        self.read(|_| Ok(()))?;
        // Before the vault is taken: the file's key is slow to make on purpose.
        let database = open(Path::new(&path), &password, key_file.as_deref().map(Path::new))?;
        let mut found = Found { names: &names, entries: Vec::new(), groups: Vec::new(), left_out: Vec::new() };
        found.add_group(&database.root(), "");
        let Found { entries, groups, mut left_out, .. } = found;
        left_out.sort();
        self.change(|contents| {
            let (before, total) = (contents.entries.len(), entries.len());
            for entry in entries {
                if !contents.entries[..before].iter().any(|known| known.is_same(&entry)) {
                    contents.entries.push(entry);
                }
            }
            let known_groups = contents.all_groups();
            contents.groups.extend(groups.into_iter().filter(|path| !known_groups.contains(path)).map(Into::into));
            let added = contents.entries.len() - before;
            Ok(KeePassImport { added: added as u32, known: (total - added) as u32, left_out })
        })
    }
}

impl Entry {
    /// Whether both say the same to the person, whatever their ids and times.
    fn is_same(&self, other: &Self) -> bool {
        (self.kind, &self.title, &self.group, &self.notes) == (other.kind, &other.title, &other.group, &other.notes)
            && self.fields.len() == other.fields.len()
            && self
                .fields
                .iter()
                .zip(&other.fields)
                .all(|(one, two)| (one.kind, &one.name, &one.value) == (two.kind, &two.name, &two.value))
    }
}

fn open(path: &Path, password: &str, key_file: Option<&Path>) -> Result<Database, CoreError> {
    let mut key = DatabaseKey::new();
    // A file can have a key file and no password at all.
    if !password.is_empty() || key_file.is_none() {
        key = key.with_password(password);
    }
    if let Some(key_file) = key_file {
        key = key.with_keyfile(&mut File::open(key_file)?.take(LARGEST_FILE))?;
    }
    let mut file = File::open(path)?;
    if file.metadata()?.len() > LARGEST_FILE {
        return Err(not_keepass());
    }
    // The library's own errors stay out of ours: they may quote what is in the file.
    Database::open(&mut file, key).map_err(|error| match error {
        DatabaseOpenError::Io(error) => error.into(),
        // The older format notices a wrong key only when what comes out makes no sense.
        DatabaseOpenError::Key(_) | DatabaseOpenError::Cryptography(_) => {
            CoreError::invalid("The password or the key file is wrong.")
        }
        DatabaseOpenError::VersionParse(_) | DatabaseOpenError::UnsupportedVersion => not_keepass(),
        _ => CoreError::invalid("This KeePass file is damaged, or of a kind that can't be read."),
    })
}

fn not_keepass() -> CoreError {
    CoreError::invalid("This isn't a KeePass file.")
}

/// What is in the file, as the vault keeps it.
struct Found<'a> {
    names: &'a KeePassNames,
    entries: Vec<Entry>,
    groups: Vec<String>,
    left_out: Vec<String>,
}

impl Found<'_> {
    fn add_group(&mut self, from: &GroupRef<'_>, path: &str) {
        for entry in from.entries() {
            let entry = self.entry(&entry, path);
            self.entries.push(entry);
        }
        let bin = from.database().recycle_bin().map(|bin| bin.id());
        for inner in from.groups().filter(|inner| Some(inner.id()) != bin) {
            // `/` stands between groups here.
            let path = group(&format!("{path}/{}", inner.name.replace('/', "-")));
            self.groups.push(path.clone());
            self.add_group(&inner, &path);
        }
    }

    fn entry(&mut self, from: &EntryRef<'_>, group: &str) -> Entry {
        let title = from.get_title().map(str::trim).filter(|title| !title.is_empty());
        let title = title.unwrap_or(&self.names.untitled).to_string();
        let mut fields = self.fields(from);
        let is_login = !fields.is_empty();
        let mut files: Vec<_> = from.attachments_named().collect();
        files.sort_by_key(|(name, _)| *name);
        for (name, file) in files {
            match text(file.data.get()) {
                Some(text) => fields.push(field(name, text, VaultFieldKind::Secret)),
                None => self.left_out.push(format!("{title}: {name}")),
            }
        }
        if !from.tags.is_empty() {
            let mut tags = from.tags.clone();
            tags.sort();
            fields.push(field(&self.names.tags, &tags.join(", "), VaultFieldKind::Text));
        }
        if from.times.expires == Some(true) {
            let day = from.times.expiry.format("%Y-%m-%d").to_string();
            fields.push(field(&self.names.expires, &day, VaultFieldKind::Text));
        }
        Entry {
            id: new_id(),
            kind: if is_login { VaultKind::Login } else { VaultKind::Other },
            title: title.into(),
            group: group.to_string().into(),
            notes: from.get(fields::NOTES).unwrap_or_default().to_string().into(),
            fields,
            past: self.past(from),
            updated_at: changed_at(from).unwrap_or_else(db::now_millis),
        }
    }

    /// The usual fields first, then the entry's own by name. Empty ones are left out.
    fn fields(&self, from: &EntryRef<'_>) -> Vec<Field> {
        let mut found = Vec::new();
        for (key, name) in [
            (fields::USERNAME, &self.names.username),
            (fields::PASSWORD, &self.names.password),
            (fields::URL, &self.names.website),
        ] {
            if let Some(value) = from.fields.get(key) {
                let is_secret = key == fields::PASSWORD || is_secret(value);
                found.push(field(name, &resolved(value.get(), from.database(), 0), kind(is_secret)));
            }
        }
        let code = code_setup(from);
        let used = code.as_ref().map_or(&[][..], |(_, used)| used);
        if let Some((setup, _)) = &code {
            found.push(field(&self.names.code, setup, VaultFieldKind::Code));
        }
        let mut own: Vec<_> = from.fields.iter().collect();
        own.retain(|(key, _)| !fields::KNOWN_FIELDS.contains(&key.as_str()) && !used.contains(&key.as_str()));
        own.sort_by_key(|(key, _)| *key);
        for (key, value) in own {
            // What sets up codes is a secret also when it can't be read here.
            let is_secret = is_secret(value) || key == fields::OTP || key.contains("Otp-Secret") || key == "TOTP Seed";
            let name = if key.trim().is_empty() { &self.names.untitled } else { key };
            found.push(field(name, &resolved(value.get(), from.database(), 0), kind(is_secret)));
        }
        found.retain(|field| !field.value.is_empty());
        found
    }

    /// The passwords the entry had before, newest first, each with the time it was replaced.
    fn past(&self, from: &EntryRef<'_>) -> Vec<Past> {
        let versions = from.history.iter().flat_map(|history| history.get_entries());
        let mut versions: Vec<&::keepass::db::Entry> = versions.collect();
        versions.sort_by_key(|version| changed_at(version));
        versions.push(from);
        let replaced = versions.windows(2).rev().filter_map(|pair| {
            let old = pair[0].get_password().filter(|old| !old.is_empty() && pair[1].get_password() != Some(*old))?;
            let at = changed_at(pair[1]).unwrap_or_else(db::now_millis);
            Some(Past { name: self.names.password.clone().into(), value: old.to_string().into(), at })
        });
        replaced.take(KEPT_VALUES).collect()
    }
}

fn field(name: &str, value: &str, kind: VaultFieldKind) -> Field {
    Field { id: new_id(), name: name.trim().to_string().into(), value: value.to_string().into(), kind }
}

fn kind(is_secret: bool) -> VaultFieldKind {
    if is_secret { VaultFieldKind::Secret } else { VaultFieldKind::Text }
}

/// Whether the file hides the value, or it stands for a password.
fn is_secret(value: &Value<String>) -> bool {
    value.is_protected() || value.get().contains("{REF:P@")
}

fn changed_at(entry: &::keepass::db::Entry) -> Option<i64> {
    entry.times.last_modification.map(|time| time.and_utc().timestamp_millis())
}

/// An attached file as text, when it is one.
fn text(file: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(file).ok().filter(|text| !text.is_empty() && text.len() <= LONGEST_TEXT)?;
    let is_plain = |letter: char| !letter.is_control() || matches!(letter, '\n' | '\r' | '\t');
    text.chars().all(is_plain).then_some(text)
}

/// `value` with each `{REF:P@I:<id>}`, KeePass's way to use a field of another entry, replaced by what it
/// stands for. One that searches by anything but the id stays as it is.
fn resolved(value: &str, database: &Database, depth: usize) -> Zeroizing<String> {
    let mut found = Zeroizing::new(String::with_capacity(value.len()));
    let mut rest = value;
    while let Some(start) = rest.find("{REF:") {
        let Some(length) = rest[start..].find('}') else { break };
        let (reference, end) = (&rest[start + 5..start + length], start + length + 1);
        found.push_str(&rest[..start]);
        match referred(reference, database).filter(|_| depth < DEEPEST_REFERENCE) {
            Some(value) => found.push_str(&resolved(&value, database, depth + 1)),
            None => found.push_str(&rest[start..end]),
        }
        rest = &rest[end..];
    }
    found.push_str(rest);
    found
}

fn referred(reference: &str, database: &Database) -> Option<Zeroizing<String>> {
    let (wanted, id) = reference.split_once("@I:")?;
    let key = match wanted {
        "T" => fields::TITLE,
        "U" => fields::USERNAME,
        "P" => fields::PASSWORD,
        "A" => fields::URL,
        "N" => fields::NOTES,
        _ => return None,
    };
    let entry = database.entry(Uuid::parse_str(id).ok()?.into())?;
    Some(Zeroizing::new(entry.get(key).unwrap_or_default().to_string()))
}

/// What sets up the entry's one-time codes, and the fields it was made of. KeePassXC keeps an address,
/// KeePass 2 and older plugins a field for each part.
fn code_setup(entry: &EntryRef<'_>) -> Option<(Zeroizing<String>, &'static [&'static str])> {
    let get = |key: &str| entry.get(key).map(str::trim).filter(|value| !value.is_empty());
    let address = |secret: &str, period: &str, digits: &str, hash: &str| {
        let secret = Zeroizing::new(secret.replace(' ', ""));
        let setup = format!("otpauth://totp/?secret={}&period={period}&digits={digits}&algorithm={hash}", *secret);
        Zeroizing::new(setup)
    };
    let (setup, used): (_, &'static [&'static str]) = if let Some(setup) = get(fields::OTP) {
        (Zeroizing::new(setup.to_string()), &[fields::OTP])
    } else if let Some(secret) = get("TimeOtp-Secret-Base32") {
        let hash = get("TimeOtp-Algorithm").unwrap_or("SHA1").replace("HMAC-", "").replace('-', "");
        let (period, digits) = (get("TimeOtp-Period").unwrap_or("30"), get("TimeOtp-Length").unwrap_or("6"));
        let used = &["TimeOtp-Secret-Base32", "TimeOtp-Period", "TimeOtp-Length", "TimeOtp-Algorithm"];
        (address(secret, period, digits, &hash), used)
    } else {
        let secret = get("TOTP Seed")?;
        let settings = get("TOTP Settings").and_then(|settings| settings.split_once(';'));
        let (period, digits) = settings.unwrap_or(("30", "6"));
        (address(secret, period, digits, "SHA1"), &["TOTP Seed", "TOTP Settings"])
    };
    code::Setup::parse(&setup).ok()?;
    Some((setup, used))
}

#[cfg(test)]
mod tests;
