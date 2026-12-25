//! `keepassxc.kdbx` was written by KeePassXC 2.7.10 (KDBX 4, with `keepassxc.keyx`). `keepass-3.1.kdbx` has
//! the format of KeePass 2 before 2.35; KeePassXC opens it too.

use super::super::tests::{Folder, filled, message};
use super::*;

const PASSWORD: &str = "sample password";

fn sample(name: &str) -> String {
    format!("{}/src/vault/samples/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn names() -> KeePassNames {
    KeePassNames {
        username: "Имя пользователя".into(),
        password: "Пароль".into(),
        website: "Сайт".into(),
        code: "Код".into(),
        tags: "Метки".into(),
        expires: "Истекает".into(),
        untitled: "Без названия".into(),
    }
}

fn import(vault: &Vault) -> KeePassImport {
    let key_file = Some(sample("keepassxc.keyx"));
    vault.import_keepass(sample("keepassxc.kdbx"), PASSWORD.into(), key_file, names()).unwrap()
}

fn entry(vault: &Vault, title: &str) -> VaultEntry {
    let found = vault.entries().unwrap().into_iter().find(|entry| entry.title == title);
    vault.entry(found.unwrap_or_else(|| panic!("no {title}")).id).unwrap()
}

/// The fields' names, values, and kinds.
fn fields(entry: &VaultEntry) -> Vec<(&str, &str, VaultFieldKind)> {
    entry.fields.iter().map(|field| (field.name.as_str(), field.value.as_str(), field.kind)).collect()
}

use VaultFieldKind::{Code, Secret as Hidden, Text};

#[test]
fn entries_come_with_their_groups_and_fields() {
    let folder = Folder::new();
    let (.., new, _) = filled(&folder);
    let vault = new.vault;
    assert_eq!(import(&vault).added, 5);

    let github = entry(&vault, "GitHub");
    assert_eq!(
        (github.group.as_str(), github.notes.as_str(), github.kind),
        ("Web", "Line 1\nLine 2", VaultKind::Login)
    );
    assert_eq!(
        fields(&github),
        [
            ("Имя пользователя", "octocat", Text),
            ("Пароль", "new-password", Hidden),
            ("Сайт", "https://github.com", Text),
            ("Код", "otpauth://totp/GitHub:octocat?secret=GEZDGNBVGY3TQOJQ&period=30&digits=6", Code),
            ("Recovery", "r3covery", Hidden),
            ("Team", "core", Text),
            ("Метки", "git, work", Text),
            ("Истекает", "2030-05-06", Text),
        ]
    );
    // What was there stays.
    assert_eq!(entry(&vault, "Server").group, "Servers/Production");
}

#[test]
fn groups_stay_apart_from_their_names() {
    let folder = Folder::new();
    let (.., new, _) = filled(&folder);
    import(&new.vault);
    assert_eq!(new.vault.groups().unwrap(), ["Empty", "Servers", "Servers/Production", "Servers/Test - QA", "Web"]);
}

#[test]
fn the_recycle_bin_stays_behind() {
    let folder = Folder::new();
    let (.., new, _) = filled(&folder);
    import(&new.vault);
    assert!(new.vault.entries().unwrap().iter().all(|entry| entry.title != "Thrown away"));
}

#[test]
fn earlier_passwords_come_once_each_newest_first() {
    let folder = Folder::new();
    let (.., new, _) = filled(&folder);
    import(&new.vault);
    let past = new.vault.past_values(entry(&new.vault, "GitHub").id).unwrap();
    let past: Vec<_> = past.iter().map(|past| (past.name.as_str(), past.value.as_str())).collect();
    assert_eq!(past, [("Пароль", "older"), ("Пароль", "oldest")]);
}

#[test]
fn text_files_become_secrets_and_others_are_named() {
    let folder = Folder::new();
    let (.., new, _) = filled(&folder);
    assert_eq!(import(&new.vault).left_out, ["Web: logo.png"]);
    let web = entry(&new.vault, "Web");
    let key = web.fields.iter().find(|field| field.name == "id_ed25519").unwrap();
    assert!(key.value.contains("not a real key\n") && key.kind == Hidden);
}

#[test]
fn a_field_that_points_to_another_entry_gets_its_value() {
    let folder = Folder::new();
    let (.., new, _) = filled(&folder);
    import(&new.vault);
    let mirror = entry(&new.vault, "Mirror");
    assert_eq!(fields(&mirror), [("Имя пользователя", "octocat", Text), ("Пароль", "new-password", Hidden)]);
}

#[test]
fn codes_keep_their_own_length_and_period() {
    let folder = Folder::new();
    let (.., new, _) = filled(&folder);
    import(&new.vault);
    let codes = entry(&new.vault, "Codes");
    assert_eq!(codes.fields.len(), 1);
    let code = new.vault.code(codes.id, codes.fields[0].id.clone()).unwrap();
    assert_eq!((code.code.len(), code.period), (8, 60));
    assert!(codes.fields[0].value.contains("SHA256"));
}

#[test]
fn an_entry_without_a_title_gets_one() {
    let folder = Folder::new();
    let (.., new, _) = filled(&folder);
    import(&new.vault);
    assert_eq!(entry(&new.vault, "Без названия").group, "");
}

#[test]
fn a_second_import_adds_only_what_is_new() {
    let folder = Folder::new();
    let (.., new, _) = filled(&folder);
    import(&new.vault);
    new.vault.delete(entry(&new.vault, "Mirror").id).unwrap();
    let again = import(&new.vault);
    assert_eq!((again.added, again.known), (1, 4));
    assert_eq!(new.vault.entries().unwrap().len(), 6);
}

#[test]
fn an_import_is_kept_on_the_disk() {
    let folder = Folder::new();
    let (store, ozen, _, new, _) = filled(&folder);
    import(&new.vault);
    let again = store.open_vault(ozen, super::super::tests::PASSWORD.into(), None).unwrap();
    assert_eq!(again.entries().unwrap().len(), 6);
}

#[test]
fn a_file_of_the_older_format_opens_too() {
    let folder = Folder::new();
    let (.., new, _) = filled(&folder);
    let old = sample("keepass-3.1.kdbx");
    let result = new.vault.import_keepass(old, "old password".into(), None, names()).unwrap();
    assert_eq!(result.added, 1);
    assert_eq!(entry(&new.vault, "Router").fields[1].value, "from 3.1");
}

#[test]
fn a_wrong_password_or_file_changes_nothing() {
    let folder = Folder::new();
    let (.., new, _) = filled(&folder);
    let vault = new.vault;
    let refused = |file: String, password: &str, key_file: Option<String>| {
        message(vault.import_keepass(file, password.into(), key_file, names()))
    };
    let (new, old, key) = (sample("keepassxc.kdbx"), sample("keepass-3.1.kdbx"), Some(sample("keepassxc.keyx")));
    let wrong = "The password or the key file is wrong.";
    assert_eq!(refused(new.clone(), "another", key), wrong);
    assert_eq!(refused(new, PASSWORD, None), wrong);
    assert_eq!(refused(old, "another", None), wrong);
    assert_eq!(refused(sample("keepassxc.keyx"), PASSWORD, None), "This isn't a KeePass file.");

    let cut = folder.path("cut.kdbx");
    fs::write(&cut, &fs::read(sample("keepass-3.1.kdbx")).unwrap()[..300]).unwrap();
    assert!(!refused(cut, "old password", None).is_empty());
    assert_eq!(vault.entries().unwrap().len(), 1);
}

#[test]
fn a_locked_vault_takes_nothing() {
    let folder = Folder::new();
    let (.., new, _) = filled(&folder);
    new.vault.lock();
    let old = sample("keepass-3.1.kdbx");
    assert!(new.vault.import_keepass(old, "old password".into(), None, names()).is_err());
}
