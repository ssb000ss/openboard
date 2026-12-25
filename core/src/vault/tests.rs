use super::*;

pub(super) const PASSWORD: &str = "длинный пароль 1";
const VALUE: &str = "s3cret-VALUE-никому";

pub(super) struct Folder(PathBuf);

impl Folder {
    pub(super) fn new() -> Self {
        Self(std::env::temp_dir().join(format!("openboard-vault-{}", uuid::Uuid::new_v4())))
    }

    fn store(&self) -> Arc<ProjectStore> {
        ProjectStore::open(self.path("OpenBoard.sqlite")).unwrap()
    }

    fn vault(&self, project: &str) -> PathBuf {
        self.0.join("Vaults").join(format!("{project}.obvault"))
    }

    pub(super) fn path(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn login(title: &str, password: &str) -> VaultEntry {
    let field =
        |name: &str, value: &str, kind| VaultField { id: String::new(), name: name.into(), value: value.into(), kind };
    VaultEntry {
        id: String::new(),
        kind: VaultKind::Login,
        title: title.into(),
        group: " Servers // Production ".into(),
        notes: "Ask Dana".into(),
        fields: vec![
            field("Username", "robot", VaultFieldKind::Text),
            field("Password", password, VaultFieldKind::Secret),
            field("Codes", "GEZDGNBVGY3TQOJQ", VaultFieldKind::Code),
        ],
        updated_at: 0,
    }
}

pub(super) fn message<T>(result: Result<T, CoreError>) -> String {
    result.err().expect("it should be refused").to_string()
}

/// A store with the projects `ozen` and `other`, and a vault with one entry in `ozen`.
pub(super) fn filled(folder: &Folder) -> (Arc<ProjectStore>, String, String, NewVault, String) {
    let store = folder.store();
    let ozen = store.create_project("ozen".into()).unwrap().id;
    let other = store.create_project("other".into()).unwrap().id;
    let new = store.create_vault(ozen.clone(), PASSWORD.into(), None).unwrap();
    let id = new.vault.save(login("Server", VALUE)).unwrap();
    (store, ozen, other, new, id)
}

fn password_of(vault: &Vault, id: &str) -> String {
    vault.entry(id.into()).unwrap().fields[1].value.clone()
}

#[test]
fn secrets_come_back_with_the_password_only() {
    let folder = Folder::new();
    let (store, ozen, other, new, id) = filled(&folder);
    drop(new);
    assert_eq!(store.vault_status(ozen.clone()).unwrap(), VaultStatus { exists: true, needs_key_file: false });
    assert_eq!(message(store.open_vault(ozen.clone(), "длинный пароль 2".into(), None)), "Wrong password.");
    let vault = store.open_vault(ozen.clone(), PASSWORD.into(), None).unwrap();
    assert_eq!(password_of(&vault, &id), VALUE);
    let entry = vault.entry(id.clone()).unwrap();
    assert_eq!(entry.group, "Servers/Production");
    assert_eq!(vault.code(id, entry.fields[2].id.clone()).unwrap().code.len(), 6);

    // Each project has its own.
    assert!(!store.vault_status(other.clone()).unwrap().exists);
    assert_eq!(message(store.open_vault(other.clone(), PASSWORD.into(), None)), "This project has no secrets yet.");
    fs::copy(folder.vault(&ozen), folder.vault(&other)).unwrap();
    assert_eq!(message(store.open_vault(other, PASSWORD.into(), None)), "These secrets belong to another project.");
    assert_eq!(message(store.create_vault(ozen, PASSWORD.into(), None)), "This project has secrets already.");
}

#[test]
fn the_list_has_no_secrets() {
    let folder = Folder::new();
    let (_store, _, _, new, _) = filled(&folder);
    let entries = new.vault.entries().unwrap();
    let values: Vec<&str> = entries[0].fields.iter().map(|field| field.value.as_str()).collect();
    assert_eq!(values, ["robot", "", ""]);
}

#[test]
fn nothing_readable_is_on_the_disk_or_in_the_store() {
    let folder = Folder::new();
    let (store, ozen, _, new, _) = filled(&folder);
    store.back_up_vaults().unwrap();
    let mut folders = vec![folder.0.clone()];
    let mut seen = 0;
    while let Some(next) = folders.pop() {
        for file in fs::read_dir(next).unwrap().map(|file| file.unwrap().path()) {
            if file.is_dir() {
                folders.push(file);
                continue;
            }
            let bytes = fs::read(&file).unwrap();
            for word in [VALUE, "robot", "Ask Dana", "Production", "GEZDGNBV", PASSWORD, new.recovery_key.as_str()] {
                assert!(!bytes.windows(word.len()).any(|part| part == word.as_bytes()), "{word} in {file:?}");
            }
            seen += 1;
        }
    }
    assert!(seen >= 4, "{seen}");
    for text in [store.export_json().unwrap(), format!("{:?}", store.changes_since(0, 1000).unwrap())] {
        assert!(!text.contains(VALUE) && !text.contains("obvault"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&folder.0.join("Vaults")), mode(&folder.vault(&ozen))), (0o700, 0o600));
    }
}

#[test]
fn a_locked_vault_answers_nothing() {
    let folder = Folder::new();
    let (_store, _, _, new, id) = filled(&folder);
    new.vault.lock();
    assert_eq!(message(new.vault.entries()), "These secrets are locked.");
    assert_eq!(message(new.vault.entry(id.clone())), "These secrets are locked.");
    assert_eq!(message(new.vault.save(login("New", "x"))), "These secrets are locked.");
    assert_eq!(message(new.vault.delete(id)), "These secrets are locked.");
}

#[test]
fn a_changed_file_is_refused() {
    let folder = Folder::new();
    let (store, ozen, _, new, _) = filled(&folder);
    let path = folder.vault(&ozen);
    let good = fs::read(&path).unwrap();
    // The length, parts of the header, the nonce, and the contents.
    for at in (0..good.len()).filter(|at| *at < 40 || at % 97 == 0) {
        let mut bad = good.clone();
        bad[at] ^= 1;
        fs::write(&path, bad).unwrap();
        assert!(store.open_vault(ozen.clone(), PASSWORD.into(), None).is_err(), "byte {at}");
    }
    for cut in [0, 7, 11, 200, good.len() - 1] {
        fs::write(&path, &good[..cut]).unwrap();
        assert!(store.open_vault(ozen.clone(), PASSWORD.into(), None).is_err(), "cut at {cut}");
        assert!(new.vault.save(login("New", "x")).is_err(), "a damaged file is never written over");
    }
    fs::write(&path, &good).unwrap();
    store.open_vault(ozen, PASSWORD.into(), None).unwrap();
}

#[test]
fn a_key_file_is_needed_with_the_password() {
    let folder = Folder::new();
    let store = folder.store();
    let ozen = store.create_project("ozen".into()).unwrap().id;
    let (key_file, wrong) = (folder.path("ozen.key"), folder.path("other.key"));
    create_vault_key_file(key_file.clone()).unwrap();
    create_vault_key_file(wrong.clone()).unwrap();
    assert!(create_vault_key_file(key_file.clone()).is_err(), "a key file is never replaced");
    assert_ne!(fs::read(&key_file).unwrap(), fs::read(&wrong).unwrap());

    let new = store.create_vault(ozen.clone(), PASSWORD.into(), Some(key_file.clone())).unwrap();
    assert!(store.vault_status(ozen.clone()).unwrap().needs_key_file);
    let open = |file: Option<&String>| store.open_vault(ozen.clone(), PASSWORD.into(), file.cloned());
    assert_eq!(message(open(None)), "Wrong password or key file.");
    assert_eq!(message(open(Some(&wrong))), "Wrong password or key file.");
    open(Some(&key_file)).unwrap();
    fs::write(&wrong, "").unwrap();
    assert!(open(Some(&wrong)).is_err());

    // The recovery key does without both.
    let again = store.recover_vault(ozen.clone(), new.recovery_key, "новый пароль 123".into(), None).unwrap();
    assert!(again.vault.entries().unwrap().is_empty());
    assert!(!store.vault_status(ozen).unwrap().needs_key_file);
}

#[test]
fn a_new_password_shuts_out_the_old_one() {
    let folder = Folder::new();
    let (store, ozen, _, new, id) = filled(&folder);
    let elsewhere = store.open_vault(ozen.clone(), PASSWORD.into(), None).unwrap();
    let second = "другой пароль 22";
    let wrong = new.vault.change_password("не тот пароль 1".into(), None, second.into(), None);
    assert_eq!(message(wrong), "Wrong password.");
    let recovery = new.vault.change_password(PASSWORD.into(), None, second.into(), None).unwrap();
    assert_eq!(password_of(&new.vault, &id), VALUE);
    new.vault.save(login("After", "x")).unwrap();

    assert!(store.open_vault(ozen.clone(), PASSWORD.into(), None).is_err());
    let old = store.recover_vault(ozen.clone(), new.recovery_key.clone(), second.into(), None);
    assert_eq!(message(old), "This recovery key belongs to other data.");
    // One opened before can't write over it with the old key.
    assert!(message(elsewhere.save(login("Late", "x"))).starts_with("The secrets changed on the disk."));
    assert_eq!(store.open_vault(ozen.clone(), second.into(), None).unwrap().entries().unwrap().len(), 2);
    store.recover_vault(ozen, recovery, PASSWORD.into(), None).unwrap();
}

#[test]
fn two_windows_keep_each_others_entries() {
    let folder = Folder::new();
    let (store, ozen, _, new, _) = filled(&folder);
    let elsewhere = store.open_vault(ozen, PASSWORD.into(), None).unwrap();
    elsewhere.save(login("From elsewhere", "x")).unwrap();
    new.vault.save(login("From here", "x")).unwrap();
    let titles: Vec<String> = new.vault.entries().unwrap().into_iter().map(|entry| entry.title).collect();
    assert_eq!(titles, ["From elsewhere", "From here", "Server"]);
}

#[test]
fn replaced_secrets_are_kept_until_forgotten() {
    let folder = Folder::new();
    let (_store, _, _, new, id) = filled(&folder);
    let vault = new.vault;
    for number in 0..25 {
        let mut entry = vault.entry(id.clone()).unwrap();
        entry.fields[0].value = format!("robot {number}");
        entry.fields[1].value = format!("password {number}");
        assert_eq!(vault.save(entry).unwrap(), id);
    }
    let past = vault.past_values(id.clone()).unwrap();
    assert_eq!(past.len(), KEPT_VALUES);
    assert_eq!((past[0].name.as_str(), past[0].value.as_str()), ("Password", "password 23"));
    assert!(past.iter().all(|past| past.name == "Password"), "only secrets are kept");

    let mut entry = vault.entry(id.clone()).unwrap();
    entry.fields.remove(1);
    vault.save(entry).unwrap();
    assert_eq!(vault.past_values(id.clone()).unwrap()[0].value, "password 24");
    vault.forget_past_values(id.clone()).unwrap();
    assert!(vault.past_values(id.clone()).unwrap().is_empty());
    vault.delete(id.clone()).unwrap();
    assert!(vault.entries().unwrap().is_empty());
    assert!(vault.delete(id).is_err());
}

#[test]
fn groups_hold_entries_and_groups() {
    let folder = Folder::new();
    let (store, ozen, _, new, id) = filled(&folder);
    let vault = new.vault;
    let group_of = |id: &str| vault.entry(id.into()).unwrap().group;
    assert_eq!(
        vault.groups().unwrap(),
        ["Servers", "Servers/Production"],
        "an entry's group is one, and so is its parent"
    );

    vault.add_group("Servers/Test".into()).unwrap();
    vault.add_group("api keys".into()).unwrap();
    assert!(message(vault.add_group(" Servers / Test".into())).contains("already"));
    assert!(vault.add_group(" / ".into()).is_err());
    let all = ["api keys", "Servers", "Servers/Production", "Servers/Test"];
    assert_eq!(vault.groups().unwrap(), all);
    assert_eq!(store.open_vault(ozen, PASSWORD.into(), None).unwrap().groups().unwrap(), all, "empty ones are saved");

    // A name that only starts the same isn't in the group.
    let other = vault.save(VaultEntry { group: "Servers old".into(), ..login("Old", "x") }).unwrap();
    vault.move_group("Servers".into(), "Machines".into()).unwrap();
    assert_eq!((group_of(&id).as_str(), group_of(&other).as_str()), ("Machines/Production", "Servers old"));
    assert_eq!(
        vault.groups().unwrap(),
        ["api keys", "Machines", "Machines/Production", "Machines/Test", "Servers old"]
    );
    assert!(vault.move_group("Machines".into(), "Machines/Test/Inside".into()).is_err());
    assert!(vault.move_group("Machines".into(), "api keys".into()).is_err());
    assert!(vault.move_group("Nowhere".into(), "Somewhere".into()).is_err());

    vault.delete_group("Machines/Production".into()).unwrap();
    assert_eq!(group_of(&id), "Machines", "an entry is never deleted with its group");
    vault.delete_group("Machines".into()).unwrap();
    assert_eq!(group_of(&id), "");
    assert_eq!(vault.groups().unwrap(), ["api keys", "Servers old", "Test"]);
    vault.move_entry(id.clone(), "api keys".into()).unwrap();
    assert_eq!(group_of(&id), "api keys");
    assert!(vault.past_values(id).unwrap().is_empty());
}

#[test]
fn what_doesnt_fit_is_refused() {
    let folder = Folder::new();
    let (store, _, other, new, _) = filled(&folder);
    assert!(message(store.create_vault(other.clone(), "короткий".into(), None)).contains("12"));
    assert!(!store.vault_status(other).unwrap().exists);
    assert!(store.create_vault("no such project".into(), PASSWORD.into(), None).is_err());
    assert!(new.vault.save(login("  ", "x")).is_err());
    let mut entry = login("Codes", "x");
    entry.fields[2].value = "not a key!".into();
    assert!(new.vault.save(entry).is_err());
    let mut entry = login("Nameless", "x");
    entry.fields[0].name = " ".into();
    assert!(new.vault.save(entry).is_err());
    for project in ["", "../other", "a/b", "a\\b", ".", "кириллица"] {
        assert!(file::path_in(Path::new("/tmp"), project).is_err(), "{project}");
    }
}

#[test]
fn backups_keep_the_last_versions() {
    let folder = Folder::new();
    let (store, ozen, _, new, _) = filled(&folder);
    let copies = || copies_of(&folder.0.join("Backups/vaults"), &ozen).unwrap();
    store.back_up_vaults().unwrap();
    store.back_up_vaults().unwrap();
    assert_eq!(copies().len(), 1, "the same vault is copied once");
    for number in 0..16 {
        new.vault.save(login(&format!("Entry {number}"), "x")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        store.back_up_vaults().unwrap();
    }
    assert_eq!(copies().len(), KEPT_COPIES);
    // A copy put back in place opens as it was.
    fs::copy(copies().last().unwrap(), folder.vault(&ozen)).unwrap();
    assert_eq!(store.open_vault(ozen, PASSWORD.into(), None).unwrap().entries().unwrap().len(), 17);
}

#[test]
fn a_new_password_and_a_deleted_project_leave_a_copy() {
    let folder = Folder::new();
    let (store, ozen, _, new, _) = filled(&folder);
    let copies = || copies_of(&folder.0.join("Backups/vaults"), &ozen).unwrap();
    new.vault.change_password(PASSWORD.into(), None, "другой пароль 22".into(), None).unwrap();
    assert_eq!(copies().len(), 1, "as it was before the change");
    std::thread::sleep(std::time::Duration::from_millis(2));

    store.delete_project(ozen.clone()).unwrap();
    assert!(!folder.vault(&ozen).exists());
    assert_eq!(copies().len(), 2, "and as it was before it was deleted");
    assert!(new.vault.save(login("Late", "x")).is_err(), "an open one doesn't bring it back");
    assert!(!folder.vault(&ozen).exists());
}

#[test]
fn a_closed_store_opens_no_vault() {
    let folder = Folder::new();
    let (store, ozen, _, _new, _) = filled(&folder);
    store.close().unwrap();
    assert!(matches!(store.open_vault(ozen, PASSWORD.into(), None), Err(CoreError::Locked)));
}
