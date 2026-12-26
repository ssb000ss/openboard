use std::fs;

use super::super::tests::{Folder, PASSWORD, VALUE, filled, login, message, password_of};
use super::super::{VaultStatus, copies_of, create_vault_key_file};
use super::*;
use crate::keychain::FakeItems;

const SECOND: &str = "другой пароль 22";

fn by_password(password: &str) -> VaultAccess {
    VaultAccess::Password { password: password.into(), key_file: None }
}

fn secret(password: &str) -> Secret {
    Secret::new(password, None).unwrap()
}

/// A store with the projects `ozen` and `other`, and one password for both.
fn shared(folder: &Folder) -> (Arc<ProjectStore>, String, String, NewVaults) {
    let store = folder.store();
    let ozen = store.create_project("ozen".into()).unwrap().id;
    let other = store.create_project("other".into()).unwrap().id;
    let new = store.create_vaults(PASSWORD.into(), None).unwrap();
    (store, ozen, other, new)
}

fn open(store: &ProjectStore, password: &str, project: &str) -> Arc<Vault> {
    store.project_vault(store.open_vaults(password.into(), None).unwrap(), project.into()).unwrap()
}

#[test]
fn one_password_opens_every_project() {
    let folder = Folder::new();
    let (store, ozen, other, new) = shared(&folder);
    let first = store.project_vault(new.vaults.clone(), ozen.clone()).unwrap();
    let second = store.project_vault(new.vaults, other.clone()).unwrap();
    let id = first.save(login("Server", VALUE)).unwrap();
    second.save(login("Another", "x")).unwrap();

    assert_eq!(store.vaults_status().unwrap(), VaultsStatus { exists: true, needs_key_file: false });
    assert_eq!(message(store.open_vaults(SECOND.into(), None)), "Wrong password.");
    assert_eq!(password_of(&open(&store, PASSWORD, &ozen), &id), VALUE);
    let titles: Vec<String> = open(&store, PASSWORD, &other).entries().unwrap().into_iter().map(|e| e.title).collect();
    assert_eq!(titles, ["Another"], "each project keeps its own");

    fs::copy(folder.vault(&ozen), folder.vault(&other)).unwrap();
    let vaults = store.open_vaults(PASSWORD.into(), None).unwrap();
    assert_eq!(message(store.project_vault(vaults.clone(), other)), "These secrets belong to another project.");
    assert!(store.project_vault(vaults.clone(), "no such project".into()).is_err());
    assert_eq!(message(store.create_vaults(PASSWORD.into(), None)), "The secrets have a password already.");
    vaults.lock();
    assert_eq!(message(store.project_vault(vaults, ozen)), "These secrets are locked.");
}

#[test]
fn a_vault_with_its_own_password_moves_over() {
    let folder = Folder::new();
    let (store, ozen, other, old, id) = filled(&folder);
    let own = VaultStatus { exists: true, has_own_password: true, needs_key_file: false };
    assert_eq!(store.vault_status(ozen.clone()).unwrap(), own);
    assert!(!store.vaults_status().unwrap().exists);

    let wrong = store.create_vaults_from(ozen.clone(), by_password(SECOND), SECOND.into(), None);
    assert_eq!(message(wrong), "Wrong password.");
    assert!(!store.vaults_status().unwrap().exists, "nothing changes with a wrong password");

    let new = store.create_vaults_from(ozen.clone(), by_password(PASSWORD), PASSWORD.into(), None).unwrap();
    assert_eq!(store.vault_status(ozen.clone()).unwrap(), VaultStatus { has_own_password: false, ..own });
    assert_eq!(password_of(&open(&store, PASSWORD, &ozen), &id), VALUE);
    assert!(open(&store, PASSWORD, &other).entries().unwrap().is_empty());
    assert!(message(old.vault.save(login("Late", "x"))).starts_with("The secrets changed on the disk."));

    // The copy from before still opens with what it had.
    let copy = copies_of(&folder.0.join("Backups/vaults"), &ozen).unwrap().remove(0);
    fs::copy(copy, folder.vault(&ozen)).unwrap();
    assert_eq!(store.vault_status(ozen.clone()).unwrap(), own);
    assert!(message(store.project_vault(new.vaults.clone(), ozen.clone())).contains("password of their own"));
    let recovery_key = VaultAccess::RecoveryKey { recovery_key: old.recovery_key.clone() };
    let vault = store.adopt_vault(new.vaults.clone(), ozen.clone(), recovery_key).unwrap();
    assert_eq!(password_of(&vault, &id), VALUE);
    vault.save(login("After", "x")).unwrap();
    assert!(store.adopt_vault(new.vaults, ozen, by_password(PASSWORD)).is_err(), "it has no own password now");
}

#[test]
fn a_new_password_changes_every_vault() {
    let folder = Folder::new();
    let (store, ozen, other, new) = shared(&folder);
    let vaults = new.vaults;
    let vault = store.project_vault(vaults.clone(), ozen.clone()).unwrap();
    let id = vault.save(login("Server", VALUE)).unwrap();
    store.project_vault(vaults.clone(), other.clone()).unwrap();
    store.back_up_vaults().unwrap();
    let (old_ring, old_vault) = (fs::read(folder.0.join("Vaults").join(FILE_NAME)).unwrap(), folder.vault(&ozen));
    let old_vault = fs::read(old_vault).unwrap();
    let items = FakeItems::default();

    let change = |old: &str, new: &str| vaults.change_password_in(&items, &secret(old), &secret(new), false);
    assert_eq!(message(change("не тот пароль 1", SECOND)), "Wrong password.");
    let recovery = change(PASSWORD, SECOND).unwrap();
    assert!(items.is_empty(), "it is remembered only when asked");
    assert_eq!(message(store.open_vaults(PASSWORD.into(), None)), "Wrong password.");
    assert!(message(vault.save(login("Late", "x"))).starts_with("The secrets changed on the disk."));
    assert_eq!(password_of(&store.project_vault(vaults.clone(), ozen.clone()).unwrap(), &id), VALUE);

    // A copy from before opens with the new password, and gets the new key.
    fs::write(folder.vault(&ozen), &old_vault).unwrap();
    assert_eq!(password_of(&open(&store, SECOND, &ozen), &id), VALUE);
    assert_ne!(fs::read(folder.vault(&ozen)).unwrap(), old_vault);

    // The old password with the old file opens nothing saved since.
    fs::write(folder.0.join("Vaults").join(FILE_NAME), old_ring).unwrap();
    let before = store.open_vaults(PASSWORD.into(), None).unwrap();
    for project in [&ozen, &other] {
        assert!(message(store.project_vault(before.clone(), project.clone())).contains("changed on the disk"));
    }
    let latest = copies_of(&folder.0.join("Backups/vaults"), "all-projects").unwrap().pop().unwrap();
    fs::copy(latest, folder.0.join("Vaults").join(FILE_NAME)).unwrap();

    assert!(
        message(store.recover_vaults_in(&FakeItems::default(), new.recovery_key, PASSWORD.into(), None))
            .contains("belongs to other data")
    );
    let again = store.recover_vaults_in(&FakeItems::default(), recovery, PASSWORD.into(), None).unwrap();
    assert_eq!(password_of(&store.project_vault(again.vaults, ozen.clone()).unwrap(), &id), VALUE);
    assert_eq!(password_of(&open(&store, PASSWORD, &ozen), &id), VALUE);
}

#[test]
fn a_remembered_key_opens_everything_until_it_is_forgotten() {
    let folder = Folder::new();
    let (store, ozen, _, new) = shared(&folder);
    let items = FakeItems::default();
    assert!(store.remembered_in(&items).unwrap().is_none());
    new.vaults.remember_in(&items).unwrap();
    let id = store.project_vault(new.vaults.clone(), ozen.clone()).unwrap().save(login("Server", VALUE)).unwrap();
    let opened = || store.remembered_in(&items).unwrap().expect("it is remembered");
    assert_eq!(password_of(&store.project_vault(opened(), ozen.clone()).unwrap(), &id), VALUE);

    // It follows a new password set here, and one set elsewhere makes it useless.
    new.vaults.change_password_in(&items, &secret(PASSWORD), &secret(SECOND), false).unwrap();
    assert_eq!(password_of(&store.project_vault(opened(), ozen).unwrap(), &id), VALUE);
    let elsewhere = store.open_vaults(SECOND.into(), None).unwrap();
    elsewhere.change_password_in(&FakeItems::default(), &secret(SECOND), &secret(PASSWORD), false).unwrap();
    assert!(store.remembered_in(&items).unwrap().is_none());

    // A key file is there to be asked for.
    let vaults = store.open_vaults(PASSWORD.into(), None).unwrap();
    vaults.remember_in(&items).unwrap();
    vaults.change_password_in(&items, &secret(PASSWORD), &secret(SECOND), true).unwrap();
    assert!(items.is_empty());
    vaults.remember_in(&items).unwrap();
    assert!(store.remembered_in(&items).unwrap().is_none());

    vaults.lock();
    assert_eq!(message(vaults.remember_in(&items)), "These secrets are locked.");
}

#[test]
fn a_key_file_is_needed_with_the_password() {
    let folder = Folder::new();
    let store = folder.store();
    let key_file = folder.path("ozen.key");
    create_vault_key_file(key_file.clone()).unwrap();
    let new = store.create_vaults(PASSWORD.into(), Some(key_file.clone())).unwrap();
    assert!(store.vaults_status().unwrap().needs_key_file);
    assert_eq!(message(store.open_vaults(PASSWORD.into(), None)), "Wrong password or key file.");
    store.open_vaults(PASSWORD.into(), Some(key_file)).unwrap();
    store.recover_vaults_in(&FakeItems::default(), new.recovery_key, SECOND.into(), None).unwrap();
    assert!(!store.vaults_status().unwrap().needs_key_file);
}

#[test]
fn a_lost_or_changed_key_file_of_all_projects_is_noticed() {
    let folder = Folder::new();
    let (store, ozen, _, new) = shared(&folder);
    store.project_vault(new.vaults, ozen.clone()).unwrap();
    let path = folder.0.join("Vaults").join(FILE_NAME);
    let good = fs::read(&path).unwrap();
    assert!(!String::from_utf8_lossy(&good).contains(PASSWORD) && !good.is_empty());

    fs::remove_file(&path).unwrap();
    assert!(message(store.vaults_status()).contains("missing"));
    assert!(message(store.create_vaults(SECOND.into(), None)).contains("missing"), "a new one would shut the old out");
    fs::write(&path, &good[..good.len() / 2]).unwrap();
    assert!(message(store.vaults_status()).contains("damaged"));

    let copy = copies_of(&folder.0.join("Backups/vaults"), "all-projects").unwrap().remove(0);
    fs::copy(copy, &path).unwrap();
    open(&store, PASSWORD, &ozen);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        store.open_vaults(PASSWORD.into(), None).unwrap();
        let backups = fs::metadata(folder.0.join("Backups/vaults")).unwrap().permissions().mode() & 0o777;
        assert_eq!(backups, 0o700);
    }
}

#[test]
fn a_short_password_is_refused() {
    let folder = Folder::new();
    let store = folder.store();
    assert!(message(store.create_vaults("короткий".into(), None)).contains("12"));
    assert!(!store.vaults_status().unwrap().exists);
    assert_eq!(message(store.open_vaults(PASSWORD.into(), None)), "There are no secrets yet.");
}

/// Written by version 0.5.0, for a project of `samples/sample-data.json`.
#[test]
fn a_vault_from_before_opens_and_moves_over() {
    let folder = Folder::new();
    let store = folder.store();
    let data = include_str!("../../../../samples/sample-data.json");
    store.import_json(data.into(), crate::ImportMode::Replace).unwrap();
    let project = "9ac2bd8f-6243-56a7-8500-843c00800509";
    fs::create_dir_all(folder.0.join("Vaults")).unwrap();
    fs::write(folder.vault(project), include_bytes!("../samples/own-password.obvault")).unwrap();
    store.create_vaults_from(project.into(), by_password("its own password"), PASSWORD.into(), None).unwrap();
    let vault = open(&store, PASSWORD, project);
    let id = vault.entries().unwrap()[0].id.clone();
    assert_eq!(password_of(&vault, &id), "sample value");
}

/// A password store that fails, as when it is locked.
struct Broken;

impl Items for Broken {
    fn read(&self, _: Slot, _: &str) -> Result<Found<Vec<u8>>, CoreError> {
        Err(locked())
    }
    fn write(&self, _: Slot, _: &str, _: &[u8]) -> Result<(), CoreError> {
        Err(locked())
    }
    fn delete(&self, _: Slot, _: &str) -> Result<(), CoreError> {
        Err(locked())
    }
}

#[test]
fn a_changed_password_always_gives_its_recovery_key() {
    let folder = Folder::new();
    let (store, _, _, new) = shared(&folder);
    new.vaults.change_password_in(&Broken, &secret(PASSWORD), &secret(SECOND), true).unwrap();
    let recovery = new.vaults.change_password_in(&Broken, &secret(SECOND), &secret(PASSWORD), false).unwrap();
    store.recover_vaults_in(&Broken, recovery, SECOND.into(), None).unwrap();
}

#[test]
fn recovering_updates_the_remembered_key() {
    let folder = Folder::new();
    let (store, _, _, new) = shared(&folder);
    let items = FakeItems::default();
    new.vaults.remember_in(&items).unwrap();
    let again = store.recover_vaults_in(&items, new.recovery_key, SECOND.into(), None).unwrap();
    assert!(store.remembered_in(&items).unwrap().is_some());

    let key_file = folder.path("all.key");
    create_vault_key_file(key_file.clone()).unwrap();
    store.recover_vaults_in(&items, again.recovery_key, PASSWORD.into(), Some(key_file)).unwrap();
    assert!(items.is_empty(), "with a key file nothing is remembered");
}
