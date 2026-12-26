uniffi::setup_scaffolding!();

pub mod agent;
mod apply;
mod attachments;
pub mod cli;
mod clock;
pub mod connector;
mod convert;
mod db;
mod discard;
mod encryption;
mod error;
mod exports;
mod external_import;
mod feed;
pub mod ffi;
mod git;
mod keychain;
mod keys;
mod lock;
mod model;
mod restore;
mod sealed;
mod search;
mod store;
mod transfer;
mod vault;

pub use attachments::AttachmentCopies;
pub use encryption::{StoreKey, decrypt_store, encrypt_store};
pub use error::CoreError;
pub use exports::ExportFile;
pub use git::{CommitDetails, GitCommit};
pub use keys::{ProtectedStore, RecoveryKey, change_password, protect_store, recover_store, unlock_store};
pub use lock::{Protection, StoreLock};
pub use model::{
    AgentSession, Attachment, Cycle, ItemLink, Lane, LinkKind, Module, NewProject, OutsideLink, Pin, PinKind, Priority,
    Project, SwimlaneMove, TaskChange, TaskItem, TaskKind, TaskLabel, TaskStatus, ThemeMode,
};
pub use search::SearchResults;
pub use store::ProjectStore;
pub use transfer::{BundleSummary, ImportMode, ImportSummary};
pub use vault::{
    NewVaults, PasswordRules, Vault, VaultAccess, VaultCode, VaultEntry, VaultField, VaultFieldKind, VaultKind,
    VaultPastValue, VaultStatus, Vaults, VaultsStatus, create_vault_key_file, generate_password,
};

/// The `openboard` command, for the app's executable when it starts under that name.
#[uniffi::export]
pub fn run_command_line(arguments: Vec<String>) -> i32 {
    cli::run(arguments)
}
