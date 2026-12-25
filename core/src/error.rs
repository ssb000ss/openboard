#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CoreError {
    #[error("{message}")]
    Storage { message: String },
    #[error("Nothing found with id {id}.")]
    NotFound { id: String },
    #[error("{message}")]
    InvalidInput { message: String },
    #[error("{message}")]
    Import { message: String },
    /// The store is encrypted and was opened without its key.
    #[error("OpenBoard is locked. Unlock it in the app, then try again.")]
    Locked,
    /// An export file or a backup that this store's key doesn't open.
    #[error("This file is encrypted. It needs the password or the recovery key it was made with.")]
    NeedsPassword,
}

impl CoreError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::InvalidInput { message: message.into() }
    }

    pub(crate) fn import(message: impl Into<String>) -> Self {
        Self::Import { message: message.into() }
    }

    pub(crate) fn not_found(id: &str) -> Self {
        Self::NotFound { id: id.to_string() }
    }
}

impl From<rusqlite::Error> for CoreError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage { message: error.to_string() }
    }
}

impl From<std::io::Error> for CoreError {
    fn from(error: std::io::Error) -> Self {
        Self::Storage { message: error.to_string() }
    }
}
