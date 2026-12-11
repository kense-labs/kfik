use std::io;

/// Errors are classified at the same boundaries as the original service:
/// malformed input, optimistic-concurrency conflicts, and durable-state failures.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Contract(String),
    #[error("{0}")]
    Conflict(String),
    #[error("durable state is unavailable")]
    State(#[from] rusqlite::Error),
    #[error("{0}")]
    Unavailable(String),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("{0}")]
    Configuration(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn contract(message: impl Into<String>) -> Self {
        Self::Contract(message.into())
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict(message.into())
    }

    pub fn configuration(message: impl Into<String>) -> Self {
        Self::Configuration(message.into())
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Contract(error.to_string())
    }
}

impl From<url::ParseError> for Error {
    fn from(error: url::ParseError) -> Self {
        Self::Contract(error.to_string())
    }
}

impl From<uuid::Error> for Error {
    fn from(error: uuid::Error) -> Self {
        Self::Contract(error.to_string())
    }
}

impl From<crate::domain::DomainError> for Error {
    fn from(error: crate::domain::DomainError) -> Self {
        Self::Contract(error.message().to_owned())
    }
}
