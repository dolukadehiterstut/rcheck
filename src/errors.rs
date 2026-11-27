//! Error types used across RCheck.

use std::path::PathBuf;

/// Top-level error type for the library.
#[derive(Debug, thiserror::Error)]
pub enum RcheckError {
    /// The user supplied invalid arguments or configuration.
    #[error("invalid configuration: {0}")]
    Config(String),

    /// An I/O operation failed.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path involved in the failure.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },

    /// A manifest or lockfile could not be parsed.
    #[error("failed to parse {path}: {message}")]
    Parse {
        /// Path of the offending file.
        path: PathBuf,
        /// Human readable parse error.
        message: String,
    },

    /// A network request failed after retries.
    #[error("network error: {0}")]
    Network(String),

    /// A package registry returned an unexpected response.
    #[error("registry error: {0}")]
    Registry(String),

    /// The local cache could not be used.
    #[error("cache error: {0}")]
    Cache(String),

    /// A fatal scan error occurred.
    #[error("fatal scan error: {0}")]
    Fatal(String),
}

impl RcheckError {
    /// Build an I/O error with path context.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// Build a parse error with path context.
    pub fn parse(path: impl Into<PathBuf>, message: impl Into<String>) -> Self {
        Self::Parse {
            path: path.into(),
            message: message.into(),
        }
    }

    /// Process exit code associated with this error class.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Config(_) | Self::Parse { .. } => 2,
            Self::Io { .. }
            | Self::Network(_)
            | Self::Registry(_)
            | Self::Cache(_)
            | Self::Fatal(_) => 3,
        }
    }
}

/// Convenient result alias.
pub type Result<T> = std::result::Result<T, RcheckError>;
