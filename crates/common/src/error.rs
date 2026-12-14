//! The error type shared across the engine, with Docker-compatible HTTP statuses.

use std::fmt;
use std::io;

/// Result alias used throughout Oxhold.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// The kind of object an error refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    Container,
    Image,
    Network,
    Volume,
    Exec,
    Plugin,
    Service,
    Node,
    Secret,
    Config,
}

impl fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Container => "container",
            Self::Image => "image",
            Self::Network => "network",
            Self::Volume => "volume",
            Self::Exec => "exec instance",
            Self::Plugin => "plugin",
            Self::Service => "service",
            Self::Node => "node",
            Self::Secret => "secret",
            Self::Config => "config",
        })
    }
}

/// Every failure the engine can report.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("No such {kind}: {reference}")]
    NotFound {
        kind: ResourceKind,
        reference: String,
    },
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("not modified: {0}")]
    NotModified(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("permission denied: {0}")]
    Forbidden(String),
    #[error("not supported: {0}")]
    Unsupported(String),
    #[error("unavailable: {0}")]
    Unavailable(String),
    #[error("{context}: {source}")]
    Io { context: String, source: io::Error },
    #[error("{context}: {source}")]
    Json {
        context: String,
        source: serde_json::Error,
    },
    #[error("internal error: {0}")]
    Internal(String),
}

impl Error {
    /// Builds a "No such ..." error.
    pub fn not_found(kind: ResourceKind, reference: impl Into<String>) -> Self {
        Self::NotFound {
            kind,
            reference: reference.into(),
        }
    }

    /// Wraps a JSON error with a description of what was being processed.
    pub fn json(context: impl Into<String>, source: serde_json::Error) -> Self {
        Self::Json {
            context: context.into(),
            source,
        }
    }

    /// The HTTP status the Engine API returns for this error.
    pub fn status_code(&self) -> u16 {
        match self {
            Self::NotModified(_) => 304,
            Self::InvalidArgument(_) => 400,
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::NotFound { .. } => 404,
            Self::Conflict(_) => 409,
            Self::Unsupported(_) => 501,
            Self::Unavailable(_) => 503,
            Self::Io { .. } | Self::Json { .. } | Self::Internal(_) => 500,
        }
    }
}

/// Attaches context to I/O and system call errors.
pub trait IoContext<T> {
    /// Converts the error, building the context only on failure.
    fn with_context<C: Into<String>>(self, context: impl FnOnce() -> C) -> Result<T>;
}

impl<T, E: Into<io::Error>> IoContext<T> for std::result::Result<T, E> {
    fn with_context<C: Into<String>>(self, context: impl FnOnce() -> C) -> Result<T> {
        self.map_err(|source| Error::Io {
            context: context().into(),
            source: source.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_found_matches_docker_wording() {
        let err = Error::not_found(ResourceKind::Container, "web");
        assert_eq!(err.to_string(), "No such container: web");
        assert_eq!(err.status_code(), 404);
    }

    #[test]
    fn context_is_included_in_the_message() {
        let failed: std::result::Result<(), io::Error> = Err(io::Error::other("disk full"));
        let err = failed.with_context(|| "writing state").unwrap_err();
        assert_eq!(err.to_string(), "writing state: disk full");
        assert_eq!(err.status_code(), 500);
    }
}
