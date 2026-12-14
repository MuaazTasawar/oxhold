//! Types shared by every Oxhold crate.

#![forbid(unsafe_code)]

pub mod config;
pub mod error;
pub mod id;
pub mod logging;
pub mod paths;

pub use config::{DaemonConfig, Host, LogFormat, LogLevel};
pub use error::{Error, IoContext, ResourceKind, Result};
pub use id::{Id, Name};
pub use paths::Paths;
