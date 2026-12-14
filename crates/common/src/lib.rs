//! Types shared by every Oxhold crate.

#![forbid(unsafe_code)]

pub mod error;
pub mod id;

pub use error::{Error, IoContext, ResourceKind, Result};
pub use id::{Id, Name};
