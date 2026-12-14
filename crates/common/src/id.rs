//! 256-bit object identifiers and container names.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{Error, ResourceKind, Result};

const ID_BYTES: usize = 32;
/// Length of a full ID in hex characters.
pub const ID_LEN: usize = ID_BYTES * 2;
/// Length of the abbreviated ID shown in listings.
pub const SHORT_ID_LEN: usize = 12;
const MAX_NAME_LEN: usize = 255;

const ADJECTIVES: &[&str] = &[
    "amber", "bold", "brisk", "calm", "clever", "eager", "gentle", "keen", "lucid", "merry",
    "nimble", "quiet", "steady", "sturdy", "swift", "vivid",
];
const NOUNS: &[&str] = &[
    "anchor", "barge", "beacon", "bosun", "cutter", "dinghy", "ferry", "galley", "harbor", "keel",
    "mast", "pilot", "rudder", "schooner", "skiff", "tugboat",
];

/// A validated, lowercase hex identifier.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Id(String);

impl Id {
    /// Generates a random identifier from the operating system's entropy source.
    pub fn generate() -> Result<Self> {
        loop {
            let mut bytes = [0u8; ID_BYTES];
            fill_random(&mut bytes)?;
            let id = Self(bytes.iter().map(|b| format!("{b:02x}")).collect());
            // The short ID becomes the hostname, which must not be all digits.
            if !id.short().bytes().all(|b| b.is_ascii_digit()) {
                return Ok(id);
            }
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn short(&self) -> &str {
        &self.0[..SHORT_ID_LEN]
    }
}

impl FromStr for Id {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let is_hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
        if value.len() == ID_LEN && value.bytes().all(is_hex) {
            Ok(Self(value.to_owned()))
        } else {
            Err(Error::InvalidArgument(format!("malformed ID: {value:?}")))
        }
    }
}

impl TryFrom<String> for Id {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl From<Id> for String {
    fn from(id: Id) -> Self {
        id.0
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id({})", self.short())
    }
}

/// Finds the single ID starting with `prefix`, as `docker inspect ab12` does.
pub fn resolve_prefix<'a>(
    kind: ResourceKind,
    prefix: &str,
    ids: impl IntoIterator<Item = &'a Id>,
) -> Result<&'a Id> {
    if prefix.is_empty() {
        return Err(Error::InvalidArgument(format!("empty {kind} ID")));
    }
    let mut matches = ids.into_iter().filter(|id| id.as_str().starts_with(prefix));
    match (matches.next(), matches.next()) {
        (Some(id), None) => Ok(id),
        (Some(_), Some(_)) => Err(Error::Conflict(format!(
            "multiple {kind} IDs match prefix {prefix}"
        ))),
        (None, _) => Err(Error::not_found(kind, prefix)),
    }
}

/// A user-facing object name: `[a-zA-Z0-9][a-zA-Z0-9_.-]+`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Name(String);

impl Name {
    /// Generates a readable random name. The caller checks for collisions.
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; 2];
        fill_random(&mut bytes)?;
        let adjective = ADJECTIVES[usize::from(bytes[0]) % ADJECTIVES.len()];
        let noun = NOUNS[usize::from(bytes[1]) % NOUNS.len()];
        Ok(Self(format!("{adjective}_{noun}")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Name {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let bytes = value.as_bytes();
        let valid = (2..=MAX_NAME_LEN).contains(&bytes.len())
            && bytes[0].is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        if valid {
            Ok(Self(value.to_owned()))
        } else {
            Err(Error::InvalidArgument(format!("invalid name: {value:?}")))
        }
    }
}

impl TryFrom<String> for Name {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl From<Name> for String {
    fn from(name: Name) -> Self {
        name.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::Internal(format!("random source failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_ids_are_unique_and_parse() {
        let a = Id::generate().unwrap();
        let b = Id::generate().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.as_str().parse::<Id>().unwrap(), a);
        assert_eq!(a.short().len(), SHORT_ID_LEN);
    }

    #[test]
    fn malformed_ids_are_rejected() {
        assert!("abc".parse::<Id>().is_err());
        assert!("A".repeat(ID_LEN).parse::<Id>().is_err());
        assert!(serde_json::from_str::<Id>("\"../etc\"").is_err());
    }

    #[test]
    fn prefixes_resolve_only_when_unambiguous() {
        let ids: Vec<Id> = ["aa", "ab"]
            .iter()
            .map(|p| format!("{p}{}", "0".repeat(ID_LEN - 2)).parse().unwrap())
            .collect();
        let kind = ResourceKind::Container;
        assert_eq!(resolve_prefix(kind, "ab", &ids).unwrap(), &ids[1]);
        assert_eq!(
            resolve_prefix(kind, "a", &ids).unwrap_err().status_code(),
            409
        );
        assert_eq!(
            resolve_prefix(kind, "f", &ids).unwrap_err().status_code(),
            404
        );
        assert_eq!(
            resolve_prefix(kind, "", &ids).unwrap_err().status_code(),
            400
        );
    }

    #[test]
    fn names_are_validated() {
        assert!("web-1.prod_a".parse::<Name>().is_ok());
        for bad in ["", "a", "-web", "we b", "../x"] {
            assert!(bad.parse::<Name>().is_err(), "accepted {bad:?}");
        }
        let generated = Name::generate().unwrap();
        assert!(generated.as_str().parse::<Name>().is_ok());
    }
}
