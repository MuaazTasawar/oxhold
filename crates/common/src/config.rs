//! Daemon configuration, using the same key names as Docker's `daemon.json`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::paths::Paths;

/// Minimum severity that gets logged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// Output format of the daemon's own logs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

/// An address the API listens on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Host {
    Unix(PathBuf),
    Tcp(String),
    /// Socket passed in by systemd.
    Fd(String),
}

impl FromStr for Host {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let has_port = |address: &str| {
            address
                .rsplit_once(':')
                .is_some_and(|(_, port)| port.parse::<u16>().is_ok())
        };
        match value.split_once("://") {
            Some(("unix", path)) if path.starts_with('/') => Ok(Self::Unix(path.into())),
            Some(("tcp", address)) if has_port(address) => Ok(Self::Tcp(address.to_owned())),
            Some(("fd", name)) => Ok(Self::Fd(name.to_owned())),
            _ => Err(Error::InvalidArgument(format!("invalid host: {value:?}"))),
        }
    }
}

impl TryFrom<String> for Host {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unix(path) => write!(f, "unix://{}", path.display()),
            Self::Tcp(address) => write!(f, "tcp://{address}"),
            Self::Fd(name) => write!(f, "fd://{name}"),
        }
    }
}

impl From<Host> for String {
    fn from(host: Host) -> Self {
        host.to_string()
    }
}

/// A block of addresses that new networks are carved from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressPool {
    /// CIDR block, for example `172.17.0.0/12`.
    pub base: String,
    /// Prefix length of each network taken from the block.
    pub size: u8,
}

impl AddressPool {
    fn validate(&self) -> Result<()> {
        let invalid = || {
            Error::InvalidArgument(format!(
                "invalid address pool {:?} with size {}",
                self.base, self.size
            ))
        };
        let (address, prefix) = self.base.split_once('/').ok_or_else(invalid)?;
        let address: IpAddr = address.parse().map_err(|_| invalid())?;
        let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        if prefix > self.size || self.size > max {
            return Err(invalid());
        }
        Ok(())
    }
}

/// Settings read from `daemon.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct DaemonConfig {
    pub data_root: Option<PathBuf>,
    pub exec_root: Option<PathBuf>,
    pub hosts: Vec<Host>,
    pub debug: bool,
    pub log_level: LogLevel,
    pub log_format: LogFormat,
    pub log_driver: String,
    pub log_opts: BTreeMap<String, String>,
    pub storage_driver: Option<String>,
    pub default_runtime: String,
    pub insecure_registries: Vec<String>,
    pub registry_mirrors: Vec<String>,
    pub dns: Vec<IpAddr>,
    pub ipv6: bool,
    pub default_address_pools: Vec<AddressPool>,
    pub userns_remap: Option<String>,
    pub live_restore: bool,
    pub max_concurrent_downloads: u8,
    pub max_concurrent_uploads: u8,
    /// Seconds to wait for containers when the daemon stops.
    pub shutdown_timeout: u32,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            data_root: None,
            exec_root: None,
            hosts: Vec::new(),
            debug: false,
            log_level: LogLevel::default(),
            log_format: LogFormat::default(),
            log_driver: "json-file".to_owned(),
            log_opts: BTreeMap::new(),
            storage_driver: None,
            default_runtime: "oxhold-runtime".to_owned(),
            insecure_registries: Vec::new(),
            registry_mirrors: Vec::new(),
            dns: Vec::new(),
            ipv6: false,
            default_address_pools: Vec::new(),
            userns_remap: None,
            live_restore: false,
            max_concurrent_downloads: 3,
            max_concurrent_uploads: 5,
            shutdown_timeout: 15,
        }
    }
}

impl DaemonConfig {
    /// Loads and validates the file. A missing file means all defaults.
    pub fn load(path: &Path) -> Result<Self> {
        let context = || format!("reading {}", path.display());
        let config = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| Error::json(context(), e))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Self::default(),
            Err(source) => {
                return Err(Error::Io {
                    context: context(),
                    source,
                });
            }
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        let invalid = |message: String| Err(Error::InvalidArgument(message));
        for root in [&self.data_root, &self.exec_root].into_iter().flatten() {
            if !root.is_absolute() {
                return invalid(format!("path must be absolute: {}", root.display()));
            }
        }
        if self.max_concurrent_downloads == 0 || self.max_concurrent_uploads == 0 {
            return invalid("concurrency limits must be at least 1".to_owned());
        }
        for mirror in &self.registry_mirrors {
            if !mirror.starts_with("https://") && !mirror.starts_with("http://") {
                return invalid(format!("registry mirror needs a scheme: {mirror:?}"));
            }
        }
        self.default_address_pools
            .iter()
            .try_for_each(AddressPool::validate)
    }

    /// The level to log at, taking the `debug` switch into account.
    pub fn effective_log_level(&self) -> LogLevel {
        match self.log_level {
            LogLevel::Trace => LogLevel::Trace,
            _ if self.debug => LogLevel::Debug,
            level => level,
        }
    }

    /// Applies configured directory overrides on top of the default paths.
    pub fn apply(&self, mut paths: Paths) -> Paths {
        if let Some(root) = &self.data_root {
            paths.data_root.clone_from(root);
        }
        if let Some(root) = &self.exec_root {
            paths.exec_root.clone_from(root);
        }
        paths
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_gives_defaults() {
        let config = DaemonConfig::load(Path::new("/nonexistent/daemon.json")).unwrap();
        assert_eq!(config, DaemonConfig::default());
    }

    #[test]
    fn docker_style_keys_are_read() {
        let config: DaemonConfig = serde_json::from_str(
            r#"{"data-root":"/srv/ox","log-level":"warn","debug":true,
                "hosts":["unix:///run/ox.sock","tcp://127.0.0.1:2375"]}"#,
        )
        .unwrap();
        config.validate().unwrap();
        assert_eq!(config.hosts[1].to_string(), "tcp://127.0.0.1:2375");
        assert_eq!(config.effective_log_level(), LogLevel::Debug);
        assert_eq!(config.max_concurrent_downloads, 3);
    }

    #[test]
    fn bad_input_is_rejected() {
        assert!(serde_json::from_str::<DaemonConfig>(r#"{"dta-root":"/x"}"#).is_err());
        assert!("tcp://nohost".parse::<Host>().is_err());
        assert!("unix://relative".parse::<Host>().is_err());
        let config = DaemonConfig {
            default_address_pools: vec![AddressPool {
                base: "10.0.0.0/24".to_owned(),
                size: 16,
            }],
            ..DaemonConfig::default()
        };
        assert!(config.validate().is_err());
    }
}
