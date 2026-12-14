//! Filesystem layout for rootful and rootless installations.

use std::env;
use std::ffi::OsString;
use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

use crate::error::{Error, IoContext, Result};
use crate::id::Id;

/// The directories and files the engine uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// Persistent data: images, volumes and container definitions.
    pub data_root: PathBuf,
    /// Runtime state that does not survive a reboot.
    pub exec_root: PathBuf,
    pub config_file: PathBuf,
    pub socket: PathBuf,
}

impl Paths {
    /// Picks the layout that matches the current user.
    pub fn detect() -> Result<Self> {
        if rustix::process::geteuid().is_root() {
            Ok(Self::rootful())
        } else {
            Self::rootless_from(|key| env::var_os(key))
        }
    }

    pub fn rootful() -> Self {
        Self {
            data_root: "/var/lib/oxhold".into(),
            exec_root: "/run/oxhold".into(),
            config_file: "/etc/oxhold/daemon.json".into(),
            socket: "/run/oxhold.sock".into(),
        }
    }

    /// Follows the XDG base directory rules.
    fn rootless_from(var: impl Fn(&str) -> Option<OsString>) -> Result<Self> {
        let absolute = |key: &str| var(key).map(PathBuf::from).filter(|p| p.is_absolute());
        let required = |key: &str| {
            absolute(key)
                .ok_or_else(|| Error::Unavailable(format!("rootless mode needs {key} to be set")))
        };
        let home = required("HOME")?;
        let runtime = required("XDG_RUNTIME_DIR")?;
        let data = absolute("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local/share"));
        let config = absolute("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
        Ok(Self {
            data_root: data.join("oxhold"),
            exec_root: runtime.join("oxhold"),
            config_file: config.join("oxhold/daemon.json"),
            socket: runtime.join("oxhold.sock"),
        })
    }

    pub fn containers_dir(&self) -> PathBuf {
        self.data_root.join("containers")
    }

    pub fn container_dir(&self, id: &Id) -> PathBuf {
        self.containers_dir().join(id.as_str())
    }

    pub fn images_dir(&self) -> PathBuf {
        self.data_root.join("images")
    }

    pub fn volumes_dir(&self) -> PathBuf {
        self.data_root.join("volumes")
    }

    pub fn networks_dir(&self) -> PathBuf {
        self.data_root.join("networks")
    }

    pub fn state_db(&self) -> PathBuf {
        self.data_root.join("state.redb")
    }

    pub fn runtime_state_dir(&self) -> PathBuf {
        self.exec_root.join("runtime")
    }

    /// Creates the base directories, readable by their owner only.
    pub fn ensure(&self) -> Result<()> {
        let directories = [
            self.data_root.clone(),
            self.containers_dir(),
            self.images_dir(),
            self.volumes_dir(),
            self.networks_dir(),
            self.exec_root.clone(),
            self.runtime_state_dir(),
        ];
        for directory in directories {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&directory)
                .with_context(|| format!("creating {}", directory.display()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn fake_env(key: &str) -> Option<OsString> {
        match key {
            "HOME" => Some("/home/u".into()),
            "XDG_RUNTIME_DIR" => Some("/run/user/1000".into()),
            "XDG_DATA_HOME" => Some("relative/ignored".into()),
            _ => None,
        }
    }

    #[test]
    fn rootless_layout_follows_xdg() {
        let paths = Paths::rootless_from(fake_env).unwrap();
        assert_eq!(
            paths.data_root,
            PathBuf::from("/home/u/.local/share/oxhold")
        );
        assert_eq!(paths.socket, PathBuf::from("/run/user/1000/oxhold.sock"));
        assert!(Paths::rootless_from(|_| None).is_err());
    }

    #[test]
    fn ensure_creates_private_directories() {
        let base = env::temp_dir().join(format!("oxhold-{}", Id::generate().unwrap().short()));
        let paths = Paths {
            data_root: base.join("data"),
            exec_root: base.join("run"),
            config_file: base.join("daemon.json"),
            socket: base.join("ox.sock"),
        };
        paths.ensure().unwrap();
        paths.ensure().unwrap();
        let mode = fs::metadata(paths.images_dir())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        fs::remove_dir_all(base).unwrap();
    }
}
