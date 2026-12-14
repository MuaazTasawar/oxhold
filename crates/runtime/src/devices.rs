//! Device nodes and the standard links under `/dev`.

use std::fs;
use std::os::unix::fs::{MetadataExt, lchown};
use std::path::Path;

use nix::mount::{MsFlags, mount};
use oxhold_common::{Error, IoContext, Result};
use rustix::fs::{FileType, Mode, makedev, mknodat, symlinkat};
use rustix::io::Errno;

use crate::mounts::{Root, fd_path};
use crate::spec::{Device, DeviceKind};

const DEFAULT_DEVICES: &[(&str, i64, i64)] = &[
    ("/dev/null", 1, 3),
    ("/dev/zero", 1, 5),
    ("/dev/full", 1, 7),
    ("/dev/random", 1, 8),
    ("/dev/urandom", 1, 9),
    ("/dev/tty", 5, 0),
];

const LINKS: &[(&str, &str)] = &[
    ("/proc/self/fd", "fd"),
    ("/proc/self/fd/0", "stdin"),
    ("/proc/self/fd/1", "stdout"),
    ("/proc/self/fd/2", "stderr"),
    ("pts/ptmx", "ptmx"),
];

/// The devices every container gets.
pub fn default_devices() -> Vec<Device> {
    DEFAULT_DEVICES
        .iter()
        .map(|&(path, major, minor)| Device {
            path: path.into(),
            kind: DeviceKind::Char,
            major,
            minor,
            file_mode: Some(0o666),
            uid: None,
            gid: None,
        })
        .collect()
}

/// Creates the default and requested devices. In a user namespace `mknod` is
/// not allowed, so `bind_host` binds the host's nodes instead.
pub fn create(root: &Root, requested: &[Device], bind_host: bool) -> Result<()> {
    let defaults = default_devices();
    let unchanged = defaults
        .iter()
        .filter(|d| requested.iter().all(|r| r.path != d.path));
    for device in unchanged.chain(requested) {
        if bind_host {
            bind_node(root, device)?;
        } else {
            create_node(root, device)?;
        }
    }
    Ok(())
}

fn bind_node(root: &Root, device: &Device) -> Result<()> {
    let target = root.create_file(&device.path)?;
    mount(
        Some(device.path.as_path()),
        fd_path(&target).as_path(),
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .with_context(|| format!("binding device {}", device.path.display()))
}

fn create_node(root: &Root, device: &Device) -> Result<()> {
    let context = || format!("creating device {}", device.path.display());
    let invalid = || Error::InvalidArgument(context());
    let kind = match device.kind {
        DeviceKind::Char | DeviceKind::Unbuffered => FileType::CharacterDevice,
        DeviceKind::Block => FileType::BlockDevice,
        DeviceKind::Fifo => FileType::Fifo,
        DeviceKind::All => return Err(invalid()),
    };
    let major = u32::try_from(device.major).map_err(|_| invalid())?;
    let minor = u32::try_from(device.minor).map_err(|_| invalid())?;
    let (Some(parent), Some(name)) = (device.path.parent(), device.path.file_name()) else {
        return Err(invalid());
    };
    let parent_fd = root.create_dir(parent)?;
    let node = fd_path(&parent_fd).join(name);
    let mode = Mode::from_raw_mode(device.file_mode.unwrap_or(0o666) & 0o7777);
    let number = makedev(major, minor);

    match mknodat(&parent_fd, name, kind, mode, number) {
        Ok(()) => lchown(&node, device.uid, device.gid).with_context(context),
        // An image may ship the node already; accept it only if it is the same device.
        Err(Errno::EXIST) => {
            let existing = fs::symlink_metadata(&node).with_context(context)?;
            if existing.file_type().is_symlink() || existing.rdev() != number {
                return Err(Error::Conflict(context()));
            }
            Ok(())
        }
        Err(e) => Err(e).with_context(context),
    }
}

/// Adds `/dev/stdout` and friends.
pub fn link_standard(root: &Root) -> Result<()> {
    let dev = root.create_dir(Path::new("/dev"))?;
    for &(target, name) in LINKS {
        match symlinkat(target, &dev, name) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(e).with_context(|| format!("linking /dev/{name}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::env;
    use std::os::unix::fs::FileTypeExt;

    use oxhold_common::Id;

    use super::*;

    #[test]
    fn defaults_are_distinct() {
        let devices = default_devices();
        let paths: HashSet<_> = devices.iter().map(|d| &d.path).collect();
        assert_eq!(paths.len(), devices.len());
    }

    #[test]
    fn creates_fifo_and_links() {
        let dir = env::temp_dir().join(format!("oxdev-{}", Id::generate().unwrap().short()));
        fs::create_dir(&dir).unwrap();
        let root = Root::open(&dir).unwrap();
        let fifo = Device {
            path: "/dev/pipe".into(),
            kind: DeviceKind::Fifo,
            major: 0,
            minor: 0,
            file_mode: None,
            uid: None,
            gid: None,
        };
        create_node(&root, &fifo).unwrap();
        link_standard(&root).unwrap();
        link_standard(&root).unwrap();

        let metadata = fs::symlink_metadata(dir.join("dev/pipe")).unwrap();
        assert!(metadata.file_type().is_fifo());
        let link = fs::read_link(dir.join("dev/stdout")).unwrap();
        assert_eq!(link, Path::new("/proc/self/fd/1"));
        fs::remove_dir_all(dir).unwrap();
    }
}
