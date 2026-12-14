//! Parsing mount options and mounting safely inside a root directory.

use std::ffi::OsStr;
use std::fs;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use nix::mount::{MsFlags, mount};
use nix::sys::statvfs::{FsFlags, statvfs};
use oxhold_common::{Error, IoContext, Result};
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, mkdirat, openat, openat2, readlinkat};
use rustix::io::Errno;

use crate::spec::Mount;

const MAX_LINKS: u8 = 40;

/// Mount options split into what the kernel takes separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub flags: MsFlags,
    pub propagation: Option<MsFlags>,
    /// Filesystem-specific options, comma separated.
    pub data: String,
}

fn set_flag(option: &str) -> Option<MsFlags> {
    Some(match option {
        "ro" => MsFlags::MS_RDONLY,
        "nosuid" => MsFlags::MS_NOSUID,
        "nodev" => MsFlags::MS_NODEV,
        "noexec" => MsFlags::MS_NOEXEC,
        "sync" => MsFlags::MS_SYNCHRONOUS,
        "dirsync" => MsFlags::MS_DIRSYNC,
        "noatime" => MsFlags::MS_NOATIME,
        "nodiratime" => MsFlags::MS_NODIRATIME,
        "relatime" => MsFlags::MS_RELATIME,
        "strictatime" => MsFlags::MS_STRICTATIME,
        "silent" => MsFlags::MS_SILENT,
        "bind" => MsFlags::MS_BIND,
        "rbind" => MsFlags::MS_BIND | MsFlags::MS_REC,
        _ => return None,
    })
}

fn clear_flag(option: &str) -> Option<MsFlags> {
    Some(match option {
        "rw" => MsFlags::MS_RDONLY,
        "suid" => MsFlags::MS_NOSUID,
        "dev" => MsFlags::MS_NODEV,
        "exec" => MsFlags::MS_NOEXEC,
        "async" => MsFlags::MS_SYNCHRONOUS,
        "atime" => MsFlags::MS_NOATIME,
        "diratime" => MsFlags::MS_NODIRATIME,
        "norelatime" => MsFlags::MS_RELATIME,
        "defaults" => MsFlags::empty(),
        _ => return None,
    })
}

fn propagation_flag(option: &str) -> Option<MsFlags> {
    Some(match option {
        "private" => MsFlags::MS_PRIVATE,
        "rprivate" => MsFlags::MS_PRIVATE | MsFlags::MS_REC,
        "shared" => MsFlags::MS_SHARED,
        "rshared" => MsFlags::MS_SHARED | MsFlags::MS_REC,
        "slave" => MsFlags::MS_SLAVE,
        "rslave" => MsFlags::MS_SLAVE | MsFlags::MS_REC,
        "unbindable" => MsFlags::MS_UNBINDABLE,
        "runbindable" => MsFlags::MS_UNBINDABLE | MsFlags::MS_REC,
        _ => return None,
    })
}

pub fn parse_options(options: &[String]) -> Result<Options> {
    let mut flags = MsFlags::empty();
    let mut propagation = None;
    let mut data = Vec::new();
    for option in options {
        if let Some(flag) = set_flag(option) {
            flags |= flag;
        } else if let Some(flag) = clear_flag(option) {
            flags.remove(flag);
        } else if let Some(flag) = propagation_flag(option) {
            propagation = Some(flag);
        } else if matches!(
            option.as_str(),
            "rro" | "rnosuid" | "rnodev" | "rnoexec" | "tmpcopyup" | "idmap" | "ridmap"
        ) {
            // Refuse rather than silently give weaker protection than asked for.
            return Err(Error::Unsupported(format!("mount option {option}")));
        } else {
            data.push(option.as_str());
        }
    }
    Ok(Options {
        flags,
        propagation,
        data: data.join(","),
    })
}

/// The path through which the kernel reaches an already opened file.
pub fn fd_path(fd: &OwnedFd) -> PathBuf {
    format!("/proc/self/fd/{}", fd.as_raw_fd()).into()
}

fn relative(path: &Path) -> &Path {
    let stripped = path.strip_prefix("/").unwrap_or(path);
    if stripped.as_os_str().is_empty() {
        Path::new(".")
    } else {
        stripped
    }
}

/// A directory that paths cannot escape, whatever symlinks they contain.
#[derive(Debug)]
pub struct Root {
    fd: OwnedFd,
}

impl Root {
    pub fn open(path: &Path) -> Result<Self> {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let fd = openat(CWD, path, flags, Mode::empty())
            .with_context(|| format!("opening {}", path.display()))?;
        Ok(Self { fd })
    }

    /// Opens `path` as if this directory were `/`.
    pub fn resolve(&self, path: &Path) -> rustix::io::Result<OwnedFd> {
        let flags = OFlags::PATH | OFlags::CLOEXEC;
        let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
        loop {
            match openat2(&self.fd, relative(path), flags, Mode::empty(), resolve) {
                // The kernel asks for a retry if a rename raced with the lookup.
                Err(Errno::AGAIN) => {}
                result => return result,
            }
        }
    }

    pub fn create_dir(&self, path: &Path) -> Result<OwnedFd> {
        self.create(path, true, MAX_LINKS)
    }

    pub fn create_file(&self, path: &Path) -> Result<OwnedFd> {
        self.create(path, false, MAX_LINKS)
    }

    fn create(&self, path: &Path, is_dir: bool, links: u8) -> Result<OwnedFd> {
        let context = || format!("creating {} in the root filesystem", path.display());
        match self.resolve(path) {
            Ok(fd) => return Ok(fd),
            Err(Errno::NOENT) => {}
            Err(e) => return Err(e).with_context(context),
        }
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(Error::InvalidArgument(context()));
        };
        let parent_fd = self.create(parent, true, links)?;
        let made = if is_dir {
            mkdirat(&parent_fd, name, Mode::from_raw_mode(0o755))
        } else {
            let flags = OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC;
            openat(&parent_fd, name, flags, Mode::from_raw_mode(0o644)).map(drop)
        };
        match made {
            Ok(()) => {}
            Err(Errno::EXIST) => {
                // A dangling symlink: create its target, still inside the root.
                if let Ok(target) = readlinkat(&parent_fd, name, Vec::new()) {
                    let links = links.checked_sub(1).ok_or_else(|| {
                        Error::InvalidArgument(format!("too many symlinks: {}", path.display()))
                    })?;
                    let target = Path::new(OsStr::from_bytes(target.to_bytes()));
                    return self.create(&parent.join(target), is_dir, links);
                }
            }
            Err(e) => return Err(e).with_context(context),
        }
        self.resolve(path).with_context(context)
    }
}

/// Changes the flags of an existing bind mount.
pub(crate) fn remount_bind(target: &Path, flags: MsFlags) -> Result<()> {
    let context = || format!("remounting {}", target.display());
    // Flags locked by a user namespace must be repeated or the kernel refuses.
    let current = statvfs(target).with_context(context)?.flags();
    let mut wanted = flags | MsFlags::MS_BIND | MsFlags::MS_REMOUNT;
    for (present, flag) in [
        (FsFlags::ST_RDONLY, MsFlags::MS_RDONLY),
        (FsFlags::ST_NOSUID, MsFlags::MS_NOSUID),
        (FsFlags::ST_NODEV, MsFlags::MS_NODEV),
        (FsFlags::ST_NOEXEC, MsFlags::MS_NOEXEC),
    ] {
        if current.contains(present) {
            wanted |= flag;
        }
    }
    mount(None::<&str>, target, None::<&str>, wanted, None::<&str>).with_context(context)
}

/// Performs one mount from the spec inside `root`.
pub fn mount_into(root: &Root, spec: &Mount, bundle: &Path) -> Result<()> {
    let options = parse_options(&spec.options)?;
    let kind = spec.kind.as_deref();
    let destination = &spec.destination;
    let context = || format!("mounting {}", destination.display());

    if options.flags.contains(MsFlags::MS_BIND) || kind == Some("bind") {
        let source = spec.source.as_deref().ok_or_else(|| {
            Error::InvalidArgument(format!("{}: bind mounts need a source", context()))
        })?;
        let source = bundle.join(source);
        let target = if fs::metadata(&source).with_context(context)?.is_dir() {
            root.create_dir(destination)?
        } else {
            root.create_file(destination)?
        };
        let recursion = options.flags & MsFlags::MS_REC;
        mount(
            Some(source.as_path()),
            fd_path(&target).as_path(),
            None::<&str>,
            MsFlags::MS_BIND | recursion,
            None::<&str>,
        )
        .with_context(context)?;
        // Other flags are ignored by the first bind and need a remount.
        let extra = options.flags - (MsFlags::MS_BIND | MsFlags::MS_REC);
        if !extra.is_empty() {
            let mounted = root.resolve(destination).with_context(context)?;
            remount_bind(&fd_path(&mounted), extra)?;
        }
    } else {
        let target = root.create_dir(destination)?;
        // The host uses the unified hierarchy, so "cgroup" means version 2.
        let fstype = match kind {
            Some("cgroup") => Some("cgroup2"),
            other => other,
        };
        let data = (!options.data.is_empty()).then_some(options.data.as_str());
        mount(
            spec.source.as_deref(),
            fd_path(&target).as_path(),
            fstype,
            options.flags,
            data,
        )
        .with_context(context)?;
    }

    if let Some(propagation) = options.propagation {
        let mounted = root.resolve(destination).with_context(context)?;
        mount(
            None::<&str>,
            fd_path(&mounted).as_path(),
            None::<&str>,
            propagation,
            None::<&str>,
        )
        .with_context(context)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::os::unix::fs::symlink;

    use oxhold_common::Id;

    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn parses_options() {
        let parsed = parse_options(&strings(&[
            "rbind", "ro", "nosuid", "suid", "rslave", "size=1m", "mode=755",
        ]))
        .unwrap();
        assert_eq!(
            parsed.flags,
            MsFlags::MS_BIND | MsFlags::MS_REC | MsFlags::MS_RDONLY
        );
        assert_eq!(
            parsed.propagation,
            Some(MsFlags::MS_SLAVE | MsFlags::MS_REC)
        );
        assert_eq!(parsed.data, "size=1m,mode=755");
    }

    #[test]
    fn refuses_unsupported_options() {
        let error = parse_options(&strings(&["rro"])).unwrap_err();
        assert_eq!(error.status_code(), 501);
    }

    #[test]
    fn stays_inside_the_root() {
        let dir = env::temp_dir().join(format!("oxmnt-{}", Id::generate().unwrap().short()));
        fs::create_dir(&dir).unwrap();
        symlink("/etc", dir.join("evil")).unwrap();
        symlink("../../..", dir.join("up")).unwrap();
        let root = Root::open(&dir).unwrap();

        root.create_dir(Path::new("/evil/oxhold-test")).unwrap();
        root.create_file(Path::new("/up/inside")).unwrap();

        assert!(dir.join("etc/oxhold-test").is_dir());
        assert!(!Path::new("/etc/oxhold-test").exists());
        assert!(dir.join("inside").is_file());
        fs::remove_dir_all(dir).unwrap();
    }
}
