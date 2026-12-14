//! Assembling the container's root filesystem and switching into it.

use std::fs;
use std::io;
use std::path::Path;

use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sys::stat::{Mode, umask};
use nix::unistd::{chdir, pivot_root};
use oxhold_common::{Error, IoContext, Result};

use crate::devices;
use crate::mounts::{Root, mount_into, parse_options, remount_bind};
use crate::namespaces::Plan;
use crate::spec::{NamespaceType, Spec};

/// Builds the filesystem described by `spec` and makes it `/`.
///
/// Must run in the container's init process. It refuses to run without a new
/// mount namespace, because it would otherwise change the host's mounts.
pub fn prepare(spec: &Spec, bundle: &Path, plan: &Plan) -> Result<()> {
    if !plan.creates(NamespaceType::Mount) {
        return Err(Error::Unsupported(
            "a container without its own mount namespace".to_owned(),
        ));
    }
    let root_spec = spec
        .root
        .as_ref()
        .ok_or_else(|| Error::InvalidArgument("root is required".to_owned()))?;
    let linux = spec.linux.clone().unwrap_or_default();
    let rootfs = bundle.join(&root_spec.path);

    // Stop our mounts from propagating back to the host.
    set_propagation(Path::new("/"), MsFlags::MS_SLAVE | MsFlags::MS_REC)?;
    // pivot_root needs the new root to be a mount point.
    bind_self(&rootfs)?;

    let previous_umask = umask(Mode::empty());
    let root = Root::open(&rootfs)?;
    for entry in &spec.mounts {
        mount_into(&root, entry, bundle)?;
    }
    devices::create(&root, &linux.devices, plan.creates(NamespaceType::User))?;
    devices::link_standard(&root)?;
    umask(previous_umask);

    pivot(&rootfs)?;

    for path in &linux.readonly_paths {
        make_readonly(path)?;
    }
    for path in &linux.masked_paths {
        mask(path)?;
    }
    if root_spec.readonly {
        remount_bind(Path::new("/"), MsFlags::MS_RDONLY)?;
    }
    if let Some(name) = linux.rootfs_propagation
        && let Some(flags) = parse_options(&[name])?.propagation
    {
        set_propagation(Path::new("/"), flags)?;
    }
    Ok(())
}

fn set_propagation(path: &Path, flags: MsFlags) -> Result<()> {
    mount(None::<&str>, path, None::<&str>, flags, None::<&str>)
        .with_context(|| format!("setting propagation of {}", path.display()))
}

fn bind_self(path: &Path) -> Result<()> {
    let flags = MsFlags::MS_BIND | MsFlags::MS_REC;
    mount(Some(path), path, None::<&str>, flags, None::<&str>)
        .with_context(|| format!("binding {}", path.display()))
}

fn pivot(rootfs: &Path) -> Result<()> {
    let context = || format!("switching to {}", rootfs.display());
    chdir(rootfs).with_context(context)?;
    // Stacks the old root on top of the new one, so no temporary directory is needed.
    pivot_root(".", ".").with_context(context)?;
    umount2(".", MntFlags::MNT_DETACH).with_context(context)?;
    chdir("/").with_context(context)
}

fn existing(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("inspecting {}", path.display())),
    }
}

fn make_readonly(path: &Path) -> Result<()> {
    if existing(path)?.is_none() {
        return Ok(());
    }
    bind_self(path)?;
    remount_bind(path, MsFlags::MS_RDONLY)
}

/// Hides a path behind an empty directory or `/dev/null`.
fn mask(path: &Path) -> Result<()> {
    let Some(metadata) = existing(path)? else {
        return Ok(());
    };
    let result = if metadata.is_dir() {
        mount(
            Some("tmpfs"),
            path,
            Some("tmpfs"),
            MsFlags::MS_RDONLY,
            None::<&str>,
        )
    } else {
        mount(
            Some("/dev/null"),
            path,
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
    };
    result.with_context(|| format!("masking {}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::os::unix::fs::symlink;

    use oxhold_common::Id;

    use super::*;
    use crate::process::{exec, spawn, wait};
    use crate::spec::Mount;

    #[test]
    fn requires_a_mount_namespace() {
        let spec = Spec::default_for("rootfs");
        let error = prepare(&spec, Path::new("/nonexistent"), &Plan::host()).unwrap_err();
        assert_eq!(error.status_code(), 501);
    }

    #[test]
    #[ignore = "requires root"]
    fn builds_an_isolated_root_filesystem() {
        let bundle = env::temp_dir().join(format!("oxroot-{}", Id::generate().unwrap().short()));
        let rootfs = bundle.join("rootfs");
        fs::create_dir_all(rootfs.join("usr")).unwrap();
        for name in ["bin", "lib", "lib64", "sbin"] {
            symlink(format!("usr/{name}"), rootfs.join(name)).unwrap();
        }

        // Borrow the host's programs, read-only, until images arrive.
        let mut spec = Spec::default_for("rootfs");
        spec.root.as_mut().unwrap().readonly = true;
        spec.mounts.push(Mount {
            destination: "/usr".into(),
            kind: Some("bind".to_owned()),
            source: Some("/usr".into()),
            options: vec!["rbind".to_owned(), "ro".to_owned()],
        });
        let script = r#"set -ex
            test $$ = 1
            test -c /dev/null
            echo ok > /dev/null
            test -L /dev/stdout
            test -d /proc/self
            test ! -e /mnt
            test -z "$(ls -A /sys/firmware 2>/dev/null)"
            if touch /oxhold-write 2>/dev/null; then exit 1; fi
            if touch /usr/oxhold-write 2>/dev/null; then exit 1; fi
            echo "Hello from inside Oxhold, I am PID $$"
        "#;
        let process = spec.process.as_mut().unwrap();
        process.args = vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()];
        let plan = Plan::from_spec(&spec.linux.as_ref().unwrap().namespaces).unwrap();

        // SAFETY: the closure only sets up mounts and runs a program.
        let pid = unsafe {
            spawn(&plan, &mut (), |_| {
                prepare(&spec, &bundle, &plan)?;
                exec(spec.process.as_ref().unwrap()).map(|never| match never {})
            })
        }
        .unwrap();
        assert_eq!(wait(pid).unwrap(), 0);
        fs::remove_dir_all(bundle).unwrap();
    }
}
