//! Creating and joining Linux namespaces.

use std::fs::File;
use std::path::PathBuf;

use nix::sched::{CloneFlags, setns, unshare};
use oxhold_common::{Error, IoContext, Result};

use crate::spec::{Namespace, NamespaceType};

/// Which namespaces to create and which existing ones to join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    create: CloneFlags,
    join: Vec<(NamespaceType, PathBuf)>,
}

fn flag(kind: NamespaceType) -> Result<CloneFlags> {
    Ok(match kind {
        NamespaceType::Pid => CloneFlags::CLONE_NEWPID,
        NamespaceType::Network => CloneFlags::CLONE_NEWNET,
        NamespaceType::Mount => CloneFlags::CLONE_NEWNS,
        NamespaceType::Ipc => CloneFlags::CLONE_NEWIPC,
        NamespaceType::Uts => CloneFlags::CLONE_NEWUTS,
        NamespaceType::User => CloneFlags::CLONE_NEWUSER,
        NamespaceType::Cgroup => CloneFlags::CLONE_NEWCGROUP,
        NamespaceType::Time => {
            return Err(Error::Unsupported("time namespaces".to_owned()));
        }
    })
}

/// The user namespace grants the rights to join the rest, and the mount
/// namespace changes how paths resolve, so they go first and last.
fn join_rank(kind: NamespaceType) -> u8 {
    match kind {
        NamespaceType::User => 0,
        NamespaceType::Mount => 2,
        _ => 1,
    }
}

impl Plan {
    /// A plan that stays in all of the host's namespaces.
    pub fn host() -> Self {
        Self {
            create: CloneFlags::empty(),
            join: Vec::new(),
        }
    }

    pub fn from_spec(namespaces: &[Namespace]) -> Result<Self> {
        let mut plan = Self::host();
        for namespace in namespaces {
            let flag = flag(namespace.kind)?;
            match &namespace.path {
                Some(path) => plan.join.push((namespace.kind, path.clone())),
                None => plan.create |= flag,
            }
        }
        plan.join.sort_by_key(|(kind, _)| join_rank(*kind));
        Ok(plan)
    }

    /// Whether a new namespace of this kind will be created.
    pub fn creates(&self, kind: NamespaceType) -> bool {
        flag(kind).is_ok_and(|f| self.create.contains(f))
    }

    /// Enters the existing namespaces. The caller must be single-threaded.
    pub(crate) fn join_existing(&self) -> Result<()> {
        // Open everything first: joining a mount namespace changes what paths mean.
        let mut opened = Vec::with_capacity(self.join.len());
        for (kind, path) in &self.join {
            let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
            opened.push((flag(*kind)?, file, path));
        }
        for (flag, file, path) in opened {
            setns(&file, flag).with_context(|| format!("joining {}", path.display()))?;
        }
        Ok(())
    }

    /// Creates every new namespace except the cgroup one.
    pub(crate) fn unshare_new(&self) -> Result<()> {
        unshare(self.create - CloneFlags::CLONE_NEWCGROUP).with_context(|| "creating namespaces")
    }

    /// Call after the process is in its cgroup, which becomes the namespace root.
    pub(crate) fn unshare_cgroup(&self) -> Result<()> {
        if self.creates(NamespaceType::Cgroup) {
            unshare(CloneFlags::CLONE_NEWCGROUP).with_context(|| "creating cgroup namespace")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn namespace(kind: NamespaceType, path: Option<&str>) -> Namespace {
        Namespace {
            kind,
            path: path.map(PathBuf::from),
        }
    }

    #[test]
    fn splits_and_orders_the_plan() {
        let plan = Plan::from_spec(&[
            namespace(NamespaceType::Mount, Some("/proc/1/ns/mnt")),
            namespace(NamespaceType::Pid, None),
            namespace(NamespaceType::User, Some("/proc/1/ns/user")),
        ])
        .unwrap();
        assert!(plan.creates(NamespaceType::Pid));
        assert!(!plan.creates(NamespaceType::Mount));
        let order: Vec<_> = plan.join.iter().map(|(kind, _)| *kind).collect();
        assert_eq!(order, [NamespaceType::User, NamespaceType::Mount]);
    }

    #[test]
    fn time_namespaces_are_not_supported() {
        let error = Plan::from_spec(&[namespace(NamespaceType::Time, None)]).unwrap_err();
        assert_eq!(error.status_code(), 501);
    }
}
