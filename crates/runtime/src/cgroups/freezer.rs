//! The cgroup v2 freezer, used to pause and resume a container.
//!
//! Writing `1` to `cgroup.freeze` asks the kernel to freeze every process in
//! the cgroup and its descendants. The kernel finishes asynchronously and
//! reports `frozen 1` in `cgroup.events`, so [`freeze`] and [`thaw`] wait
//! for that. The freezer is part of every non-root cgroup and needs no
//! controller to be enabled (Linux 5.2 and later).

use std::thread::sleep;
use std::time::{Duration, Instant};

use oxhold_common::{Error, Result};

use super::Cgroup;

/// How long [`freeze`] and [`thaw`] wait for the kernel.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Whether the kernel reports the cgroup as fully frozen.
pub fn is_frozen(cgroup: &Cgroup) -> Result<bool> {
    let events = cgroup.read_keyed("cgroup.events")?;
    Ok(events.get("frozen").copied().unwrap_or(0) == 1)
}

/// Freezes the cgroup and waits until every process has stopped.
pub fn freeze(cgroup: &Cgroup) -> Result<()> {
    freeze_with_timeout(cgroup, DEFAULT_TIMEOUT)
}

/// Like [`freeze`] with a custom wait. On a timeout the freeze request stays
/// in place; call [`thaw`] to cancel it.
pub fn freeze_with_timeout(cgroup: &Cgroup, timeout: Duration) -> Result<()> {
    set(cgroup, true, timeout)
}

/// Resumes the cgroup and waits until the kernel reports it thawed.
pub fn thaw(cgroup: &Cgroup) -> Result<()> {
    thaw_with_timeout(cgroup, DEFAULT_TIMEOUT)
}

/// Like [`thaw`] with a custom wait.
pub fn thaw_with_timeout(cgroup: &Cgroup, timeout: Duration) -> Result<()> {
    set(cgroup, false, timeout)
}

fn set(cgroup: &Cgroup, frozen: bool, timeout: Duration) -> Result<()> {
    cgroup.write("cgroup.freeze", if frozen { "1" } else { "0" })?;
    let deadline = Instant::now() + timeout;
    loop {
        if is_frozen(cgroup)? == frozen {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let action = if frozen { "freeze" } else { "thaw" };
            return Err(Error::Conflict(format!(
                "timed out waiting for cgroup {} to {action}",
                cgroup.path().display()
            )));
        }
        sleep(POLL_INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::cgroups::testing::FakeMount;

    fn events(cgroup: &Cgroup, text: &str) {
        fs::write(cgroup.path().join("cgroup.events"), text).unwrap();
    }

    #[test]
    fn freeze_succeeds_when_kernel_reports_frozen() {
        let mount = FakeMount::new("cpu");
        let cgroup = mount.leaf("box", &["cgroup.freeze", "cgroup.events"]);
        events(&cgroup, "populated 1\nfrozen 1\n");
        freeze(&cgroup).unwrap();
        assert_eq!(cgroup.read("cgroup.freeze").unwrap(), "1");
        assert!(is_frozen(&cgroup).unwrap());
    }

    #[test]
    fn thaw_succeeds_when_kernel_reports_thawed() {
        let mount = FakeMount::new("cpu");
        let cgroup = mount.leaf("box", &["cgroup.freeze", "cgroup.events"]);
        events(&cgroup, "populated 1\nfrozen 0\n");
        thaw(&cgroup).unwrap();
        assert_eq!(cgroup.read("cgroup.freeze").unwrap(), "0");
        assert!(!is_frozen(&cgroup).unwrap());
    }

    #[test]
    fn freeze_times_out() {
        let mount = FakeMount::new("cpu");
        let cgroup = mount.leaf("box", &["cgroup.freeze", "cgroup.events"]);
        events(&cgroup, "populated 1\nfrozen 0\n");
        let result = freeze_with_timeout(&cgroup, Duration::from_millis(30));
        assert!(matches!(result, Err(Error::Conflict(_))));
    }

    #[test]
    fn freeze_needs_the_control_files() {
        let mount = FakeMount::new("cpu");
        let cgroup = mount.leaf("box", &[]);
        assert!(freeze(&cgroup).is_err());
        assert!(is_frozen(&cgroup).is_err());
    }
}
