//! Memory controller: `memory.max`, `memory.low` and `memory.swap.max`.
//!
//! Conversions follow runc's cgroup v2 mapping:
//!
//! * `limit` becomes `memory.max` (`-1` is `max`, `0` means "not set").
//! * `reservation` becomes `memory.low`.
//! * `swap` in the OCI spec is memory plus swap (the cgroup v1 meaning), so
//!   `memory.swap.max` is `swap - limit`.
//!
//! `swappiness` and `disableOOMKiller` have no cgroup v2 equivalent and are
//! ignored.

use oxhold_common::{Error, Result};

use super::{Cgroup, Controller};
use crate::spec;

/// Converts a byte limit: `0` is "not set", `-1` is `max`, a positive number
/// is used as is. `what` names the setting in error messages.
pub fn limit_value(limit: i64, what: &str) -> Result<Option<String>> {
    match limit {
        0 => Ok(None),
        -1 => Ok(Some("max".to_owned())),
        bytes if bytes > 0 => Ok(Some(bytes.to_string())),
        bytes => Err(Error::InvalidArgument(format!(
            "invalid memory {what} {bytes}: expected -1, 0 or a positive number of bytes"
        ))),
    }
}

/// Converts the OCI memory+swap total into a `memory.swap.max` value.
/// `limit` and `swap` use `0` for "not set" and `-1` for unlimited.
pub fn swap_max(limit: i64, swap: i64) -> Result<Option<String>> {
    // Memory unlimited and swap unset means "both unlimited".
    if limit == -1 && swap == 0 {
        return Ok(Some("max".to_owned()));
    }
    match swap {
        0 => Ok(None),
        -1 => Ok(Some("max".to_owned())),
        total if total < -1 => Err(Error::InvalidArgument(format!(
            "invalid memory swap {total}: expected -1, 0 or a positive number of bytes"
        ))),
        total if limit <= 0 => Err(Error::InvalidArgument(format!(
            "cannot set a swap limit of {total} without a memory limit"
        ))),
        total if total < limit => Err(Error::InvalidArgument(format!(
            "memory+swap limit {total} must be at least the memory limit {limit}"
        ))),
        total => Ok(Some((total - limit).to_string())),
    }
}

/// The validated memory settings, ready to be written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub max: Option<String>,
    pub low: Option<String>,
    pub swap_max: Option<String>,
}

impl Plan {
    /// Validates and converts the OCI memory settings.
    pub fn from_spec(memory: &spec::Memory) -> Result<Self> {
        let limit = memory.limit.unwrap_or(0);
        Ok(Self {
            max: limit_value(limit, "limit")?,
            low: limit_value(memory.reservation.unwrap_or(0), "reservation")?,
            swap_max: swap_max(limit, memory.swap.unwrap_or(0))?,
        })
    }

    /// The controllers that must be enabled for these settings.
    pub fn required(&self) -> Vec<Controller> {
        if self.max.is_some() || self.low.is_some() || self.swap_max.is_some() {
            vec![Controller::Memory]
        } else {
            Vec::new()
        }
    }

    /// Writes the settings to the cgroup's control files.
    pub fn write(&self, cgroup: &Cgroup) -> Result<()> {
        if let Some(max) = &self.max {
            cgroup.write("memory.max", max)?;
        }
        if let Some(swap) = &self.swap_max {
            cgroup.write("memory.swap.max", swap)?;
        }
        if let Some(low) = &self.low {
            cgroup.write("memory.low", low)?;
        }
        Ok(())
    }
}

/// Validates `memory` and writes it to an existing cgroup.
pub fn apply(cgroup: &Cgroup, memory: &spec::Memory) -> Result<()> {
    Plan::from_spec(memory)?.write(cgroup)
}

/// Current memory use of the cgroup in bytes (`memory.current`).
pub fn current(cgroup: &Cgroup) -> Result<u64> {
    cgroup.read_u64("memory.current")
}

/// How many processes the kernel OOM killer has killed in this cgroup
/// (`oom_kill` in `memory.events`).
pub fn oom_kill_count(cgroup: &Cgroup) -> Result<u64> {
    let events = cgroup.read_keyed("memory.events")?;
    Ok(events.get("oom_kill").copied().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::cgroups::testing::FakeMount;

    fn memory(json: &str) -> spec::Memory {
        serde_json::from_str(json).expect("valid memory settings")
    }

    #[test]
    fn limit_values() {
        assert_eq!(limit_value(0, "limit").unwrap(), None);
        assert_eq!(limit_value(-1, "limit").unwrap().as_deref(), Some("max"));
        assert_eq!(limit_value(1024, "limit").unwrap().as_deref(), Some("1024"));
        assert!(limit_value(-5, "limit").is_err());
    }

    #[test]
    fn swap_max_cases() {
        assert_eq!(swap_max(-1, 0).unwrap().as_deref(), Some("max"));
        assert_eq!(swap_max(100, 0).unwrap(), None);
        assert_eq!(swap_max(100, -1).unwrap().as_deref(), Some("max"));
        assert_eq!(swap_max(100, 300).unwrap().as_deref(), Some("200"));
        assert_eq!(swap_max(100, 100).unwrap().as_deref(), Some("0"));
        assert!(swap_max(100, 50).is_err());
        assert!(swap_max(0, 300).is_err());
        assert!(swap_max(-1, 300).is_err());
        assert!(swap_max(100, -7).is_err());
    }

    #[test]
    fn plan_from_spec() {
        let plan = Plan::from_spec(&memory(
            r#"{"limit":67108864,"reservation":33554432,"swap":134217728}"#,
        ))
        .unwrap();
        assert_eq!(
            plan,
            Plan {
                max: Some("67108864".to_owned()),
                low: Some("33554432".to_owned()),
                swap_max: Some("67108864".to_owned()),
            }
        );
        assert_eq!(plan.required(), vec![Controller::Memory]);
    }

    #[test]
    fn plan_empty_requires_no_controller() {
        let plan = Plan::from_spec(&memory("{}")).unwrap();
        assert_eq!(plan, Plan::default());
        assert_eq!(plan.required(), Vec::new());
    }

    #[test]
    fn plan_rejects_invalid() {
        assert!(Plan::from_spec(&memory(r#"{"limit":-2}"#)).is_err());
        assert!(Plan::from_spec(&memory(r#"{"swap":1048576}"#)).is_err());
        assert!(Plan::from_spec(&memory(r#"{"limit":100,"swap":50}"#)).is_err());
    }

    #[test]
    fn plan_writes_files() {
        let mount = FakeMount::new("memory");
        let cgroup = mount.leaf("box", &["memory.max", "memory.swap.max", "memory.low"]);
        apply(
            &cgroup,
            &memory(r#"{"limit":100000,"reservation":50000,"swap":300000}"#),
        )
        .unwrap();
        assert_eq!(cgroup.read("memory.max").unwrap(), "100000");
        assert_eq!(cgroup.read("memory.swap.max").unwrap(), "200000");
        assert_eq!(cgroup.read("memory.low").unwrap(), "50000");
    }

    #[test]
    fn plan_write_fails_without_controller() {
        let mount = FakeMount::new("cpu");
        let cgroup = mount.leaf("box", &[]);
        assert!(apply(&cgroup, &memory(r#"{"limit":100000}"#)).is_err());
    }

    #[test]
    fn oom_kill_count_reads_events() {
        let mount = FakeMount::new("memory");
        let cgroup = mount.leaf("box", &["memory.events"]);
        fs::write(
            cgroup.path().join("memory.events"),
            "low 0\nhigh 0\nmax 3\noom 2\noom_kill 1\n",
        )
        .unwrap();
        assert_eq!(oom_kill_count(&cgroup).unwrap(), 1);

        fs::write(cgroup.path().join("memory.events"), "low 0\n").unwrap();
        assert_eq!(oom_kill_count(&cgroup).unwrap(), 0);
    }

    #[test]
    fn current_reads_usage() {
        let mount = FakeMount::new("memory");
        let cgroup = mount.leaf("box", &["memory.current"]);
        fs::write(cgroup.path().join("memory.current"), "4096\n").unwrap();
        assert_eq!(current(&cgroup).unwrap(), 4096);
    }
}
