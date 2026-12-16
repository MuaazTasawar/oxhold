//! PIDs controller: `pids.max`.
//!
//! As in runc, a limit of zero means "not set", a negative limit means
//! unlimited (`max`), and a positive limit is the maximum number of tasks.

use oxhold_common::Result;

use super::{Cgroup, Controller};
use crate::spec;

/// Converts an OCI PIDs limit to a `pids.max` value, or `None` when unset.
pub fn limit_value(limit: i64) -> Option<String> {
    match limit {
        0 => None,
        limit if limit < 0 => Some("max".to_owned()),
        limit => Some(limit.to_string()),
    }
}

/// The validated PIDs settings, ready to be written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub max: Option<String>,
}

impl Plan {
    /// Converts the OCI PIDs settings.
    pub fn from_spec(pids: &spec::Pids) -> Self {
        Self {
            max: limit_value(pids.limit),
        }
    }

    /// The controllers that must be enabled for these settings.
    pub fn required(&self) -> Vec<Controller> {
        if self.max.is_some() {
            vec![Controller::Pids]
        } else {
            Vec::new()
        }
    }

    /// Writes the settings to the cgroup's control files.
    pub fn write(&self, cgroup: &Cgroup) -> Result<()> {
        if let Some(max) = &self.max {
            cgroup.write("pids.max", max)?;
        }
        Ok(())
    }
}

/// Converts `pids` and writes it to an existing cgroup.
pub fn apply(cgroup: &Cgroup, pids: &spec::Pids) -> Result<()> {
    Plan::from_spec(pids).write(cgroup)
}

/// Number of tasks currently in the cgroup and its descendants.
pub fn current(cgroup: &Cgroup) -> Result<u64> {
    cgroup.read_u64("pids.current")
}

/// How many times a fork was refused because the limit was reached
/// (`max` in `pids.events`).
pub fn limit_hits(cgroup: &Cgroup) -> Result<u64> {
    let events = cgroup.read_keyed("pids.events")?;
    Ok(events.get("max").copied().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::cgroups::testing::FakeMount;

    fn pids(json: &str) -> spec::Pids {
        serde_json::from_str(json).expect("valid pids settings")
    }

    #[test]
    fn limit_values() {
        assert_eq!(limit_value(0), None);
        assert_eq!(limit_value(-1).as_deref(), Some("max"));
        assert_eq!(limit_value(-5).as_deref(), Some("max"));
        assert_eq!(limit_value(100).as_deref(), Some("100"));
    }

    #[test]
    fn plan_from_spec() {
        let plan = Plan::from_spec(&pids(r#"{"limit":100}"#));
        assert_eq!(plan.max.as_deref(), Some("100"));
        assert_eq!(Plan::from_spec(&pids(r#"{"limit":0}"#)), Plan::default());
    }

    #[test]
    fn required_controllers() {
        assert_eq!(Plan::default().required(), Vec::new());
        let plan = Plan::from_spec(&pids(r#"{"limit":-1}"#));
        assert_eq!(plan.required(), vec![Controller::Pids]);
    }

    #[test]
    fn plan_writes_file() {
        let mount = FakeMount::new("pids");
        let cgroup = mount.leaf("box", &["pids.max"]);
        apply(&cgroup, &pids(r#"{"limit":256}"#)).unwrap();
        assert_eq!(cgroup.read("pids.max").unwrap(), "256");
    }

    #[test]
    fn plan_write_fails_without_controller() {
        let mount = FakeMount::new("cpu");
        let cgroup = mount.leaf("box", &[]);
        assert!(apply(&cgroup, &pids(r#"{"limit":256}"#)).is_err());
    }

    #[test]
    fn reads_usage_and_events() {
        let mount = FakeMount::new("pids");
        let cgroup = mount.leaf("box", &["pids.current", "pids.events"]);
        fs::write(cgroup.path().join("pids.current"), "3\n").unwrap();
        fs::write(cgroup.path().join("pids.events"), "max 2\n").unwrap();
        assert_eq!(current(&cgroup).unwrap(), 3);
        assert_eq!(limit_hits(&cgroup).unwrap(), 2);
    }
}
