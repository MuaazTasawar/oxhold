//! CPU controller: `cpu.weight`, `cpu.max`, `cpuset.cpus` and `cpuset.mems`.
//!
//! The OCI spec uses the cgroup v1 vocabulary, so the values are converted
//! the same way runc does it:
//!
//! * `shares` (2 to 262144, default 1024) becomes `cpu.weight` (1 to 10000).
//! * `quota` and `period` become `cpu.max` (`<quota|max> <period>`). A quota
//!   of zero means "not set" unless a period is given, and a negative quota
//!   means unlimited.
//! * `cpus` and `mems` go to the cpuset controller.

use oxhold_common::{Error, Result};

use super::{Cgroup, Controller};
use crate::spec;

/// The kernel's default `cpu.max` period in microseconds.
pub const DEFAULT_PERIOD: u64 = 100_000;

const MIN_PERIOD: u64 = 1_000;
const MAX_PERIOD: u64 = 1_000_000;
const MIN_QUOTA: i64 = 1_000;
const MIN_SHARES: u64 = 2;
const MAX_SHARES: u64 = 262_144;
const MIN_WEIGHT: u64 = 1;
const MAX_WEIGHT: u64 = 10_000;

/// Converts cgroup v1 CPU shares to a cgroup v2 weight. Shares outside the
/// valid range are clamped (Docker also treats a share of 1 as 2).
pub fn shares_to_weight(shares: u64) -> u64 {
    let shares = shares.clamp(MIN_SHARES, MAX_SHARES);
    MIN_WEIGHT + (shares - MIN_SHARES) * (MAX_WEIGHT - MIN_WEIGHT) / (MAX_SHARES - MIN_SHARES)
}

/// Builds the `cpu.max` value, or `None` when neither quota nor period is set.
pub fn format_max(quota: Option<i64>, period: Option<u64>) -> Result<Option<String>> {
    let quota = quota.unwrap_or(0);
    let period = period.unwrap_or(0);
    if quota == 0 && period == 0 {
        return Ok(None);
    }
    let period = if period == 0 { DEFAULT_PERIOD } else { period };
    if !(MIN_PERIOD..=MAX_PERIOD).contains(&period) {
        return Err(Error::InvalidArgument(format!(
            "cpu period {period} is outside {MIN_PERIOD}..={MAX_PERIOD} microseconds"
        )));
    }
    if quota <= 0 {
        return Ok(Some(format!("max {period}")));
    }
    if quota < MIN_QUOTA {
        return Err(Error::InvalidArgument(format!(
            "cpu quota {quota} is below the minimum of {MIN_QUOTA} microseconds"
        )));
    }
    Ok(Some(format!("{quota} {period}")))
}

/// Checks a cpuset list such as `0-3,6`. Empty means "not set".
fn list(value: Option<&str>, what: &str) -> Result<Option<String>> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if value
        .chars()
        .all(|c| c.is_ascii_digit() || c == ',' || c == '-')
    {
        Ok(Some(value.to_owned()))
    } else {
        Err(Error::InvalidArgument(format!(
            "invalid cpuset {what} list {value:?}"
        )))
    }
}

/// The validated CPU settings, ready to be written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub weight: Option<u64>,
    pub max: Option<String>,
    pub cpus: Option<String>,
    pub mems: Option<String>,
}

impl Plan {
    /// Validates and converts the OCI CPU settings.
    pub fn from_spec(cpu: &spec::Cpu) -> Result<Self> {
        Ok(Self {
            weight: cpu
                .shares
                .filter(|shares| *shares != 0)
                .map(shares_to_weight),
            max: format_max(cpu.quota, cpu.period)?,
            cpus: list(cpu.cpus.as_deref(), "cpus")?,
            mems: list(cpu.mems.as_deref(), "mems")?,
        })
    }

    /// The controllers that must be enabled for these settings.
    pub fn required(&self) -> Vec<Controller> {
        let mut controllers = Vec::new();
        if self.weight.is_some() || self.max.is_some() {
            controllers.push(Controller::Cpu);
        }
        if self.cpus.is_some() || self.mems.is_some() {
            controllers.push(Controller::Cpuset);
        }
        controllers
    }

    /// Writes the settings to the cgroup's control files.
    pub fn write(&self, cgroup: &Cgroup) -> Result<()> {
        if let Some(cpus) = &self.cpus {
            cgroup.write("cpuset.cpus", cpus)?;
        }
        if let Some(mems) = &self.mems {
            cgroup.write("cpuset.mems", mems)?;
        }
        if let Some(weight) = self.weight {
            cgroup.write("cpu.weight", &weight.to_string())?;
        }
        if let Some(max) = &self.max {
            cgroup.write("cpu.max", max)?;
        }
        Ok(())
    }
}

/// Validates `cpu` and writes it to an existing cgroup.
pub fn apply(cgroup: &Cgroup, cpu: &spec::Cpu) -> Result<()> {
    Plan::from_spec(cpu)?.write(cgroup)
}

/// Total CPU time used by the cgroup, in microseconds (`cpu.stat`).
pub fn usage_usec(cgroup: &Cgroup) -> Result<u64> {
    let stat = cgroup.read_keyed("cpu.stat")?;
    Ok(stat.get("usage_usec").copied().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::cgroups::testing::FakeMount;

    fn cpu(json: &str) -> spec::Cpu {
        serde_json::from_str(json).expect("valid cpu settings")
    }

    #[test]
    fn shares_conversion() {
        assert_eq!(shares_to_weight(2), 1);
        assert_eq!(shares_to_weight(1), 1);
        assert_eq!(shares_to_weight(1024), 39);
        assert_eq!(shares_to_weight(262_144), 10_000);
        assert_eq!(shares_to_weight(500_000), 10_000);
    }

    #[test]
    fn format_max_cases() {
        assert_eq!(format_max(None, None).unwrap(), None);
        assert_eq!(format_max(Some(0), Some(0)).unwrap(), None);
        assert_eq!(
            format_max(Some(50_000), Some(100_000)).unwrap().as_deref(),
            Some("50000 100000")
        );
        assert_eq!(
            format_max(Some(25_000), None).unwrap().as_deref(),
            Some("25000 100000")
        );
        assert_eq!(
            format_max(Some(-1), None).unwrap().as_deref(),
            Some("max 100000")
        );
        assert_eq!(
            format_max(None, Some(200_000)).unwrap().as_deref(),
            Some("max 200000")
        );
        assert_eq!(
            format_max(Some(0), Some(200_000)).unwrap().as_deref(),
            Some("max 200000")
        );
    }

    #[test]
    fn format_max_rejects_bad_values() {
        assert!(format_max(Some(50_000), Some(999)).is_err());
        assert!(format_max(Some(50_000), Some(1_000_001)).is_err());
        assert!(format_max(Some(500), None).is_err());
    }

    #[test]
    fn plan_from_spec() {
        let plan = Plan::from_spec(&cpu(
            r#"{"shares":1024,"quota":50000,"period":100000,"cpus":"0-1,3","mems":"0"}"#,
        ))
        .unwrap();
        assert_eq!(
            plan,
            Plan {
                weight: Some(39),
                max: Some("50000 100000".to_owned()),
                cpus: Some("0-1,3".to_owned()),
                mems: Some("0".to_owned()),
            }
        );
    }

    #[test]
    fn plan_rejects_bad_cpuset() {
        assert!(Plan::from_spec(&cpu(r#"{"cpus":"0;1"}"#)).is_err());
        assert!(Plan::from_spec(&cpu(r#"{"mems":"zero"}"#)).is_err());
    }

    #[test]
    fn plan_required_controllers() {
        assert_eq!(Plan::default().required(), Vec::new());
        let plan = Plan::from_spec(&cpu(r#"{"shares":512}"#)).unwrap();
        assert_eq!(plan.required(), vec![Controller::Cpu]);
        let plan = Plan::from_spec(&cpu(r#"{"cpus":"0"}"#)).unwrap();
        assert_eq!(plan.required(), vec![Controller::Cpuset]);
        let plan = Plan::from_spec(&cpu(r#"{"shares":512,"mems":"0"}"#)).unwrap();
        assert_eq!(plan.required(), vec![Controller::Cpu, Controller::Cpuset]);
    }

    #[test]
    fn plan_writes_files() {
        let mount = FakeMount::new("cpu cpuset");
        let cgroup = mount.leaf(
            "box",
            &["cpu.weight", "cpu.max", "cpuset.cpus", "cpuset.mems"],
        );
        apply(
            &cgroup,
            &cpu(r#"{"shares":1024,"quota":50000,"period":100000,"cpus":"0-1","mems":"0"}"#),
        )
        .unwrap();
        assert_eq!(cgroup.read("cpu.weight").unwrap(), "39");
        assert_eq!(cgroup.read("cpu.max").unwrap(), "50000 100000");
        assert_eq!(cgroup.read("cpuset.cpus").unwrap(), "0-1");
        assert_eq!(cgroup.read("cpuset.mems").unwrap(), "0");
    }

    #[test]
    fn plan_write_fails_without_controller() {
        let mount = FakeMount::new("memory");
        let cgroup = mount.leaf("box", &[]);
        assert!(apply(&cgroup, &cpu(r#"{"shares":512}"#)).is_err());
    }

    #[test]
    fn usage_usec_reads_stat() {
        let mount = FakeMount::new("cpu");
        let cgroup = mount.leaf("box", &["cpu.stat"]);
        fs::write(
            cgroup.path().join("cpu.stat"),
            "usage_usec 12345\nuser_usec 1\nsystem_usec 2\n",
        )
        .unwrap();
        assert_eq!(usage_usec(&cgroup).unwrap(), 12_345);
    }
}
