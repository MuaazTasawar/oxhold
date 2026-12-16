//! Block I/O controller: `io.bfq.weight`, `io.weight` and `io.max`.
//!
//! The OCI spec uses the cgroup v1 `blkio` vocabulary:
//!
//! * `weight` and `weightDevice` (10 to 1000) go to `io.bfq.weight` when the
//!   BFQ scheduler provides it, with the same range. Otherwise they are
//!   converted to the 1 to 10000 range of `io.weight`, the way runc does it.
//!   `leafWeight` only applied to the old CFQ scheduler and is ignored.
//! * The four `throttle*Device` lists become one `io.max` line per device:
//!   `MAJ:MIN rbps=.. wbps=.. riops=.. wiops=..`. A rate of zero removes the
//!   limit (`max`).

use std::collections::BTreeMap;

use oxhold_common::{Error, Result};

use super::{Cgroup, Controller};
use crate::spec;

const MIN_WEIGHT: u64 = 10;
const MAX_WEIGHT: u64 = 1000;

/// Converts a cgroup v1 blkio weight (10 to 1000) to an `io.weight` value
/// (1 to 10000). Values outside the range are clamped.
pub fn blkio_to_io_weight(weight: u64) -> u64 {
    let weight = weight.clamp(MIN_WEIGHT, MAX_WEIGHT);
    1 + (weight - MIN_WEIGHT) * 9999 / (MAX_WEIGHT - MIN_WEIGHT)
}

fn check_weight(weight: u64) -> Result<u64> {
    if (MIN_WEIGHT..=MAX_WEIGHT).contains(&weight) {
        Ok(weight)
    } else {
        Err(Error::InvalidArgument(format!(
            "block I/O weight {weight} is outside {MIN_WEIGHT}..={MAX_WEIGHT}"
        )))
    }
}

fn device_numbers(major: i64, minor: i64) -> Result<(u64, u64)> {
    match (u64::try_from(major), u64::try_from(minor)) {
        (Ok(major), Ok(minor)) => Ok((major, minor)),
        _ => Err(Error::InvalidArgument(format!(
            "invalid block device number {major}:{minor}"
        ))),
    }
}

/// A weight for one block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceWeight {
    pub major: u64,
    pub minor: u64,
    pub weight: u64,
}

/// The throttle settings of one device. `None` leaves a key out.
#[derive(Debug, Clone, Copy, Default)]
struct Throttle {
    rbps: Option<u64>,
    wbps: Option<u64>,
    riops: Option<u64>,
    wiops: Option<u64>,
}

fn rate(value: u64) -> String {
    if value == 0 {
        "max".to_owned()
    } else {
        value.to_string()
    }
}

fn throttle_line(major: u64, minor: u64, throttle: &Throttle) -> String {
    let mut line = format!("{major}:{minor}");
    for (key, value) in [
        ("rbps", throttle.rbps),
        ("wbps", throttle.wbps),
        ("riops", throttle.riops),
        ("wiops", throttle.wiops),
    ] {
        if let Some(value) = value {
            line.push_str(&format!(" {key}={}", rate(value)));
        }
    }
    line
}

fn collect(
    map: &mut BTreeMap<(u64, u64), Throttle>,
    devices: &[spec::ThrottleDevice],
    set: fn(&mut Throttle, u64),
) -> Result<()> {
    for device in devices {
        let key = device_numbers(device.major, device.minor)?;
        set(map.entry(key).or_default(), device.rate);
    }
    Ok(())
}

/// The validated block I/O settings, ready to be written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Default weight in the v1 range (10 to 1000).
    pub weight: Option<u64>,
    /// Per-device weights in the v1 range.
    pub device_weights: Vec<DeviceWeight>,
    /// One `io.max` line per device.
    pub max: Vec<String>,
}

impl Plan {
    /// Validates and converts the OCI block I/O settings.
    pub fn from_spec(block_io: &spec::BlockIo) -> Result<Self> {
        let weight = match block_io.weight.map(u64::from) {
            None | Some(0) => None,
            Some(weight) => Some(check_weight(weight)?),
        };

        let mut device_weights = Vec::new();
        for device in &block_io.weight_device {
            let weight = u64::from(device.weight);
            if weight == 0 {
                continue;
            }
            let (major, minor) = device_numbers(device.major, device.minor)?;
            device_weights.push(DeviceWeight {
                major,
                minor,
                weight: check_weight(weight)?,
            });
        }

        let mut throttles = BTreeMap::new();
        collect(
            &mut throttles,
            &block_io.throttle_read_bps_device,
            |t, v| {
                t.rbps = Some(v);
            },
        )?;
        collect(
            &mut throttles,
            &block_io.throttle_write_bps_device,
            |t, v| t.wbps = Some(v),
        )?;
        collect(
            &mut throttles,
            &block_io.throttle_read_iops_device,
            |t, v| t.riops = Some(v),
        )?;
        collect(
            &mut throttles,
            &block_io.throttle_write_iops_device,
            |t, v| t.wiops = Some(v),
        )?;
        let max = throttles
            .iter()
            .map(|((major, minor), throttle)| throttle_line(*major, *minor, throttle))
            .collect();

        Ok(Self {
            weight,
            device_weights,
            max,
        })
    }

    /// The controllers that must be enabled for these settings.
    pub fn required(&self) -> Vec<Controller> {
        if self.weight.is_some() || !self.device_weights.is_empty() || !self.max.is_empty() {
            vec![Controller::Io]
        } else {
            Vec::new()
        }
    }

    /// Writes the settings to the cgroup's control files, one line per write.
    pub fn write(&self, cgroup: &Cgroup) -> Result<()> {
        self.write_weights(cgroup)?;
        for line in &self.max {
            cgroup.write("io.max", line)?;
        }
        Ok(())
    }

    fn write_weights(&self, cgroup: &Cgroup) -> Result<()> {
        if self.weight.is_none() && self.device_weights.is_empty() {
            return Ok(());
        }
        let (file, convert): (&str, fn(u64) -> u64) = if cgroup.has_file("io.bfq.weight") {
            ("io.bfq.weight", |weight| weight)
        } else {
            ("io.weight", blkio_to_io_weight)
        };
        if let Some(weight) = self.weight {
            cgroup.write(file, &format!("default {}", convert(weight)))?;
        }
        for device in &self.device_weights {
            cgroup.write(
                file,
                &format!(
                    "{}:{} {}",
                    device.major,
                    device.minor,
                    convert(device.weight)
                ),
            )?;
        }
        Ok(())
    }
}

/// Validates `block_io` and writes it to an existing cgroup.
pub fn apply(cgroup: &Cgroup, block_io: &spec::BlockIo) -> Result<()> {
    Plan::from_spec(block_io)?.write(cgroup)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cgroups::testing::FakeMount;

    fn block_io(json: &str) -> spec::BlockIo {
        serde_json::from_str(json).expect("valid block I/O settings")
    }

    #[test]
    fn blkio_weight_conversion() {
        assert_eq!(blkio_to_io_weight(10), 1);
        assert_eq!(blkio_to_io_weight(100), 910);
        assert_eq!(blkio_to_io_weight(500), 4950);
        assert_eq!(blkio_to_io_weight(1000), 10_000);
        assert_eq!(blkio_to_io_weight(5000), 10_000);
    }

    #[test]
    fn weight_validation() {
        assert!(Plan::from_spec(&block_io(r#"{"weight":5}"#)).is_err());
        assert!(Plan::from_spec(&block_io(r#"{"weight":1001}"#)).is_err());
        assert_eq!(
            Plan::from_spec(&block_io(r#"{"weight":0}"#)).unwrap(),
            Plan::default()
        );
        assert_eq!(
            Plan::from_spec(&block_io(r#"{"weight":10}"#))
                .unwrap()
                .weight,
            Some(10)
        );
    }

    #[test]
    fn plan_from_spec_weights() {
        let plan = Plan::from_spec(&block_io(
            r#"{"weight":500,"weightDevice":[{"major":8,"minor":0,"weight":200},{"major":8,"minor":16,"weight":0}]}"#,
        ))
        .unwrap();
        assert_eq!(plan.weight, Some(500));
        assert_eq!(
            plan.device_weights,
            vec![DeviceWeight {
                major: 8,
                minor: 0,
                weight: 200
            }]
        );
        assert!(plan.max.is_empty());
    }

    #[test]
    fn plan_from_spec_throttle() {
        let plan = Plan::from_spec(&block_io(
            r#"{"throttleReadBpsDevice":[{"major":8,"minor":0,"rate":1048576}],"throttleWriteBpsDevice":[{"major":8,"minor":0,"rate":0},{"major":259,"minor":0,"rate":2097152}]}"#,
        ))
        .unwrap();
        assert_eq!(
            plan.max,
            vec![
                "8:0 rbps=1048576 wbps=max".to_owned(),
                "259:0 wbps=2097152".to_owned()
            ]
        );
    }

    #[test]
    fn rejects_negative_device_numbers() {
        assert!(
            Plan::from_spec(&block_io(
                r#"{"weightDevice":[{"major":-1,"minor":0,"weight":100}]}"#
            ))
            .is_err()
        );
        assert!(
            Plan::from_spec(&block_io(
                r#"{"throttleReadBpsDevice":[{"major":8,"minor":-3,"rate":1}]}"#
            ))
            .is_err()
        );
    }

    #[test]
    fn writes_bfq_weights_when_available() {
        let mount = FakeMount::new("io");
        let cgroup = mount.leaf("box", &["io.bfq.weight", "io.weight", "io.max"]);
        let plan = Plan {
            weight: Some(500),
            device_weights: vec![DeviceWeight {
                major: 8,
                minor: 0,
                weight: 200,
            }],
            max: vec!["8:0 rbps=1048576 wbps=max".to_owned()],
        };
        plan.write(&cgroup).unwrap();
        // Each write replaces the fake file, so the last line is what remains.
        assert_eq!(cgroup.read("io.bfq.weight").unwrap(), "8:0 200");
        assert_eq!(cgroup.read("io.weight").unwrap(), "");
        assert_eq!(cgroup.read("io.max").unwrap(), "8:0 rbps=1048576 wbps=max");
    }

    #[test]
    fn falls_back_to_io_weight() {
        let mount = FakeMount::new("io");
        let cgroup = mount.leaf("box", &["io.weight"]);
        let plan = Plan {
            weight: Some(500),
            ..Plan::default()
        };
        plan.write(&cgroup).unwrap();
        assert_eq!(cgroup.read("io.weight").unwrap(), "default 4950");
    }

    #[test]
    fn required_controllers() {
        assert_eq!(Plan::default().required(), Vec::new());
        let plan = Plan {
            weight: Some(100),
            ..Plan::default()
        };
        assert_eq!(plan.required(), vec![Controller::Io]);
        let plan = Plan {
            max: vec!["8:0 rbps=1".to_owned()],
            ..Plan::default()
        };
        assert_eq!(plan.required(), vec![Controller::Io]);
    }

    #[test]
    fn write_fails_without_control_files() {
        let mount = FakeMount::new("memory");
        let cgroup = mount.leaf("box", &[]);
        let plan = Plan {
            weight: Some(100),
            ..Plan::default()
        };
        assert!(plan.write(&cgroup).is_err());
    }
}
