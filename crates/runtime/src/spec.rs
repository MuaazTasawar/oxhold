//! Types for the OCI runtime specification's `config.json`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use oxhold_common::{Error, IoContext, Result};
use serde::{Deserialize, Serialize};

pub const OCI_VERSION: &str = "1.2.0";
pub const CONFIG_FILE: &str = "config.json";

const DEFAULT_CAPABILITIES: &[&str] = &[
    "CAP_AUDIT_WRITE",
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_MKNOD",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_RAW",
    "CAP_SETFCAP",
    "CAP_SETGID",
    "CAP_SETPCAP",
    "CAP_SETUID",
    "CAP_SYS_CHROOT",
];

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// The whole of `config.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Spec {
    pub oci_version: String,
    #[serde(default, skip_serializing_if = "is_default")]
    pub process: Option<Process>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub root: Option<Root>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub domainname: Option<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub mounts: Vec<Mount>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub hooks: Option<Hooks>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub annotations: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub linux: Option<Linux>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Process {
    #[serde(default, skip_serializing_if = "is_default")]
    pub terminal: bool,
    #[serde(default, skip_serializing_if = "is_default")]
    pub console_size: Option<ConsoleSize>,
    #[serde(default)]
    pub user: User,
    #[serde(default, skip_serializing_if = "is_default")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub env: Vec<String>,
    pub cwd: PathBuf,
    #[serde(default, skip_serializing_if = "is_default")]
    pub capabilities: Option<Capabilities>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub rlimits: Vec<Rlimit>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub no_new_privileges: bool,
    #[serde(default, skip_serializing_if = "is_default")]
    pub apparmor_profile: Option<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub selinux_label: Option<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub oom_score_adj: Option<i32>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ConsoleSize {
    pub height: u32,
    pub width: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
    #[serde(default, skip_serializing_if = "is_default")]
    pub umask: Option<u32>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub additional_gids: Vec<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Capabilities {
    #[serde(default)]
    pub bounding: Vec<String>,
    #[serde(default)]
    pub effective: Vec<String>,
    #[serde(default)]
    pub inheritable: Vec<String>,
    #[serde(default)]
    pub permitted: Vec<String>,
    #[serde(default)]
    pub ambient: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rlimit {
    #[serde(rename = "type")]
    pub kind: String,
    pub hard: u64,
    pub soft: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Root {
    pub path: PathBuf,
    #[serde(default)]
    pub readonly: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mount {
    pub destination: PathBuf,
    #[serde(rename = "type", default, skip_serializing_if = "is_default")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub source: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub options: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hooks {
    #[serde(default, skip_serializing_if = "is_default")]
    pub prestart: Vec<Hook>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub create_runtime: Vec<Hook>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub create_container: Vec<Hook>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub start_container: Vec<Hook>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub poststart: Vec<Hook>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub poststop: Vec<Hook>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hook {
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "is_default")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub env: Vec<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub timeout: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Linux {
    #[serde(default, skip_serializing_if = "is_default")]
    pub namespaces: Vec<Namespace>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub uid_mappings: Vec<IdMapping>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub gid_mappings: Vec<IdMapping>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub devices: Vec<Device>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub cgroups_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub resources: Option<Resources>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub sysctl: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub seccomp: Option<Seccomp>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub rootfs_propagation: Option<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub masked_paths: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub readonly_paths: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub mount_label: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NamespaceType {
    Pid,
    Network,
    Mount,
    Ipc,
    Uts,
    User,
    Cgroup,
    Time,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Namespace {
    #[serde(rename = "type")]
    pub kind: NamespaceType,
    /// Join this existing namespace instead of creating a new one.
    #[serde(default, skip_serializing_if = "is_default")]
    pub path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdMapping {
    #[serde(rename = "containerID")]
    pub container_id: u32,
    #[serde(rename = "hostID")]
    pub host_id: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceKind {
    #[serde(rename = "a")]
    All,
    #[serde(rename = "b")]
    Block,
    #[serde(rename = "c")]
    Char,
    #[serde(rename = "u")]
    Unbuffered,
    #[serde(rename = "p")]
    Fifo,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub path: PathBuf,
    #[serde(rename = "type")]
    pub kind: DeviceKind,
    #[serde(default)]
    pub major: i64,
    #[serde(default)]
    pub minor: i64,
    #[serde(default, skip_serializing_if = "is_default")]
    pub file_mode: Option<u32>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub gid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceRule {
    pub allow: bool,
    #[serde(rename = "type", default, skip_serializing_if = "is_default")]
    pub kind: Option<DeviceKind>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub major: Option<i64>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub minor: Option<i64>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub access: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Resources {
    #[serde(default, skip_serializing_if = "is_default")]
    pub devices: Vec<DeviceRule>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub memory: Option<Memory>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub cpu: Option<Cpu>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub pids: Option<Pids>,
    #[serde(rename = "blockIO", default, skip_serializing_if = "is_default")]
    pub block_io: Option<BlockIo>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Memory {
    #[serde(default, skip_serializing_if = "is_default")]
    pub limit: Option<i64>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub reservation: Option<i64>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub swap: Option<i64>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub swappiness: Option<u64>,
    #[serde(
        rename = "disableOOMKiller",
        default,
        skip_serializing_if = "is_default"
    )]
    pub disable_oom_killer: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Cpu {
    #[serde(default, skip_serializing_if = "is_default")]
    pub shares: Option<u64>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub quota: Option<i64>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub period: Option<u64>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub cpus: Option<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub mems: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Pids {
    pub limit: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockIo {
    #[serde(default, skip_serializing_if = "is_default")]
    pub weight: Option<u16>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub weight_device: Vec<WeightDevice>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub throttle_read_bps_device: Vec<ThrottleDevice>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub throttle_write_bps_device: Vec<ThrottleDevice>,
    #[serde(
        rename = "throttleReadIOPSDevice",
        default,
        skip_serializing_if = "is_default"
    )]
    pub throttle_read_iops_device: Vec<ThrottleDevice>,
    #[serde(
        rename = "throttleWriteIOPSDevice",
        default,
        skip_serializing_if = "is_default"
    )]
    pub throttle_write_iops_device: Vec<ThrottleDevice>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WeightDevice {
    pub major: i64,
    pub minor: i64,
    pub weight: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThrottleDevice {
    pub major: i64,
    pub minor: i64,
    pub rate: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeccompAction {
    #[serde(rename = "SCMP_ACT_KILL")]
    Kill,
    #[serde(rename = "SCMP_ACT_KILL_PROCESS")]
    KillProcess,
    #[serde(rename = "SCMP_ACT_KILL_THREAD")]
    KillThread,
    #[serde(rename = "SCMP_ACT_TRAP")]
    Trap,
    #[serde(rename = "SCMP_ACT_ERRNO")]
    Errno,
    #[serde(rename = "SCMP_ACT_TRACE")]
    Trace,
    #[serde(rename = "SCMP_ACT_ALLOW")]
    Allow,
    #[serde(rename = "SCMP_ACT_LOG")]
    Log,
    #[serde(rename = "SCMP_ACT_NOTIFY")]
    Notify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeccompOperator {
    #[serde(rename = "SCMP_CMP_NE")]
    NotEqual,
    #[serde(rename = "SCMP_CMP_LT")]
    LessThan,
    #[serde(rename = "SCMP_CMP_LE")]
    LessOrEqual,
    #[serde(rename = "SCMP_CMP_EQ")]
    Equal,
    #[serde(rename = "SCMP_CMP_GE")]
    GreaterOrEqual,
    #[serde(rename = "SCMP_CMP_GT")]
    GreaterThan,
    #[serde(rename = "SCMP_CMP_MASKED_EQ")]
    MaskedEqual,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Seccomp {
    pub default_action: SeccompAction,
    #[serde(default, skip_serializing_if = "is_default")]
    pub default_errno_ret: Option<u32>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub architectures: Vec<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub syscalls: Vec<SyscallRule>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyscallRule {
    pub names: Vec<String>,
    pub action: SeccompAction,
    #[serde(default, skip_serializing_if = "is_default")]
    pub errno_ret: Option<u32>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub args: Vec<SyscallArg>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyscallArg {
    pub index: u32,
    pub value: u64,
    #[serde(default, skip_serializing_if = "is_default")]
    pub value_two: u64,
    pub op: SeccompOperator,
}

fn invalid(message: &str) -> Error {
    Error::InvalidArgument(format!("invalid {CONFIG_FILE}: {message}"))
}

fn mount(destination: &str, kind: &str, source: &str, options: &[&str]) -> Mount {
    Mount {
        destination: destination.into(),
        kind: Some(kind.to_owned()),
        source: Some(source.into()),
        options: options.iter().map(|o| (*o).to_owned()).collect(),
    }
}

impl Spec {
    /// Reads and validates `config.json` from a bundle directory.
    pub fn load(bundle: &Path) -> Result<Self> {
        let path = bundle.join(CONFIG_FILE);
        let context = || format!("reading {}", path.display());
        let bytes = fs::read(&path).with_context(context)?;
        let spec: Self = serde_json::from_slice(&bytes).map_err(|e| Error::json(context(), e))?;
        spec.validate()?;
        Ok(spec)
    }

    /// Writes `config.json` into a bundle directory.
    pub fn save(&self, bundle: &Path) -> Result<()> {
        let path = bundle.join(CONFIG_FILE);
        let context = || format!("writing {}", path.display());
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| Error::json(context(), e))?;
        fs::write(&path, bytes).with_context(context)
    }

    /// Checks the rules that must hold before any kernel object is created.
    pub fn validate(&self) -> Result<()> {
        if !self.oci_version.starts_with("1.") {
            return Err(Error::Unsupported(format!(
                "OCI version {:?}",
                self.oci_version
            )));
        }
        let root = self
            .root
            .as_ref()
            .ok_or_else(|| invalid("root is required"))?;
        if root.path.as_os_str().is_empty() {
            return Err(invalid("root.path is empty"));
        }
        let process = self
            .process
            .as_ref()
            .ok_or_else(|| invalid("process is required"))?;
        if process.args.first().is_none_or(String::is_empty) {
            return Err(invalid("process.args is empty"));
        }
        if !process.cwd.is_absolute() {
            return Err(invalid("process.cwd must be absolute"));
        }
        let bad_env = |e: &String| e.split_once('=').is_none_or(|(key, _)| key.is_empty());
        if process.env.iter().any(bad_env) {
            return Err(invalid("process.env entries must be KEY=value"));
        }
        if self.mounts.iter().any(|m| !m.destination.is_absolute()) {
            return Err(invalid("mount destinations must be absolute"));
        }

        let empty = Linux::default();
        let linux = self.linux.as_ref().unwrap_or(&empty);
        let mut namespaces = HashSet::new();
        if !linux.namespaces.iter().all(|n| namespaces.insert(n.kind)) {
            return Err(invalid("duplicate namespace"));
        }
        let names_host = self.hostname.is_some() || self.domainname.is_some();
        if names_host && !namespaces.contains(&NamespaceType::Uts) {
            return Err(invalid("hostname requires a UTS namespace"));
        }
        let maps_ids = !linux.uid_mappings.is_empty() || !linux.gid_mappings.is_empty();
        if maps_ids && !namespaces.contains(&NamespaceType::User) {
            return Err(invalid("ID mappings require a user namespace"));
        }
        Ok(())
    }

    /// A locked-down starting configuration with Docker's default privileges.
    pub fn default_for(rootfs: impl Into<PathBuf>) -> Self {
        let capabilities: Vec<String> = DEFAULT_CAPABILITIES
            .iter()
            .map(|c| (*c).to_owned())
            .collect();
        let namespaces = [
            NamespaceType::Pid,
            NamespaceType::Network,
            NamespaceType::Ipc,
            NamespaceType::Uts,
            NamespaceType::Mount,
            NamespaceType::Cgroup,
        ];
        let paths = |list: &[&str]| list.iter().map(PathBuf::from).collect();

        Self {
            oci_version: OCI_VERSION.to_owned(),
            root: Some(Root {
                path: rootfs.into(),
                readonly: false,
            }),
            hostname: Some("oxhold".to_owned()),
            process: Some(Process {
                args: vec!["sh".to_owned()],
                env: vec![
                    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
                    "TERM=xterm".to_owned(),
                ],
                cwd: "/".into(),
                capabilities: Some(Capabilities {
                    bounding: capabilities.clone(),
                    effective: capabilities.clone(),
                    permitted: capabilities,
                    ..Capabilities::default()
                }),
                ..Process::default()
            }),
            mounts: vec![
                mount("/proc", "proc", "proc", &["nosuid", "noexec", "nodev"]),
                mount(
                    "/dev",
                    "tmpfs",
                    "tmpfs",
                    &["nosuid", "strictatime", "mode=755", "size=65536k"],
                ),
                mount(
                    "/dev/pts",
                    "devpts",
                    "devpts",
                    &[
                        "nosuid",
                        "noexec",
                        "newinstance",
                        "ptmxmode=0666",
                        "mode=0620",
                        "gid=5",
                    ],
                ),
                mount(
                    "/dev/shm",
                    "tmpfs",
                    "shm",
                    &["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"],
                ),
                mount(
                    "/dev/mqueue",
                    "mqueue",
                    "mqueue",
                    &["nosuid", "noexec", "nodev"],
                ),
                mount(
                    "/sys",
                    "sysfs",
                    "sysfs",
                    &["nosuid", "noexec", "nodev", "ro"],
                ),
                mount(
                    "/sys/fs/cgroup",
                    "cgroup",
                    "cgroup",
                    &["nosuid", "noexec", "nodev", "relatime", "ro"],
                ),
            ],
            linux: Some(Linux {
                namespaces: namespaces
                    .into_iter()
                    .map(|kind| Namespace { kind, path: None })
                    .collect(),
                masked_paths: paths(&[
                    "/proc/acpi",
                    "/proc/kcore",
                    "/proc/keys",
                    "/proc/latency_stats",
                    "/proc/timer_list",
                    "/proc/sched_debug",
                    "/proc/scsi",
                    "/sys/firmware",
                ]),
                readonly_paths: paths(&[
                    "/proc/bus",
                    "/proc/fs",
                    "/proc/irq",
                    "/proc/sys",
                    "/proc/sysrq-trigger",
                ]),
                ..Linux::default()
            }),
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_spec_round_trips() {
        let spec = Spec::default_for("rootfs");
        spec.validate().unwrap();
        let json = serde_json::to_string(&spec).unwrap();
        assert_eq!(serde_json::from_str::<Spec>(&json).unwrap(), spec);
        assert!(!json.contains("null"));
    }

    #[test]
    fn reads_specification_field_names() {
        let linux: Linux = serde_json::from_str(
            r#"{"uidMappings":[{"containerID":0,"hostID":1000,"size":1}],
                "resources":{"blockIO":{"weight":10},"memory":{"disableOOMKiller":true}}}"#,
        )
        .unwrap();
        assert_eq!(linux.uid_mappings[0].host_id, 1000);
        let resources = linux.resources.unwrap();
        assert_eq!(resources.block_io.unwrap().weight, Some(10));
        assert!(resources.memory.unwrap().disable_oom_killer);
    }

    #[test]
    fn rejects_invalid_configs() {
        let valid = Spec::default_for("rootfs");

        let mut spec = valid.clone();
        spec.process = None;
        assert!(spec.validate().is_err());

        let mut spec = valid.clone();
        spec.process.as_mut().unwrap().env.push("=oops".to_owned());
        assert!(spec.validate().is_err());

        let mut spec = valid.clone();
        let namespaces = &mut spec.linux.as_mut().unwrap().namespaces;
        namespaces.retain(|n| n.kind != NamespaceType::Uts);
        assert!(spec.validate().is_err());

        let mut spec = valid;
        spec.oci_version = "2.0.0".to_owned();
        assert_eq!(spec.validate().unwrap_err().status_code(), 501);
    }
}
