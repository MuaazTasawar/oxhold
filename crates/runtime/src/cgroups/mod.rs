//! cgroup v2 support.
//!
//! A [`Cgroup`] is a directory in the unified hierarchy (normally mounted at
//! `/sys/fs/cgroup`). Only cgroup v2 is supported: the control files are plain
//! text files that are written and read directly.
//!
//! The typical flow is:
//!
//! 1. [`Cgroup::for_container`] picks the path (`oxhold/<id>` by default, or
//!    the `linux.cgroupsPath` from the OCI spec).
//! 2. [`Cgroup::setup`] creates the directory, enables the controllers that
//!    the requested resources need in every ancestor, and writes the limits.
//! 3. [`Cgroup::add_process`] moves the container's init process in. The
//!    process supervisor does this from `Supervisor::init_created`.
//! 4. [`Cgroup::remove`] kills anything left and deletes the directory.
//!
//! Controllers handled here: CPU and cpuset ([`cpu`]), memory ([`memory`]),
//! block I/O ([`io`]) and PIDs ([`pids`]). Pausing a container uses the
//! freezer in [`freezer`], which is part of every cgroup and needs no
//! controller. Device access rules (`resources.devices`) are not part of the
//! cgroup files handled here.

pub mod cpu;
pub mod freezer;
pub mod io;
pub mod memory;
pub mod pids;

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self as stdio, Write};
use std::path::{Component, Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

use nix::errno::Errno;
use nix::sys::signal::{Signal, kill};
use nix::sys::statfs::{self, CGROUP2_SUPER_MAGIC};
use nix::unistd::Pid;
use oxhold_common::{Error, IoContext, Result};

use crate::spec::Resources;

/// Where the unified cgroup hierarchy is mounted.
pub const MOUNT: &str = "/sys/fs/cgroup";

/// Parent cgroup used when the spec has no `cgroupsPath`.
pub const DEFAULT_PARENT: &str = "oxhold";

const REMOVE_ATTEMPTS: u32 = 200;
const REMOVE_DELAY: Duration = Duration::from_millis(10);
const KILL_ATTEMPTS: u32 = 200;

/// A cgroup v2 controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Controller {
    Cpu,
    Cpuset,
    Memory,
    Io,
    Pids,
}

impl Controller {
    /// The name used in `cgroup.controllers` and `cgroup.subtree_control`.
    pub const fn name(self) -> &'static str {
        match self {
            Controller::Cpu => "cpu",
            Controller::Cpuset => "cpuset",
            Controller::Memory => "memory",
            Controller::Io => "io",
            Controller::Pids => "pids",
        }
    }
}

/// Returns true when the cgroup v2 hierarchy is mounted at [`MOUNT`].
pub fn is_unified() -> Result<bool> {
    is_unified_at(Path::new(MOUNT))
}

/// Returns true when `mount` is a cgroup v2 filesystem.
pub fn is_unified_at(mount: &Path) -> Result<bool> {
    let stat =
        statfs::statfs(mount).with_context(|| format!("failed to statfs {}", mount.display()))?;
    Ok(stat.filesystem_type() == CGROUP2_SUPER_MAGIC)
}

/// A directory in the cgroup v2 hierarchy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgroup {
    mount: PathBuf,
    relative: PathBuf,
    path: PathBuf,
}

impl Cgroup {
    /// A cgroup at `relative` below the real cgroup mount.
    pub fn new(relative: impl AsRef<Path>) -> Result<Self> {
        Self::with_mount(MOUNT, relative)
    }

    /// A cgroup at `relative` below a custom mount point (used by tests).
    pub fn with_mount(mount: impl Into<PathBuf>, relative: impl AsRef<Path>) -> Result<Self> {
        let mount = mount.into();
        let relative = normalize(relative.as_ref())?;
        let path = mount.join(&relative);
        Ok(Self {
            mount,
            relative,
            path,
        })
    }

    /// The cgroup for a container: the spec's `cgroupsPath`, or
    /// `oxhold/<id>` when the spec has none.
    pub fn for_container(cgroups_path: Option<&Path>, id: &str) -> Result<Self> {
        match cgroups_path {
            Some(path) => Self::new(path),
            None => Self::new(Path::new(DEFAULT_PARENT).join(id)),
        }
    }

    /// The absolute directory of this cgroup.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The path relative to the cgroup mount, without a leading slash.
    pub fn relative(&self) -> &Path {
        &self.relative
    }

    pub fn exists(&self) -> bool {
        self.path.is_dir()
    }

    /// Whether the cgroup has a control file with this name.
    pub fn has_file(&self, file: &str) -> bool {
        self.path.join(file).exists()
    }

    /// Creates the cgroup and enables `controllers` in every ancestor, so the
    /// controllers' files exist in the new cgroup. Fails with a conflict if
    /// the cgroup itself already exists. Ancestors may already exist.
    pub fn create(&self, controllers: &[Controller]) -> Result<()> {
        let count = self.relative.components().count();
        let mut dir = self.mount.clone();
        for (index, component) in self.relative.components().enumerate() {
            enable_controllers(&dir, controllers)?;
            dir.push(component);
            match fs::create_dir(&dir) {
                Ok(()) => {}
                Err(error)
                    if error.kind() == stdio::ErrorKind::AlreadyExists && index + 1 < count => {}
                Err(error) if error.kind() == stdio::ErrorKind::AlreadyExists => {
                    return Err(Error::Conflict(format!(
                        "cgroup {} already exists",
                        dir.display()
                    )));
                }
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("failed to create cgroup {}", dir.display()));
                }
            }
        }
        Ok(())
    }

    /// Creates the cgroup and applies `resources`. The resources are
    /// validated before anything is created, and the cgroup is removed again
    /// if writing a limit fails.
    pub fn setup(&self, resources: &Resources) -> Result<()> {
        let limits = Limits::new(resources)?;
        self.create(&limits.controllers())?;
        if let Err(error) = limits.write(self) {
            let _ = self.remove();
            return Err(error);
        }
        Ok(())
    }

    /// Applies `resources` to a cgroup that already exists (container update).
    /// The needed controllers must already be enabled in the parent.
    pub fn update(&self, resources: &Resources) -> Result<()> {
        Limits::new(resources)?.write(self)
    }

    /// Moves a process into this cgroup.
    pub fn add_process(&self, pid: Pid) -> Result<()> {
        self.write("cgroup.procs", &pid.as_raw().to_string())
    }

    /// The processes directly in this cgroup.
    pub fn procs(&self) -> Result<Vec<Pid>> {
        let text = self.read("cgroup.procs")?;
        text.split_whitespace()
            .map(|word| match word.parse::<i32>() {
                Ok(raw) => Ok(Pid::from_raw(raw)),
                Err(_) => invalid_data(format!(
                    "cgroup.procs holds {word:?}, expected a process ID"
                )),
            })
            .collect()
    }

    /// Sends SIGKILL to every process in the cgroup and its descendants.
    /// Uses `cgroup.kill` (Linux 5.14+) and falls back to signalling each
    /// process when that file does not exist.
    pub fn kill_all(&self) -> Result<()> {
        match write_file(&self.path.join("cgroup.kill"), "1") {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == stdio::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to write cgroup.kill in {}", self.path.display())
                });
            }
        }
        for _ in 0..KILL_ATTEMPTS {
            let pids = self.procs()?;
            if pids.is_empty() {
                return Ok(());
            }
            for pid in pids {
                match kill(pid, Signal::SIGKILL) {
                    Ok(()) | Err(Errno::ESRCH) => {}
                    Err(error) => {
                        return Err(error).with_context(|| format!("failed to kill process {pid}"));
                    }
                }
            }
            sleep(REMOVE_DELAY);
        }
        Err(Error::Conflict(format!(
            "processes in cgroup {} would not die",
            self.path.display()
        )))
    }

    /// Kills everything in the cgroup and deletes it with its descendants.
    /// Removing a cgroup that does not exist succeeds.
    pub fn remove(&self) -> Result<()> {
        if !self.exists() {
            return Ok(());
        }
        self.kill_all()?;
        remove_tree(&self.path)
    }

    /// Writes `value` to a control file in one `write` call.
    pub fn write(&self, file: &str, value: &str) -> Result<()> {
        let path = self.path.join(file);
        write_file(&path, value)
            .with_context(|| format!("failed to write {value:?} to {}", path.display()))
    }

    /// Reads a control file with trailing whitespace removed.
    pub fn read(&self, file: &str) -> Result<String> {
        let path = self.path.join(file);
        let text = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        Ok(text.trim_end().to_owned())
    }

    /// Reads a control file that holds one number.
    pub fn read_u64(&self, file: &str) -> Result<u64> {
        let text = self.read(file)?;
        parse_number(file, &text)
    }

    /// Reads a limit file: `max` is `None`, a number is `Some`.
    pub fn read_limit(&self, file: &str) -> Result<Option<u64>> {
        let text = self.read(file)?;
        if text.trim() == "max" {
            return Ok(None);
        }
        parse_number(file, &text).map(Some)
    }

    /// Reads a flat-keyed file such as `memory.events` or `cpu.stat`
    /// (`key value` per line).
    pub fn read_keyed(&self, file: &str) -> Result<BTreeMap<String, u64>> {
        let text = self.read(file)?;
        let mut map = BTreeMap::new();
        for line in text.lines() {
            let mut words = line.split_whitespace();
            let (Some(key), Some(value)) = (words.next(), words.next()) else {
                continue;
            };
            map.insert(key.to_owned(), parse_number(file, value)?);
        }
        Ok(map)
    }
}

/// The validated settings for every controller handled by this module.
struct Limits {
    cpu: cpu::Plan,
    memory: memory::Plan,
    block_io: io::Plan,
    pids: pids::Plan,
}

impl Limits {
    fn new(resources: &Resources) -> Result<Self> {
        let cpu = resources
            .cpu
            .as_ref()
            .map(cpu::Plan::from_spec)
            .transpose()?
            .unwrap_or_default();
        let memory = resources
            .memory
            .as_ref()
            .map(memory::Plan::from_spec)
            .transpose()?
            .unwrap_or_default();
        let block_io = resources
            .block_io
            .as_ref()
            .map(io::Plan::from_spec)
            .transpose()?
            .unwrap_or_default();
        let pids = resources
            .pids
            .as_ref()
            .map(pids::Plan::from_spec)
            .unwrap_or_default();
        Ok(Self {
            cpu,
            memory,
            block_io,
            pids,
        })
    }

    fn controllers(&self) -> Vec<Controller> {
        let mut controllers = self.cpu.required();
        controllers.extend(self.memory.required());
        controllers.extend(self.block_io.required());
        controllers.extend(self.pids.required());
        controllers
    }

    fn write(&self, cgroup: &Cgroup) -> Result<()> {
        self.cpu.write(cgroup)?;
        self.memory.write(cgroup)?;
        self.block_io.write(cgroup)?;
        self.pids.write(cgroup)
    }
}

/// Turns a cgroup path into a clean relative path. Rejects `..`, the cgroup
/// root itself, and systemd-style `slice:prefix:name` paths.
fn normalize(path: &Path) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => {
                if part.to_string_lossy().contains(':') {
                    return Err(Error::InvalidArgument(format!(
                        "unsupported cgroup path {}: systemd-style cgroup paths are not supported",
                        path.display()
                    )));
                }
                clean.push(part);
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(Error::InvalidArgument(format!(
                    "invalid cgroup path {}",
                    path.display()
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(Error::InvalidArgument(
            "cgroup path must not be the cgroup root".to_owned(),
        ));
    }
    Ok(clean)
}

/// Enables `wanted` in `dir`'s `cgroup.subtree_control` with a single write.
fn enable_controllers(dir: &Path, wanted: &[Controller]) -> Result<()> {
    if wanted.is_empty() {
        return Ok(());
    }
    let available = read_words(&dir.join("cgroup.controllers"))?;
    let enabled = read_words(&dir.join("cgroup.subtree_control"))?;
    let mut request = Vec::new();
    for controller in wanted {
        let name = controller.name();
        if enabled.iter().any(|word| word == name) {
            continue;
        }
        if !available.iter().any(|word| word == name) {
            return Err(stdio::Error::new(
                stdio::ErrorKind::Unsupported,
                format!(
                    "the {name} controller is not available in {}",
                    dir.display()
                ),
            ))
            .with_context(|| "cannot enable cgroup controllers".to_string());
        }
        request.push(format!("+{name}"));
    }
    if request.is_empty() {
        return Ok(());
    }
    let path = dir.join("cgroup.subtree_control");
    let request = request.join(" ");
    write_file(&path, &request)
        .with_context(|| format!("failed to enable {request} in {}", path.display()))
}

fn read_words(path: &Path) -> Result<Vec<String>> {
    let text =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    Ok(text.split_whitespace().map(str::to_owned).collect())
}

fn write_file(path: &Path, value: &str) -> stdio::Result<()> {
    let mut file = OpenOptions::new().write(true).truncate(true).open(path)?;
    file.write_all(value.as_bytes())
}

fn parse_number(file: &str, text: &str) -> Result<u64> {
    match text.trim().parse::<u64>() {
        Ok(number) => Ok(number),
        Err(_) => invalid_data(format!("{file} holds {text:?}, expected a number")),
    }
}

fn invalid_data<T>(message: String) -> Result<T> {
    Err(stdio::Error::new(stdio::ErrorKind::InvalidData, message))
        .with_context(|| "unexpected cgroup file contents".to_string())
}

/// Removes a cgroup directory tree, children first. A cgroup stays busy until
/// its processes are gone and reaped, so the final `rmdir` is retried.
fn remove_tree(path: &Path) -> Result<()> {
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == stdio::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to list {}", path.display()));
        }
    };
    for entry in entries {
        let entry = entry.with_context(|| format!("failed to list {}", path.display()))?;
        let kind = entry
            .file_type()
            .with_context(|| format!("failed to inspect {}", entry.path().display()))?;
        if kind.is_dir() {
            remove_tree(&entry.path())?;
        }
    }
    for _ in 0..REMOVE_ATTEMPTS {
        match fs::remove_dir(path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == stdio::ErrorKind::NotFound => return Ok(()),
            Err(error) if error.kind() == stdio::ErrorKind::ResourceBusy => {
                sleep(REMOVE_DELAY);
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to remove cgroup {}", path.display()));
            }
        }
    }
    Err(Error::Conflict(format!(
        "cgroup {} is still in use",
        path.display()
    )))
}

/// A fake cgroup mount in a temporary directory, so the file handling can be
/// tested without root. Control files must be created by the test.
#[cfg(test)]
pub(crate) mod testing {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::Cgroup;

    static NEXT: AtomicU32 = AtomicU32::new(0);

    pub(crate) struct FakeMount {
        dir: PathBuf,
    }

    impl FakeMount {
        /// `controllers` is the content of the root's `cgroup.controllers`.
        pub(crate) fn new(controllers: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "oxhold-cgroup-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).expect("create fake cgroup mount");
            fs::write(dir.join("cgroup.controllers"), controllers).expect("write controllers");
            fs::write(dir.join("cgroup.subtree_control"), "").expect("write subtree_control");
            Self { dir }
        }

        pub(crate) fn path(&self) -> &Path {
            &self.dir
        }

        pub(crate) fn cgroup(&self, relative: &str) -> Cgroup {
            Cgroup::with_mount(self.dir.clone(), relative).expect("valid cgroup path")
        }

        /// Creates the cgroup directory with empty control files.
        pub(crate) fn leaf(&self, relative: &str, files: &[&str]) -> Cgroup {
            let cgroup = self.cgroup(relative);
            fs::create_dir_all(cgroup.path()).expect("create fake cgroup");
            for file in files {
                fs::write(cgroup.path().join(file), "").expect("create control file");
            }
            cgroup
        }
    }

    impl Drop for FakeMount {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::testing::FakeMount;
    use super::*;

    fn resources(json: &str) -> Resources {
        serde_json::from_str(json).expect("valid resources")
    }

    #[test]
    fn normalizes_paths() {
        let cgroup = Cgroup::new("/oxhold/abc").unwrap();
        assert_eq!(cgroup.relative(), Path::new("oxhold/abc"));
        assert_eq!(cgroup.path(), Path::new("/sys/fs/cgroup/oxhold/abc"));

        let cgroup = Cgroup::new("a/./b/").unwrap();
        assert_eq!(cgroup.relative(), Path::new("a/b"));
    }

    #[test]
    fn rejects_bad_paths() {
        for bad in ["..", "/", "", "a/../b", "system.slice:oxhold:abc"] {
            assert!(Cgroup::new(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn for_container_paths() {
        let default = Cgroup::for_container(None, "abc").unwrap();
        assert_eq!(default.relative(), Path::new("oxhold/abc"));

        let custom = Cgroup::for_container(Some(Path::new("/custom/x")), "abc").unwrap();
        assert_eq!(custom.relative(), Path::new("custom/x"));
    }

    #[test]
    fn create_enables_controllers() {
        let mount = FakeMount::new("cpuset cpu io memory pids");
        let cgroup = mount.cgroup("box");
        cgroup
            .create(&[Controller::Cpu, Controller::Memory])
            .unwrap();
        assert!(cgroup.exists());
        let enabled = fs::read_to_string(mount.path().join("cgroup.subtree_control")).unwrap();
        assert_eq!(enabled, "+cpu +memory");
    }

    #[test]
    fn create_fails_when_controller_unavailable() {
        let mount = FakeMount::new("memory");
        let cgroup = mount.cgroup("box");
        assert!(cgroup.create(&[Controller::Cpu]).is_err());
        assert!(!cgroup.exists());
    }

    #[test]
    fn create_rejects_existing_leaf() {
        let mount = FakeMount::new("cpu memory");
        let cgroup = mount.cgroup("box");
        cgroup.create(&[]).unwrap();
        assert!(matches!(cgroup.create(&[]), Err(Error::Conflict(_))));
    }

    #[test]
    fn create_walks_ancestors() {
        let mount = FakeMount::new("cpu memory");
        let ancestor = mount.leaf("a", &["cgroup.controllers", "cgroup.subtree_control"]);
        fs::write(ancestor.path().join("cgroup.controllers"), "cpu").unwrap();

        let cgroup = mount.cgroup("a/b");
        cgroup.create(&[Controller::Cpu]).unwrap();
        assert!(cgroup.exists());

        let root = fs::read_to_string(mount.path().join("cgroup.subtree_control")).unwrap();
        let child = fs::read_to_string(ancestor.path().join("cgroup.subtree_control")).unwrap();
        assert_eq!(root, "+cpu");
        assert_eq!(child, "+cpu");
    }

    #[test]
    fn has_file_checks_control_files() {
        let mount = FakeMount::new("cpu");
        let cgroup = mount.leaf("box", &["cpu.max"]);
        assert!(cgroup.has_file("cpu.max"));
        assert!(!cgroup.has_file("memory.max"));
    }

    #[test]
    fn read_helpers() {
        let mount = FakeMount::new("cpu memory");
        let cgroup = mount.leaf("box", &["memory.max", "cpu.stat"]);

        fs::write(cgroup.path().join("memory.max"), "max\n").unwrap();
        assert_eq!(cgroup.read_limit("memory.max").unwrap(), None);
        assert!(cgroup.read_u64("memory.max").is_err());

        fs::write(cgroup.path().join("memory.max"), "1048576\n").unwrap();
        assert_eq!(cgroup.read_limit("memory.max").unwrap(), Some(1_048_576));
        assert_eq!(cgroup.read_u64("memory.max").unwrap(), 1_048_576);

        fs::write(
            cgroup.path().join("cpu.stat"),
            "usage_usec 100\nuser_usec 60\n\nsystem_usec 40\n",
        )
        .unwrap();
        let stat = cgroup.read_keyed("cpu.stat").unwrap();
        assert_eq!(stat.len(), 3);
        assert_eq!(stat["usage_usec"], 100);
        assert_eq!(stat["system_usec"], 40);
    }

    #[test]
    fn procs_and_add_process() {
        let mount = FakeMount::new("cpu");
        let cgroup = mount.leaf("box", &["cgroup.procs"]);

        fs::write(cgroup.path().join("cgroup.procs"), "12\n34\n").unwrap();
        assert_eq!(
            cgroup.procs().unwrap(),
            vec![Pid::from_raw(12), Pid::from_raw(34)]
        );

        cgroup.add_process(Pid::from_raw(4242)).unwrap();
        assert_eq!(cgroup.read("cgroup.procs").unwrap(), "4242");
    }

    #[test]
    fn update_writes_plan() {
        let mount = FakeMount::new("cpu memory pids");
        let cgroup = mount.leaf("box", &["cpu.weight", "cpu.max", "memory.max", "pids.max"]);
        let resources = resources(
            r#"{"cpu":{"shares":1024,"quota":50000,"period":100000},"memory":{"limit":1048576},"pids":{"limit":64}}"#,
        );
        cgroup.update(&resources).unwrap();
        assert_eq!(cgroup.read("cpu.weight").unwrap(), "39");
        assert_eq!(cgroup.read("cpu.max").unwrap(), "50000 100000");
        assert_eq!(cgroup.read("memory.max").unwrap(), "1048576");
        assert_eq!(cgroup.read("pids.max").unwrap(), "64");
    }

    #[test]
    fn limits_collect_controllers() {
        let resources = resources(
            r#"{"cpu":{"shares":512,"cpus":"0"},"memory":{"limit":1048576},"blockIO":{"weight":100},"pids":{"limit":10}}"#,
        );
        let limits = Limits::new(&resources).unwrap();
        assert_eq!(
            limits.controllers(),
            vec![
                Controller::Cpu,
                Controller::Cpuset,
                Controller::Memory,
                Controller::Io,
                Controller::Pids
            ]
        );
    }

    #[test]
    fn setup_validates_before_touching_filesystem() {
        let mount = FakeMount::new("cpu memory");
        let cgroup = mount.cgroup("box");
        let resources = resources(r#"{"memory":{"limit":-2}}"#);
        assert!(cgroup.setup(&resources).is_err());
        assert!(!cgroup.exists());
    }

    #[test]
    fn detects_non_cgroup_mount() {
        assert!(!is_unified_at(&std::env::temp_dir()).unwrap());
    }

    struct Cleanup(Cgroup);

    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.0.remove();
        }
    }

    /// Kills and reaps a child process when dropped, so a failing assertion
    /// cannot leave a zombie behind.
    struct Sleeper(std::process::Child);

    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    #[ignore = "requires root"]
    fn real_cgroup_limits_and_cleanup() -> Result<()> {
        use std::process::Command;

        assert!(is_unified()?, "cgroup v2 is not mounted at {MOUNT}");
        let cgroup = Cgroup::new(format!("oxhold-test-{}", std::process::id()))?;
        let _cleanup = Cleanup(cgroup.clone());

        let resources = resources(
            r#"{"cpu":{"shares":512,"quota":50000,"period":100000},"memory":{"limit":67108864},"pids":{"limit":100}}"#,
        );
        cgroup.setup(&resources)?;
        assert_eq!(cgroup.read("cpu.weight")?, "20");
        assert_eq!(cgroup.read("cpu.max")?, "50000 100000");
        assert_eq!(cgroup.read_limit("memory.max")?, Some(67_108_864));
        assert_eq!(cgroup.read_limit("pids.max")?, Some(100));

        let sleeper = Sleeper(
            Command::new("sleep")
                .arg("30")
                .spawn()
                .expect("spawn sleep"),
        );
        let pid = Pid::from_raw(i32::try_from(sleeper.0.id()).expect("pid fits in i32"));
        cgroup.add_process(pid)?;
        assert_eq!(cgroup.procs()?, vec![pid]);
        assert_eq!(pids::current(&cgroup)?, 1);
        assert_eq!(memory::oom_kill_count(&cgroup)?, 0);

        freezer::freeze(&cgroup)?;
        assert!(freezer::is_frozen(&cgroup)?);
        freezer::thaw(&cgroup)?;
        assert!(!freezer::is_frozen(&cgroup)?);

        cgroup.kill_all()?;
        drop(sleeper);
        cgroup.remove()?;
        assert!(!cgroup.exists());
        Ok(())
    }
}
