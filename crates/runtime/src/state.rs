//! Container state, persisted atomically under the runtime's root directory.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use oxhold_common::{Error, IoContext, ResourceKind, Result};
use serde::{Deserialize, Serialize};

use crate::spec::OCI_VERSION;

const STATE_FILE: &str = "state.json";
const LOCK_FILE: &str = "lock";
const MAX_ID_LEN: usize = 128;
const ESRCH: i32 = 3;

/// Where a container is in its lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Creating,
    Created,
    Running,
    Paused,
    Stopped,
}

impl Status {
    pub fn can_become(self, next: Self) -> bool {
        use Status::{Created, Creating, Paused, Running, Stopped};
        matches!(
            (self, next),
            (Creating, Created)
                | (Created, Running)
                | (Running, Paused)
                | (Paused, Running)
                | (Creating | Created | Running | Paused, Stopped)
        )
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Creating => "creating",
            Self::Created => "created",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Stopped => "stopped",
        })
    }
}

/// The OCI state of one container, plus what is needed to detect PID reuse.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    pub oci_version: String,
    pub id: String,
    pub status: Status,
    pub pid: Option<i32>,
    pub bundle: PathBuf,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    /// Creation time in seconds since the Unix epoch.
    pub created: u64,
    pid_start_time: Option<u64>,
}

impl State {
    pub fn new(
        id: &str,
        bundle: impl Into<PathBuf>,
        annotations: BTreeMap<String, String>,
    ) -> Result<Self> {
        validate_id(id)?;
        let created = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| Error::Internal(format!("system clock: {e}")))?
            .as_secs();
        Ok(Self {
            oci_version: OCI_VERSION.to_owned(),
            id: id.to_owned(),
            status: Status::Creating,
            pid: None,
            bundle: bundle.into(),
            annotations,
            created,
            pid_start_time: None,
        })
    }

    pub fn transition(&mut self, next: Status) -> Result<()> {
        if !self.status.can_become(next) {
            return Err(Error::Conflict(format!(
                "container {} is {}, cannot become {next}",
                self.id, self.status
            )));
        }
        self.status = next;
        if next == Status::Stopped {
            self.pid = None;
            self.pid_start_time = None;
        }
        Ok(())
    }

    /// Records the container's init process.
    pub fn set_pid(&mut self, pid: i32) -> Result<()> {
        let start_time = process_start_time(pid)?
            .ok_or_else(|| Error::Unavailable(format!("process {pid} is not running")))?;
        self.pid = Some(pid);
        self.pid_start_time = Some(start_time);
        Ok(())
    }

    /// Marks the container stopped if its init process has gone away.
    pub fn refresh(&mut self) -> Result<()> {
        if let Some(pid) = self.pid
            && process_start_time(pid)? != self.pid_start_time
        {
            self.transition(Status::Stopped)?;
        }
        Ok(())
    }
}

/// Returns `None` when the process has exited, including as a zombie.
fn process_start_time(pid: i32) -> Result<Option<u64>> {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => Ok(parse_start_time(&stat)),
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(ESRCH) => {
            Ok(None)
        }
        Err(e) => Err(e).with_context(|| format!("reading status of process {pid}")),
    }
}

fn parse_start_time(stat: &str) -> Option<u64> {
    // The command name may contain spaces and parentheses, so split at the last one.
    let (_, rest) = stat.rsplit_once(')')?;
    let mut fields = rest.split_ascii_whitespace();
    if matches!(fields.next()?, "Z" | "X" | "x") {
        return None;
    }
    // Start time is field 22; the next field here is field 4.
    fields.nth(18)?.parse().ok()
}

/// Rejects IDs that could escape the state directory.
pub fn validate_id(id: &str) -> Result<()> {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-' | b'.');
    if id.is_empty() || id.len() > MAX_ID_LEN || id == "." || id == ".." || !id.bytes().all(allowed)
    {
        return Err(Error::InvalidArgument(format!(
            "invalid container ID: {id:?}"
        )));
    }
    Ok(())
}

/// Holds an exclusive lock on one container until dropped.
#[derive(Debug)]
pub struct ContainerLock {
    _file: File,
}

/// Reads and writes container state.
#[derive(Debug, Clone)]
pub struct StateStore {
    root: PathBuf,
}

impl StateStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn dir(&self, id: &str) -> Result<PathBuf> {
        validate_id(id)?;
        Ok(self.root.join(id))
    }

    /// Registers a new container. Fails if the ID is taken.
    pub fn create(&self, state: &State) -> Result<()> {
        let dir = self.dir(&state.id)?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.root)
            .with_context(|| format!("creating {}", self.root.display()))?;
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => self.save(state),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(Error::Conflict(format!(
                "container {} already exists",
                state.id
            ))),
            Err(e) => Err(e).with_context(|| format!("creating {}", dir.display())),
        }
    }

    /// Replaces the state file so that readers never see a partial write.
    pub fn save(&self, state: &State) -> Result<()> {
        let dir = self.dir(&state.id)?;
        let target = dir.join(STATE_FILE);
        let temporary = dir.join(format!("{STATE_FILE}.tmp"));
        let context = || format!("writing {}", target.display());
        let bytes = serde_json::to_vec(state).map_err(|e| Error::json(context(), e))?;

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)
            .with_context(context)?;
        file.write_all(&bytes).with_context(context)?;
        file.sync_all().with_context(context)?;
        fs::rename(&temporary, &target).with_context(context)?;
        File::open(&dir)
            .and_then(|d| d.sync_all())
            .with_context(context)
    }

    /// Loads a container's state, corrected for processes that have exited.
    pub fn load(&self, id: &str) -> Result<State> {
        let path = self.dir(id)?.join(STATE_FILE);
        let bytes = fs::read(&path).map_err(|e| missing_or_io(e, id, &path))?;
        let mut state: State = serde_json::from_slice(&bytes)
            .map_err(|e| Error::json(format!("reading {}", path.display()), e))?;
        state.refresh()?;
        Ok(state)
    }

    pub fn lock(&self, id: &str) -> Result<ContainerLock> {
        let path = self.dir(id)?.join(LOCK_FILE);
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(|e| missing_or_io(e, id, &path))?;
        file.lock()
            .with_context(|| format!("locking {}", path.display()))?;
        Ok(ContainerLock { _file: file })
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        let dir = self.dir(id)?;
        fs::remove_dir_all(&dir).map_err(|e| missing_or_io(e, id, &dir))
    }

    /// All containers, ordered by ID.
    pub fn list(&self) -> Result<Vec<State>> {
        let context = || format!("listing {}", self.root.display());
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e).with_context(context),
        };
        let mut states = Vec::new();
        for entry in entries {
            let name = entry.with_context(context)?.file_name();
            let Some(id) = name.to_str() else { continue };
            match self.load(id) {
                Ok(state) => states.push(state),
                // Deleted while we were listing, or not yet fully created.
                Err(Error::NotFound { .. }) => {}
                Err(e) => return Err(e),
            }
        }
        states.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(states)
    }
}

fn missing_or_io(error: io::Error, id: &str, path: &Path) -> Error {
    if error.kind() == io::ErrorKind::NotFound {
        Error::not_found(ResourceKind::Container, id)
    } else {
        Error::Io {
            context: format!("accessing {}", path.display()),
            source: error,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::process::Command;

    use oxhold_common::Id;

    use super::*;

    fn sample(id: &str) -> State {
        State::new(id, "/bundle", BTreeMap::new()).unwrap()
    }

    #[test]
    fn stores_the_lifecycle() {
        let root = env::temp_dir().join(format!("oxstate-{}", Id::generate().unwrap().short()));
        let store = StateStore::new(&root);
        assert!(store.list().unwrap().is_empty());

        let mut state = sample("web");
        store.create(&state).unwrap();
        assert_eq!(store.create(&state).unwrap_err().status_code(), 409);
        assert_eq!(
            state.transition(Status::Running).unwrap_err().status_code(),
            409
        );

        let lock = store.lock("web").unwrap();
        state.transition(Status::Created).unwrap();
        store.save(&state).unwrap();
        drop(lock);
        assert_eq!(store.load("web").unwrap(), state);
        assert_eq!(store.list().unwrap().len(), 1);

        store.delete("web").unwrap();
        assert_eq!(store.load("web").unwrap_err().status_code(), 404);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_unsafe_ids() {
        for id in ["", ".", "..", "a/b", "a b"] {
            assert!(validate_id(id).is_err(), "accepted {id:?}");
        }
        validate_id("web-1.prod_a+b").unwrap();
    }

    #[test]
    fn detects_an_exited_process() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let mut state = sample("web");
        state.set_pid(i32::try_from(child.id()).unwrap()).unwrap();
        state.transition(Status::Created).unwrap();

        state.refresh().unwrap();
        assert_eq!(state.status, Status::Created);

        child.kill().unwrap();
        child.wait().unwrap();
        state.refresh().unwrap();
        assert_eq!(state.status, Status::Stopped);
        assert_eq!(state.pid, None);
    }

    #[test]
    fn parses_awkward_process_names() {
        let fields = "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 999 20";
        assert_eq!(parse_start_time(&format!("7 (a) b) S {fields}")), Some(999));
        assert_eq!(parse_start_time(&format!("7 (dead) Z {fields}")), None);
    }
}
