//! Starting the container's first process.
//!
//! The runtime forks an intermediate process, which enters the namespaces and
//! forks again, because a new PID namespace only applies to children.

use std::convert::Infallible;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::Command;

use nix::errno::Errno;
use nix::libc;
use nix::sys::prctl;
use nix::sys::resource::{Resource, setrlimit};
use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, Gid, Pid, Uid, fork, setresgid, setresuid};
use oxhold_common::{Error, IoContext, Result};

use crate::namespaces::Plan;
use crate::spec::{NamespaceType, Process};

const USERNS_READY: u8 = b'U';
const IDS_MAPPED: u8 = b'M';
const INIT_PID: u8 = b'P';
const GO: u8 = b'G';
const READY: u8 = b'R';
const FAILED: u8 = b'E';
const MAX_MESSAGE: usize = 64 * 1024;

/// Work the parent does while the container process is being set up.
pub trait Supervisor {
    /// Writes ID mappings for a process in a new user namespace.
    fn map_ids(&mut self, _pid: Pid) -> Result<()> {
        Ok(())
    }

    /// Runs before the init process continues, for example to set up cgroups.
    fn init_created(&mut self, _pid: Pid) -> Result<()> {
        Ok(())
    }
}

impl Supervisor for () {}

/// Lets the init process report that setup finished before it blocks.
#[derive(Debug)]
pub struct ReadySignal<'a> {
    channel: &'a UnixStream,
}

impl ReadySignal<'_> {
    pub fn ready(&self) -> Result<()> {
        send(self.channel, READY, &[])
    }
}

/// Starts `init` inside the planned namespaces and returns its host PID.
///
/// Returns once `init` signals readiness, executes a program or exits.
///
/// # Safety
///
/// This forks. The caller must be single-threaded, or `init` must avoid any
/// lock that another thread could have held at the moment of the fork.
pub unsafe fn spawn(
    plan: &Plan,
    supervisor: &mut dyn Supervisor,
    init: impl FnOnce(&ReadySignal<'_>) -> Result<i32>,
) -> Result<Pid> {
    // The init process is orphaned on purpose, so adopt it to collect its status.
    prctl::set_child_subreaper(true).with_context(|| "becoming a subreaper")?;
    let (parent_end, child_end) =
        UnixStream::pair().with_context(|| "creating the setup channel")?;

    // SAFETY: the caller upholds the threading requirement of this function.
    let forked = unsafe { fork() }.with_context(|| "forking")?;
    match forked {
        ForkResult::Child => {
            drop(parent_end);
            exit_after(&child_end, || {
                // SAFETY: this process has exactly one thread after the fork.
                unsafe { intermediate(plan, &child_end, init) }
            })
        }
        ForkResult::Parent { child } => {
            drop(child_end);
            let result = supervise(&parent_end, plan, child, supervisor);
            // Closing the channel releases a child that is still waiting.
            drop(parent_end);
            // Already reaped on success, so an error here is expected.
            let _ = wait(child);
            result
        }
    }
}

/// # Safety
///
/// Must be called from a single-threaded process.
unsafe fn intermediate(
    plan: &Plan,
    channel: &UnixStream,
    init: impl FnOnce(&ReadySignal<'_>) -> Result<i32>,
) -> Result<i32> {
    plan.join_existing()?;
    plan.unshare_new()?;
    if plan.creates(NamespaceType::User) {
        send(channel, USERNS_READY, &[])?;
        expect(channel, IDS_MAPPED)?;
        become_root()?;
    }

    // SAFETY: the caller guarantees there is only one thread.
    let forked = unsafe { fork() }.with_context(|| "forking the init process")?;
    match forked {
        ForkResult::Child => exit_after(channel, || {
            expect(channel, GO)?;
            plan.unshare_cgroup()?;
            init(&ReadySignal { channel })
        }),
        ForkResult::Parent { child } => {
            send(channel, INIT_PID, &child.as_raw().to_le_bytes())?;
            Ok(0)
        }
    }
}

fn supervise(
    channel: &UnixStream,
    plan: &Plan,
    intermediate: Pid,
    supervisor: &mut dyn Supervisor,
) -> Result<Pid> {
    if plan.creates(NamespaceType::User) {
        expect(channel, USERNS_READY)?;
        supervisor.map_ids(intermediate)?;
        send(channel, IDS_MAPPED, &[])?;
    }
    let payload = expect(channel, INIT_PID)?;
    let raw = <[u8; 4]>::try_from(payload.as_slice())
        .map_err(|_| Error::Internal("malformed PID message".to_owned()))?;
    let init = Pid::from_raw(i32::from_le_bytes(raw));
    // Once the intermediate is gone, the init process is our child.
    wait(intermediate)?;

    let started = supervisor
        .init_created(init)
        .and_then(|()| send(channel, GO, &[]))
        .and_then(|()| await_ready(channel));
    if started.is_err() {
        // Best effort: the original error matters more than cleanup failures.
        let _ = kill(init, Signal::SIGKILL);
        let _ = wait(init);
    }
    started.map(|()| init)
}

/// Runs `body` in a forked child and never returns to the caller's code.
fn exit_after(channel: &UnixStream, body: impl FnOnce() -> Result<i32>) -> ! {
    let outcome = catch_unwind(AssertUnwindSafe(body))
        .unwrap_or_else(|_| Err(Error::Internal("container setup panicked".to_owned())));
    let code = match outcome {
        Ok(code) => code,
        Err(error) => {
            // If the parent is gone there is nobody left to tell.
            let _ = send(channel, FAILED, error.to_string().as_bytes());
            1
        }
    };
    // SAFETY: `_exit` ends the process without running the parent's exit handlers.
    unsafe { libc::_exit(code) }
}

fn become_root() -> Result<()> {
    let gid = Gid::from_raw(0);
    let uid = Uid::from_raw(0);
    setresgid(gid, gid, gid).with_context(|| "setting group ID")?;
    setresuid(uid, uid, uid).with_context(|| "setting user ID")
}

fn send(channel: &UnixStream, tag: u8, payload: &[u8]) -> Result<()> {
    let payload = &payload[..payload.len().min(MAX_MESSAGE)];
    let length = u32::try_from(payload.len())
        .map_err(|_| Error::Internal("setup message too long".to_owned()))?;
    let mut message = vec![tag];
    message.extend_from_slice(&length.to_le_bytes());
    message.extend_from_slice(payload);
    let mut writer = channel;
    writer
        .write_all(&message)
        .with_context(|| "writing to the setup channel")
}

/// Returns `None` once the other side has closed the channel.
fn receive(channel: &UnixStream) -> Result<Option<(u8, Vec<u8>)>> {
    let context = || "reading the setup channel";
    let mut reader = channel;
    let mut header = [0u8; 5];
    match reader.read_exact(&mut header) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e).with_context(context),
    }
    let [tag, a, b, c, d] = header;
    let length = u32::from_le_bytes([a, b, c, d]) as usize;
    if length > MAX_MESSAGE {
        return Err(Error::Internal("oversized setup message".to_owned()));
    }
    let mut payload = vec![0; length];
    reader.read_exact(&mut payload).with_context(context)?;
    Ok(Some((tag, payload)))
}

fn failure(payload: &[u8]) -> Error {
    Error::Internal(format!(
        "container setup failed: {}",
        String::from_utf8_lossy(payload)
    ))
}

fn expect(channel: &UnixStream, wanted: u8) -> Result<Vec<u8>> {
    match receive(channel)? {
        Some((tag, payload)) if tag == wanted => Ok(payload),
        Some((FAILED, payload)) => Err(failure(&payload)),
        Some((tag, _)) => Err(Error::Internal(format!("unexpected setup message {tag}"))),
        None => Err(Error::Internal("process exited during setup".to_owned())),
    }
}

fn await_ready(channel: &UnixStream) -> Result<()> {
    match receive(channel)? {
        // A closed channel means the program was executed, which closes it.
        None | Some((READY, _)) => Ok(()),
        Some((FAILED, payload)) => Err(failure(&payload)),
        Some((tag, _)) => Err(Error::Internal(format!("unexpected setup message {tag}"))),
    }
}

/// Waits for a child and returns its exit code, or 128 plus the fatal signal.
pub fn wait(pid: Pid) -> Result<i32> {
    loop {
        match waitpid(pid, None) {
            Ok(WaitStatus::Exited(_, code)) => return Ok(code),
            Ok(WaitStatus::Signaled(_, signal, _)) => return Ok(128 + signal as i32),
            Ok(_) | Err(Errno::EINTR) => {}
            Err(e) => return Err(e).with_context(|| format!("waiting for process {pid}")),
        }
    }
}

fn resource(name: &str) -> Result<Resource> {
    Ok(match name {
        "RLIMIT_AS" => Resource::RLIMIT_AS,
        "RLIMIT_CORE" => Resource::RLIMIT_CORE,
        "RLIMIT_CPU" => Resource::RLIMIT_CPU,
        "RLIMIT_DATA" => Resource::RLIMIT_DATA,
        "RLIMIT_FSIZE" => Resource::RLIMIT_FSIZE,
        "RLIMIT_LOCKS" => Resource::RLIMIT_LOCKS,
        "RLIMIT_MEMLOCK" => Resource::RLIMIT_MEMLOCK,
        "RLIMIT_MSGQUEUE" => Resource::RLIMIT_MSGQUEUE,
        "RLIMIT_NICE" => Resource::RLIMIT_NICE,
        "RLIMIT_NOFILE" => Resource::RLIMIT_NOFILE,
        "RLIMIT_NPROC" => Resource::RLIMIT_NPROC,
        "RLIMIT_RSS" => Resource::RLIMIT_RSS,
        "RLIMIT_RTPRIO" => Resource::RLIMIT_RTPRIO,
        "RLIMIT_RTTIME" => Resource::RLIMIT_RTTIME,
        "RLIMIT_SIGPENDING" => Resource::RLIMIT_SIGPENDING,
        "RLIMIT_STACK" => Resource::RLIMIT_STACK,
        _ => return Err(Error::InvalidArgument(format!("unknown rlimit: {name}"))),
    })
}

fn apply_limits(process: &Process) -> Result<()> {
    for limit in &process.rlimits {
        setrlimit(resource(&limit.kind)?, limit.soft, limit.hard)
            .with_context(|| format!("setting {}", limit.kind))?;
    }
    if let Some(score) = process.oom_score_adj {
        fs::write("/proc/self/oom_score_adj", score.to_string())
            .with_context(|| "setting oom_score_adj")?;
    }
    Ok(())
}

/// Replaces the current process with the configured program. Only returns on failure.
pub fn exec(process: &Process) -> Result<Infallible> {
    apply_limits(process)?;
    let (program, args) = process
        .args
        .split_first()
        .ok_or_else(|| Error::InvalidArgument("no command given".to_owned()))?;
    let source = Command::new(program)
        .args(args)
        .env_clear()
        .envs(process.env.iter().filter_map(|e| e.split_once('=')))
        .current_dir(&process.cwd)
        .exec();
    Err(Error::Io {
        context: format!("executing {program}"),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::spec::Namespace;

    fn run(init: impl FnOnce(&ReadySignal<'_>) -> Result<i32>) -> Result<i32> {
        // SAFETY: these closures only make system calls and run programs.
        let pid = unsafe { spawn(&Plan::host(), &mut (), init) }?;
        wait(pid)
    }

    fn command(args: &[&str]) -> Process {
        Process {
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            env: vec!["PATH=/usr/bin:/bin".to_owned()],
            cwd: "/".into(),
            ..Process::default()
        }
    }

    #[test]
    fn reports_the_exit_code() {
        assert_eq!(run(|_| Ok(7)).unwrap(), 7);
    }

    #[test]
    fn returns_setup_errors_to_the_parent() {
        let error = run(|_| Err(Error::Conflict("boom".to_owned()))).unwrap_err();
        assert!(error.to_string().contains("boom"), "{error}");
    }

    #[test]
    fn accepts_an_explicit_ready_signal() {
        let code = run(|signal| {
            signal.ready()?;
            Ok(5)
        });
        assert_eq!(code.unwrap(), 5);
    }

    #[test]
    fn runs_a_program() {
        let process = command(&["sh", "-c", "exit 3"]);
        let code = run(|_| exec(&process).map(|never| match never {}));
        assert_eq!(code.unwrap(), 3);
    }

    #[test]
    fn reports_a_missing_program() {
        let process = command(&["no-such-program"]);
        let error = run(|_| exec(&process).map(|never| match never {})).unwrap_err();
        assert!(error.to_string().contains("no-such-program"), "{error}");
    }

    #[test]
    #[ignore = "requires root"]
    fn isolates_the_process() {
        let kinds = [
            NamespaceType::Pid,
            NamespaceType::Network,
            NamespaceType::Uts,
        ];
        let namespaces: Vec<Namespace> = kinds
            .into_iter()
            .map(|kind| Namespace { kind, path: None })
            .collect();
        let plan = Plan::from_spec(&namespaces).unwrap();
        let host_net = fs::read_link("/proc/self/ns/net").unwrap();

        // SAFETY: the closure only reads process information.
        let pid = unsafe {
            spawn(&plan, &mut (), |_| {
                let net = fs::read_link(Path::new("/proc/self/ns/net"))
                    .with_context(|| "reading the network namespace")?;
                Ok(i32::from(std::process::id() != 1 || net == host_net))
            })
        }
        .unwrap();
        assert_eq!(wait(pid).unwrap(), 0);
    }
}
