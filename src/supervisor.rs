// ============================================================================
// src/supervisor.rs
// PID 1 Init System — Arcadia OS user-space process supervisor.
//
// Invoked by `arcadia-cli start` which is set as the init process
// (kernel parameter: init=/path/to/arcadia-cli start).
//
// Responsibilities:
//   1. Spawn and supervise all Arcadia user-space processes
//   2. Restart crashed processes with exponential backoff
//   3. Handle OS signals (SIGTERM, SIGCHLD) for clean shutdown
//   4. Maintain process health state accessible to the panel
//
// Supervised processes (in startup order):
//   1. arcadia-dashboard    — DRM/KMS display process (if display hardware present)
//   2. arcadia-panel        — Web control panel (always)
//   3. arcadia-init         — KVM hardware isolation manager
//   4. arcadia-orchestrator — Web3 API Gateway and Job Router
//
// As PID 1, this process is responsible for reaping all zombie processes
// on the system, not just its own children. The reap_zombies() loop
// handles this correctly via waitpid(WNOHANG) on all children.
// ============================================================================

extern crate libc;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

// ── Service User Identities ───────────────────────────────────────────────────
//
// Dashboard and panel are given distinct, dedicated UIDs/GIDs rather than
// both inheriting PID 1's identity. This is a Ring-3-to-Ring-3 isolation
// boundary, not a defense against physical/hardware access (that's what
// the TEE enclave boundary is for) — it exists so that if the
// network-facing panel process is ever compromised, that compromise does
// not automatically inherit access to everything else running on the box,
// including the dashboard frame socket.
//
// TODO(partner1): these UIDs/GIDs must be created as real system users in
// the Debian live-build image (sysusers.d or useradd), with a shared
// "arcadia-frame" group (GID 990) for the frame socket's 0660 file mode.
// See packaging/tmpfiles.d/arcadia.conf for the /run/arcadia/ provisioning
// this also depends on. Values here are the source of truth for the
// convention — if they change, the image build must match.
pub(crate) const DASHBOARD_UID: u32 = 991;
pub(crate) const DASHBOARD_GID: u32 = 991;
pub(crate) const PANEL_UID:     u32 = 992;
pub(crate) const PANEL_GID:     u32 = 992;

/// Env var read by arcadia-dashboard's frame_server module — see
/// dashboard/src/frame_server.rs::ALLOWED_FRAME_UIDS_ENV. Kept in sync
/// with that constant manually since dashboard and the supervisor binary
/// don't share a crate; a mismatch here fails closed (frame socket denies
/// everyone) rather than open, so this is safe to get wrong in the worst
/// case, just not silently insecure.
const ALLOWED_FRAME_UIDS_ENV: &str = "ARCADIA_ALLOWED_FRAME_UIDS";

// ── Process Definitions ───────────────────────────────────────────────────────

/// A supervised process definition.
#[derive(Debug, Clone)]
pub struct ProcessDef {
    /// Human-readable name for logging
    pub name:    String,
    /// Binary to execute
    pub bin:     PathBuf,
    /// Arguments to pass
    pub args:    Vec<String>,
    /// Environment variables to set
    pub env:     Vec<(String, String)>,
    /// Whether to restart on crash (false = optional process)
    pub restart: bool,
    /// UID to run this process as. `None` = inherit supervisor's identity
    /// (PID 1 / root) — should only be `None` for processes that
    /// genuinely need it; dashboard and panel always set this.
    pub uid:     Option<u32>,
    /// GID to run this process as. See `uid`.
    pub gid:     Option<u32>,
}

/// Runtime state of a supervised process.
#[derive(Debug)]
struct ProcessState {
    def:            ProcessDef,
    child:          Option<Child>,
    restart_count:  u32,
    last_restart:   Option<Instant>,
}

// ── Backoff Constants ─────────────────────────────────────────────────────────

/// Initial restart delay in seconds.
const BACKOFF_BASE_SECS: u64 = 1;

/// Maximum restart delay in seconds (caps exponential backoff at 60s).
const BACKOFF_MAX_SECS: u64 = 60;

/// Number of restarts within BACKOFF_RESET_WINDOW_SECS before
/// the process is considered unstable. After this threshold, a
/// warning is logged but restarts continue.
const BACKOFF_RESTART_THRESHOLD: u32 = 5;

/// Window in seconds within which restarts are counted.
const BACKOFF_RESET_WINDOW_SECS: u64 = 300; // 5 minutes

// ── Public Entry Point ────────────────────────────────────────────────────────

/// Run the PID 1 supervisor.
/// This function does not return under normal operation — it runs the
/// supervision loop until SIGTERM is received.
pub fn run(arcadia_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    println!("[arcadia-init] Arcadia OS Init System starting (PID {})...", std::process::id());

    // Install signal handlers using the self-pipe trick.
    // Returns the read end fd — main loop polls this for shutdown signals.
    let signal_read_fd = install_signal_handlers()?;

    // Build process definitions from the arcadia installation path
    let bin_dir = resolve_bin_dir();
    let processes = build_process_defs(&bin_dir, arcadia_path);

    // Spawn all processes
    let mut states: Vec<ProcessState> = processes
        .into_iter()
        .map(|def| ProcessState {
            def,
            child:          None,
            restart_count:  0,
            last_restart:   None,
        })
        .collect();

    for state in states.iter_mut() {
        spawn_process(state);
    }

    println!("[arcadia-init] All processes started. Entering supervision loop.");

    // ── Main Supervision Loop ─────────────────────────────────────────────────
    loop {
        // Check shutdown signal via self-pipe
        if check_signal_pipe(signal_read_fd) {
            println!("[arcadia-init] Shutdown signal received. Terminating processes...");
            for state in states.iter_mut() {
                terminate_process(state);
            }
            break;
        }

        // Reap all zombie processes (critical as PID 1)
        reap_zombies();

        // Check each supervised process
        for state in states.iter_mut() {
            check_and_restart(state);
        }

        // Poll every 500ms — responsive but not CPU-intensive
        std::thread::sleep(Duration::from_millis(500));
    }

    println!("[arcadia-init] Arcadia OS Init System shut down cleanly.");
    Ok(())
}

// ── Process Definitions Builder ───────────────────────────────────────────────

/// Build the list of processes the supervisor manages.
/// Order matters — display starts before panel so the panel can
/// query display state on startup.
fn build_process_defs(bin_dir: &Path, arcadia_path: &Path) -> Vec<ProcessDef> {
    let arcadia_str = arcadia_path.to_string_lossy().to_string();

    vec![
        // 1. Dashboard (Partner 3) — owns the compositor, renders to DRM or virtual fb
        ProcessDef {
            name:    "arcadia-dashboard".to_string(),
            bin:     bin_dir.join("arcadia-dashboard"),
            args:    vec!["--arcadia-path".to_string(), arcadia_str.clone()],
            // Tell dashboard's frame_server which UID(s) are allowed to
            // connect to the frame socket. Panel is currently the only
            // legitimate caller. JSON parsed by frame_server::load_allowed_uids.
            env:     vec![(
                ALLOWED_FRAME_UIDS_ENV.to_string(),
                format!(r#"[{{"name":"panel","uid":{}}}]"#, PANEL_UID),
            )],
            restart: true,
            uid:     Some(DASHBOARD_UID),
            gid:     Some(DASHBOARD_GID),
        },

        // 2. Web control panel (Partner 3) — axum HTTPS server, serves operator UI
        ProcessDef {
            name:    "arcadia-panel".to_string(),
            bin:     bin_dir.join("arcadia-panel"),
            args:    vec!["--arcadia-path".to_string(), arcadia_str],
            env:     vec![],
            restart: true,
            uid:     Some(PANEL_UID),
            gid:     Some(PANEL_GID),
        },

        // 3. KVM Enclave Manager (Partner 2) — manages hardware isolation
        // The --userspace flag ensures crashes do not hard reboot the local dev machine.
        ProcessDef {
            name:    "arcadia-init".to_string(),
            bin:     bin_dir.join("arcadia-init"),
            args:    vec!["--userspace".to_string()],
            env:     vec![],
            restart: true,
            uid:     None,
            gid:     None,
        },

        // 4. Web3 Orchestrator (Your Code) — API Gateway and Job Router
        ProcessDef {
            name:    "arcadia-orchestrator".to_string(),
            bin:     bin_dir.join("arcadia-orchestrator"),
            args:    vec![],
            env:     vec![],
            restart: true,
            uid:     None,
            gid:     None,
        },
    ]
}

/// Resolve the directory containing Arcadia binaries.
/// On a real Arcadia OS installation this is /usr/bin/arcadia/ or similar.
/// During development it's the same directory as the running binary.
fn resolve_bin_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("/usr/bin"))
}

// ── Process Lifecycle ─────────────────────────────────────────────────────────

/// Spawn a process and update its state.
fn spawn_process(state: &mut ProcessState) {
    let mut cmd = Command::new(&state.def.bin);
    cmd.args(&state.def.args);

    for (key, val) in &state.def.env {
        cmd.env(key, val);
    }

    // Drop to the process's dedicated service identity before exec, rather
    // than letting it inherit the supervisor's own (root, as PID 1)
    // privilege. Order matters: set gid before uid — dropping uid first
    // would remove the permission needed to still change gid.
    if let Some(gid) = state.def.gid {
        cmd.gid(gid);
    }
    if let Some(uid) = state.def.uid {
        cmd.uid(uid);
    }

    match cmd.spawn() {
        Ok(child) => {
            println!(
                "[arcadia-init] Started {} (PID {})",
                state.def.name,
                child.id()
            );
            state.child = Some(child);
        }
        Err(e) => {
            eprintln!(
                "[arcadia-init] Failed to start {}: {}",
                state.def.name, e
            );
            state.child = None;
        }
    }
}

/// Check if a process has exited and restart it if needed.
fn check_and_restart(state: &mut ProcessState) {
    let exited = match state.child.as_mut() {
        None => true, // Never started or previously failed
        Some(child) => {
            match child.try_wait() {
                Ok(Some(status)) => {
                    // Process exited
                    println!(
                        "[arcadia-init] {} exited with status: {}",
                        state.def.name, status
                    );
                    true
                }
                Ok(None) => false, // Still running
                Err(e) => {
                    eprintln!("[arcadia-init] Error checking {}: {}", state.def.name, e);
                    false
                }
            }
        }
    };

    if exited && state.def.restart {
        state.child = None;

        // Exponential backoff
        let delay = backoff_delay(state);
        if delay > Duration::ZERO {
            println!(
                "[arcadia-init] Restarting {} in {}s (restart #{})",
                state.def.name,
                delay.as_secs(),
                state.restart_count + 1
            );
            std::thread::sleep(delay);
        }

        // Warn if process is restarting frequently
        if state.restart_count >= BACKOFF_RESTART_THRESHOLD {
            eprintln!(
                "[arcadia-init] WARNING: {} has restarted {} times — may be unstable",
                state.def.name, state.restart_count
            );
        }

        state.restart_count  += 1;
        state.last_restart    = Some(Instant::now());
        spawn_process(state);
    }
}

/// Calculate restart delay using exponential backoff.
/// Resets the counter if the process ran stably for BACKOFF_RESET_WINDOW_SECS.
fn backoff_delay(state: &ProcessState) -> Duration {
    // If the last restart was long enough ago, reset the counter
    if let Some(last) = state.last_restart {
        if last.elapsed().as_secs() > BACKOFF_RESET_WINDOW_SECS {
            return Duration::ZERO;
        }
    }

    if state.restart_count == 0 {
        return Duration::ZERO;
    }

    let secs = BACKOFF_BASE_SECS
        .saturating_mul(2u64.saturating_pow(state.restart_count.saturating_sub(1)))
        .min(BACKOFF_MAX_SECS);

    Duration::from_secs(secs)
}

/// Send SIGTERM to a process and wait for it to exit cleanly.
/// Falls back to SIGKILL after 5 seconds if it doesn't respond.
fn terminate_process(state: &mut ProcessState) {
    if let Some(child) = state.child.as_mut() {
        let pid = child.id();
        println!("[arcadia-init] Sending SIGTERM to {} (PID {})", state.def.name, pid);

        // SAFETY: kill() is always safe to call with a valid PID
        unsafe { libc::kill(pid as i32, libc::SIGTERM); }

        // Wait up to 5 seconds for clean exit
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => {
                    println!("[arcadia-init] {} exited cleanly.", state.def.name);
                    break;
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                _ => {
                    eprintln!("[arcadia-init] {} did not exit — sending SIGKILL.", state.def.name);
                    unsafe { libc::kill(pid as i32, libc::SIGKILL); }
                    let _ = child.wait();
                    break;
                }
            }
        }
        state.child = None;
    }
}

/// Reap all zombie processes.
/// As PID 1, we must waitpid() on ALL children, not just our own,
/// to prevent zombie accumulation from orphaned processes.
fn reap_zombies() {
    loop {
        // SAFETY: waitpid(-1, WNOHANG) is always safe — it polls without blocking
        let ret = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
        if ret <= 0 {
            break; // No more zombies or error
        }
        // A zombie was reaped — loop to check for more
    }
}

// ── Signal Handling ───────────────────────────────────────────────────────────
//
// We use the self-pipe trick — the only correct way to handle signals
// in a multi-threaded process:
//   1. Create a pipe at startup
//   2. Signal handler writes 1 byte to the write end (async-signal-safe)
//   3. Main supervision loop polls the read end with a short timeout
//
// This is safe because write(2) is explicitly listed as async-signal-safe
// in POSIX. Mutex::lock, Arc::clone, and AtomicBool are NOT safe in
// signal handlers because they may internally use non-reentrant functions.

/// Global write end of the signal pipe.
/// Set once at startup before any signals can arrive.
static SIGNAL_PIPE_WRITE_FD: std::sync::atomic::AtomicI32 =
    std::sync::atomic::AtomicI32::new(-1);

/// Create a self-pipe and install signal handlers.
/// Returns the read end file descriptor — the main loop polls this.
fn install_signal_handlers() -> Result<i32, Box<dyn std::error::Error>> {
    // Create the pipe
    let mut fds = [0i32; 2];
    // SAFETY: pipe2 is always safe to call with a valid fd array
    let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if ret != 0 {
        return Err("Failed to create signal pipe".into());
    }
    let (read_fd, write_fd) = (fds[0], fds[1]);

    // Store write end globally so signal handler can find it
    SIGNAL_PIPE_WRITE_FD.store(write_fd, Ordering::Relaxed);

    unsafe {
        // SIGTERM — standard graceful shutdown
        libc::signal(libc::SIGTERM, signal_handler as libc::sighandler_t);
        // SIGINT — Ctrl+C during development
        libc::signal(libc::SIGINT, signal_handler as libc::sighandler_t);
        // SIGCHLD — default: we reap manually via waitpid in the loop
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    }

    Ok(read_fd)
}

/// Signal handler — writes 1 byte to the self-pipe.
/// write(2) is async-signal-safe. Nothing else is done here.
extern "C" fn signal_handler(_: libc::c_int) {
    let fd = SIGNAL_PIPE_WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        // SAFETY: write(2) is async-signal-safe per POSIX.
        // We ignore the return value — if the pipe is full the signal
        // is effectively dropped, which is acceptable for shutdown signals.
        unsafe { libc::write(fd, b"\x01".as_ptr() as *const libc::c_void, 1) };
    }
}

/// Check if a shutdown signal has been received by polling the pipe read end.
/// Returns true if a signal byte is available (non-blocking read).
fn check_signal_pipe(read_fd: i32) -> bool {
    let mut buf = [0u8; 1];
    // SAFETY: read(2) on a valid non-blocking fd is safe
    let n = unsafe {
        libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, 1)
    };
    n > 0
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_delay_first_restart_is_zero() {
        let state = ProcessState {
            def: ProcessDef {
                name:    "test".to_string(),
                bin:     PathBuf::from("/bin/true"),
                args:    vec![],
                env:     vec![],
                restart: true,
                uid:     None,
                gid:     None,
            },
            child:         None,
            restart_count: 0,
            last_restart:  None,
        };
        assert_eq!(backoff_delay(&state), Duration::ZERO);
    }

    #[test]
    fn backoff_delay_grows_exponentially() {
        let make_state = |count: u32| ProcessState {
            def: ProcessDef {
                name:    "test".to_string(),
                bin:     PathBuf::from("/bin/true"),
                args:    vec![],
                env:     vec![],
                restart: true,
                uid:     None,
                gid:     None,
            },
            child:         None,
            restart_count: count,
            last_restart:  Some(Instant::now()),
        };

        assert_eq!(backoff_delay(&make_state(1)).as_secs(), 1);
        assert_eq!(backoff_delay(&make_state(2)).as_secs(), 2);
        assert_eq!(backoff_delay(&make_state(3)).as_secs(), 4);
        assert_eq!(backoff_delay(&make_state(4)).as_secs(), 8);
    }

    #[test]
    fn backoff_delay_caps_at_max() {
        let state = ProcessState {
            def: ProcessDef {
                name:    "test".to_string(),
                bin:     PathBuf::from("/bin/true"),
                args:    vec![],
                env:     vec![],
                restart: true,
                uid:     None,
                gid:     None,
            },
            child:         None,
            restart_count: 100,
            last_restart:  Some(Instant::now()),
        };
        assert_eq!(backoff_delay(&state).as_secs(), BACKOFF_MAX_SECS);
    }

    #[test]
    fn resolve_bin_dir_returns_valid_path() {
        let dir = resolve_bin_dir();
        // Should return some path — doesn't have to exist in test env
        assert!(!dir.as_os_str().is_empty());
    }
}
