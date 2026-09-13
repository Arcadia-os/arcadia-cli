// ============================================================================
// arcadia-dashboard — frame_server.rs
//
// Serves rendered compositor frames to the panel process over a Unix socket.
//
// Threat model: this socket is the one place dashboard (Ring 3, local-only)
// exposes state to another local process (panel), which is itself the thing
// most likely to eventually be network/browser-facing. It must not be
// possible for an arbitrary local process to read frames just because it
// can see the socket file.
//
// Design (Method C — watch channel):
//   - The render loop pushes a completed Arc<Frame> into a watch::Sender
//     after every render. No lock is shared between the render loop and the
//     socket-accept loop: a panic in one cannot poison the other, and there
//     is no possibility of the accept loop stalling the render loop under
//     contention.
//   - The socket-accept loop only ever reads the latest value out of the
//     watch::Receiver — cheap Arc clone, no copy of pixel data.
//
// Hardening (on top of the 0o660 file-mode gate, which is necessary but not
// sufficient — file mode says nothing about *which* group members are
// legitimate, and by itself grants no protection if dashboard and panel are
// ever run under the same UID as everything else on the box):
//   1. SO_PEERCRED check at accept() — the connecting UID must appear in an
//      explicit allow-list, supplied by the supervisor at process start via
//      ARCADIA_ALLOWED_FRAME_UIDS (JSON). File mode alone only proves group
//      membership, not identity; this proves identity.
//   2. Socket lives under /run/arcadia/ (provisioned by systemd-tmpfiles.d
//      at boot, before either process starts) rather than /tmp, which is
//      world-writable/sticky and not a directory Arcadia controls.
//   3. Bounded concurrent connections + per-connection request-rate limit,
//      so a permitted-but-misbehaving local process cannot thread-exhaust
//      the node — directly relevant since cgroups elsewhere are relying on
//      the desktop staying responsive.
// ============================================================================

use std::io;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::sync::watch;

/// Directory Arcadia owns for runtime sockets. Provisioned by
/// systemd-tmpfiles.d at boot (see packaging/tmpfiles.d/arcadia.conf) —
/// dashboard assumes this exists with correct ownership/mode by the time
/// it starts, it does not create it itself.
pub const FRAME_SOCKET_DIR: &str = "/run/arcadia";

/// Unix socket path for frame capture requests from the panel.
pub const FRAME_SOCKET_PATH: &str = "/run/arcadia/frame.sock";

/// Frame socket protocol:
///   Panel sends:     0x01 (FRAME_REQUEST, 1 byte)
///   Dashboard sends: [width: u32 LE][height: u32 LE][ARGB pixels]
pub const FRAME_REQUEST_BYTE: u8 = 0x01;

/// Env var the supervisor sets when spawning dashboard: a JSON array of
/// UIDs permitted to connect to the frame socket. Hardcoded UID constants
/// live in supervisor.rs for now — TODO(partner1): these must match the
/// system users created in the Debian image build
/// (arcadia-dashboard=991, arcadia-panel=992, group arcadia-frame=990).
pub const ALLOWED_FRAME_UIDS_ENV: &str = "ARCADIA_ALLOWED_FRAME_UIDS";

/// Rate-limit / capacity defaults (see conversation record — open to
/// revision, no strong preference was expressed beyond "reasonable").
const MAX_CONCURRENT_CONNECTIONS: usize = 4;
const MIN_REQUEST_INTERVAL: Duration = Duration::from_millis(16); // ~60fps ceiling
const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);

// ── Frame payload ─────────────────────────────────────────────────────────────

/// A single rendered frame, cheaply shareable between the render loop and
/// however many socket connections are currently being served.
#[derive(Debug)]
pub struct Frame {
    pub width:  u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

/// Handle held by the render loop to publish completed frames.
/// Wraps a tokio watch channel — only the latest frame is ever retained,
/// which is exactly what we want (no frame history / backlog needed).
#[derive(Clone)]
pub struct FrameBroadcaster {
    tx: watch::Sender<Arc<Frame>>,
}

impl FrameBroadcaster {
    /// Create a broadcaster + its receiver. The receiver is handed to
    /// `run_frame_server`; the broadcaster is kept by the render loop.
    pub fn new(initial: Frame) -> (Self, watch::Receiver<Arc<Frame>>) {
        let (tx, rx) = watch::channel(Arc::new(initial));
        (Self { tx }, rx)
    }

    /// Publish a newly rendered frame. Cheap: swaps a pointer, does not
    /// block on readers, never blocks the render loop.
    pub fn publish(&self, frame: Frame) {
        // send_replace never blocks and drops the old Arc for us.
        let _ = self.tx.send(Arc::new(frame));
    }
}

// ── Allowed UID list ──────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct AllowedPeer {
    #[allow(dead_code)]
    name: String,
    uid:  u32,
}

/// Parse the allowed-UID JSON list from the environment. Returns an empty
/// list (i.e. deny everyone) if the env var is missing or malformed —
/// fail closed, not open.
///
/// Expected format: `[{"name":"panel","uid":992}]`
fn load_allowed_uids() -> Vec<u32> {
    match std::env::var(ALLOWED_FRAME_UIDS_ENV) {
        Ok(raw) => match serde_json::from_str::<Vec<AllowedPeer>>(&raw) {
            Ok(peers) => {
                let uids: Vec<u32> = peers.iter().map(|p| p.uid).collect();
                log::info!(
                    "[dashboard] Frame socket allow-list loaded: {:?}",
                    peers.iter().map(|p| (&p.name, p.uid)).collect::<Vec<_>>()
                );
                uids
            }
            Err(e) => {
                log::error!(
                    "[dashboard] Failed to parse {}: {} — denying all frame socket connections",
                    ALLOWED_FRAME_UIDS_ENV, e
                );
                Vec::new()
            }
        },
        Err(_) => {
            log::error!(
                "[dashboard] {} not set — denying all frame socket connections",
                ALLOWED_FRAME_UIDS_ENV
            );
            Vec::new()
        }
    }
}

// ── Peer credential check ──────────────────────────────────────────────────────

/// Get the UID of the process on the other end of a connected Unix socket
/// via SO_PEERCRED. This is the actual identity check — file-mode (0o660)
/// only proves the connecting process's *group* is permitted, not that
/// it's genuinely the panel process.
fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};

    let creds = getsockopt(stream, PeerCredentials)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    Ok(creds.uid())
}

// ── Frame socket server ───────────────────────────────────────────────────────

/// Start the Unix socket server that serves frames to the panel.
/// Runs as a background tokio task alongside the render loop.
///
/// Takes a `watch::Receiver` rather than a frame-fetching closure: this is
/// the Method-C design — no lock shared with the render loop, only a
/// pointer swap under the hood of the channel.
pub async fn run_frame_server(rx: watch::Receiver<Arc<Frame>>) {
    let allowed_uids = load_allowed_uids();
    if allowed_uids.is_empty() {
        log::error!(
            "[dashboard] No allowed UIDs configured for frame socket — \
             socket will accept connections but reject all peers."
        );
    }

    // Remove stale socket file from a previous run.
    let _ = std::fs::remove_file(FRAME_SOCKET_PATH);

    if !std::path::Path::new(FRAME_SOCKET_DIR).exists() {
        log::error!(
            "[dashboard] {} does not exist — expected it to be provisioned \
             by systemd-tmpfiles.d before dashboard starts (see \
             packaging/tmpfiles.d/arcadia.conf). Refusing to create it here.",
            FRAME_SOCKET_DIR
        );
        return;
    }

    let listener = match UnixListener::bind(FRAME_SOCKET_PATH) {
        Ok(l) => l,
        Err(e) => {
            log::error!("[dashboard] Failed to bind frame socket: {}", e);
            return;
        }
    };

    // File-mode gate: necessary floor (blocks everyone outside the group
    // entirely), not sufficient on its own (see SO_PEERCRED check per
    // connection below).
    let _ = std::fs::set_permissions(
        FRAME_SOCKET_PATH,
        std::os::unix::fs::PermissionsExt::from_mode(0o660),
    );

    log::info!("[dashboard] Frame socket listening at {}", FRAME_SOCKET_PATH);

    let active_connections = Arc::new(AtomicUsize::new(0));
    let allowed_uids = Arc::new(allowed_uids);

    loop {
        match listener.accept() {
            Ok((stream, _addr)) => {
                // Connection cap — reject immediately rather than queueing
                // unboundedly.
                let current = active_connections.fetch_add(1, Ordering::SeqCst);
                if current >= MAX_CONCURRENT_CONNECTIONS {
                    active_connections.fetch_sub(1, Ordering::SeqCst);
                    log::warn!(
                        "[dashboard] Frame socket at capacity ({} connections), rejecting",
                        MAX_CONCURRENT_CONNECTIONS
                    );
                    continue; // dropping `stream` closes it
                }

                // Identity check — the real gate. Reject before spawning
                // any per-connection work.
                let uid = match peer_uid(&stream) {
                    Ok(uid) => uid,
                    Err(e) => {
                        log::warn!("[dashboard] Could not read peer credentials: {}", e);
                        active_connections.fetch_sub(1, Ordering::SeqCst);
                        continue;
                    }
                };

                if !allowed_uids.contains(&uid) {
                    log::warn!(
                        "[dashboard] Rejecting frame socket connection from disallowed uid {}",
                        uid
                    );
                    active_connections.fetch_sub(1, Ordering::SeqCst);
                    continue; // dropping `stream` closes it
                }

                let rx = rx.clone();
                let active_connections = Arc::clone(&active_connections);

                std::thread::spawn(move || {
                    handle_connection(stream, rx);
                    active_connections.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) => {
                log::warn!("[dashboard] Frame socket accept error: {}", e);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Serve frame requests on one accepted, already-authenticated connection.
/// Runs on a dedicated OS thread (blocking I/O) — kept off the async
/// runtime deliberately, matching the previous implementation's approach.
fn handle_connection(mut stream: UnixStream, rx: watch::Receiver<Arc<Frame>>) {
    use std::io::{Read, Write};

    let mut buf = [0u8; 1];
    let mut last_request: Option<Instant> = None;
    let mut last_activity = Instant::now();

    // Use a read timeout so we can enforce the idle-connection timeout
    // without a dedicated watcher task per connection.
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));

    loop {
        match stream.read_exact(&mut buf) {
            Ok(()) => {
                last_activity = Instant::now();

                if buf[0] != FRAME_REQUEST_BYTE {
                    continue;
                }

                // Rate limit: drop requests arriving faster than the
                // configured ceiling instead of serving every single one.
                if let Some(prev) = last_request {
                    if prev.elapsed() < MIN_REQUEST_INTERVAL {
                        continue;
                    }
                }
                last_request = Some(Instant::now());

                let frame = rx.borrow().clone();
                let w = frame.width.to_le_bytes();
                let h = frame.height.to_le_bytes();

                if stream.write_all(&w).is_err()
                    || stream.write_all(&h).is_err()
                    || stream.write_all(&frame.pixels).is_err()
                {
                    return; // connection gone
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
                if last_activity.elapsed() > IDLE_CONNECTION_TIMEOUT {
                    log::info!("[dashboard] Closing idle frame socket connection");
                    return;
                }
                // otherwise just loop and try reading again
            }
            Err(_) => return, // connection closed or errored
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_uids_parses_valid_json() {
        std::env::set_var(
            ALLOWED_FRAME_UIDS_ENV,
            r#"[{"name":"panel","uid":992}]"#,
        );
        assert_eq!(load_allowed_uids(), vec![992]);
        std::env::remove_var(ALLOWED_FRAME_UIDS_ENV);
    }

    #[test]
    fn allowed_uids_fails_closed_on_missing_env() {
        std::env::remove_var(ALLOWED_FRAME_UIDS_ENV);
        assert!(load_allowed_uids().is_empty());
    }

    #[test]
    fn allowed_uids_fails_closed_on_malformed_json() {
        std::env::set_var(ALLOWED_FRAME_UIDS_ENV, "not json");
        assert!(load_allowed_uids().is_empty());
        std::env::remove_var(ALLOWED_FRAME_UIDS_ENV);
    }

    #[test]
    fn broadcaster_publishes_latest_frame() {
        let (bcast, rx) = FrameBroadcaster::new(Frame { width: 1, height: 1, pixels: vec![0] });
        bcast.publish(Frame { width: 10, height: 20, pixels: vec![1, 2, 3] });
        // watch channels require a change notification poll; borrow() always
        // gives the latest value regardless.
        let _ = rx.has_changed();
        let frame = rx.borrow();
        assert_eq!(frame.width, 10);
        assert_eq!(frame.height, 20);
        assert_eq!(frame.pixels, vec![1, 2, 3]);
    }
}
