// ============================================================================
// arcadia-dashboard  —  lib.rs
// Lend Compute state machine, render loop, compositor surface layout,
// score display, wallet balance polling, and Unix socket frame server.
//
// This process runs as a separate binary supervised by PID 1.
// It owns the Compositor and renders the dashboard to:
//   1. The physical display (DRM/KMS) if a monitor is connected
//   2. A virtual framebuffer exposed via Unix socket for panel streaming
//
// The panel connects to the Unix socket to capture frames for WebSocket
// streaming to the operator's browser.
//
// State Machine:
//   IDLE      — node not available for tasks
//   AVAILABLE — node in the task pool (substates: Searching, Matched)
//   ACTIVE    — node executing a task (substates: Executing, Verifying, Settling)
// ============================================================================

pub mod widgets;

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use arcadia_display::{Color, Compositor, Rect, Surface};
use serde::{Deserialize, Serialize};

// ── Frame Socket Path ─────────────────────────────────────────────────────────

/// Unix socket path for frame capture requests from the panel.
pub const FRAME_SOCKET_PATH: &str = "/tmp/arcadia-frame.sock";

/// Frame socket protocol:
///   Panel sends:     0x01 (FRAME_REQUEST, 1 byte)
///   Dashboard sends: [width: u32 LE][height: u32 LE][ARGB pixels]
pub const FRAME_REQUEST_BYTE: u8 = 0x01;

// ── Lend Compute State Machine ────────────────────────────────────────────────

/// Top-level operator-controlled states.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LendState {
    /// Node not available. Operator has opted out.
    Idle,
    /// Node is available for task assignment.
    Available(AvailableSubstate),
    /// Node is executing a task.
    Active(ActiveSubstate),
}

/// Substates of Available — operator sees these but doesn't control them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AvailableSubstate {
    /// In the task pool, waiting to be matched.
    Searching,
    /// Task has been assigned, preparing to execute.
    Matched,
}

/// Substates of Active — operator sees these but doesn't control them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ActiveSubstate {
    /// Task payload is running in the isolated namespace.
    Executing,
    /// Task output is being verified by the network.
    Verifying,
    /// Verified — payment is being settled on-chain.
    Settling,
}

impl LendState {
    /// Human-readable label for display.
    pub fn label(&self) -> &'static str {
        match self {
            LendState::Idle                              => "IDLE",
            LendState::Available(AvailableSubstate::Searching) => "AVAILABLE",
            LendState::Available(AvailableSubstate::Matched)   => "MATCHED",
            LendState::Active(ActiveSubstate::Executing)       => "EXECUTING",
            LendState::Active(ActiveSubstate::Verifying)       => "VERIFYING",
            LendState::Active(ActiveSubstate::Settling)        => "SETTLING",
        }
    }

    /// Colour for the state badge.
    pub fn color(&self) -> Color {
        match self {
            LendState::Idle                              => Color::GRAY,
            LendState::Available(AvailableSubstate::Searching) => Color::ARCADIA_FG,
            LendState::Available(AvailableSubstate::Matched)   => Color::YELLOW,
            LendState::Active(ActiveSubstate::Executing)       => Color::GREEN,
            LendState::Active(ActiveSubstate::Verifying)       => Color::YELLOW,
            LendState::Active(ActiveSubstate::Settling)        => Color::ARCADIA_FG,
        }
    }

    /// Whether the operator can toggle to Available from this state.
    pub fn can_go_available(&self) -> bool {
        matches!(self, LendState::Idle)
    }

    /// Whether the operator can toggle to Idle from this state.
    pub fn can_go_idle(&self) -> bool {
        matches!(self, LendState::Available(AvailableSubstate::Searching))
    }

    /// True if the node is doing work (operator cannot intervene).
    pub fn is_locked(&self) -> bool {
        matches!(self,
            LendState::Available(AvailableSubstate::Matched) |
            LendState::Active(_)
        )
    }
}

impl Default for LendState {
    fn default() -> Self {
        LendState::Idle
    }
}

// ── Node Score ────────────────────────────────────────────────────────────────

/// Current node performance scores for display.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeScores {
    pub tee_score:        f64,  // out of 80
    pub network_score:    f64,  // out of 13
    pub trust_score:      f64,  // out of 7
    pub hardware_profile: String,
    pub cpu_gflops:       f64,
    pub mem_bandwidth:    f64,
    pub gpu_score:        f64,
    pub last_benchmark:   Option<i64>, // unix timestamp
}

// ── Wallet ────────────────────────────────────────────────────────────────────

/// Connected wallet state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WalletState {
    /// Wallet address (Phantom = base58 Solana, MetaMask = 0x Ethereum)
    pub address:          Option<String>,
    /// Display balance string (e.g. "1.234 SOL" or "0.05 ETH")
    pub balance:          Option<String>,
    /// Earned compute rewards pending settlement
    pub pending_rewards:  Option<String>,
    /// Which wallet is connected
    pub wallet_type:      WalletType,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub enum WalletType {
    #[default]
    None,
    Phantom,
    MetaMask,
}

// ── Dashboard State ───────────────────────────────────────────────────────────

/// Complete dashboard state — shared between the render loop and the
/// Unix socket server that serves frames to the panel.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DashboardState {
    pub node_id:    String,
    pub lend_state: LendState,
    pub scores:     NodeScores,
    pub wallet:     WalletState,
    /// Earnings so far in this session
    pub session_earnings: Option<String>,
    /// Total tasks completed by this node
    pub tasks_completed:  u64,
}

// ── Dashboard Manager ─────────────────────────────────────────────────────────

pub struct DashboardManager {
    pub state:       Arc<RwLock<DashboardState>>,
    compositor:      Compositor,
    arcadia_path:    PathBuf,
    last_score_load: Instant,
}

impl DashboardManager {
    /// Initialise the dashboard — load initial state, set up compositor.
    pub fn init(arcadia_path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let compositor = Compositor::init()?;
        let state      = Arc::new(RwLock::new(DashboardState::default()));

        let mut manager = Self {
            state,
            compositor,
            arcadia_path: arcadia_path.to_path_buf(),
            last_score_load: Instant::now() - Duration::from_secs(60),
        };

        // Load node ID
        manager.load_node_id()?;

        // Load initial scores from node_state.json if available
        manager.load_scores();

        // Build the initial surface layout
        manager.setup_surfaces()?;

        Ok(manager)
    }

    /// Main render loop — call this in a tokio task.
    /// Renders at ~10fps when state is dirty, ~1fps when idle.
    pub async fn run_render_loop(&mut self) {
        loop {
            // Reload scores periodically
            if self.last_score_load.elapsed() > Duration::from_secs(30) {
                self.load_scores();
                self.last_score_load = Instant::now();
            }

            // Render current state
            if let Err(e) = self.render_frame() {
                log::warn!("[dashboard] Render error: {}", e);
            }

            // ~10fps — enough for smooth state transitions
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Render one frame to the compositor.
    fn render_frame(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let state = self.state.read().unwrap().clone();

        // Update surface 0: header bar
        if let Some(surface) = self.compositor.surface_mut(0) {
            widgets::render_header(surface, &state.node_id);
        }

        // Update surface 1: lend compute state machine
        if let Some(surface) = self.compositor.surface_mut(1) {
            widgets::render_lend_state(surface, &state.lend_state);
        }

        // Update surface 2: score display
        if let Some(surface) = self.compositor.surface_mut(2) {
            widgets::render_scores(surface, &state.scores);
        }

        // Update surface 3: wallet
        if let Some(surface) = self.compositor.surface_mut(3) {
            widgets::render_wallet(surface, &state.wallet, &state.session_earnings);
        }

        // Update surface 4: footer / stats
        if let Some(surface) = self.compositor.surface_mut(4) {
            widgets::render_footer(surface, state.tasks_completed);
        }

        // Composite all surfaces and flush to display
        self.compositor.composite()?;
        Ok(())
    }

    /// Set up the initial surface layout.
    fn setup_surfaces(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let w = self.compositor.width;
        let h = self.compositor.height;

        // Surface 0: Header bar — full width, 60px tall
        self.compositor.push_surface(Surface::new(
            Rect::new(0, 0, w, 60),
            Color::ARCADIA_BG, 0,
        ));

        // Surface 1: Lend Compute state machine — left half, below header
        self.compositor.push_surface(Surface::new(
            Rect::new(0, 70, w / 2 - 10, 200),
            Color::ARCADIA_BG, 1,
        ));

        // Surface 2: Score display — right half, below header
        self.compositor.push_surface(Surface::new(
            Rect::new(w / 2 + 10, 70, w / 2 - 10, 200),
            Color::ARCADIA_BG, 2,
        ));

        // Surface 3: Wallet — full width, middle section
        self.compositor.push_surface(Surface::new(
            Rect::new(0, 280, w, 120),
            Color::ARCADIA_BG, 3,
        ));

        // Surface 4: Footer — full width, bottom 40px
        self.compositor.push_surface(Surface::new(
            Rect::new(0, h - 40, w, 40),
            Color::ARCADIA_BG, 4,
        ));

        Ok(())
    }

    /// Load node ID from config.toml.
    fn load_node_id(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Deserialize)]
        struct Cfg { node_id: String }

        let config_path = self.arcadia_path.join("config.toml");
        if let Ok(content) = std::fs::read_to_string(&config_path) {
            if let Ok(cfg) = toml::from_str::<Cfg>(&content) {
                self.state.write().unwrap().node_id = cfg.node_id;
            }
        }
        Ok(())
    }

    /// Load latest benchmark scores from node_state.json.
    fn load_scores(&mut self) {
        #[derive(Deserialize)]
        struct NodeState {
            tee_score:        f64,
            network_score:    f64,
            hardware_profile: String,
            timestamp:        i64,
        }

        let state_path = self.arcadia_path.join("node_state.json");
        if let Ok(content) = std::fs::read_to_string(&state_path) {
            if let Ok(ns) = serde_json::from_str::<NodeState>(&content) {
                let mut state = self.state.write().unwrap();
                state.scores.tee_score        = ns.tee_score;
                state.scores.network_score    = ns.network_score;
                state.scores.hardware_profile = ns.hardware_profile;
                state.scores.last_benchmark   = Some(ns.timestamp);
            }
        }
    }

    /// Handle a state transition triggered by the operator or the network.
    pub fn transition(&mut self, new_state: LendState) {
        let mut state = self.state.write().unwrap();

        // Validate transition
        let valid = match (&state.lend_state, &new_state) {
            // Operator can go Available from Idle
            (LendState::Idle, LendState::Available(AvailableSubstate::Searching)) => true,
            // Operator can go Idle from Searching only
            (LendState::Available(AvailableSubstate::Searching), LendState::Idle) => true,
            // Network drives all other transitions
            (LendState::Available(AvailableSubstate::Searching),
             LendState::Available(AvailableSubstate::Matched)) => true,
            (LendState::Available(AvailableSubstate::Matched),
             LendState::Active(ActiveSubstate::Executing)) => true,
            (LendState::Active(ActiveSubstate::Executing),
             LendState::Active(ActiveSubstate::Verifying)) => true,
            (LendState::Active(ActiveSubstate::Verifying),
             LendState::Active(ActiveSubstate::Settling)) => true,
            // Settlement complete — back to searching
            (LendState::Active(ActiveSubstate::Settling),
             LendState::Available(AvailableSubstate::Searching)) => true,
            _ => false,
        };

        if valid {
            log::info!("[dashboard] State: {:?} → {:?}",
                state.lend_state, new_state);
            state.lend_state = new_state;
        } else {
            log::warn!("[dashboard] Invalid transition: {:?} → {:?}",
                state.lend_state, new_state);
        }
    }

    /// Capture the current framebuffer as raw ARGB bytes.
    /// Called by the Unix socket server when the panel requests a frame.
    pub fn capture_frame(&self) -> (u32, u32, Vec<u8>) {
        let w     = self.compositor.width;
        let h     = self.compositor.height;
        let bytes = self.compositor.framebuffer_bytes().to_vec();
        (w, h, bytes)
    }
}

// ── Frame Socket Server ───────────────────────────────────────────────────────

/// Start the Unix socket server that serves frames to the panel.
/// Runs as a background tokio task alongside the render loop.
pub async fn run_frame_server(
    state:     Arc<RwLock<DashboardState>>,
    get_frame: impl Fn() -> (u32, u32, Vec<u8>) + Send + Sync + 'static,
) {
    // Remove stale socket file
    let _ = std::fs::remove_file(FRAME_SOCKET_PATH);

    let listener = match UnixListener::bind(FRAME_SOCKET_PATH) {
        Ok(l)  => l,
        Err(e) => {
            log::error!("[dashboard] Failed to bind frame socket: {}", e);
            return;
        }
    };

    // Set permissions so panel process can connect
    let _ = std::fs::set_permissions(
        FRAME_SOCKET_PATH,
        std::os::unix::fs::PermissionsExt::from_mode(0o660),
    );

    log::info!("[dashboard] Frame socket listening at {}", FRAME_SOCKET_PATH);

    let get_frame = Arc::new(get_frame);

    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                use std::io::{Read, Write};

                let get_frame = Arc::clone(&get_frame);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 1];
                    while stream.read_exact(&mut buf).is_ok() {
                        if buf[0] == FRAME_REQUEST_BYTE {
                            let (w, h, pixels) = get_frame();

                            // Send: [width: u32 LE][height: u32 LE][pixels]
                            let _ = stream.write_all(&w.to_le_bytes());
                            let _ = stream.write_all(&h.to_le_bytes());
                            let _ = stream.write_all(&pixels);
                        }
                    }
                });
            }
            Err(e) => {
                log::warn!("[dashboard] Frame socket accept error: {}", e);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_can_go_available() {
        let state = LendState::Idle;
        assert!(state.can_go_available());
        assert!(!state.can_go_idle());
    }

    #[test]
    fn searching_can_go_idle() {
        let state = LendState::Available(AvailableSubstate::Searching);
        assert!(state.can_go_idle());
        assert!(!state.can_go_available());
    }

    #[test]
    fn active_states_are_locked() {
        assert!(LendState::Active(ActiveSubstate::Executing).is_locked());
        assert!(LendState::Active(ActiveSubstate::Verifying).is_locked());
        assert!(LendState::Active(ActiveSubstate::Settling).is_locked());
        assert!(LendState::Available(AvailableSubstate::Matched).is_locked());
    }

    #[test]
    fn idle_is_not_locked() {
        assert!(!LendState::Idle.is_locked());
    }

    #[test]
    fn searching_is_not_locked() {
        assert!(!LendState::Available(AvailableSubstate::Searching).is_locked());
    }

    #[test]
    fn state_labels_are_correct() {
        assert_eq!(LendState::Idle.label(), "IDLE");
        assert_eq!(LendState::Available(AvailableSubstate::Searching).label(), "AVAILABLE");
        assert_eq!(LendState::Available(AvailableSubstate::Matched).label(), "MATCHED");
        assert_eq!(LendState::Active(ActiveSubstate::Executing).label(), "EXECUTING");
        assert_eq!(LendState::Active(ActiveSubstate::Verifying).label(), "VERIFYING");
        assert_eq!(LendState::Active(ActiveSubstate::Settling).label(), "SETTLING");
    }

    fn make_test_manager() -> DashboardManager {
        DashboardManager {
            state:           Arc::new(RwLock::new(DashboardState::default())),
            compositor:      Compositor::new_for_test(100, 100),
            arcadia_path:    PathBuf::from("/tmp"),
            last_score_load: Instant::now(),
        }
    }

    #[test]
    fn valid_transition_idle_to_available() {
        let mut mgr = make_test_manager();
        mgr.transition(LendState::Available(AvailableSubstate::Searching));
        assert_eq!(
            mgr.state.read().unwrap().lend_state,
            LendState::Available(AvailableSubstate::Searching)
        );
    }

    #[test]
    fn invalid_transition_is_rejected() {
        let mut mgr = make_test_manager();
        // Cannot jump from Idle directly to Active
        mgr.transition(LendState::Active(ActiveSubstate::Executing));
        assert_eq!(
            mgr.state.read().unwrap().lend_state,
            LendState::Idle // unchanged
        );
    }
}
