// ============================================================================
// arcadia-dashboard  —  main.rs
// Binary entry point. Spawned by the supervisor as a separate process.
// ============================================================================

use std::path::PathBuf;
use clap::Parser;
use arcadia_dashboard::{DashboardManager, frame_server};

#[derive(Parser)]
#[command(name = "arcadia-dashboard")]
#[command(about = "Arcadia Node Display Dashboard")]
struct Args {
    /// Path to the arcadia config directory (default: ~/.arcadia)
    #[arg(long)]
    arcadia_path: Option<PathBuf>,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    let arcadia_path = args.arcadia_path.unwrap_or_else(|| {
        let home = std::env::var("HOME").expect("Could not resolve HOME");
        PathBuf::from(home).join(".arcadia")
    });

    // Initialise dashboard manager. This also returns the receiving end of
    // the frame-broadcast channel — the manager holds the sender and
    // publishes into it once per render, the frame server only ever reads
    // the latest value out. No lock shared between the two (Method C).
    let (mut manager, frame_rx) = match DashboardManager::init(&arcadia_path) {
        Ok(m)  => m,
        Err(e) => {
            eprintln!("[arcadia-dashboard] Fatal: {}", e);
            std::process::exit(1);
        }
    };

    // Spawn the frame socket server as a background task.
    // Panel connects here to capture real frames for WebSocket streaming.
    // Access is gated by SO_PEERCRED against ARCADIA_ALLOWED_FRAME_UIDS,
    // set by the supervisor at process start — see frame_server.rs.
    tokio::spawn(async move {
        frame_server::run_frame_server(frame_rx).await;
    });

    // Run the render loop (blocks forever). Publishes a frame into the
    // broadcaster after every successful render.
    manager.run_render_loop().await;
}
