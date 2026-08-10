// ============================================================================
// arcadia-dashboard  —  main.rs
// Binary entry point. Spawned by the supervisor as a separate process.
// ============================================================================

use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use clap::Parser;
use arcadia_dashboard::{DashboardManager, DashboardState, run_frame_server};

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

    // Initialise dashboard manager
    let mut manager = match DashboardManager::init(&arcadia_path) {
        Ok(m)  => m,
        Err(e) => {
            eprintln!("[arcadia-dashboard] Fatal: {}", e);
            std::process::exit(1);
        }
    };

    let state = Arc::clone(&manager.state);

    // Spawn the frame socket server as a background task
    // Panel connects here to capture frames for WebSocket streaming
    tokio::spawn(async move {
        // The frame capture closure reads from the compositor
        // TEE Integration Note: in production, the manager owns the compositor
        // and the frame server calls manager.capture_frame(). For now we
        // return a placeholder frame since the compositor is not Arc-wrapped.
        run_frame_server(state, || {
            (1920, 1080, vec![0u8; 1920 * 1080 * 4])
        }).await;
    });

    // Run the render loop (blocks forever)
    manager.run_render_loop().await;
}
