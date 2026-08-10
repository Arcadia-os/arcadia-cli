// ============================================================================
// arcadia-panel  —  main.rs
// Binary entry point for the web control panel process.
//
// Spawned by the arcadia supervisor (src/supervisor.rs) as a separate
// process. Reads the arcadia path from --arcadia-path argument,
// initialises a tokio runtime, and calls arcadia_panel::run().
// ============================================================================

use std::path::PathBuf;
use clap::Parser;

#[derive(Parser)]
#[command(name = "arcadia-panel")]
#[command(about = "Arcadia Node Web Control Panel")]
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

    if let Err(e) = arcadia_panel::run(&arcadia_path).await {
        eprintln!("[arcadia-panel] Fatal error: {}", e);
        std::process::exit(1);
    }
}
