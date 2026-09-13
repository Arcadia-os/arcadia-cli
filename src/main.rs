mod benchmark;
mod identity;
mod tls;
mod supervisor;

use clap::{Parser, Subcommand};
use console::style;
use ed25519_dalek::{SigningKey, Signer};
use indicatif::{ProgressBar, ProgressStyle};
use log::LevelFilter;
use simplelog::{ColorChoice, CombinedLogger, Config, TermLogger, TerminalMode, WriteLogger};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use sysinfo::System;

#[derive(Parser)]
#[command(name = "Arcadia CLI")]
#[command(about = "Official Arcadia Node Manager", version = "0.1.0")]
#[command(after_help = "Tip: Run 'arcadia-cli benchmark --help' to see all benchmarking flags.")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize secure node identity, config, and TLS certificate
    Init,
    /// Run deep system diagnostics
    Doctor,
    /// Show current node status
    Status,
    /// Execute the hardware benchmarking engine
    Benchmark(benchmark::BenchmarkArgs),
    /// Sign a challenge string for control panel authentication
    SignChallenge {
        /// The hex challenge string from the control panel login page
        challenge: String,
    },
    /// Display the TLS certificate fingerprint for browser verification
    ShowFingerprint,
    /// Start the Arcadia OS supervisor (PID 1 init system)
    Start,
}

#[derive(Serialize, Deserialize)]
struct NodeConfig {
    node_id:    String,
    public_key: String,
    created_at: String,
}

fn main() {
    let home = std::env::var("HOME").expect("Could not find HOME directory");
    let arcadia_path = Path::new(&home).join(".arcadia");

    if !arcadia_path.exists() {
        fs::create_dir_all(&arcadia_path).expect("Failed to create config directory");
    }

    // Initialize telemetry
    let log_file = arcadia_path.join("arcadia.log");
    CombinedLogger::init(vec![
        TermLogger::new(LevelFilter::Warn, Config::default(), TerminalMode::Mixed, ColorChoice::Auto),
        WriteLogger::new(LevelFilter::Info, Config::default(), File::create(&log_file).unwrap()),
    ]).unwrap();

    let cli = Cli::parse();
    match &cli.command {
        Commands::Init                       => handle_init(&arcadia_path),
        Commands::Doctor                     => handle_doctor(),
        Commands::Status                     => handle_status(&arcadia_path),
        Commands::ShowFingerprint            => handle_show_fingerprint(&arcadia_path),
        Commands::SignChallenge { challenge } => handle_sign_challenge(&arcadia_path, challenge),
        Commands::Start                      => handle_start(&arcadia_path),
        Commands::Benchmark(args)            => {
            if let Err(e) = benchmark::run_engine(args) {
                eprintln!("Fatal Pipeline Error: {}", e);
                std::process::exit(1);
            }
        }
    }
}

// ── Ownership handoff ─────────────────────────────────────────────────────────

/// chown a file to arcadia-panel's dedicated UID/GID (see supervisor.rs).
/// Requires root (or CAP_CHOWN) to succeed — returns an error otherwise,
/// which callers log and continue past rather than treat as fatal (see
/// call site in handle_init for the reasoning).
fn chown_to_panel(path: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    // SAFETY: c_path is a valid, NUL-terminated C string for the lifetime
    // of this call; libc::chown does not retain the pointer afterward.
    let ret = unsafe {
        libc::chown(c_path.as_ptr(), supervisor::PANEL_UID, supervisor::PANEL_GID)
    };

    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

// ── Init ──────────────────────────────────────────────────────────────────────

fn handle_init(arcadia_path: &Path) {
    println!("{}", style("Initializing Secure Arcadia Node...").cyan().bold());
    log::info!("Starting node initialization sequence.");

    // 1. Enforce secure directory permissions.
    // 0711: owner (root) has full rwx; everyone else gets execute-only,
    // i.e. they can open a file inside if they already know its exact
    // name, but cannot list the directory's contents. This is what lets
    // arcadia-panel (a distinct, unprivileged UID — see supervisor.rs)
    // open identity.key/tls.key/tls.cert by path after step 7 chowns
    // those specific files to it, without granting arcadia-panel (or
    // anything else) the ability to enumerate what else lives here.
    let mut perms = std::fs::metadata(arcadia_path).unwrap().permissions();
    perms.set_mode(0o711);
    std::fs::set_permissions(arcadia_path, perms).unwrap();

    // 2. Generate cryptographic identity
    let mut csprng   = OsRng;
    let signing_key: SigningKey = SigningKey::generate(&mut csprng);
    let public_key              = signing_key.verifying_key();

    // 3. Derive hardware-bound node ID
    let node_id = identity::derive_node_id(arcadia_path)
        .unwrap_or_else(|e| {
            log::warn!("Hardware ID derivation failed ({}), falling back to random ID", e);
            hex::encode(signing_key.to_bytes())
        });

    let config = NodeConfig {
        node_id,
        public_key: hex::encode(public_key.to_bytes()),
        created_at: chrono::Local::now().to_rfc3339(),
    };

    // 4. Atomic write: public config
    let toml_string = toml::to_string(&config).unwrap();
    let config_file = arcadia_path.join("config.toml");
    let config_tmp  = arcadia_path.join(".config.toml.tmp");

    fs::write(&config_tmp, toml_string).expect("Failed to write temp config");
    let mut config_perms = fs::metadata(&config_tmp).unwrap().permissions();
    config_perms.set_mode(0o400);
    fs::set_permissions(&config_tmp, config_perms).unwrap();
    fs::rename(&config_tmp, &config_file).expect("Failed to atomically save config");

    // 5. Atomic write: private key vault
    let private_key_file = arcadia_path.join("identity.key");
    let private_key_tmp  = arcadia_path.join(".identity.key.tmp");
    let private_key_hex  = hex::encode(signing_key.to_bytes());

    fs::write(&private_key_tmp, private_key_hex).expect("Failed to write temp private key");
    let mut key_perms = fs::metadata(&private_key_tmp).unwrap().permissions();
    key_perms.set_mode(0o400);
    fs::set_permissions(&private_key_tmp, key_perms).unwrap();
    fs::rename(&private_key_tmp, &private_key_file).expect("Failed to atomically save private key");

    // 6. Generate TLS certificate for the web control panel
    let fingerprint = tls::generate_tls_cert(arcadia_path)
        .expect("Failed to generate TLS certificate");

    // 7. Hand ownership of everything the panel process needs to read at
    // runtime — identity.key (signs login challenges), tls.key/tls.cert
    // (serves HTTPS) — over to arcadia-panel's own dedicated UID/GID.
    //
    // This only matters (and is only possible) when init runs as root,
    // which is the expected case: interactively by an operator, or as a
    // Calamares install-time job. If init is ever run as a plain
    // unprivileged user, chown will fail — we log and continue rather
    // than aborting the whole init sequence, since the identity/config
    // itself is still valid; only the ownership handoff didn't happen,
    // which the operator can redo manually once running as root.
    //
    // Without this, the 0400/owner-root files above are unreadable to
    // arcadia-panel once it runs under its own UID (see supervisor.rs) —
    // the panel process would fail to start entirely.
    for secret_file in [&private_key_file, &tls::key_path(arcadia_path), &tls::cert_path(arcadia_path)] {
        if let Err(e) = chown_to_panel(secret_file) {
            log::warn!(
                "Could not chown {:?} to arcadia-panel (uid {}): {}. \
                 If init was not run as root, re-run it as root, or manually: \
                 chown {}:{} {:?}",
                secret_file, supervisor::PANEL_UID, e,
                supervisor::PANEL_UID, supervisor::PANEL_GID, secret_file
            );
        }
    }

    println!("{} Public configuration secured at {:?}", style("SUCCESS:").green(), config_file);
    println!("{} Private key isolated and locked at {:?}", style("SECURED:").magenta(), private_key_file);
    println!("{} Node ID: {}", style("ID:").blue(), config.node_id);
    println!("{} Public Key: {}", style("KEY:").blue(), config.public_key);
    println!();
    println!("{}", style("TLS Certificate Generated for Control Panel").cyan().bold());
    println!("  Fingerprint:");
    println!("               {}", tls::format_fingerprint_display(&fingerprint));
    println!();
    println!("  {} Save this fingerprint.", style("IMPORTANT:").yellow().bold());
    println!("  Verify it in your browser when first accessing the control panel.");
    println!("  Run 'arcadia-cli show-fingerprint' at any time to display it again.");
}

// ── Show Fingerprint ──────────────────────────────────────────────────────────

fn handle_show_fingerprint(arcadia_path: &Path) {
    match tls::show_fingerprint(arcadia_path) {
        Ok(fp) => {
            println!("{}", style("TLS Certificate Fingerprint (SHA-256):").cyan().bold());
            println!("  {}", tls::format_fingerprint_display(&fp));
            println!();
            println!("  Compare this with your browser's certificate details on first connection.");
        }
        Err(e) => {
            eprintln!("{} {}", style("ERROR:").red().bold(), e);
            std::process::exit(1);
        }
    }
}

// ── Sign Challenge ────────────────────────────────────────────────────────────

fn handle_sign_challenge(arcadia_path: &Path, challenge_hex: &str) {
    // Load private key from identity.key
    let key_path = arcadia_path.join("identity.key");
    let key_hex  = fs::read_to_string(&key_path)
        .expect("Could not read identity.key. Run 'arcadia-cli init' first.");

    let key_bytes: [u8; 32] = hex::decode(key_hex.trim())
        .expect("Invalid key format in identity.key")
        .try_into()
        .expect("Key must be 32 bytes");

    let signing_key = SigningKey::from_bytes(&key_bytes);

    // Load node ID for domain binding.
    // The signed payload is "<node_id>:<challenge_hex>" — this binds the
    // signature to this specific node, preventing cross-node replay attacks.
    let config_path = arcadia_path.join("config.toml");
    let config_str  = fs::read_to_string(&config_path)
        .expect("Could not read config.toml. Run 'arcadia-cli init' first.");

    #[derive(serde::Deserialize)]
    struct Cfg { node_id: String }
    let cfg: Cfg = toml::from_str(&config_str)
        .expect("Malformed config.toml");

    // Build node-bound signed payload
    let signed_payload = format!("{}:{}", cfg.node_id, challenge_hex.trim());
    let signature      = signing_key.sign(signed_payload.as_bytes());

    println!("{}", hex::encode(signature.to_bytes()));
}

// ── Start (PID 1 Supervisor) ──────────────────────────────────────────────────

fn handle_start(arcadia_path: &Path) {
    if let Err(e) = supervisor::run(arcadia_path) {
        eprintln!("[arcadia-init] Fatal error: {}", e);
        std::process::exit(1);
    }
}

// ── Doctor ────────────────────────────────────────────────────────────────────

fn handle_doctor() {
    println!("{}", style("Running Arcadia System Doctor...").magenta().bold());
    let mut sys = System::new_all();
    sys.refresh_all();

    let pb = ProgressBar::new_spinner();
    pb.set_style(ProgressStyle::default_spinner().template("{spinner:.green} {msg}").unwrap());

    // KVM check
    pb.set_message("Checking Virtualization (KVM)...");
    if Path::new("/dev/kvm").exists() {
        println!("  {} KVM is enabled.", style("✓").green());
    } else {
        println!("  {} KVM is missing.", style("✗").red());
    }

    // CPU virtualization flags
    pb.set_message("Checking Kernel & CPU Flags...");
    if let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") {
        if cpuinfo.contains("vmx") || cpuinfo.contains("svm") {
            println!("  {} CPU Virtualization flags (vmx/svm) found.", style("✓").green());
        } else {
            println!("  {} Virtualization flags missing! (Enable VT-x/AMD-V in BIOS).", style("✗").red());
        }
    } else {
        println!("  {} Could not read /proc/cpuinfo.", style("✗").red());
    }

    // DRM device check (new in Month 3)
    pb.set_message("Checking Display Hardware (DRM)...");
    let has_drm = (0..4).any(|i| Path::new(&format!("/dev/dri/card{}", i)).exists());
    if has_drm {
        println!("  {} DRM display device found.", style("✓").green());
    } else {
        println!("  {} No DRM device — virtual framebuffer will be used.", style("!").yellow());
    }

    // Internet connectivity
    pb.set_message("Testing Internet Connectivity...");
    match reqwest::blocking::get("https://8.8.8.8") {
        Ok(_)  => println!("  {} Internet connection verified.", style("✓").green()),
        Err(_) => println!("  {} Internet connection failed.", style("✗").red()),
    }

    // Network latency
    pb.set_message("Benchmarking Network Performance...");
    let start      = chrono::Utc::now();
    let target_url = "https://1.1.1.1";
    match reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .and_then(|client| client.get(target_url).send())
    {
        Ok(response) => {
            let ms = chrono::Utc::now().signed_duration_since(start).num_milliseconds();
            if response.status().is_success() || response.status().as_u16() == 400 {
                if ms < 200 {
                    println!("  {} Network: Connected ({}ms).", style("✓").green(), ms);
                } else {
                    println!("  {} Network: Connected but slow ({}ms).", style("!").yellow(), ms);
                }
            }
        }
        Err(_) => println!("  {} Network: Connection failed.", style("✗").red()),
    }

    // DNS
    pb.set_message("Verifying DNS Resolution...");
    match std::net::ToSocketAddrs::to_socket_addrs("google.com:443") {
        Ok(_)  => println!("  {} DNS: Resolution functional.", style("✓").green()),
        Err(_) => println!("  {} DNS: Resolution failed.", style("✗").red()),
    }

    // Port 8080
    pb.set_message("Verifying Port 8080...");
    match TcpListener::bind("0.0.0.0:8080") {
        Ok(_)  => println!("  {} Port 8080 is available.", style("✓").green()),
        Err(_) => println!("  {} Port 8080 is blocked or in use.", style("✗").red()),
    }

    // Control panel port 8443
    pb.set_message("Verifying Control Panel Port 8443...");
    match TcpListener::bind("127.0.0.1:8443") {
        Ok(_)  => println!("  {} Port 8443 available for control panel.", style("✓").green()),
        Err(_) => println!("  {} Port 8443 in use — control panel may not start.", style("!").yellow()),
    }

    // RAM
    let ram_gb = sys.total_memory() / 1024 / 1024 / 1024;
    pb.set_message("Checking Memory...");
    if ram_gb >= 8 {
        println!("  {} RAM: {}GB found.", style("✓").green(), ram_gb);
    } else {
        println!("  {} RAM: {}GB is below 8GB requirement.", style("✗").red(), ram_gb);
    }

    // CPU cores
    let cores = sys.cpus().len();
    if cores >= 4 {
        println!("  {} CPU: {} cores found.", style("✓").green(), cores);
    } else {
        println!("  {} CPU: {} cores is below requirement.", style("✗").red(), cores);
    }

    pb.finish_and_clear();
    println!("{}", style("Diagnostics Complete.").bold());
}

// ── Status ────────────────────────────────────────────────────────────────────

fn handle_status(arcadia_path: &Path) {
    let config_path = arcadia_path.join("config.toml");

    if !config_path.exists() {
        println!("{}", style("Node not initialized. Run 'arcadia-cli init' first.").red());
        return;
    }

    let content = fs::read_to_string(config_path).expect("Failed to read config");
    let config: NodeConfig = toml::from_str(&content).expect("Failed to parse config");

    println!("{}", style("--- Arcadia Node Status ---").magenta().bold());
    println!("ID:         {}", config.node_id);
    println!("Public Key: {}", config.public_key);
    println!("Created:    {}", config.created_at);

    // Show TLS status
    if arcadia_path.join("tls.cert").exists() {
        println!("TLS Cert:   {} (run 'show-fingerprint' to verify)", style("present").green());
    } else {
        println!("TLS Cert:   {} (run 'init' to generate)", style("missing").red());
    }
}

