mod benchmark;
mod identity;

use clap::{Parser, Subcommand};
use console::style;
use ed25519_dalek::SigningKey;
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
#[command(after_help = "Tip: Run 'arcadia-cli benchmark --help' to see all performance and optimization flags.")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize secure node identity and config
    Init,
    /// Run deep system diagnostics
    Doctor,
    /// Show current node status
    Status,
    /// Execute the hardware benchmarking script
    Benchmark(benchmark::BenchmarkArgs),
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
        Commands::Init              => handle_init(&arcadia_path),
        Commands::Doctor            => handle_doctor(),
        Commands::Status            => handle_status(&arcadia_path),
        Commands::Benchmark(args)   => {
            if let Err(e) = benchmark::run_engine(args) {
                eprintln!("Fatal Pipeline Error: {}", e);
                std::process::exit(1);
            }
        }
    }
}

fn handle_init(arcadia_path: &Path) {
    println!("{}", style("Initializing Secure Arcadia Node...").cyan().bold());
    log::info!("Starting node initialization sequence.");

    // 1. Enforce secure directory permissions
    let mut perms = std::fs::metadata(arcadia_path).unwrap().permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(arcadia_path, perms).unwrap();

    // 2. Generate cryptographic identity
    let mut csprng = OsRng;
    let signing_key: SigningKey = SigningKey::generate(&mut csprng);
    let public_key = signing_key.verifying_key();

    // Derive hardware-bound node ID — stable per machine, unique per install.
    // TEE Integration Note: once enclave trigger is wired into handle_init,
    // identity::derive_node_id() will call the enclave for the hardware-fused
    // identity instead of relying on /proc and DMI interfaces.
    let node_id = identity::derive_node_id(arcadia_path)
        .unwrap_or_else(|e| {
            log::warn!("Hardware ID derivation failed ({}), falling back to random ID", e);
            hex::encode(rand_core::RngCore::next_u64(&mut OsRng).to_le_bytes()
                .iter().chain(rand_core::RngCore::next_u64(&mut OsRng).to_le_bytes().iter())
                .chain(rand_core::RngCore::next_u64(&mut OsRng).to_le_bytes().iter())
                .chain(rand_core::RngCore::next_u64(&mut OsRng).to_le_bytes().iter())
                .copied().collect::<Vec<u8>>())
        });

    let config = NodeConfig {
        node_id,
        public_key: hex::encode(public_key.to_bytes()),
        created_at: chrono::Local::now().to_rfc3339(),
    };

    // 3. Atomic write: public config
    let toml_string  = toml::to_string(&config).unwrap();
    let config_file  = arcadia_path.join("config.toml");
    let config_tmp   = arcadia_path.join(".config.toml.tmp");

    fs::write(&config_tmp, toml_string).expect("Failed to write temp config");
    let mut config_perms = fs::metadata(&config_tmp).unwrap().permissions();
    config_perms.set_mode(0o400);
    fs::set_permissions(&config_tmp, config_perms).unwrap();
    fs::rename(&config_tmp, &config_file).expect("Failed to atomically save config");

    // 4. Atomic write: private key vault
    let private_key_file = arcadia_path.join("identity.key");
    let private_key_tmp  = arcadia_path.join(".identity.key.tmp");
    let private_key_hex  = hex::encode(signing_key.to_bytes());

    fs::write(&private_key_tmp, private_key_hex).expect("Failed to write temp private key");
    let mut key_perms = fs::metadata(&private_key_tmp).unwrap().permissions();
    key_perms.set_mode(0o400);
    fs::set_permissions(&private_key_tmp, key_perms).unwrap();
    fs::rename(&private_key_tmp, &private_key_file).expect("Failed to atomically save private key");

    println!("{} Public configuration secured at {:?}", style("SUCCESS:").green(),  config_file);
    println!("{} Private key isolated and locked at {:?}", style("SECURED:").magenta(), private_key_file);
    println!("{} Node ID: {}", style("ID:").blue(), config.node_id);
}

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
        println!("  {} Could not read /proc/cpuinfo (Are you on Linux?).", style("✗").red());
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
            let duration = chrono::Utc::now().signed_duration_since(start).num_milliseconds();
            if response.status().is_success() {
                if duration < 200 {
                    println!("  {} Network: Connected (Latency: {}ms).", style("✓").green(), duration);
                } else {
                    println!("  {} Network: Connected but SLOW (Latency: {}ms).", style("!").yellow(), duration);
                }
            }
        }
        Err(_) => println!("  {} Network: Connection failed or timeout.", style("✗").red()),
    }

    // DNS resolution
    pb.set_message("Verifying DNS Resolution...");
    match std::net::ToSocketAddrs::to_socket_addrs("google.com:443") {
        Ok(_)  => println!("  {} DNS: Resolution functional.", style("✓").green()),
        Err(_) => println!("  {} DNS: Resolution failed (Check /etc/resolv.conf).", style("✗").red()),
    }

    // Port 8080
    pb.set_message("Verifying Port 8080...");
    match TcpListener::bind("0.0.0.0:8080") {
        Ok(_)  => println!("  {} Port 8080 is available.", style("✓").green()),
        Err(_) => println!("  {} Port 8080 is blocked or in use.", style("✗").red()),
    }

    // RAM check (min 8GB)
    let ram_gb = sys.total_memory() / 1024 / 1024 / 1024;
    pb.set_message("Checking Memory...");
    if ram_gb >= 8 {
        println!("  {} RAM: {}GB found.", style("✓").green(), ram_gb);
    } else {
        println!("  {} RAM: {}GB is below 8GB requirement.", style("✗").red(), ram_gb);
    }

    // CPU cores check
    let cores = sys.cpus().len();
    if cores >= 4 {
        println!("  {} CPU: {} cores found.", style("✓").green(), cores);
    } else {
        println!("  {} CPU: {} cores is below requirement.", style("✗").red(), cores);
    }

    pb.finish_and_clear();
    println!("{}", style("Diagnostics Complete.").bold());
}

fn handle_status(arcadia_path: &Path) {
    let config_path = arcadia_path.join("config.toml");

    if !config_path.exists() {
        println!("{}", style("Node not initialized. Run 'init' first.").red());
        return;
    }

    let content = fs::read_to_string(config_path).expect("Failed to read config");
    let config: NodeConfig = toml::from_str(&content).expect("Failed to parse config");

    println!("{}", style("--- Arcadia Node Status ---").magenta().bold());
    println!("ID:         {}", config.node_id);
    println!("Public Key: {}", config.public_key);
    println!("Created:    {}", config.created_at);
}
