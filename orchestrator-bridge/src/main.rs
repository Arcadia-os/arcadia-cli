// arcadia-orchestrator/src/main.rs
pub mod local_state;
pub mod quantum_adapter;
pub mod task_splitter;
pub mod stacker_engine;
pub mod latency_engine;
pub mod fault_tolerance;
pub mod evm_adapter;
pub mod ingress;
pub mod enclave_bridge;
pub mod solana_rpc;
pub mod settlement;

use std::sync::Arc;
use task_splitter::TaskSplitter;
use ingress::start_server;
use std::fs;
use serde::Deserialize;

// --- PATCH: Config Structs ---
#[derive(Deserialize)]
struct Config {
    quantum: QuantumConfig,
}

#[derive(Deserialize)]
struct QuantumConfig {
    ibm_key: String,
    ibm_crn: String,
    ionq_key: String,
}
// --- END PATCH ---

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    println!("Booting Arcadia Orchestrator...");

    // --- PATCH: Safe Config Loading ---
    let config_path = std::env::var("ARCADIA_CONFIG").unwrap_or_else(|_| {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
        format!("{}/.arcadia/orchestrator.toml", home)
    });
    
    let config = match fs::read_to_string(&config_path) {
        Ok(config_str) => toml::from_str(&config_str).unwrap_or_else(|e| {
            tracing::warn!("Invalid TOML format, using defaults: {}", e);
            Config {
                quantum: QuantumConfig {
                    ibm_key: "dummy_ibm_key".to_string(),
                    ibm_crn: "dummy_ibm_crn".to_string(),
                    ionq_key: "dummy_ionq_key".to_string(),
                },
            }
        }),
        Err(e) => {
            tracing::warn!("Config not found at {}, using dummy quantum keys. Error: {}", config_path, e);
            Config {
                quantum: QuantumConfig {
                    ibm_key: "dummy_ibm_key".to_string(),
                    ibm_crn: "dummy_ibm_crn".to_string(),
                    ionq_key: "dummy_ionq_key".to_string(),
                },
            }
        }
    };

    let splitter = TaskSplitter::new(
        &config.quantum.ibm_key,
        &config.quantum.ibm_crn,
        &config.quantum.ionq_key,
    );
    // --- END PATCH ---

    // --- NEW: Read Partner 2's Hardware State ---
    let state_reader = local_state::StateReader::new();
    
    // Safely attempt to read the state, but don't panic if it's missing during local testing
    if let Ok(identity) = state_reader.read_config() {
        if let Ok(scores) = state_reader.read_scores() {
            println!("✅ Hardware Identity Loaded: {}", identity.node_id);
            println!("✅ TEE Benchmark Score: {}", scores.tee_score);
            
            // TODO: Pass these values to ArcadiaChainClient to register on-chain
        }
    } else {
        println!("⚠️ Partner 2 state files not found. Running in isolated mode.");
    }
    
    let shared_splitter = Arc::new(splitter);
    start_server(shared_splitter, 8080).await;
}