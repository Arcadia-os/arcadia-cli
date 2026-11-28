// src/local_state.rs

use serde::Deserialize;
use std::fs;
use std::path::PathBuf;
use anyhow::{Context, Result};

#[derive(Deserialize, Debug)]
pub struct ArcadiaConfig {
    pub node_id: String,
    pub public_key: String,
    pub creation_at: u64,
}

#[derive(Deserialize, Debug)]
pub struct NodeState {
    pub tee_score: u64,
    pub network_score: u64,
    pub total_score: u64,
}

pub struct StateReader {
    arcadia_dir: PathBuf,
}

impl StateReader {
    pub fn new() -> Self {
        // Use standard std::env instead of the 'dirs' crate
        let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
        let mut dir = PathBuf::from(home);
        dir.push(".arcadia");
        Self { arcadia_dir: dir }
    }

    /// Reads Partner 2's hardware-bound identity config
    pub fn read_config(&self) -> Result<ArcadiaConfig> {
        let config_path = self.arcadia_dir.join("config.toml");
        let content = fs::read_to_string(&config_path)
            .with_context(|| format!("Failed to read Partner 2's config at {:?}", config_path))?;
        
        let config: ArcadiaConfig = toml::from_str(&content)?;
        Ok(config)
    }

    /// Reads Partner 2's latest benchmarking scores
    pub fn read_scores(&self) -> Result<NodeState> {
        let state_path = self.arcadia_dir.join("node_state.json");
        let content = fs::read_to_string(&state_path)
            .with_context(|| format!("Failed to read benchmark scores at {:?}", state_path))?;
        
        let state: NodeState = serde_json::from_str(&content)?;
        Ok(state)
    }
}