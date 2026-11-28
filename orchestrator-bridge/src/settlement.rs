use crate::solana_rpc::ArcadiaChainClient;
use solana_sdk::{
    pubkey::Pubkey,
    signature::{read_keypair_file, Keypair},
};
use std::str::FromStr;
use tracing::{error, info};

pub struct SettlementEngine {
    chain: ArcadiaChainClient,
    orchestrator_keypair: Keypair,
}

impl SettlementEngine {
    pub fn from_env_or_default(program_id: &str) -> Self {
        let keypair_path = std::env::var("ARCADIA_KEYPAIR_PATH").unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/home/michael".to_string());
            format!("{}/.config/solana/id.json", home)
        });

        let orchestrator_keypair = read_keypair_file(&keypair_path).unwrap_or_else(|_| Keypair::new());
        Self {
            chain: ArcadiaChainClient::new(program_id),
            orchestrator_keypair,
        }
    }

    pub fn release_escrow(
        &self,
        job_id: u64,
        worker_token_account: &str,
        attestation_bytes: &[u8],
    ) -> Result<String, Box<dyn std::error::Error>> {
        info!("Initiating Anchor settle_job for Job {}", job_id);
        let worker_ata = Pubkey::from_str(worker_token_account)?;
        match self.chain.settle_job(
            &self.orchestrator_keypair,
            job_id,
            &worker_ata,
            attestation_bytes,
        ) {
            Ok(sig) => {
                info!("Settlement complete. Signature: {}", sig);
                Ok(sig)
            }
            Err(e) => {
                error!("Settlement transaction failed: {}", e);
                Err(e)
            }
        }
    }
}
