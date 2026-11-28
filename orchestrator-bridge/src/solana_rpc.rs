use borsh::{BorshDeserialize, BorshSerialize};
use solana_client::rpc_client::RpcClient;
use solana_sdk::{
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    transaction::Transaction,
};
use std::str::FromStr;
use tracing::{error, info, warn};

pub const DEFAULT_PROGRAM_ID: &str = "DkNNepSuZg1QusKD5t3odJHsuoze3eFjBba14DNKoiba";
const SPL_TOKEN_PROGRAM_ID: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";

// Exact sha256("global:<ix_name>")[..8] discriminators matching arcadia_amm
const IX_REGISTER_NODE: [u8; 8] = [102, 85, 117, 114, 194, 188, 211, 168];
const IX_SETTLE_JOB: [u8; 8] = [246, 155, 221, 34, 168, 70, 173, 72];

#[derive(BorshSerialize, BorshDeserialize, Debug)]
pub struct ComputeJob {
    pub buyer: Pubkey,
    pub job_id: u64,
    pub escrowed_amount: u64,
    pub is_completed: bool,
    pub expected_image_hash: [u8; 32],
}

pub struct ArcadiaChainClient {
    rpc: RpcClient,
    pub program_id: Pubkey,
}

impl ArcadiaChainClient {
    pub fn new(program_id_str: &str) -> Self {
        let rpc_url = std::env::var("SOLANA_RPC_URL")
            .unwrap_or_else(|_| "https://api.devnet.solana.com".to_string());
        let rpc = RpcClient::new(rpc_url);
        let program_id = Pubkey::from_str(program_id_str).expect("Invalid Program ID");
        info!("Solana RPC Client initialized for program {}", program_id);
        Self { rpc, program_id }
    }

    pub fn current_slot(&self) -> Option<u64> {
        self.rpc.get_slot().ok()
    }

    pub fn job_pda(&self, job_id: u64) -> Pubkey {
        Pubkey::find_program_address(&[b"job", &job_id.to_le_bytes()], &self.program_id).0
    }

    pub fn vault_pda(&self) -> Pubkey {
        Pubkey::find_program_address(&[b"vault"], &self.program_id).0
    }

    pub fn verify_job_escrow(&self, job_id: u64, required_amount: u64) -> bool {
        let job_pda = self.job_pda(job_id);
        info!("Querying Solana Devnet for ComputeJob PDA: {}", job_pda);

        let account_data = match self.rpc.get_account_data(&job_pda) {
            Ok(data) if data.len() > 8 => data,
            Ok(_) => {
                warn!("ComputeJob PDA {} account data too short", job_pda);
                return false;
            }
            Err(e) => {
                warn!("ComputeJob PDA {} not funded on-chain: {}", job_pda, e);
                return false;
            }
        };

        let job_state = match ComputeJob::try_from_slice(&account_data[8..]) {
            Ok(state) => state,
            Err(e) => {
                error!("Failed to deserialize ComputeJob PDA: {}", e);
                return false;
            }
        };

        if job_state.is_completed {
            warn!("Job {} is already marked completed on-chain", job_id);
            return false;
        }
        if job_state.escrowed_amount < required_amount {
            warn!(
                "Insufficient escrow on-chain: found {}, required {}",
                job_state.escrowed_amount, required_amount
            );
            return false;
        }

        info!("On-chain escrow verified ({} lamports/units)", job_state.escrowed_amount);
        true
    }

    pub fn register_node(
        &self,
        operator_keypair: &Keypair,
        benchmark_score: u64,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let (node_pda, _bump) = Pubkey::find_program_address(
            &[b"node", operator_keypair.pubkey().as_ref()],
            &self.program_id,
        );

        let mut instruction_data = Vec::with_capacity(16);
        instruction_data.extend_from_slice(&IX_REGISTER_NODE);
        instruction_data.extend_from_slice(&benchmark_score.to_le_bytes());

        let instruction = Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(operator_keypair.pubkey(), true),
                AccountMeta::new(node_pda, false),
                AccountMeta::new_readonly(Pubkey::from_str("11111111111111111111111111111111").unwrap(), false),
            ],
            data: instruction_data,
        };

        let recent_blockhash = self.rpc.get_latest_blockhash()?;
        let transaction = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&operator_keypair.pubkey()),
            &[operator_keypair],
            recent_blockhash,
        );

        let signature = self.rpc.send_and_confirm_transaction(&transaction)?;
        info!("Node registered on Solana Devnet. Tx: {}", signature);
        Ok(signature.to_string())
    }

    pub fn settle_job(
        &self,
        master_node: &Keypair,
        job_id: u64,
        worker_token_account: &Pubkey,
        zk_proof: &[u8],
    ) -> Result<String, Box<dyn std::error::Error>> {
        let job_pda = self.job_pda(job_id);
        let vault_pda = self.vault_pda();
        let token_program = Pubkey::from_str(SPL_TOKEN_PROGRAM_ID)?;

        // Anchor Borsh encoding: 8-byte discriminator + u64 job_id + Vec<u8> (u32 len + bytes)
        let mut instruction_data = Vec::with_capacity(20 + zk_proof.len());
        instruction_data.extend_from_slice(&IX_SETTLE_JOB);
        instruction_data.extend_from_slice(&job_id.to_le_bytes());
        instruction_data.extend_from_slice(&(zk_proof.len() as u32).to_le_bytes());
        instruction_data.extend_from_slice(zk_proof);

        let instruction = Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(master_node.pubkey(), true),
                AccountMeta::new(job_pda, false),
                AccountMeta::new(vault_pda, false),
                AccountMeta::new(*worker_token_account, false),
                AccountMeta::new_readonly(token_program, false),
            ],
            data: instruction_data,
        };

        let recent_blockhash = self.rpc.get_latest_blockhash()?;
        let transaction = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&master_node.pubkey()),
            &[master_node],
            recent_blockhash,
        );

        let signature = self.rpc.send_and_confirm_transaction(&transaction)?;
        info!("Job {} settled on Solana Devnet. Tx: {}", job_id, signature);
        Ok(signature.to_string())
    }
}
