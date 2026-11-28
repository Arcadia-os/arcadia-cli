use sha2::{Sha256, Digest};
use std::collections::HashMap;
use tracing::{info, warn, error};

/// Placeholder for Partner 1's Month 4 SGX/SEV Hardware Attestation
pub struct TeeQuote {
    pub signature: Vec<u8>,
    pub is_valid: bool, 
}

pub struct ArcadiaStacker {
    // Tracks consecutive cryptographic failures per node ID (The Consensus Trap)
    node_strikes: HashMap<String, u8>,
}

impl ArcadiaStacker {
    pub fn new() -> Self {
        Self {
            node_strikes: HashMap::new(),
        }
    }

    /// Hashes a single chunk of data (e.g., a 500MB AI matrix slice)
    pub fn hash_chunk(data: &[u8]) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hasher.finalize().to_vec()
    }

    /// The Zero-Trust State Machine: Verifies Data + TEE Hardware Attestation
    pub fn verify_and_handle_chunk(
        &mut self, 
        worker_id: &str, 
        expected_hash: &[u8], 
        received_data: &[u8],
        tee_quote: Option<&TeeQuote> // Partner 1's hardware proof
    ) -> Result<(), String> {
        
        info!("Verifying payload and TEE quote from {}", worker_id);

        // PILLAR A: Hardware Attestation (The Trapwire)
        let hardware_breached = match tee_quote {
            Some(quote) => !quote.is_valid,
            None => true, // No quote = automatic breach
        };

        if hardware_breached {
            error!(" CRITICAL: Node {} failed TEE Attestation. Hardware sandbox bypassed!", worker_id);
            // Trigger Solana AMM to instantly slash Bob's collateral
            return Err("HARD_FAILURE_SLASH_NODE".to_string());
        }

        // PILLAR B: Cryptographic Hash Check
        let actual_hash = Self::hash_chunk(received_data);
        
        if expected_hash == actual_hash.as_slice() {
            info!(" Chunk verified successfully. Hashes match. TEE is clean.");
            // Reset strikes on a perfectly executed job
            self.node_strikes.insert(worker_id.to_string(), 0);
            Ok(())
        } else {
            // The hash is bad, but the hardware quote is valid.
            // This means the GPU glitched natively, OR they found a zero-day exploit.
            // We use Deterministic Consensus (Strikes) to find out.
            let strikes = self.node_strikes.entry(worker_id.to_string()).or_insert(0);
            *strikes += 1;

            if *strikes >= 3 {
                error!(" CRITICAL: Node {} returned bad hashes 3 times despite clean TEEs. Statistical anomaly. Malicious intent suspected.", worker_id);
                Err("HARD_FAILURE_SLASH_NODE".to_string())
            } else {
                warn!("Hash mismatch for Node {}. TEE is valid (Likely Hardware Glitch). Strike {}/3. Re-queuing chunk.", worker_id, strikes);
                // Silently route the job to another node so the buyer isn't delayed
                Err("SOFT_FAILURE_REQUEUE".to_string())
            }
        }
    }
}