use ethers::prelude::*;
use std::sync::Arc;
use tracing::{info, error};

// Standard ERC-20 ABI for USDC transfers
abigen!(
    ERC20,
    r#"[
        function transfer(address to, uint256 amount) external returns (bool)
        function balanceOf(address account) external view returns (uint256)
    ]"#,
);

pub struct EvmGateway {
    client: Arc<SignerMiddleware<Provider<Http>, LocalWallet>>,
    usdc_address: Address,
}

impl EvmGateway {
    pub async fn new(rpc_url: &str, private_key: &str, usdc_contract: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let provider = Provider::<Http>::try_from(rpc_url)?;
        
        let wallet: LocalWallet = private_key.parse()?;
        let chain_id = provider.get_chainid().await?.as_u64();
        let wallet = wallet.with_chain_id(chain_id);
        
        let client = Arc::new(SignerMiddleware::new(provider, wallet));
        let usdc_address = usdc_contract.parse::<Address>()?;

        Ok(Self {
            client,
            usdc_address,
        })
    }

    /// Triggers the release of ERC-20 USDC to the worker node on an EVM chain (e.g., Base or Arbitrum)
    pub async fn release_evm_escrow(&self, worker_wallet: &str, amount_wei: U256) -> Result<String, Box<dyn std::error::Error>> {
        info!("Initiating EVM settlement to: {}", worker_wallet);
        
        let to_address = worker_wallet.parse::<Address>()?;
        let contract = ERC20::new(self.usdc_address, self.client.clone());

        let tx = contract.transfer(to_address, amount_wei);
        
        match tx.send().await {
            Ok(pending_tx) => {
                let receipt = pending_tx.await?;
                if let Some(receipt) = receipt {
                    let tx_hash = format!("{:?}", receipt.transaction_hash);
                    info!("✅ EVM Settlement Complete. TxHash: {}", tx_hash);
                    Ok(tx_hash)
                } else {
                    Err("Transaction dropped from mempool".into())
                }
            }
            Err(e) => {
                error!("❌ EVM Settlement Failed: {}", e);
                Err(Box::new(e))
            }
        }
    }
}
#[cfg(test)]
mod evm_tests {
    use super::*;
    use ethers::types::U256;

    #[test]
    fn test_evm_address_parsing() {
        // A standard Ethereum address with mixed-case checksum
        let raw_wallet = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"; 
        
        let parsed_address = raw_wallet.parse::<Address>();
        assert!(parsed_address.is_ok(), "Failed to parse valid EVM address!");
        
        // Ethers-rs string formatting outputs lowercase. 
        // We match it against a lowercase version of the raw wallet.
        let addr = parsed_address.unwrap();
        assert_eq!(format!("{:?}", addr), raw_wallet.to_lowercase());
        
        println!("✅ EVM Address parsing strictly verified.");
    }

    #[test]
    fn test_wei_conversion_math() {
        // USDC has 6 decimals on EVM. 
        let usdc_amount: u64 = 50; 
        
        // Convert the standard integer to the massive U256 type
        let decimals = 6;
        let multiplier = U256::from(10_u64).pow(U256::from(decimals));
        let payout_in_wei = U256::from(usdc_amount) * multiplier;

        // FIXED: Use from_dec_str so ethers doesn't treat "50000000" as hexadecimal
        let expected_wei = U256::from_dec_str("50000000").unwrap();
        
        assert_eq!(payout_in_wei, expected_wei, "EVM decimal conversion math is flawed!");
        println!("✅ EVM U256 / USDC Decimal math strictly verified. (Payout: {})", payout_in_wei);
    }
}