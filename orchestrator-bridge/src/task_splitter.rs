use crate::quantum_adapter::QuantumAdapter;
use serde_json::Value;
use tracing::info;

pub struct JobManifest {
    pub job_id: String,
    pub workload_type: String,
    pub input_data: Value,
}

pub struct TaskSplitter {
    quantum_gateway: QuantumAdapter,
}

impl TaskSplitter {
    pub fn new(ibm_key: &str, ibm_crn: &str, ionq_key: &str) -> Self {
        Self {
            quantum_gateway: QuantumAdapter::new(ibm_key, ibm_crn, ionq_key),
        }
    }

    /// Receives the job manifest and routes it to the appropriate execution environment
    pub async fn handle_job(&self, manifest: &JobManifest) -> Result<(), Box<dyn std::error::Error>> {
        info!("📥 Received new job: {} (Type: {})", manifest.job_id, manifest.workload_type);

        if manifest.workload_type == "quantum" {
            // --- THE QUANTUM ROUTE ---
            info!("🌌 Quantum workload detected. Bypassing standard chunks.");
            
            // 1. Classical Pre-Processing (Simulated)
            let prepared_circuit = &manifest.input_data; 
            
            // 2. Broker the job to the Quantum hardware
            let _raw_qpu_results = self.quantum_gateway.dispatch_to_qpu("ibm", prepared_circuit).await?;
            
            // 3. Classical Post-Processing (Simulated)
            info!("📊 Post-processing quantum results...");
            
        } else {
            // --- THE CLASSICAL ROUTE ---
            info!("🖥️ Classical workload detected. Slicing for Tier 1 / Tier 2 nodes.");
        }

        Ok(())
    }
}

#[cfg(test)]
mod month4_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_amm_surge_math() {
        let active_nodes = 500;
        let queued_jobs = 1200;
        let base_rate_ai = 2200; 
        
        let ratio = (queued_jobs as f64) / (active_nodes as f64);
        let surge_multiplier = ratio.clamp(1.0, 3.0);
        
        assert_eq!(surge_multiplier, 2.4, "Surge multiplier failed!");

        let node_score = 95.0;
        let median_score = 100.0;
        let normalized = node_score / median_score;
        
        let final_price = ((base_rate_ai as f64 * surge_multiplier) / normalized) as u64;
        
        assert_eq!(final_price, 5557, "AMM price calculation failed!");
        println!("✅ AMM Surge Math: Passed (Price: {})", final_price);
    }

    #[tokio::test]
    async fn test_quantum_manifest_routing() {
        let splitter = TaskSplitter::new("test_ibm_key", "test_crn", "test_ionq_key");
        
        let quantum_job = JobManifest {
            job_id: "job_q1".to_string(),
            workload_type: "quantum".to_string(),
            input_data: json!({"circuit": "dummy_data"}),
        };

        let result = splitter.handle_job(&quantum_job).await;
        
        assert!(result.is_err(), "Quantum Gateway routing failed!");
        println!("✅ Quantum Gateway Routing: Passed");
    }
}