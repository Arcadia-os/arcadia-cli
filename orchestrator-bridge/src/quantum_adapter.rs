use reqwest::{Client, header};
use serde_json::{json, Value};
use std::error::Error;
use tracing::{info, error};

pub struct QuantumAdapter {
    http_client: Client,
    ibm_api_key: String,
    ibm_crn: String,
    ionq_api_key: String,
}

impl QuantumAdapter {
    pub fn new(ibm_key: &str, ibm_crn: &str, ionq_key: &str) -> Self {
        Self {
            http_client: Client::new(),
            ibm_api_key: ibm_key.to_string(),
            ibm_crn: ibm_crn.to_string(),
            ionq_api_key: ionq_key.to_string(),
        }
    }

    pub async fn dispatch_to_qpu(&self, provider: &str, circuit_data: &Value) -> Result<Value, Box<dyn Error>> {
        match provider {
            "ibm" => self.dispatch_ibm_quantum(circuit_data).await,
            "ionq" => self.dispatch_ionq(circuit_data).await,
            _ => Err("Unsupported Quantum Provider".into()),
        }
    }

    async fn dispatch_ibm_quantum(&self, circuit_data: &Value) -> Result<Value, Box<dyn Error>> {
        info!("🌌 Routing circuit to IBM Quantum Network...");
        
        let ibm_endpoint = "https://quantum.cloud.ibm.com/api/v1/jobs";
        
        let response = self.http_client.post(ibm_endpoint)
            .header(header::AUTHORIZATION, format!("Bearer {}", self.ibm_api_key))
            .header("Service-CRN", &self.ibm_crn)
            .header("IBM-API-Version", "2026-04-15")
            .header(header::CONTENT_TYPE, "application/json")
            .json(&json!({
                "program_id": "sampler", 
                "backend": "ibm_brisbane", 
                "params": [circuit_data]
            }))
            .send()
            .await?;

        if response.status().is_success() {
            let result = response.json::<Value>().await?;
            info!("✅ IBM Quantum execution successful.");
            Ok(result)
        } else {
            error!("❌ IBM API Error: {}", response.status());
            Err("IBM API execution failed".into())
        }
    }

    async fn dispatch_ionq(&self, circuit_data: &Value) -> Result<Value, Box<dyn Error>> {
        info!("⚛️ Routing circuit to IonQ Cloud...");
        let ionq_endpoint = "https://api.ionq.co/v0.3/jobs";
        
        let response = self.http_client.post(ionq_endpoint)
            .header(header::AUTHORIZATION, format!("apiKey {}", self.ionq_api_key))
            .header(header::CONTENT_TYPE, "application/json")
            .json(&json!({
                "target": "qpu.aria-1",
                "shots": 4000,
                "circuit": circuit_data
            }))
            .send()
            .await?;

        if response.status().is_success() {
            let result = response.json::<Value>().await?;
            info!("✅ IonQ execution successful.");
            Ok(result)
        } else {
            error!("❌ IonQ API Error: {}", response.status());
            Err("IonQ API execution failed".into())
        }
    }
}