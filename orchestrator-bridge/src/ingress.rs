use axum::{extract::State, routing::post, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use tracing::{error, info};

use crate::enclave_bridge::dispatch_job_to_enclave;
use crate::settlement::SettlementEngine;
use crate::solana_rpc::{ArcadiaChainClient, DEFAULT_PROGRAM_ID};
use crate::task_splitter::{JobManifest, TaskSplitter};

#[derive(Deserialize, Debug)]
pub struct IncomingJobRequest {
    pub job_id: String,
    pub workload_type: String,
    pub payload: Value,
}

#[derive(Serialize)]
pub struct JobResponse {
    pub status: String,
    pub message: String,
    pub program_id: String,
    pub job_pda: String,
    pub escrow_verified: bool,
    pub solana_slot: Option<u64>,
    pub tx_signature: Option<String>,
}

#[derive(Clone)]
pub struct AppState {
    pub splitter: Arc<TaskSplitter>,
    pub chain: Arc<ArcadiaChainClient>,
    pub settlement: Arc<SettlementEngine>,
}

pub async fn start_server(splitter: Arc<TaskSplitter>, port: u16) {
    let program_id = std::env::var("ARCADIA_PROGRAM_ID")
        .unwrap_or_else(|_| DEFAULT_PROGRAM_ID.to_string());
    let chain = Arc::new(ArcadiaChainClient::new(&program_id));
    let settlement = Arc::new(SettlementEngine::from_env_or_default(&program_id));

    let state = AppState {
        splitter,
        chain,
        settlement,
    };

    let app = Router::new()
        .route("/api/v1/jobs/submit", post(handle_submit_job))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let address = format!("0.0.0.0:{}", port);
    info!("Arcadia Ingress API listening on {}", address);

    let listener = match tokio::net::TcpListener::bind(&address).await {
        Ok(l) => l,
        Err(e) => {
            error!("Failed to bind TCP listener to {}: {}", address, e);
            return;
        }
    };

    if let Err(e) = axum::serve(listener, app).await {
        error!("Axum server terminated with error: {}", e);
    }
}

#[axum::debug_handler]
async fn handle_submit_job(
    State(state): State<AppState>,
    Json(request): Json<IncomingJobRequest>,
) -> Json<JobResponse> {
    info!("HTTP POST received for Job ID: {}", request.job_id);

    let program_id_str = state.chain.program_id.to_string();
    let vm_id = request.job_id.parse::<u64>().unwrap_or(9999);
    let job_pda_str = state.chain.job_pda(vm_id).to_string();

    // Query live Solana Devnet slot & verify on-chain ComputeJob PDA escrow if funded
    let chain_check = state.chain.clone();
    let (solana_slot, escrow_verified) = tokio::task::spawn_blocking(move || {
        let slot = chain_check.current_slot();
        let verified = chain_check.verify_job_escrow(vm_id, 1);
        (slot, verified)
    })
    .await
    .unwrap_or((None, false));

    let manifest = JobManifest {
        job_id: request.job_id.clone(),
        workload_type: request.workload_type,
        input_data: request.payload.clone(),
    };

    if let Err(e) = state.splitter.handle_job(&manifest).await {
        error!("HTTP Routing failed for job {}: {}", request.job_id, e);
        return Json(JobResponse {
            status: "error".to_string(),
            message: format!("Failed to route job: {}", e),
            program_id: program_id_str,
            job_pda: job_pda_str,
            escrow_verified,
            solana_slot,
            tx_signature: None,
        });
    }

    let rootfs_cid = request
        .payload
        .get("rootfs_cid")
        .and_then(|v| v.as_str())
        .unwrap_or("default_worker_image");
    let rootfs_path = format!("/tmp/arcadia/workloads/{}.img", rootfs_cid);

    match dispatch_job_to_enclave(vm_id, &rootfs_path).await {
        Ok(dispatched_id) => {
            // If escrow PDA is funded on-chain and a worker SPL token account is supplied, execute settle_job on Devnet
            let worker_ata = request
                .payload
                .get("worker_token_account")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());

            let tx_signature = if escrow_verified {
                if let Some(ata) = worker_ata {
                    let settlement = state.settlement.clone();
                    let proof = format!("attestation:{}", dispatched_id).into_bytes();
                    tokio::task::spawn_blocking(move || {
                        settlement.release_escrow(dispatched_id, &ata, &proof).ok()
                    })
                    .await
                    .unwrap_or(None)
                } else {
                    None
                }
            } else {
                None
            };

            info!(
                "Bridged to arcadia-init (enclave={}) | Devnet slot={:?} | escrow_verified={}",
                dispatched_id, solana_slot, escrow_verified
            );

            Json(JobResponse {
                status: "success".to_string(),
                message: format!("Job routed successfully and enclave {} booting", dispatched_id),
                program_id: program_id_str,
                job_pda: job_pda_str,
                escrow_verified,
                solana_slot,
                tx_signature,
            })
        }
        Err(e) => {
            error!("Failed to reach arcadia-init daemon via socket for job {}: {}", request.job_id, e);
            Json(JobResponse {
                status: "partial_error".to_string(),
                message: format!("Job split successfully, but enclave dispatch failed: {}", e),
                program_id: program_id_str,
                job_pda: job_pda_str,
                escrow_verified,
                solana_slot,
                tx_signature: None,
            })
        }
    }
}
