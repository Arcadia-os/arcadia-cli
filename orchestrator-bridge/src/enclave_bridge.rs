use tokio::net::UnixStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use serde_json::json;

pub async fn dispatch_job_to_enclave(vm_id: u64, rootfs_path: &str) -> anyhow::Result<u64> {
    let socket_path = std::env::var("ARCADIA_SOCKET_PATH")
        .unwrap_or_else(|_| "/tmp/arcadia/sockets/orchestrator.sock".to_string());

    let mut stream = UnixStream::connect(&socket_path).await?;

    let spec = json!({
        "id": vm_id,
        "vcpus": 4,
        "memory_mib": 2048,
        "kernel": "/tmp/arcadia/kernel/bzImage",
        "rootfs": rootfs_path,
        "vsock_cid": vm_id + 3
    });

    let payload = serde_json::to_vec(&spec)?;
    stream.write_all(&payload).await?;
    stream.shutdown().await?;

    let mut response = String::new();
    stream.read_to_string(&mut response).await?;

    tracing::info!("Enclave response: {}", response);
    Ok(vm_id)
}
