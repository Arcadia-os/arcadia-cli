#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PARENT_DIR="$(dirname "$ROOT_DIR")"
WORKER_DIR="$PARENT_DIR/amm/arcadia-worker"
BRIDGE_DIR="$ROOT_DIR/orchestrator-bridge"

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
}
trap cleanup EXIT

echo "==> Building orchestrator-bridge and arcadia-worker..."
cargo build --manifest-path "$BRIDGE_DIR/Cargo.toml"
if [ -f "$WORKER_DIR/Cargo.toml" ]; then
  cargo build --manifest-path "$WORKER_DIR/Cargo.toml"
  "$WORKER_DIR/target/debug/arcadia-worker" >/tmp/arcadia-worker.log 2>&1 &
  PIDS+=($!)
  sleep 1
fi

"$BRIDGE_DIR/target/debug/arcadia-orchestrator" >/tmp/arcadia-bridge.log 2>&1 &
PIDS+=($!)

echo "==> Waiting for ingress HTTP API on http://127.0.0.1:8080 ..."
for i in $(seq 1 20); do
  if curl -s -o /dev/null http://127.0.0.1:8080/api/v1/jobs/submit; then
    break
  fi
  sleep 0.5
done

echo "==> Submitting compute job (simulating arcadia-console dispatch)..."
RESPONSE=$(curl -s -X POST http://127.0.0.1:8080/api/v1/jobs/submit \
  -H "Content-Type: application/json" \
  -d '{"job_id":"1042","workload_type":"microvm_compute","payload":{"rootfs_cid":"worker","task":"hello","vcpus":4,"memory_mib":2048}}')

echo "==> Ingress & Settlement Response:"
echo "$RESPONSE"
