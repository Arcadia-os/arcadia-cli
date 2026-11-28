#!/usr/bin/env bash
set -euo pipefail

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/arcadia-cargo-target}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PARENT_DIR="$(dirname "$ROOT_DIR")"

echo "==> [1/5] Checking arcadia-cli workspace (headless crates)..."
if [ "${CHECK_TAURI:-0}" = "1" ]; then
  cargo check --manifest-path "$ROOT_DIR/Cargo.toml" --workspace
else
  cargo check --manifest-path "$ROOT_DIR/Cargo.toml" --workspace --exclude arcadia-yield-dashboard
fi

echo "==> [2/5] Checking arcadia-cli/orchestrator-bridge..."
cargo check --manifest-path "$ROOT_DIR/orchestrator-bridge/Cargo.toml"

if [ -f "$PARENT_DIR/arcadia/Cargo.toml" ]; then
  echo "==> [3/5] Checking arcadia core workspace..."
  cargo check --manifest-path "$PARENT_DIR/arcadia/Cargo.toml" --workspace
fi

if [ -f "$PARENT_DIR/amm/arcadia-worker/Cargo.toml" ]; then
  echo "==> [4/5] Checking amm/arcadia-worker..."
  cargo check --manifest-path "$PARENT_DIR/amm/arcadia-worker/Cargo.toml"
fi

CONSOLE_DIR="${ARCADIA_CONSOLE_DIR:-$HOME/workspace/arcadia-react}"
if [ -f "$CONSOLE_DIR/package.json" ]; then
  echo "==> [5/5] Building arcadia-console..."
  npm --prefix "$CONSOLE_DIR" run build
fi

echo "ALL SMOKE CHECKS PASSED."
