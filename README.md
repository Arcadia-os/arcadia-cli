# Arcadia CLI, Desktop Shell & Orchestrator Bridge

Node daemon, Tauri v2 desktop shell, Sway desktop packaging, and multi-chain orchestrator bridge for **Arcadia OS**.

## Multi-Repo Architecture

| Repository | Role | Key Components |
| :--- | :--- | :--- |
| **`Arcadia-os/arcadia`** | Core OS, Hypervisor & ISO Build | `core/` (KVM, cgroups, XDP/GPU-direct, TEE), `vendor/agent-isolate/`, `arcadia-os-build/` |
| **`Arcadia-os/arcadia-cli`** | Node Daemon, Tauri Shell & Desktop | `src/` (node CLI), `panel-tauri/` (Tauri v2), `panel/` (web UI), `orchestrator-bridge/`, `packaging/live-build/` |
| **`Arcadia-os/amm`** | Compute Market & Worker | `arcadia_amm/` (Solana Anchor program), `arcadia-worker/` (KVM sandbox + ZK prover) |
| **`Arcadia-os/arcadia-console`** | Public Web Portal | React/Vite browser console for enclave and sandbox management |

## Repository Structure

- `src/` — Node CLI daemon, identity, TLS, supervisor, and benchmarks
- `panel-tauri/` — Tauri v2 desktop application shell
- `panel/` — Rust-rendered local control panel and TypeScript dashboard
- `orchestrator-bridge/` — gRPC bridge connecting local enclaves to Solana/EVM settlement
- `ebpf/` & `enclave/` — XDP packet filtering, namespaces, and enclave scoring
- `packaging/` — Calamares installer scripts and Debian live-build configs for Sway + greetd

## Build Commands

- Build workspace crates: `cargo build --workspace`
- Build Tauri desktop shell: `cd panel-tauri && cargo tauri build`
