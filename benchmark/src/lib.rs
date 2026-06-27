// ============================================================================
// arcadia-cli  —  lib.rs
// Hardware prober, network benchmark, flags courier, enclave trigger,
// lifecycle orchestrator, broadcaster, and the BenchmarkArgs / run_engine
// integration point for the parent CLI.
//
// Integration: your existing CLI wires in via:
//   Benchmark(benchmark::BenchmarkArgs) => benchmark::run_engine(&args)
//
// Node ID: read from ~/.arcadia/config.toml (same as existing code).
// Passed into the enclave via HardwareHints so it is embedded in the
// signed AttestedNodePayload — tamper-evident even though it originates
// on disk.
//
// TEE Integration Note: the enclave trigger (trigger_enclave()) is a stub.
// Replace it with the platform SDK call that initialises the enclave binary
// and maps the shared memory fd into its address space.
// ============================================================================

pub mod ipc;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
//use std::sync::{Arc, Mutex};
use std::thread;

use clap::Args;
use console::style;
use indicatif::{ProgressBar, ProgressStyle};
use serde::{Deserialize, Serialize};

use ipc::{
    HardwareHints, RestrictedCommand, SharedMemory,
    STATE_ENCLAVE_DONE, STATE_ENCLAVE_ERROR,
    // FLAG_* constants referenced in ipc.rs — used by enclave token verification
};

// ── GPU Vendor IDs ────────────────────────────────────────────────────────────
// Must match arcadia-enclave/src/benchmark.rs

const GPU_VENDOR_NVIDIA: u32 = 0x10DE;
const GPU_VENDOR_AMD: u32    = 0x1002;
const GPU_VENDOR_INTEL: u32  = 0x8086;
const GPU_VENDOR_NONE: u32   = 0x0000;

// ── CLI Arguments ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Default, Args)]
pub struct BenchmarkArgs {
    /// Output results strictly as a JSON payload and save to disk.
    /// All other output is suppressed. Safe for operator self-inspection —
    /// this output has no effect on the node's on-chain score.
    #[arg(long)]
    pub json_only: bool,

    /// Suppress terminal progress bars and UI decorations.
    #[arg(long)]
    pub quiet_mode: bool,

    /// Minimum required score threshold (out of 80, TEE-attested portion).
    /// Node exits with code 1 if the final score is below this value.
    #[arg(long, default_value = "50.0")]
    pub min_score_threshold: Option<f64>,

    /// Target directory for JSON output when --json-only is active.
    /// Defaults to ~/.arcadia/node_state.json.
    #[arg(long)]
    pub output_scope: Option<OutputScope>,

    /// Administrator-issued restricted command token (hex-encoded, 256 chars).
    /// Contains cryptographically signed flags (--cpu-only, --fast-mode, etc).
    /// Produced off-machine by an Arcadia administrator. The token is written
    /// into the enclave's RestrictedCommand segment without local validation —
    /// the enclave verifies the Ed25519 signature against MASTER_PUBLIC_KEY.
    #[arg(long)]
    pub restricted_token: Option<String>,
}

#[derive(Debug, Clone, clap::ValueEnum)]
pub enum OutputScope {
    Home,
    Tmp,
    Cwd,
}

// ── Node State Payload ────────────────────────────────────────────────────────
// The final combined payload submitted to the Arcadia network and optionally
// written to disk on --json-only. Combines the TEE-attested 80-point score
// with the host-measured 13-point network score.

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NodeStatePayload {
    pub node_id:            String,
    pub timestamp:          i64,
    pub hardware_profile:   String,

    /// TEE-attested score out of 80 (one decimal place, e.g. 72.5).
    pub tee_score:          f64,

    /// Host-measured network latency score out of 13.
    pub network_score:      f64,

    /// Raw network latency in milliseconds.
    pub network_latency_ms: f64,

    /// Score breakdown from the enclave: [cpu, gpu, ram] each decoded.
    pub score_breakdown: ScoreBreakdown,

    /// Raw telemetry from the enclave.
    pub telemetry: HardwareTelemetry,

    /// Whether the payload was signed with the TEE stub (not real hardware key).
    /// Always true until TEE SDK signing is wired in.
    pub stub_signed: bool,

    /// Hex-encoded hardware signature from the enclave.
    pub hardware_signature: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ScoreBreakdown {
    pub cpu_pts: f64,
    pub gpu_pts: f64,
    pub ram_pts: f64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HardwareTelemetry {
    pub cpu_gflops:          f64,
    pub mem_bandwidth_gbs:   f64,
    pub gpu_baseline_score:  f64,
    pub gpu_vendor_id:       u32,
    pub cpu_core_count:      u32,
    pub cpu_clock_mhz:       u32,
}

// ── Config ────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct ArcadiaConfig {
    node_id: String,
}

// ── Main Entry Point ──────────────────────────────────────────────────────────

/// Main entry point called by the parent CLI's Benchmark subcommand.
/// Orchestrates the full benchmark flow:
///   1. Read node ID from config
///   2. Probe hardware
///   3. Parse restricted token (if any)
///   4. Allocate shared memory
///   5. Write hints + command into buffer
///   6. Trigger enclave + measure network in parallel
///   7. Extract signed payload
///   8. Combine + broadcast (or write to disk on --json-only)
pub fn run_engine(args: &BenchmarkArgs) -> Result<(), Box<dyn std::error::Error>> {
    if !args.json_only && !args.quiet_mode {
        println!("{}", style("[✦] Arcadia Hardware Benchmarking Engine Initializing...").cyan().bold());
    }

    // ── Step 1: Read node ID ──────────────────────────────────────────────
    let node_id_str = read_node_id()?;
    // Convert to 32-byte fixed array for the IPC boundary.
    // Node IDs longer than 32 bytes are truncated; shorter are zero-padded.
    let node_id_bytes = node_id_to_bytes(&node_id_str);

    // ── Step 2: Probe hardware ────────────────────────────────────────────
    let pb = make_spinner(args, "Probing hardware...");
    let hints = probe_hardware();
    if !args.json_only && !args.quiet_mode {
        if let Some(ref p) = pb { p.set_message("Hardware discovery complete."); }
    }

    // ── Step 3: Parse restricted token ───────────────────────────────────
    let command = parse_restricted_token(args.restricted_token.as_deref())?;

    // ── Step 4: Allocate shared memory ───────────────────────────────────
    if let Some(ref p) = pb { p.set_message("Allocating secure shared memory..."); }
    let mut shm = SharedMemory::create()
        .map_err(|e| format!("Failed to allocate shared memory: {}", e))?;

    // ── Step 5: Write hints + command into buffer ─────────────────────────
    shm.write_hints(&hints);
    shm.write_command(&command);

    // ── Step 6: Trigger enclave + measure network concurrently ───────────
    if let Some(ref p) = pb { p.set_message("Triggering secure enclave..."); }

    // Signal enclave ready — enclave begins reading and benchmarking.
    shm.buffer().write_state(ipc::STATE_ENCLAVE_READY);

    // Spawn network benchmark on a separate thread so it runs while
    // the enclave is working. We don't block the main thread waiting
    // for network results — they arrive just in time for the broadcast.
    let network_handle = thread::spawn(|| measure_network_latency());

    // Trigger the enclave execution.
    // TEE Integration Note: replace this stub with the platform SDK call
    // that initialises the enclave binary and maps the shared memory fd.
    trigger_enclave(&mut shm, &node_id_bytes);

    // Poll for enclave completion.
    if let Some(ref p) = pb { p.set_message("Awaiting enclave benchmark completion..."); }
    let enclave_result = poll_for_completion(&shm);

    // Collect network result (it should be done by now).
    let network_latency_ms = network_handle
        .join()
        .unwrap_or(150.0); // Default penalty if thread panicked

    if let Some(ref p) = pb { p.finish_and_clear(); }

    // ── Step 7: Handle enclave errors ────────────────────────────────────
    if let Err(e) = enclave_result {
        if !args.quiet_mode {
            eprintln!("{} Enclave error: {}", style("ERROR:").red().bold(), e);
        }
        return Err(e.into());
    }

    // ── Step 8: Extract signed payload ───────────────────────────────────
    let attested = shm.read_payload();

    // ── Step 9: Calculate network score (13 pts) ─────────────────────────
    let network_score = calculate_network_score(network_latency_ms);

    // ── Step 10: Assemble final combined payload ──────────────────────────
    let profile_str = if attested.node_profile == 1 { "GPU-Bound" } else { "CPU-Bound" };
    let tee_score   = attested.decoded_score();

    let state_payload = NodeStatePayload {
        node_id:            node_id_str.clone(),
        timestamp:          chrono::Utc::now().timestamp(),
        hardware_profile:   profile_str.to_string(),
        tee_score,
        network_score,
        network_latency_ms,
        score_breakdown: ScoreBreakdown {
            cpu_pts: attested.score_breakdown[0] as f64 / 10.0,
            gpu_pts: attested.score_breakdown[1] as f64 / 10.0,
            ram_pts: attested.score_breakdown[2] as f64 / 10.0,
        },
        telemetry: HardwareTelemetry {
            cpu_gflops:         attested.cpu_gflops_x1000 as f64 / 1000.0,
            mem_bandwidth_gbs:  attested.mem_bandwidth_x100 as f64 / 100.0,
            gpu_baseline_score: attested.gpu_score_x100 as f64 / 100.0,
            gpu_vendor_id:      attested.gpu_vendor_confirmed,
            cpu_core_count:     hints.cpu_core_count,
            cpu_clock_mhz:      hints.cpu_clock_mhz,
        },
        stub_signed:        attested.is_stub_signed(),
        hardware_signature: hex::encode(attested.hardware_signature),
    };

    // ── Step 11: Output routing ───────────────────────────────────────────
    if args.json_only {
        // Write to disk — only case where disk is touched.
        let target = resolve_output_path(&args.output_scope);
        save_state_atomically(&target, &state_payload)?;
        println!("{}", serde_json::to_string_pretty(&state_payload)?);
    } else {
        // Broadcast directly to Arcadia network — nothing written to disk.
        broadcast_to_network(&state_payload, args.quiet_mode)?;

        if !args.quiet_mode {
            print_summary(&state_payload, attested.error_code);
        }
    }

    // ── Step 12: Score threshold gate ────────────────────────────────────
    if let Some(threshold) = args.min_score_threshold {
        if tee_score < threshold {
            if !args.quiet_mode {
                eprintln!(
                    "{} TEE score {:.1} failed minimum threshold ({:.1}). Rejecting node.",
                    style("CRITICAL:").red().bold(),
                    tee_score,
                    threshold
                );
            }
            std::process::exit(1);
        }
    }

    Ok(())
}

// ── Hardware Prober ───────────────────────────────────────────────────────────

/// Probe the local hardware using Linux kernel interfaces and build
/// the HardwareHints struct that will be written into shared memory
/// for the enclave to consume and cross-check against.
fn probe_hardware() -> HardwareHints {
    let mut hints = HardwareHints::zeroed();

    // CPU discovery via sysinfo 0.30 — traits no longer needed
    let mut sys = sysinfo::System::new_all();
    sys.refresh_cpu();
    sys.refresh_memory();

    hints.cpu_core_count = sys.cpus().len() as u32;
    hints.cpu_clock_mhz  = sys.cpus()
        .first()
        .map(|c| c.frequency() as u32)
        .unwrap_or(0);

    // GPU discovery via Linux DRM subsystem at /sys/class/drm/renderD*
    // Bypasses X11/Wayland — works on headless server nodes.
    if let Some(gpu) = probe_gpu_drm() {
        hints.gpu_vendor_id  = gpu.vendor_id;
        hints.gpu_vram_mb    = gpu.vram_mb;
        hints.is_gpu_node    = 1;

        // Copy GPU identity certificate into fixed buffer.
        // The cert is read from the vendor driver sysfs interface.
        let cert_len = gpu.identity_cert.len().min(512);
        hints.gpu_identity_cert[..cert_len]
            .copy_from_slice(&gpu.identity_cert[..cert_len]);
    }

    hints
}

struct GpuInfo {
    vendor_id:     u32,
    vram_mb:       u32,
    identity_cert: Vec<u8>,
}

/// Scan /sys/class/drm/renderD* for GPU devices.
/// Returns the first GPU found, or None if no GPU is present.
/// Bypasses display server dependencies — works fully headless.
fn probe_gpu_drm() -> Option<GpuInfo> {
    let drm_path = Path::new("/sys/class/drm");
    if !drm_path.exists() {
        return None;
    }

    // Iterate render nodes: renderD128, renderD129, etc.
    let entries = fs::read_dir(drm_path).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        if !name_str.starts_with("renderD") {
            continue;
        }

        let device_path = entry.path().join("device");

        // Read vendor ID from sysfs (hex string e.g. "0x10de")
        let vendor_id = read_sysfs_hex(&device_path.join("vendor"))
            .unwrap_or(GPU_VENDOR_NONE);

        if vendor_id == GPU_VENDOR_NONE {
            continue;
        }

        // Read VRAM — each vendor exposes this differently
        let vram_mb = read_vram_mb(vendor_id, &device_path);

        // Build a hardware identity fingerprint from stable sysfs identifiers.
        // This is what actually works on real hardware today across all vendors.
        // TEE Integration Note: replace with vendor attestation cert once
        // drivers expose it:
        //   NVIDIA H100+: /sys/class/drm/renderD*/device/gpu_attestation_cert
        //                 (requires nvidia-open-gpu-kernel-modules >= 525)
        //   AMD MI300+:   /sys/class/drm/renderD*/device/attestation_report
        //                 (requires amdgpu driver >= 6.1)
        //   Intel Gaudi:  via habanalabs driver attestation ioctl
        let identity_cert = build_gpu_identity_fingerprint(vendor_id, &device_path);

        return Some(GpuInfo { vendor_id, vram_mb, identity_cert });
    }

    None
}

/// Read GPU VRAM capacity in MB using vendor-specific sysfs paths.
///
/// Each vendor exposes VRAM differently on Linux:
///   AMD:    /sys/class/drm/renderD*/device/mem_info_vram_total  (bytes)
///   NVIDIA: /sys/class/drm/renderD*/device/resource0            (BAR0 size,
///           approximates VRAM — actual VRAM via nvidia-smi not available
///           in sysfs without the proprietary driver's procfs interface)
///           Fallback: parse /proc/driver/nvidia/gpus/*/information
///   Intel:  /sys/class/drm/renderD*/device/prelim_drm_i915_gem_memory_info
///           or /sys/class/drm/renderD*/device/tile0/gt0/lmem0/memory_info/size
fn read_vram_mb(vendor_id: u32, device_path: &Path) -> u32 {
    match vendor_id {
        GPU_VENDOR_AMD => {
            // AMD: direct sysfs exposure in bytes
            let bytes = read_sysfs_u64(&device_path.join("mem_info_vram_total"))
                .unwrap_or(0);
            (bytes / (1024 * 1024)) as u32
        }

        GPU_VENDOR_NVIDIA => {
            // NVIDIA: try /proc/driver/nvidia/gpus/*/information first
            // This is available with both open and proprietary drivers
            if let Some(mb) = read_nvidia_vram_proc() {
                return mb;
            }
            // Fallback: BAR0 resource size approximates VRAM on discrete GPUs
            // BAR0 is the primary memory-mapped IO region — on discrete NVIDIA
            // GPUs it maps directly to framebuffer memory
            let bar0_size = read_sysfs_u64(&device_path.join("resource0_size"))
                .or_else(|| {
                    // resource0_size may not exist; parse resource file instead
                    read_nvidia_bar0_from_resource(&device_path.join("resource"))
                })
                .unwrap_or(0);
            (bar0_size / (1024 * 1024)) as u32
        }

        GPU_VENDOR_INTEL => {
            // Intel discrete (Arc / Ponte Vecchio): lmem (local memory) size
            // Path varies by driver generation
            let lmem_paths = [
                device_path.join("tile0/gt0/lmem0/memory_info/size"),
                device_path.join("prelim_drm_i915_gem_memory_info"),
            ];
            for path in &lmem_paths {
                if let Some(bytes) = read_sysfs_u64(path) {
                    return (bytes / (1024 * 1024)) as u32;
                }
            }
            // Intel integrated: no dedicated VRAM — report 0
            0
        }

        _ => 0,
    }
}

/// Read NVIDIA VRAM from /proc/driver/nvidia/gpus/*/information.
/// This file is populated by the NVIDIA kernel module (both open and
/// proprietary) and contains "Video Memory: XXXXX MiB" entries.
fn read_nvidia_vram_proc() -> Option<u32> {
    let nvidia_gpus = Path::new("/proc/driver/nvidia/gpus");
    if !nvidia_gpus.exists() {
        return None;
    }

    for entry in fs::read_dir(nvidia_gpus).ok()?.flatten() {
        let info_path = entry.path().join("information");
        if let Ok(content) = fs::read_to_string(&info_path) {
            for line in content.lines() {
                // Line format: "Video Memory: 81920 MiB"
                if line.starts_with("Video Memory:") {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 3 {
                        if let Ok(mb) = parts[2].parse::<u32>() {
                            return Some(mb);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Parse BAR0 size from the PCI resource file for NVIDIA VRAM approximation.
/// The resource file has one line per BAR: "start end flags"
/// BAR0 is the first line.
fn read_nvidia_bar0_from_resource(resource_path: &Path) -> Option<u64> {
    let content = fs::read_to_string(resource_path).ok()?;
    let first_line = content.lines().next()?;
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() >= 2 {
        let start = u64::from_str_radix(parts[0].trim_start_matches("0x"), 16).ok()?;
        let end   = u64::from_str_radix(parts[1].trim_start_matches("0x"), 16).ok()?;
        if end > start {
            return Some(end - start + 1);
        }
    }
    None
}

/// Build a stable hardware identity fingerprint from sysfs identifiers.
///
/// Uses identifiers that are guaranteed to exist on all vendors via the
/// standard PCI sysfs interface, producing a stable per-device fingerprint:
///   - vendor      (e.g. 0x10de for NVIDIA)
///   - device      (PCI device ID — unique per GPU model)
///   - subsystem_vendor + subsystem_device (board manufacturer ID)
///   - Driver version where available (adds software stack context)
///   - VRAM size (physical characteristic, stable per device)
///
/// The fingerprint is SHA-256 hashed to produce a fixed 32-byte identity
/// that fits in the gpu_identity_cert buffer and is stable across reboots.
///
/// This is NOT a cryptographic attestation — it is a hardware fingerprint.
/// It tells the enclave "this is a specific physical GPU" but does not prove
/// the GPU is unmodified. Real attestation requires vendor SDK support noted
/// in the TEE Integration Notes above.
fn build_gpu_identity_fingerprint(vendor_id: u32, device_path: &Path) -> Vec<u8> {
    let mut components: Vec<String> = Vec::new();

    // PCI vendor ID
    components.push(format!("vendor:{:04x}", vendor_id));

    // PCI device ID (unique per GPU model/SKU)
    if let Some(device_id) = read_sysfs_hex(&device_path.join("device")) {
        components.push(format!("device:{:04x}", device_id));
    }

    // Subsystem vendor + device (board partner / OEM identifier)
    if let Some(ss_vendor) = read_sysfs_hex(&device_path.join("subsystem_vendor")) {
        components.push(format!("ss_vendor:{:04x}", ss_vendor));
    }
    if let Some(ss_device) = read_sysfs_hex(&device_path.join("subsystem_device")) {
        components.push(format!("ss_device:{:04x}", ss_device));
    }

    // PCI slot address — stable per physical slot on the motherboard
    if let Ok(link) = std::fs::read_link(device_path) {
        if let Some(slot) = link.file_name() {
            components.push(format!("slot:{}", slot.to_string_lossy()));
        }
    }

    // Vendor-specific stable identifiers
    match vendor_id {
        GPU_VENDOR_NVIDIA => {
            // NVIDIA GPU UUID from /proc/driver/nvidia/gpus/*/information
            // Format: "GPU UUID: GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
            if let Some(uuid) = read_nvidia_gpu_uuid() {
                components.push(format!("gpu_uuid:{}", uuid));
            }
            // Driver version
            if let Ok(ver) = fs::read_to_string("/proc/driver/nvidia/version") {
                if let Some(line) = ver.lines().next() {
                    components.push(format!("driver:{}", line.trim()));
                }
            }
        }
        GPU_VENDOR_AMD => {
            // AMD unique chip ID from sysfs
            if let Ok(uid) = fs::read_to_string(&device_path.join("unique_id")) {
                components.push(format!("unique_id:{}", uid.trim()));
            }
            // AMD serial number if exposed
            if let Ok(serial) = fs::read_to_string(&device_path.join("serial_number")) {
                let s = serial.trim();
                if !s.is_empty() && s != "0x0000000000000000" {
                    components.push(format!("serial:{}", s));
                }
            }
        }
        GPU_VENDOR_INTEL => {
            // Intel GT driver version
            if let Ok(ver) = fs::read_to_string(&device_path.join("drm_driver_version")) {
                components.push(format!("drm_ver:{}", ver.trim()));
            }
        }
        _ => {}
    }

    // SHA-256 hash the combined components into a fixed 32-byte fingerprint
    use sha2::{Digest, Sha256};
    let combined = components.join("|");
    let hash = Sha256::digest(combined.as_bytes());

    // Return as 64 bytes (hash repeated twice) to fill the cert buffer
    // meaningfully — the enclave checks for non-zero content
    let mut result = Vec::with_capacity(64);
    result.extend_from_slice(&hash);
    result.extend_from_slice(&hash);
    result
}

/// Read NVIDIA GPU UUID from /proc/driver/nvidia/gpus/*/information.
/// Format: "GPU UUID: GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
fn read_nvidia_gpu_uuid() -> Option<String> {
    let nvidia_gpus = Path::new("/proc/driver/nvidia/gpus");
    if !nvidia_gpus.exists() {
        return None;
    }
    for entry in fs::read_dir(nvidia_gpus).ok()?.flatten() {
        let info_path = entry.path().join("information");
        if let Ok(content) = fs::read_to_string(&info_path) {
            for line in content.lines() {
                if line.starts_with("GPU UUID:") {
                    return Some(line.split_whitespace().last()?.to_string());
                }
            }
        }
    }
    None
}

fn read_sysfs_hex(path: &Path) -> Option<u32> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim().trim_start_matches("0x");
    u32::from_str_radix(trimmed, 16).ok()
}

fn read_sysfs_u64(path: &Path) -> Option<u64> {
    let raw = fs::read_to_string(path).ok()?;
    raw.trim().parse::<u64>().ok()
}

// ── Restricted Token Parser ───────────────────────────────────────────────────

/// Parse the hex-encoded restricted token from the CLI argument into
/// a RestrictedCommand struct. The token is 256 hex chars = 128 bytes:
///   64 bytes command_payload + 64 bytes Ed25519 signature.
///
/// The host NEVER validates the token — it is written blindly into shared
/// memory. All verification happens inside the enclave against MASTER_PUBLIC_KEY.
fn parse_restricted_token(
    token_hex: Option<&str>,
) -> Result<RestrictedCommand, Box<dyn std::error::Error>> {
    let token_hex = match token_hex {
        Some(t) => t,
        None    => return Ok(RestrictedCommand::zeroed()), // No token — defaults apply
    };

    // Decode hex string to bytes
    let token_bytes = hex::decode(token_hex)
        .map_err(|e| format!("Invalid restricted token hex encoding: {}", e))?;

    if token_bytes.len() != 128 {
        return Err(format!(
            "Restricted token must be 128 bytes (256 hex chars), got {} bytes",
            token_bytes.len()
        ).into());
    }

    let mut command = RestrictedCommand::zeroed();
    command.command_payload.copy_from_slice(&token_bytes[..64]);
    command.signature.copy_from_slice(&token_bytes[64..128]);

    Ok(command)
}

// ── Enclave Trigger ───────────────────────────────────────────────────────────

/// Trigger the enclave binary to begin execution.
///
/// # TEE Integration Note
/// This is a STUB. Replace this function body with the TEE platform SDK
/// call that:
///   1. Loads the arcadia-enclave binary into encrypted memory pages
///   2. Maps the shared memory fd into the enclave's address space
///   3. Calls enclave_entry(buf_ptr, node_id) inside the enclave
///
/// Platform-specific SDK calls:
///   Intel SGX  → sgx_create_enclave() + ECALL to enclave_entry
///   AMD SEV    → sev_guest_ioctl() to launch measurement + execute
///   ARM TZ     → tee_client_invoke_command() via TEE Client API
///
/// For now, since we cannot run the real enclave in this environment,
/// the stub directly calls the enclave logic from the arcadia-enclave
/// crate to simulate end-to-end execution during development.
///
/// The shared memory contract (STATE_ENCLAVE_READY already set by caller,
/// stub sets STATE_ENCLAVE_DONE when complete) must be honoured.
fn trigger_enclave(shm: &mut SharedMemory, node_id: &[u8; 32]) {
    // STUB: In real TEE integration, remove this entire function body
    // and replace with the SDK call described above.
    //
    // The stub simulates the enclave completing by writing a zeroed
    // payload and setting STATE_ENCLAVE_DONE. This lets the full host
    // flow (lifecycle, network measurement, broadcasting, JSON output)
    // be tested before the real TEE is wired in.
    //
    // To test with real enclave logic during development, link against
    // arcadia-enclave and call arcadia_enclave::enclave_entry() directly.

    let _ = node_id; // Used by real enclave entry — suppress warning in stub

    // Simulate a brief enclave execution window.
    thread::sleep(Duration::from_millis(100));

    // Write a stub payload so the host flow has something to work with.
    // Real values come from the enclave in production.
    let stub_payload = ipc::AttestedNodePayload {
        timestamp_unix:       chrono::Utc::now().timestamp() as u64,
        node_profile:         0,
        total_score:          0, // Enclave computes real value
        score_breakdown:      [0u32; 3],
        cpu_gflops_x1000:     0,
        mem_bandwidth_x100:   0,
        gpu_score_x100:       0,
        gpu_vendor_confirmed: GPU_VENDOR_NONE,
        error_code:           0,
        // Stub sentinel signature
        hardware_signature:   {
            let mut sig = [0u8; 64];
            sig[0] = 0xDE; sig[1] = 0xAD; sig[2] = 0xBE; sig[3] = 0xEF;
            sig
        },
    };

    unsafe {
        std::ptr::write_volatile(
            &mut shm.buffer_mut().payload as *mut ipc::AttestedNodePayload,
            stub_payload,
        );
    }

    shm.buffer().write_state(STATE_ENCLAVE_DONE);
}

// ── Lifecycle Orchestrator ────────────────────────────────────────────────────

/// Poll the atomic state cursor until STATE_ENCLAVE_DONE or STATE_ENCLAVE_ERROR.
/// Returns Ok(()) on DONE, Err with the enclave error message on ERROR.
///
/// Uses a yielding spin-loop — not a busy spin. thread::yield_now() gives
/// up the CPU slice between checks, preventing the orchestrator from
/// consuming a full core while waiting.
fn poll_for_completion(shm: &SharedMemory) -> Result<(), String> {
    const TIMEOUT_SECS: u64 = 120; // 2 minute hard timeout
    let start = Instant::now();

    loop {
        match shm.buffer().read_state() {
            STATE_ENCLAVE_DONE  => return Ok(()),
            STATE_ENCLAVE_ERROR => {
                let msg = shm.buffer().read_error_message();
                return Err(if msg.is_empty() {
                    "Enclave reported an error but left no message".to_string()
                } else {
                    msg
                });
            }
            _ => {
                if start.elapsed().as_secs() > TIMEOUT_SECS {
                    return Err(format!(
                        "Enclave timed out after {} seconds", TIMEOUT_SECS
                    ));
                }
                thread::yield_now();
            }
        }
    }
}

// ── Network Benchmark ─────────────────────────────────────────────────────────

/// Measure network latency by pinging a public endpoint 3 times and
/// returning the average in milliseconds.
///
/// Runs concurrently with the enclave benchmark on a separate thread.
/// The result is combined with the TEE-attested score after both complete.
///
/// Known limitation: pings a hardcoded public IP (1.1.1.1). Air-gapped
/// or enterprise intranet nodes are penalised unfairly. Future work will
/// detect network isolation and apply a zeroized modifier instead.
fn measure_network_latency() -> f64 {
    let target = "https://1.1.1.1";
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(3))
        .danger_accept_invalid_certs(true) // 1.1.1.1 has no hostname cert
        .build();

    if let Ok(c) = client {
        let mut total_ms  = 0.0;
        let mut successes = 0;

        for _ in 0..3 {
            let start = Instant::now();
            if c.get(target).send().is_ok() {
                total_ms  += start.elapsed().as_secs_f64() * 1000.0;
                successes += 1;
            }
        }

        if successes > 0 {
            return total_ms / successes as f64;
        }
    }

    150.0 // Default penalty for isolated or unreachable networks
}

/// Normalise raw latency in milliseconds to a score out of 13.
/// Lower latency = higher score.
/// At 0ms  → 13 pts (theoretical max)
/// At 300ms → 0 pts
fn calculate_network_score(latency_ms: f64) -> f64 {
    let norm = (1.0 - (latency_ms / 300.0)).max(0.0).min(1.0);
    let score = norm * 13.0;
    // Round to one decimal place
    (score * 10.0).round() / 10.0
}

// ── Broadcaster ──────────────────────────────────────────────────────────────

/// Broadcast the final combined payload directly to the Arcadia network.
/// Nothing is written to disk in this path.
///
/// TEE Integration Note: Replace the stub below with the actual on-chain
/// submission call — smart contract interaction or validator API endpoint.
/// The payload includes the TEE hardware signature for on-chain verification.
fn broadcast_to_network(
    payload: &NodeStatePayload,
    quiet: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // STUB: Real implementation submits payload to the Arcadia smart contract
    // or validator layer via the network client initialised here.
    // The hardware_signature field allows on-chain verification.

    if !quiet {
        if payload.stub_signed {
            println!(
                "{}",
                style("  ⚠ Stub signature detected — real TEE signing not yet active.")
                    .yellow()
            );
        }
        println!(
            "{}",
            style("  ↳ [STUB] Payload broadcast to Arcadia network (broadcaster not yet wired in).")
                .dim()
        );
    }

    Ok(())
}

// ── Output Helpers ────────────────────────────────────────────────────────────

fn print_summary(payload: &NodeStatePayload, error_code: u32) {
    println!("\n{}", style(" Benchmark Complete!").green().bold());
    println!("    ↳ Profile:          {}", style(&payload.hardware_profile).yellow());
    println!("    ↳ TEE Score:        {} / 80.0", style(format!("{:.1}", payload.tee_score)).magenta().bold());
    println!("    ↳ Network Score:    {:.1} / 13.0  ({:.1} ms)", payload.network_score, payload.network_latency_ms);
    println!("    ↳ CPU:              {:.1} pts  ({:.3} GFLOPS)", payload.score_breakdown.cpu_pts, payload.telemetry.cpu_gflops);
    println!("    ↳ GPU:              {:.1} pts", payload.score_breakdown.gpu_pts);
    println!("    ↳ RAM:              {:.1} pts  ({:.2} GB/s)", payload.score_breakdown.ram_pts, payload.telemetry.mem_bandwidth_gbs);

    if error_code != 0 {
        println!(
            "    {} Enclave error code {} — see benchmark error constants.",
            style("⚠").yellow(),
            error_code
        );
    }

    if payload.stub_signed {
        println!(
            "    {} Stub signature active — real TEE signing not yet wired in.",
            style("⚠").yellow()
        );
    }
}

fn resolve_output_path(scope: &Option<OutputScope>) -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    match scope {
        Some(OutputScope::Tmp)  => PathBuf::from("/tmp").join("node_state.json"),
        Some(OutputScope::Cwd)  => std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("node_state.json"),
        Some(OutputScope::Home) | None =>
            Path::new(&home).join(".arcadia").join("node_state.json"),
    }
}

/// Atomically write the JSON payload to disk.
/// Uses tempfile + rename to prevent symlink race conditions and
/// ensure the file is never in a partial-write state.
fn save_state_atomically(
    target: &Path,
    payload: &NodeStatePayload,
) -> Result<(), Box<dyn std::error::Error>> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent)?;
    }

    let json = serde_json::to_string_pretty(payload)?;

    let mut tmp = tempfile::Builder::new()
        .prefix(".node_state_")
        .suffix(".json.tmp")
        .tempfile_in(parent)?;

    tmp.write_all(json.as_bytes())?;
    tmp.persist(target)
        .map_err(|e| e.error)?;

    Ok(())
}

// ── Node ID Helpers ───────────────────────────────────────────────────────────

fn read_node_id() -> Result<String, Box<dyn std::error::Error>> {
    let home = std::env::var("HOME")
        .map_err(|_| "Could not resolve HOME directory")?;
    let config_path = Path::new(&home).join(".arcadia").join("config.toml");

    if config_path.exists() {
        let content = fs::read_to_string(&config_path)?;
        let cfg = toml::from_str::<ArcadiaConfig>(&content)
            .map_err(|e| format!("Malformed config.toml: {}", e))?;
        Ok(cfg.node_id)
    } else {
        // NOTE: Anonymous nodes — discuss with partners whether to allow.
        // Payment routing requires a resolvable node identity.
        // For now: proceed with a placeholder so the benchmark can run.
        Ok("anonymous_node".to_string())
    }
}

/// Convert a node ID string to a fixed 32-byte array for the IPC boundary.
/// Strings longer than 32 bytes are truncated (UTF-8 safe).
/// Strings shorter than 32 bytes are zero-padded.
fn node_id_to_bytes(node_id: &str) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    let src = node_id.as_bytes();
    let len = src.len().min(32);
    bytes[..len].copy_from_slice(&src[..len]);
    bytes
}

// ── Spinner Helper ────────────────────────────────────────────────────────────

fn make_spinner(args: &BenchmarkArgs, msg: &str) -> Option<ProgressBar> {
    if args.json_only || args.quiet_mode {
        return None;
    }
    let p = ProgressBar::new_spinner();
    p.set_style(
        ProgressStyle::default_spinner()
            .template("{spinner:.cyan} {msg}")
            .unwrap()
    );
    p.set_message(msg.to_string());
    Some(p)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_id_to_bytes_short_is_padded() {
        let bytes = node_id_to_bytes("abc");
        assert_eq!(&bytes[..3], b"abc");
        assert!(bytes[3..].iter().all(|&b| b == 0));
    }

    #[test]
    fn node_id_to_bytes_exact_32() {
        let id = "a".repeat(32);
        let bytes = node_id_to_bytes(&id);
        assert_eq!(bytes, [b'a'; 32]);
    }

    #[test]
    fn node_id_to_bytes_truncates_over_32() {
        let id = "a".repeat(64);
        let bytes = node_id_to_bytes(&id);
        assert_eq!(bytes, [b'a'; 32]);
    }

    #[test]
    fn network_score_zero_latency_is_max() {
        let score = calculate_network_score(0.0);
        assert!((score - 13.0).abs() < 0.1);
    }

    #[test]
    fn network_score_300ms_is_zero() {
        let score = calculate_network_score(300.0);
        assert_eq!(score, 0.0);
    }

    #[test]
    fn network_score_150ms_is_half() {
        let score = calculate_network_score(150.0);
        assert!((score - 6.5).abs() < 0.1);
    }

    #[test]
    fn network_score_above_300ms_clamps_to_zero() {
        let score = calculate_network_score(999.0);
        assert_eq!(score, 0.0);
    }

    #[test]
    fn parse_restricted_token_none_returns_zeroed() {
        let cmd = parse_restricted_token(None).unwrap();
        assert!(cmd.command_payload.iter().all(|&b| b == 0));
        assert!(cmd.signature.iter().all(|&b| b == 0));
    }

    #[test]
    fn parse_restricted_token_wrong_length_errors() {
        let result = parse_restricted_token(Some("deadbeef"));
        assert!(result.is_err());
    }

    #[test]
    fn parse_restricted_token_invalid_hex_errors() {
        let bad_hex = "ZZ".repeat(128);
        let result  = parse_restricted_token(Some(&bad_hex));
        assert!(result.is_err());
    }

    #[test]
    fn parse_restricted_token_valid_parses_correctly() {
        // 128 bytes of known data as hex
        let token_bytes: Vec<u8> = (0u8..128).collect();
        let token_hex   = hex::encode(&token_bytes);
        let cmd         = parse_restricted_token(Some(&token_hex)).unwrap();
        assert_eq!(&cmd.command_payload[..], &token_bytes[..64]);
        assert_eq!(&cmd.signature[..],       &token_bytes[64..]);
    }

    #[test]
    fn shared_memory_create_and_drop() {
        // Verify shared memory is created and cleaned up without error.
        {
            let shm = SharedMemory::create();
            assert!(shm.is_ok(), "SharedMemory::create() should succeed");
            // shm drops here — file should be removed
        }
        let path = std::path::Path::new("/dev/shm/arcadia_ipc_buffer");
        assert!(!path.exists(), "Shared memory file should be removed on drop");
    }

    #[test]
    fn state_machine_transitions() {
        let mut shm = SharedMemory::create().unwrap();
        assert_eq!(shm.buffer().read_state(), 0); // STATE_IDLE
        shm.buffer().write_state(ipc::STATE_ENCLAVE_READY);
        assert_eq!(shm.buffer().read_state(), ipc::STATE_ENCLAVE_READY);
        shm.buffer().write_state(STATE_ENCLAVE_DONE);
        assert_eq!(shm.buffer().read_state(), STATE_ENCLAVE_DONE);
    }

    #[test]
    fn hints_round_trip_through_shared_memory() {
        let mut shm = SharedMemory::create().unwrap();
        let mut hints = HardwareHints::zeroed();
        hints.cpu_core_count = 16;
        hints.cpu_clock_mhz  = 3600;
        hints.gpu_vendor_id  = GPU_VENDOR_NVIDIA;
        hints.gpu_vram_mb    = 80 * 1024;
        hints.is_gpu_node    = 1;

        shm.write_hints(&hints);

        let read_back = unsafe {
            std::ptr::read_volatile(&shm.buffer().hints as *const HardwareHints)
        };

        assert_eq!(read_back.cpu_core_count, 16);
        assert_eq!(read_back.cpu_clock_mhz,  3600);
        assert_eq!(read_back.gpu_vendor_id,  GPU_VENDOR_NVIDIA);
        assert_eq!(read_back.gpu_vram_mb,    80 * 1024);
        assert_eq!(read_back.is_gpu_node,    1);
    }
}
