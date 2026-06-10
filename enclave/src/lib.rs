// ============================================================================
// arcadia-enclave  —  lib.rs
// Entry point, shared IPC buffer layout, atomic state machine.
//
// This file is the compile-time contract between the host daemon and the
// enclave. The SharedIpcBuffer layout defined here MUST be byte-for-byte
// identical in arcadia-cli. Any change here is a breaking change that
// requires both binaries to be rebuilt and redeployed together.
//
// TEE Note: When integrated into the TEE container (SGX/SEV/TrustZone),
// the platform SDK supplies the panic handler and allocator. Until then
// we compile under std so the logic can be tested on the host.
// ============================================================================

pub mod benchmark;
pub mod crypto;
pub mod scoring;

use core::sync::atomic::{AtomicU32, Ordering};

// ── Atomic State Cursor Values ───────────────────────────────────────────────
//
// The state cursor is the only synchronisation primitive between host and
// enclave. Both sides poll it via sequentially-consistent atomic operations
// to enforce a strict happens-before relationship across the trust boundary.
// Relaxed ordering would allow CPU instruction reordering to corrupt reads.

/// Initial state on buffer allocation. Neither side is active.
pub const STATE_IDLE: u32 = 0;

/// Host sets this after writing HardwareHints into the buffer.
/// Enclave begins reading inputs and running benchmarks on seeing this.
pub const STATE_ENCLAVE_READY: u32 = 1;

/// Enclave sets this after writing the signed AttestedNodePayload.
/// Host begins extraction and on-chain broadcasting on seeing this.
pub const STATE_ENCLAVE_DONE: u32 = 2;

/// Enclave sets this if any unrecoverable error occurs during execution.
/// Host reads this to surface errors to the operator and abort broadcasting.
pub const STATE_ENCLAVE_ERROR: u32 = 3;

// ── Hardware Hints ───────────────────────────────────────────────────────────
//
// Written by the host hardware prober, read by the enclave.
// Used for:
//   1. Node classification (CPU-bound vs GPU-bound)
//   2. Anti-cheat cross-checking: the enclave measures actual execution
//      against these declared specs and rejects implausible discrepancies.
//
// #[repr(C)]: C-compatible memory layout. Required for shared memory safety.
// All fields are fixed-size primitives — no pointers, no slices, no fat refs.

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HardwareHints {
    /// Total physical CPU core count as reported by the host OS.
    pub cpu_core_count: u32,

    /// Maximum base clock speed in MHz as reported by the host OS.
    pub cpu_clock_mhz: u32,

    /// GPU vendor identifier from /sys/class/drm/renderD*.
    /// 0x10DE = NVIDIA, 0x1002 = AMD, 0x8086 = Intel, 0x0000 = no GPU.
    pub gpu_vendor_id: u32,

    /// Total VRAM capacity in megabytes as reported by the DRM subsystem.
    /// 0 if no GPU is present.
    pub gpu_vram_mb: u32,

    /// 1 = GPU-bound node (GPU present and identity verified),
    /// 0 = CPU-bound node.
    pub is_gpu_node: u32,

    /// GPU hardware identity certificate bytes from the vendor driver.
    /// The enclave verifies this against the known vendor root of trust.
    /// Fixed 512-byte buffer: zero-padded if the cert is shorter.
    pub gpu_identity_cert: [u8; 512],
}

impl HardwareHints {
    pub const fn zeroed() -> Self {
        Self {
            cpu_core_count: 0,
            cpu_clock_mhz: 0,
            gpu_vendor_id: 0,
            gpu_vram_mb: 0,
            is_gpu_node: 0,
            gpu_identity_cert: [0u8; 512],
        }
    }
}

// ── Restricted Command ───────────────────────────────────────────────────────
//
// Written by the host flags courier (blindly, without local validation).
// The enclave verifies the Ed25519 signature against MASTER_PUBLIC_KEY
// before honouring any flag. If the signature is invalid, all restricted
// flags are silently ignored and the benchmark runs with defaults.
//
// Token structure (administrator-signed off-machine):
//   [flags: 8 bytes][node_id: 32 bytes][expiry_unix: 8 bytes][padding: 16 bytes]
//   Total command payload: 64 bytes
//   Ed25519 signature over that payload: 64 bytes

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RestrictedCommand {
    /// The encoded flag set and parameters, signed by the administrator.
    /// Layout: [flags_u64: 8][node_id: 32][expiry_unix_u64: 8][padding: 16]
    pub command_payload: [u8; 64],

    /// Ed25519 signature (64 bytes) over command_payload.
    /// Produced off-machine by an Arcadia administrator.
    pub signature: [u8; 64],
}

impl RestrictedCommand {
    pub const fn zeroed() -> Self {
        Self {
            command_payload: [0u8; 64],
            signature: [0u8; 64],
        }
    }

    /// Decode the flags_u64 from the first 8 bytes of command_payload.
    pub fn flags(&self) -> u64 {
        u64::from_le_bytes(self.command_payload[0..8].try_into().unwrap_or([0u8; 8]))
    }

    /// Decode the target node_id (bytes 8..40 of command_payload).
    pub fn node_id(&self) -> &[u8] {
        &self.command_payload[8..40]
    }

    /// Decode the expiry unix timestamp from bytes 40..48.
    pub fn expiry_unix(&self) -> u64 {
        u64::from_le_bytes(self.command_payload[40..48].try_into().unwrap_or([0u8; 8]))
    }
}

// ── Restricted Flag Bit Masks ────────────────────────────────────────────────

/// When set: run CPU benchmark only, skip GPU measurement entirely.
pub const FLAG_CPU_ONLY: u64        = 1 << 0;

/// When set: use a 2-second benchmark window instead of the default 10s.
pub const FLAG_FAST_MODE: u64       = 1 << 1;

/// When set: bits 16..32 of the flags word encode a custom duration in seconds.
pub const FLAG_CUSTOM_DURATION: u64 = 1 << 2;

/// When set: bits 32..48 of the flags word encode a core limit.
pub const FLAG_LIMIT_CORES: u64     = 1 << 3;

// ── Attested Node Payload ────────────────────────────────────────────────────
//
// Written by the enclave after benchmarking and signing are complete.
// Read by the host broadcaster and submitted directly to the Arcadia network.
// hardware_signature covers all fields that precede it in this struct.

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AttestedNodePayload {
    /// Unix timestamp at the moment the enclave completed benchmarking.
    /// Set inside the enclave — cannot be forged by the host.
    /// TEE Integration Note: wire to hardware clock via TEE SDK time call.
    pub timestamp_unix: u64,

    /// 0 = CPU-bound, 1 = GPU-bound. Determined inside the enclave.
    pub node_profile: u32,

    /// Final weighted score out of 80.
    pub total_score: u32,

    /// Score breakdown: [cpu_pts, gpu_pts, ram_pts] each as u32.
    /// gpu_pts is 0 for CPU-bound nodes.
    pub score_breakdown: [u32; 3],

    /// cpu_gflops * 1000, integer-encoded to avoid floats in repr(C).
    pub cpu_gflops_x1000: u32,

    /// mem_bandwidth_gbs * 100, integer-encoded.
    pub mem_bandwidth_x100: u32,

    /// gpu_baseline_score * 100, integer-encoded. 0 for CPU-bound nodes.
    pub gpu_score_x100: u32,

    /// GPU vendor ID confirmed by identity verification inside the enclave.
    /// 0x0000 for CPU-bound nodes.
    pub gpu_vendor_confirmed: u32,

    /// Error code. 0 = success. See benchmark::error constants for values.
    pub error_code: u32,

    /// Hardware signature over all preceding fields in this struct.
    ///
    /// TEE Integration Note: produced by crypto::attest::sign_payload(),
    /// which is a stub until the TEE SDK is wired in. In the real TEE:
    ///   Intel SGX  → EGETKEY to retrieve the hardware-fused Seal Key,
    ///                then sign signable_bytes() with that key.
    ///   AMD SEV    → AMD Secure Processor attestation report signing.
    pub hardware_signature: [u8; 64],
}

impl AttestedNodePayload {
    pub const fn zeroed() -> Self {
        Self {
            timestamp_unix: 0,
            node_profile: 0,
            total_score: 0,
            score_breakdown: [0u32; 3],
            cpu_gflops_x1000: 0,
            mem_bandwidth_x100: 0,
            gpu_score_x100: 0,
            gpu_vendor_confirmed: 0,
            error_code: 0,
            hardware_signature: [0u8; 64],
        }
    }

    /// Byte slice over all fields preceding hardware_signature.
    /// This is the exact range that gets signed and verified on-chain.
    pub fn signable_bytes(&self) -> &[u8] {
        // SAFETY: AttestedNodePayload is #[repr(C)]. The signable region is
        // all bytes before the final 64-byte hardware_signature field.
        let full = unsafe {
            core::slice::from_raw_parts(
                self as *const Self as *const u8,
                core::mem::size_of::<Self>(),
            )
        };
        let sig_offset = core::mem::size_of::<Self>() - 64;
        &full[..sig_offset]
    }
}

// ── Shared IPC Buffer ────────────────────────────────────────────────────────
//
// The single shared memory region allocated by the host at /dev/shm.
// Both binaries see the same physical memory pages. No data is ever copied
// across the boundary — each side reads and writes in place via volatile
// pointer operations.
//
// CRITICAL: This struct must be #[repr(C)] and identical in arcadia-cli.
// Any field addition, reorder, or size change is a breaking protocol change.

#[repr(C)]
pub struct SharedIpcBuffer {
    /// Atomic lifecycle cursor. Drives the state machine.
    /// Written and read by both sides.
    /// Always use SeqCst ordering — see state cursor comment above.
    pub state: AtomicU32,

    /// Hardware hints from host hardware prober to enclave.
    /// Written once by host before STATE_ENCLAVE_READY.
    /// Read once by enclave after STATE_ENCLAVE_READY.
    pub hints: HardwareHints,

    /// Restricted command token from administrator (if any).
    /// Written by host flags courier before STATE_ENCLAVE_READY.
    /// Verified and consumed by enclave before benchmark begins.
    pub command: RestrictedCommand,

    /// Benchmark results from enclave to host broadcaster.
    /// Written by enclave before STATE_ENCLAVE_DONE.
    /// Read by host after STATE_ENCLAVE_DONE.
    pub payload: AttestedNodePayload,

    /// Human-readable error message when state is STATE_ENCLAVE_ERROR.
    /// ASCII only, null-terminated, zero-padded.
    pub error_message: [u8; 256],
}

impl SharedIpcBuffer {
    /// Reads the current state cursor with SeqCst ordering.
    pub fn read_state(&self) -> u32 {
        self.state.load(Ordering::SeqCst)
    }

    /// Writes the state cursor with SeqCst ordering.
    pub fn write_state(&self, new_state: u32) {
        self.state.store(new_state, Ordering::SeqCst);
    }
}

// ── Benchmark Configuration ───────────────────────────────────────────────────
//
// Derived from verified flags + hardware hints inside the enclave entry point.
// Passed into all benchmark modules so they share a single source of truth
// for all runtime parameters.

#[derive(Debug, Clone, Copy)]
pub struct BenchmarkConfig {
    /// Number of CPU cores to stress.
    /// Derived from hints.cpu_core_count, capped by FLAG_LIMIT_CORES.
    pub active_cores: u32,

    /// Benchmark window duration in seconds.
    /// Default 10s. Overridden by FLAG_FAST_MODE (2s) or FLAG_CUSTOM_DURATION.
    pub duration_secs: u32,

    /// Whether to skip GPU measurement entirely (FLAG_CPU_ONLY active).
    pub skip_gpu: bool,

    /// Whether this node is classified as GPU-bound.
    /// True only if hints say GPU present AND skip_gpu is false.
    pub is_gpu_node: bool,
}

impl BenchmarkConfig {
    /// Build config from verified active flags and hardware hints.
    /// Flags that were not in a valid signed token are zero — defaults apply.
    pub fn from_flags(active_flags: u64, hints: &HardwareHints) -> Self {
        let skip_gpu = (active_flags & FLAG_CPU_ONLY) != 0;

        let duration_secs = if (active_flags & FLAG_FAST_MODE) != 0 {
            2
        } else if (active_flags & FLAG_CUSTOM_DURATION) != 0 {
            // Custom duration encoded in bits 16..32 of the flags word.
            let secs = ((active_flags >> 16) & 0xFFFF) as u32;
            // Clamp: minimum 2s (prevents short-circuiting), max 300s.
            secs.clamp(2, 300)
        } else {
            10
        };

        let active_cores = if (active_flags & FLAG_LIMIT_CORES) != 0 {
            // Core limit encoded in bits 32..48 of the flags word.
            let limit = ((active_flags >> 32) & 0xFFFF) as u32;
            limit.clamp(1, hints.cpu_core_count)
        } else {
            hints.cpu_core_count.max(1)
        };

        let is_gpu_node = hints.is_gpu_node == 1 && !skip_gpu;

        Self { active_cores, duration_secs, skip_gpu, is_gpu_node }
    }
}

// ── Enclave Entry Point ──────────────────────────────────────────────────────
//
// Called by the TEE container runtime once the enclave is initialised and
// the shared memory pointer is mapped into the enclave's address space.
// The host has already set STATE_ENCLAVE_READY before calling this.
// This function sets STATE_ENCLAVE_DONE or STATE_ENCLAVE_ERROR before returning.

/// Main enclave execution function.
///
/// # Safety
/// `buf` must be a valid pointer to a SharedIpcBuffer in shared memory,
/// mapped into the enclave's address space by the TEE platform runtime.
/// The host must have set STATE_ENCLAVE_READY before calling this function.
pub unsafe fn enclave_entry(buf: *mut SharedIpcBuffer, node_id: &[u8; 32]) {
    let buffer = &*buf;

    // Step 1: Read hardware hints and restricted command via volatile load.
    // write_volatile on the host side + read_volatile here ensures the
    // compiler cannot cache or reorder these reads.
    let hints   = core::ptr::read_volatile(&buffer.hints);
    let command = core::ptr::read_volatile(&buffer.command);

    // Step 2: Verify restricted command token.
    // Returns active_flags = 0 (all defaults) if the token is absent,
    // expired, targets a different node, or has an invalid signature.
    // TEE Integration Note: replace 0u64 with current hardware timestamp.
    let active_flags = crypto::verify::verify_restricted_command(
        &command,
        node_id,
        0u64, // current_unix — stub until TEE clock is wired in
    );

    // Step 3: Derive benchmark configuration from verified flags.
    let config = BenchmarkConfig::from_flags(active_flags, &hints);

    // Step 4: Run all benchmark phases.
    let bench_result = benchmark::run_all(&config, &hints);

    // Step 5: Calculate the 80-point score from benchmark results.
    let score_result = scoring::calculate(&bench_result, &config);

    // Step 6: Assemble the payload.
    let mut payload = AttestedNodePayload::zeroed();
    payload.timestamp_unix    = 0; // TEE Integration Note: fill from hardware clock
    payload.node_profile      = if config.is_gpu_node { 1 } else { 0 };
    payload.total_score       = score_result.total_score;
    payload.score_breakdown   = score_result.breakdown;
    payload.cpu_gflops_x1000  = (bench_result.cpu_gflops * 1000.0) as u32;
    payload.mem_bandwidth_x100= (bench_result.mem_bandwidth_gbs * 100.0) as u32;
    payload.gpu_score_x100    = (bench_result.gpu_baseline_score * 100.0) as u32;
    payload.gpu_vendor_confirmed = bench_result.gpu_vendor_confirmed;
    payload.error_code        = bench_result.error_code;

    // Step 7: Sign the payload with the hardware-fused key.
    // This is a stub — the TEE SDK fills the real implementation.
    let signature = crypto::attest::sign_payload(&payload);
    payload.hardware_signature = signature;

    // Step 8: Write the signed payload into shared memory via volatile store.
    core::ptr::write_volatile(&mut (*buf).payload, payload);

    // Step 9: Signal completion to the host.
    buffer.write_state(STATE_ENCLAVE_DONE);
}
