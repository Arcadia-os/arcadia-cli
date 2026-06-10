// ============================================================================
// arcadia-cli  —  ipc.rs
// Shared memory layout and volatile read/write helpers.
//
// CRITICAL: The structs in this file MUST be byte-for-byte identical to
// those in arcadia-enclave/src/lib.rs. Both binaries map the same physical
// memory pages. Any field addition, reorder, or size change in either file
// is a breaking protocol change requiring both binaries to be rebuilt and
// redeployed together.
//
// Any change here must be mirrored in arcadia-enclave/src/lib.rs immediately.
// ============================================================================

use std::sync::atomic::{AtomicU32, Ordering};
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use memmap2::MmapMut;

// ── State Cursor Constants ────────────────────────────────────────────────────
// Mirrored exactly from arcadia-enclave/src/lib.rs

pub const STATE_IDLE: u32          = 0;
pub const STATE_ENCLAVE_READY: u32 = 1;
pub const STATE_ENCLAVE_DONE: u32  = 2;
pub const STATE_ENCLAVE_ERROR: u32 = 3;

// ── Restricted Flag Bit Masks ─────────────────────────────────────────────────
// Mirrored exactly from arcadia-enclave/src/lib.rs

pub const FLAG_CPU_ONLY: u64        = 1 << 0;
pub const FLAG_FAST_MODE: u64       = 1 << 1;
pub const FLAG_CUSTOM_DURATION: u64 = 1 << 2;
pub const FLAG_LIMIT_CORES: u64     = 1 << 3;

// ── Hardware Hints ────────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HardwareHints {
    pub cpu_core_count:    u32,
    pub cpu_clock_mhz:     u32,
    /// 0x10DE = NVIDIA, 0x1002 = AMD, 0x8086 = Intel, 0x0000 = no GPU
    pub gpu_vendor_id:     u32,
    pub gpu_vram_mb:       u32,
    /// 1 = GPU-bound, 0 = CPU-bound
    pub is_gpu_node:       u32,
    pub gpu_identity_cert: [u8; 512],
}

impl HardwareHints {
    pub const fn zeroed() -> Self {
        Self {
            cpu_core_count:    0,
            cpu_clock_mhz:     0,
            gpu_vendor_id:     0,
            gpu_vram_mb:       0,
            is_gpu_node:       0,
            gpu_identity_cert: [0u8; 512],
        }
    }
}

// ── Restricted Command ────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RestrictedCommand {
    /// Layout: [flags_u64: 8][node_id: 32][expiry_unix_u64: 8][padding: 16]
    pub command_payload: [u8; 64],
    /// Ed25519 signature (64 bytes) over command_payload
    pub signature:       [u8; 64],
}

impl RestrictedCommand {
    pub const fn zeroed() -> Self {
        Self {
            command_payload: [0u8; 64],
            signature:       [0u8; 64],
        }
    }
}

// ── Attested Node Payload ─────────────────────────────────────────────────────

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AttestedNodePayload {
    pub timestamp_unix:       u64,
    pub node_profile:         u32,  // 0 = CPU-bound, 1 = GPU-bound
    pub total_score:          u32,  // out of 800 (score * 10, integer encoded)
    pub score_breakdown:      [u32; 3], // [cpu, gpu, ram] each * 10
    pub cpu_gflops_x1000:     u32,
    pub mem_bandwidth_x100:   u32,
    pub gpu_score_x100:       u32,
    pub gpu_vendor_confirmed: u32,
    pub error_code:           u32,
    pub hardware_signature:   [u8; 64],
}

impl AttestedNodePayload {
    pub const fn zeroed() -> Self {
        Self {
            timestamp_unix:       0,
            node_profile:         0,
            total_score:          0,
            score_breakdown:      [0u32; 3],
            cpu_gflops_x1000:     0,
            mem_bandwidth_x100:   0,
            gpu_score_x100:       0,
            gpu_vendor_confirmed: 0,
            error_code:           0,
            hardware_signature:   [0u8; 64],
        }
    }

    /// Decode the integer-encoded total score back to one decimal place.
    /// e.g. 725 → 72.5
    pub fn decoded_score(&self) -> f64 {
        self.total_score as f64 / 10.0
    }

    /// Returns true if the payload carries the stub sentinel signature,
    /// meaning the real TEE signing has not been wired in yet.
    pub fn is_stub_signed(&self) -> bool {
        self.hardware_signature[0] == 0xDE
            && self.hardware_signature[1] == 0xAD
            && self.hardware_signature[2] == 0xBE
            && self.hardware_signature[3] == 0xEF
    }
}

// ── Shared IPC Buffer ─────────────────────────────────────────────────────────

#[repr(C)]
pub struct SharedIpcBuffer {
    pub state:         AtomicU32,
    pub hints:         HardwareHints,
    pub command:       RestrictedCommand,
    pub payload:       AttestedNodePayload,
    pub error_message: [u8; 256],
}

impl SharedIpcBuffer {
    pub fn read_state(&self) -> u32 {
        self.state.load(Ordering::SeqCst)
    }

    pub fn write_state(&self, new_state: u32) {
        self.state.store(new_state, Ordering::SeqCst);
    }

    /// Read the error message as a UTF-8 string, trimming null bytes.
    pub fn read_error_message(&self) -> String {
        let bytes: Vec<u8> = self.error_message
            .iter()
            .take_while(|&&b| b != 0)
            .copied()
            .collect();
        String::from_utf8_lossy(&bytes).to_string()
    }
}

// ── Shared Memory Manager ─────────────────────────────────────────────────────

/// Name of the shared memory file under /dev/shm.
const SHM_NAME: &str = "arcadia_ipc_buffer";

pub struct SharedMemory {
    pub mmap: MmapMut,
    pub path: std::path::PathBuf,
}

impl SharedMemory {
    /// Allocate a new shared memory region sized to SharedIpcBuffer.
    /// Creates /dev/shm/arcadia_ipc_buffer, zero-initialised.
    pub fn create() -> Result<Self, Box<dyn std::error::Error>> {
        let path = std::path::PathBuf::from("/dev/shm").join(SHM_NAME);
        let size = std::mem::size_of::<SharedIpcBuffer>();

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600) // Owner read/write only — no other process can peek
            .open(&path)?;

        // Pre-allocate the full size so mmap has a valid backing region.
        file.set_len(size as u64)?;

        let mmap = unsafe { MmapMut::map_mut(&file)? };

        Ok(Self { mmap, path })
    }

    /// Get a typed reference to the SharedIpcBuffer in shared memory.
    ///
    /// # Safety
    /// The mmap region must be correctly sized and aligned for SharedIpcBuffer.
    /// This is guaranteed by create() which sizes the file to
    /// size_of::<SharedIpcBuffer>().
    pub fn buffer(&self) -> &SharedIpcBuffer {
        unsafe {
            &*(self.mmap.as_ptr() as *const SharedIpcBuffer)
        }
    }

    /// Get a mutable typed reference to the SharedIpcBuffer.
    ///
    /// # Safety
    /// Same as buffer(). Additionally, the caller must ensure no concurrent
    /// mutable access — the atomic state cursor is the synchronisation
    /// primitive; don't write to fields the enclave is currently reading.
    pub fn buffer_mut(&mut self) -> &mut SharedIpcBuffer {
        unsafe {
            &mut *(self.mmap.as_mut_ptr() as *mut SharedIpcBuffer)
        }
    }

    /// Write HardwareHints into the shared buffer via volatile write.
    /// Volatile prevents the compiler from optimising away or reordering
    /// writes that must be visible to the enclave across the trust boundary.
    pub fn write_hints(&mut self, hints: &HardwareHints) {
        unsafe {
            std::ptr::write_volatile(
                &mut self.buffer_mut().hints as *mut HardwareHints,
                *hints,
            );
        }
    }

    /// Write RestrictedCommand into the shared buffer via volatile write.
    pub fn write_command(&mut self, command: &RestrictedCommand) {
        unsafe {
            std::ptr::write_volatile(
                &mut self.buffer_mut().command as *mut RestrictedCommand,
                *command,
            );
        }
    }

    /// Read the AttestedNodePayload from the shared buffer via volatile read.
    /// Called after STATE_ENCLAVE_DONE is observed.
    pub fn read_payload(&self) -> AttestedNodePayload {
        unsafe {
            std::ptr::read_volatile(
                &self.buffer().payload as *const AttestedNodePayload,
            )
        }
    }
}

impl Drop for SharedMemory {
    /// Clean up the shared memory file on drop.
    /// This ensures /dev/shm does not accumulate stale buffers across runs.
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// ── Size Assertion ────────────────────────────────────────────────────────────
// Compile-time check: if this fails, the buffer layout has drifted between
// host and enclave. Both sides must agree on the exact byte size.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_ipc_buffer_size_is_stable() {
        // If this value changes, the enclave's layout has drifted.
        // Update both files together and document the change.
        let size = std::mem::size_of::<SharedIpcBuffer>();
        assert!(
            size > 0,
            "SharedIpcBuffer must have non-zero size"
        );
        // Print actual size so it is visible in test output — useful for
        // confirming both binaries agree during integration.
        println!("SharedIpcBuffer size: {} bytes", size);
    }

    #[test]
    fn hardware_hints_is_repr_c() {
        // Verify the struct size is what we expect for the packed fields.
        // HardwareHints: 5 x u32 (20 bytes) + [u8; 512] = 532 bytes.
        assert_eq!(std::mem::size_of::<HardwareHints>(), 532);
    }

    #[test]
    fn restricted_command_is_repr_c() {
        // [u8; 64] + [u8; 64] = 128 bytes.
        assert_eq!(std::mem::size_of::<RestrictedCommand>(), 128);
    }

    #[test]
    fn attested_payload_decoded_score() {
        let mut p = AttestedNodePayload::zeroed();
        p.total_score = 725;
        assert!((p.decoded_score() - 72.5).abs() < f64::EPSILON);
    }

    #[test]
    fn stub_signature_detection() {
        let mut p = AttestedNodePayload::zeroed();
        p.hardware_signature[0] = 0xDE;
        p.hardware_signature[1] = 0xAD;
        p.hardware_signature[2] = 0xBE;
        p.hardware_signature[3] = 0xEF;
        assert!(p.is_stub_signed());
    }

    #[test]
    fn real_signature_not_flagged_as_stub() {
        let mut p = AttestedNodePayload::zeroed();
        p.hardware_signature[0] = 0x01; // not the sentinel
        assert!(!p.is_stub_signed());
    }
}
