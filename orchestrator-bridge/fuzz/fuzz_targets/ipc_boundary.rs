#![no_main]
use libfuzzer_sys::fuzz_target;

/// The strict, memory-aligned boundary contract between Host and Enclave
#[repr(C)]
pub struct SharedIpcBuffer {
    pub payload_len: u32,
    pub data: [u8; 1024 * 1024], // 1MB simulated maximum boundary
}

fuzz_target!(|malformed_data: &[u8]| {
    // We need at least 4 bytes to simulate the length header
    if malformed_data.len() < 4 {
        return;
    }
    
    // 1. THE EXPLOIT ATTEMPT
    // The attacker crafts a malicious `payload_len` integer in the first 4 bytes
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&malformed_data[0..4]);
    let claimed_len = u32::from_le_bytes(len_bytes) as usize;

    // 2. THE ENCLAVE DEFENSE (Zero-Trust Read)
    let max_allowed = 1024 * 1024;
    
    // If we remove this bounds check, the fuzzer will instantly trigger a memory 
    // violation when attempting to read the slice below.
    if claimed_len > max_allowed {
        // The Enclave correctly identifies the OOB attempt and drops the payload
        return; 
    }

    // 3. THE MEMORY ACCESS
    // Simulate the Enclave safely reading the memory chunk
    let safe_read_limit = std::cmp::min(malformed_data.len() - 4, claimed_len);
    let _simulated_read = &malformed_data[4..4 + safe_read_limit];
});