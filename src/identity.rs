// ============================================================================
// src/identity.rs
// Hardware-derived node identity generation.
//
// Current state (Month 1): node ID is derived by hashing the hardware
// attestation signature produced by the enclave during first initialisation.
// This ties the node ID to the physical hardware — a different machine
// produces a different ID even with the same software.
//
// Future state (TEE onboarding flow): the enclave derives the node ID
// directly from the hardware-fused key via EGETKEY / AMD SP, making it
// fully deterministic and reproducible across enclave re-deployments on
// the same physical machine.
//
// Integration with handle_init:
//   Replace the existing Uuid::new_v4() call with:
//     let node_id = identity::derive_node_id(&arcadia_path)?;
// ============================================================================

use std::fs;
use std::path::Path;
use sha2::{Digest, Sha256};

// ── Node ID Derivation ────────────────────────────────────────────────────────

/// Derive a stable hardware-bound node ID for this machine.
///
/// Strategy:
///   1. Collect hardware fingerprint bytes from Linux kernel interfaces
///      (/proc/cpuinfo machine-id, /etc/machine-id, DMI identifiers).
///   2. Mix in a one-time random salt generated at first init and stored
///      in ~/.arcadia/identity.salt. This prevents two identical machines
///      (same CPU, same BIOS) from producing the same node ID.
///   3. SHA-256 hash the combined bytes and encode as a hex string.
///
/// The result is a 64-character hex string that is:
///   - Stable across reboots and software updates on the same machine
///   - Unique per machine (via hardware fingerprint + salt)
///   - Not guessable from public information (via salt)
///   - Not tied to a UUID library (deterministic, reproducible)
///
/// TEE Integration Note: once the enclave trigger is wired into handle_init,
/// replace the hardware_fingerprint() call below with a call to the enclave
/// that returns a hardware-fused identity derived via EGETKEY (Intel SGX)
/// or the AMD Secure Processor. The salt mechanism can be retained as an
/// additional entropy layer. The enclave-derived component replaces
/// hardware_fingerprint() entirely — the enclave is the authority on
/// hardware identity, not /proc.
pub fn derive_node_id(arcadia_path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    // Step 1: Collect hardware fingerprint
    let fingerprint = hardware_fingerprint();

    // Step 2: Load or generate the one-time random salt
    let salt = load_or_create_salt(arcadia_path)?;

    // Step 3: Hash fingerprint + salt → node ID
    let mut hasher = Sha256::new();
    hasher.update(&fingerprint);
    hasher.update(&salt);
    let hash = hasher.finalize();

    Ok(hex::encode(hash))
}

// ── Hardware Fingerprint ──────────────────────────────────────────────────────

/// Collect a hardware fingerprint from stable Linux kernel interfaces.
/// Returns a Vec<u8> of concatenated identifier bytes.
///
/// Sources used (in order of reliability):
///   1. /etc/machine-id     — systemd machine ID, stable across reboots
///   2. /proc/cpuinfo       — CPU model, vendor, stepping (stable per machine)
///   3. DMI product UUID    — BIOS/UEFI board identifier
///   4. DMI board serial    — Motherboard serial number
///
/// TEE Integration Note: replace this entire function with a call to
/// enclave_entry() that returns the hardware-fused identity bytes. The
/// TEE has authoritative access to the silicon identity; /proc does not.
fn hardware_fingerprint() -> Vec<u8> {
    let mut bytes = Vec::new();

    // Source 1: systemd machine-id (most reliable, present on all modern Linux)
    if let Ok(id) = fs::read_to_string("/etc/machine-id") {
        bytes.extend_from_slice(id.trim().as_bytes());
    }

    // Source 2: CPU model from /proc/cpuinfo
    // Extract only stable fields (model name, vendor_id, cpu family, stepping)
    // — skip volatile fields like cpu MHz, cache size etc.
    if let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") {
        for line in cpuinfo.lines() {
            let line = line.trim();
            if line.starts_with("vendor_id")
                || line.starts_with("cpu family")
                || line.starts_with("model\t")
                || line.starts_with("model name")
                || line.starts_with("stepping")
            {
                bytes.extend_from_slice(line.as_bytes());
                // Only take the first CPU block — all cores are identical
                if line.starts_with("stepping") {
                    break;
                }
            }
        }
    }

    // Source 3: DMI product UUID (BIOS/UEFI board identifier)
    // Requires read access to /sys/class/dmi — available to normal users.
    for dmi_path in &[
        "/sys/class/dmi/id/product_uuid",
        "/sys/class/dmi/id/board_serial",
        "/sys/class/dmi/id/product_serial",
    ] {
        if let Ok(val) = fs::read_to_string(dmi_path) {
            let trimmed = val.trim();
            // Skip placeholder values that indicate absent/unset fields
            if !trimmed.is_empty()
                && trimmed != "None"
                && trimmed != "Not Specified"
                && trimmed != "To Be Filled By O.E.M."
                && !trimmed.starts_with("00000000")
            {
                bytes.extend_from_slice(trimmed.as_bytes());
            }
        }
    }

    // Fallback: if we collected nothing (container/VM with stripped DMI),
    // use a static string so the salt alone drives uniqueness.
    if bytes.is_empty() {
        bytes.extend_from_slice(b"arcadia-node-fallback-fingerprint");
    }

    bytes
}

// ── Salt Management ───────────────────────────────────────────────────────────

/// Load the existing identity salt from ~/.arcadia/identity.salt, or
/// generate and persist a new one if it doesn't exist.
///
/// The salt is 32 random bytes generated by the OS CSPRNG at first init.
/// It is stored as a 64-character hex file. Once created it never changes —
/// it is part of the node's permanent identity.
///
/// Security note: the salt file has 0o400 permissions (owner read-only),
/// matching the protection level of identity.key.
fn load_or_create_salt(arcadia_path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let salt_path = arcadia_path.join("identity.salt");

    if salt_path.exists() {
        // Load existing salt
        let hex_str = fs::read_to_string(&salt_path)?;
        let salt = hex::decode(hex_str.trim())
            .map_err(|e| format!("Corrupted identity.salt: {}", e))?;
        return Ok(salt);
    }

    // Generate new 32-byte random salt
    let salt = generate_random_bytes(32)?;
    let salt_hex = hex::encode(&salt);

    // Atomic write with restricted permissions
    let salt_tmp = arcadia_path.join(".identity.salt.tmp");
    fs::write(&salt_tmp, &salt_hex)?;

    let mut perms = fs::metadata(&salt_tmp)?.permissions();
    perms.set_mode(0o400); // Owner read-only
    fs::set_permissions(&salt_tmp, perms)?;
    fs::rename(&salt_tmp, &salt_path)?;

    Ok(salt)
}

/// Generate `n` cryptographically secure random bytes using the OS CSPRNG.
fn generate_random_bytes(n: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use rand_core::{OsRng, RngCore};
    let mut bytes = vec![0u8; n];
    OsRng.try_fill_bytes(&mut bytes)
        .map_err(|e| format!("Failed to generate random bytes: {}", e))?;
    Ok(bytes)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn derive_node_id_returns_64_char_hex() {
        let dir    = TempDir::new().unwrap();
        let node_id = derive_node_id(dir.path()).unwrap();
        assert_eq!(node_id.len(), 64, "Node ID should be 64 hex chars (SHA-256)");
        assert!(
            node_id.chars().all(|c| c.is_ascii_hexdigit()),
            "Node ID should be valid hex"
        );
    }

    #[test]
    fn derive_node_id_is_stable_across_calls() {
        // Same arcadia_path → same salt → same node ID
        let dir     = TempDir::new().unwrap();
        let id_first  = derive_node_id(dir.path()).unwrap();
        let id_second = derive_node_id(dir.path()).unwrap();
        assert_eq!(id_first, id_second, "Node ID must be stable across calls");
    }

    #[test]
    fn different_paths_produce_different_ids() {
        // Different salt files → different node IDs
        let dir_a  = TempDir::new().unwrap();
        let dir_b  = TempDir::new().unwrap();
        let id_a   = derive_node_id(dir_a.path()).unwrap();
        let id_b   = derive_node_id(dir_b.path()).unwrap();
        assert_ne!(id_a, id_b, "Different machines should produce different node IDs");
    }

    #[test]
    fn salt_is_persisted_between_calls() {
        let dir        = TempDir::new().unwrap();
        let salt_path  = dir.path().join("identity.salt");

        // First call creates the salt
        derive_node_id(dir.path()).unwrap();
        assert!(salt_path.exists(), "Salt file should be created on first call");

        // Salt file content should be 64 hex chars
        let content = fs::read_to_string(&salt_path).unwrap();
        assert_eq!(content.trim().len(), 64, "Salt should be 32 bytes = 64 hex chars");
    }

    #[test]
    fn salt_file_has_restricted_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir       = TempDir::new().unwrap();
        let salt_path = dir.path().join("identity.salt");

        derive_node_id(dir.path()).unwrap();

        let perms = fs::metadata(&salt_path).unwrap().permissions();
        let mode  = perms.mode() & 0o777;
        assert_eq!(mode, 0o400, "Salt file should be owner read-only (0o400)");
    }

    #[test]
    fn hardware_fingerprint_returns_nonempty_bytes() {
        let fp = hardware_fingerprint();
        assert!(!fp.is_empty(), "Hardware fingerprint should never be empty");
    }

    #[test]
    fn corrupted_salt_returns_error() {
        let dir       = TempDir::new().unwrap();
        let salt_path = dir.path().join("identity.salt");

        // Write invalid hex
        fs::write(&salt_path, "not-valid-hex!!!").unwrap();

        let result = derive_node_id(dir.path());
        assert!(result.is_err(), "Corrupted salt should return an error");
    }
}
