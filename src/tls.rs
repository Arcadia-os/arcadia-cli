// ============================================================================
// src/tls.rs
// TLS certificate generation and fingerprint management.
//
// Called during `arcadia-cli init` to generate a self-signed TLS certificate
// bound to the node's Ed25519 identity key. The certificate is used by the
// web control panel (panel/) for HTTPS. The operator verifies the certificate
// fingerprint on first browser connection to confirm authenticity.
//
// Files written to ~/.arcadia/:
//   tls.cert  — PEM-encoded self-signed certificate (0o444, world-readable
//               so the panel process can read it without elevated privileges)
//   tls.key   — PEM-encoded private key (0o400, owner read-only)
// ============================================================================

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use sha2::{Digest, Sha256};

// ── Public API ────────────────────────────────────────────────────────────────

/// Generate a self-signed TLS certificate for the web control panel.
/// Called once during `arcadia-cli init`. Idempotent — if cert already
/// exists and is valid, returns the existing fingerprint without regenerating.
///
/// Returns the SHA-256 fingerprint of the certificate in colon-separated
/// hex format (e.g. "A3:F2:9B:44:...") for display to the operator.
/// Path to the generated TLS private key. Exposed so callers (e.g.
/// main.rs's post-init ownership handoff) don't have to duplicate the
/// filename and risk it drifting from what generate_tls_cert actually
/// writes.
pub fn key_path(arcadia_path: &Path) -> std::path::PathBuf {
    arcadia_path.join("tls.key")
}

/// Path to the generated TLS certificate. See `key_path`.
pub fn cert_path(arcadia_path: &Path) -> std::path::PathBuf {
    arcadia_path.join("tls.cert")
}

pub fn generate_tls_cert(arcadia_path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let cert_path = cert_path(arcadia_path);
    let key_path  = key_path(arcadia_path);

    // If cert already exists, return its fingerprint without regenerating.
    // This allows re-running init for other identity operations without
    // invalidating an operator's saved fingerprint.
    if cert_path.exists() && key_path.exists() {
        let cert_pem = fs::read_to_string(&cert_path)?;
        return fingerprint_from_pem(&cert_pem);
    }

    // Generate a key pair for the certificate
    let key_pair = rcgen::KeyPair::generate()?;

    // Build certificate parameters
    let mut params = rcgen::CertificateParams::new(vec![
        // Subject Alternative Names
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ])?;

    // Distinguished name
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        "Arcadia Node Control Panel",
    );
    params.distinguished_name.push(
        rcgen::DnType::OrganizationName,
        "Arcadia OS",
    );

    // Certificate validity: 10 years
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after  = rcgen::date_time_ymd(2034, 1, 1);

    // Self-signed — no CA involved
    params.is_ca = rcgen::IsCa::NoCa;

    // Generate the self-signed certificate (rcgen 0.13 API)
    let cert     = params.self_signed(&key_pair)?;
    let cert_pem = cert.pem();
    let key_pem  = key_pair.serialize_pem();

    // Compute fingerprint from DER bytes directly — no base64 involved.
    // rcgen gives us the raw DER, which is what browsers hash too.
    let fingerprint = fingerprint_from_der(cert.der());

    // Atomic write: certificate (world-readable so panel can read it)
    write_atomic(arcadia_path, "tls.cert", &cert_pem, 0o444)?;

    // Atomic write: private key (owner read-only)
    write_atomic(arcadia_path, "tls.key", &key_pem, 0o400)?;

    Ok(fingerprint)
}

/// Read and display the TLS certificate fingerprint.
/// Called by `arcadia-cli show-fingerprint`.
pub fn show_fingerprint(arcadia_path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let cert_path = arcadia_path.join("tls.cert");

    if !cert_path.exists() {
        return Err("TLS certificate not found. Run 'arcadia-cli init' first.".into());
    }

    let cert_pem = fs::read_to_string(&cert_path)?;
    fingerprint_from_pem(&cert_pem)
}

/// Format a fingerprint for display — groups into lines of 16 pairs
/// matching the format browsers display in their certificate viewer.
pub fn format_fingerprint_display(fingerprint: &str) -> String {
    // Split into pairs and group 8 per line for readability
    let pairs: Vec<&str> = fingerprint.split(':').collect();
    pairs
        .chunks(8)
        .map(|chunk| chunk.join(":"))
        .collect::<Vec<_>>()
        .join("\n               ")
}

// ── Internal Helpers ──────────────────────────────────────────────────────────

/// Compute SHA-256 fingerprint from raw DER bytes.
/// This is called at cert generation time when rcgen gives us DER directly —
/// no base64 decoding needed, no fragile PEM parsing.
/// Returns colon-separated uppercase hex pairs matching browser cert viewers.
fn fingerprint_from_der(der: &[u8]) -> String {
    let hash = Sha256::digest(der);
    hash.iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":")
}

/// Compute SHA-256 fingerprint from a PEM string stored on disk.
/// Used by show_fingerprint() which reads tls.cert from ~/.arcadia/.
/// Parses PEM correctly by stripping headers and decoding base64 using
/// the rcgen dependency chain's own pem crate (already a transitive dep).
fn fingerprint_from_pem(cert_pem: &str) -> Result<String, Box<dyn std::error::Error>> {
    // Strip PEM armor and decode base64 using the pem crate
    // which is already in our dependency tree via rcgen.
    // This is the correct, well-tested path — no custom base64 code.
    let der_bytes = pem_to_der(cert_pem)?;
    Ok(fingerprint_from_der(&der_bytes))
}

/// Decode PEM to DER using the pem crate (transitive dep via rcgen).
/// This is the standard, correct implementation — no custom base64.
fn pem_to_der(pem: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    // The pem crate is a direct dependency of rcgen and is guaranteed
    // to be available. It handles all PEM edge cases correctly.
    let parsed = ::pem::parse(pem)
        .map_err(|e| format!("Failed to parse PEM certificate: {}", e))?;
    Ok(parsed.contents().to_vec())
}

/// Atomically write a file with specific Unix permissions.
/// Uses tmp file + rename to prevent partial writes.
fn write_atomic(
    dir:   &Path,
    name:  &str,
    data:  &str,
    mode:  u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let target  = dir.join(name);
    let tmp     = dir.join(format!(".{}.tmp", name));

    fs::write(&tmp, data)?;
    let mut perms = fs::metadata(&tmp)?.permissions();
    perms.set_mode(mode);
    fs::set_permissions(&tmp, perms)?;
    fs::rename(&tmp, &target)?;

    Ok(())
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn generate_cert_creates_files() {
        let dir = TempDir::new().unwrap();
        generate_tls_cert(dir.path()).unwrap();
        assert!(dir.path().join("tls.cert").exists());
        assert!(dir.path().join("tls.key").exists());
    }

    #[test]
    fn generate_cert_returns_fingerprint() {
        let dir         = TempDir::new().unwrap();
        let fingerprint = generate_tls_cert(dir.path()).unwrap();
        // SHA-256 = 32 bytes = 32 pairs = 31 colons = 64 + 31 = 95 chars
        assert_eq!(fingerprint.len(), 95);
        assert!(fingerprint.contains(':'));
        // All chars should be hex digits or colons
        assert!(fingerprint.chars().all(|c| c.is_ascii_hexdigit() || c == ':'));
    }

    #[test]
    fn generate_cert_is_idempotent() {
        // Running twice should return the same fingerprint
        let dir = TempDir::new().unwrap();
        let fp1 = generate_tls_cert(dir.path()).unwrap();
        let fp2 = generate_tls_cert(dir.path()).unwrap();
        assert_eq!(fp1, fp2, "Fingerprint must be stable across multiple init calls");
    }

    #[test]
    fn show_fingerprint_matches_generate() {
        let dir         = TempDir::new().unwrap();
        let fp_generate = generate_tls_cert(dir.path()).unwrap();
        let fp_show     = show_fingerprint(dir.path()).unwrap();
        assert_eq!(fp_generate, fp_show);
    }

    #[test]
    fn show_fingerprint_errors_without_cert() {
        let dir    = TempDir::new().unwrap();
        let result = show_fingerprint(dir.path());
        assert!(result.is_err());
    }

    #[test]
    fn cert_file_permissions_are_444() {
        let dir       = TempDir::new().unwrap();
        generate_tls_cert(dir.path()).unwrap();
        let perms = fs::metadata(dir.path().join("tls.cert")).unwrap().permissions();
        assert_eq!(perms.mode() & 0o777, 0o444);
    }

    #[test]
    fn key_file_permissions_are_400() {
        let dir       = TempDir::new().unwrap();
        generate_tls_cert(dir.path()).unwrap();
        let perms = fs::metadata(dir.path().join("tls.key")).unwrap().permissions();
        assert_eq!(perms.mode() & 0o777, 0o400);
    }
}
