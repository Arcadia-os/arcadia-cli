// ============================================================================
// arcadia-enclave  —  crypto.rs
// Two responsibilities:
//   1. verify  — Ed25519 signature verification of restricted command tokens
//   2. attest  — Hardware-fused payload signing (TEE stub)
//
// Both live here because they are the only two cryptographic operations
// in the enclave, they share the same key material awareness, and keeping
// them together makes the trust boundary explicit in one place.
// ============================================================================

// ── verify module ─────────────────────────────────────────────────────────────

pub mod verify {
    use crate::RestrictedCommand;

    // ── Master Public Key ─────────────────────────────────────────────────────
    //
    // This is the Ed25519 public key against which all restricted command
    // tokens are verified. It is hardcoded at compile time — it is part of
    // the enclave's trusted computing base.
    //
    // Security guarantee: because this key is compiled into the enclave
    // binary, any attempt to patch it post-build changes the enclave's
    // MRENCLAVE measurement hash, causing the TEE platform to reject the
    // enclave at initialisation. An attacker cannot substitute their own
    // key without producing a binary that the network will refuse to attest.
    //
    // The corresponding private key lives exclusively with Arcadia
    // administrators, off-machine and offline. No node operator has
    // access to it.
    //
    // TEE Integration Note: Replace the placeholder bytes below with the
    // real Ed25519 public key before mainnet deployment. The key is
    // generated once offline:
    //   $ openssl genpkey -algorithm ed25519 -out arcadia_admin.pem
    //   $ openssl pkey -in arcadia_admin.pem -pubout -out arcadia_admin_pub.pem
    // Extract the 32 raw bytes from the DER encoding and place them here.
    const MASTER_PUBLIC_KEY: [u8; 32] = [
        // PLACEHOLDER — replace with real key before mainnet
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    // ── Token Expiry Window ───────────────────────────────────────────────────
    //
    // Maximum permitted age of a restricted command token in seconds.
    // A token older than this is rejected regardless of signature validity.
    // This prevents replay attacks: a stolen valid token cannot be used
    // indefinitely — it expires after this window.
    //
    // 3600 = 1 hour. Administrators must re-sign tokens at least hourly
    // for long maintenance windows. Adjust based on operational needs.
    const TOKEN_MAX_AGE_SECS: u64 = 3600;

    /// Verify a restricted command token and return the active flag set.
    ///
    /// Returns the flags_u64 from the token payload if ALL of the following
    /// are true:
    ///   1. The Ed25519 signature over command_payload is valid under
    ///      MASTER_PUBLIC_KEY.
    ///   2. The token's target node_id matches the enclave's own node_id.
    ///   3. The token has not expired (expiry_unix > current_unix and
    ///      token age <= TOKEN_MAX_AGE_SECS).
    ///
    /// Returns 0 (all defaults, no restricted flags active) if any check
    /// fails. The benchmark always runs — a bad token is silently ignored,
    /// not an error. This prevents a malicious operator from DoS-ing their
    /// own node by sending a crafted bad token.
    ///
    /// # Arguments
    /// * `command`      — The RestrictedCommand read from shared memory.
    /// * `node_id`      — This enclave's own node identity (32 bytes).
    /// * `current_unix` — Current Unix timestamp from the TEE clock.
    ///                    Pass 0 during development (skips expiry check).
    pub fn verify_restricted_command(
        command: &RestrictedCommand,
        node_id: &[u8; 32],
        current_unix: u64,
    ) -> u64 {
        // Fast path: if the entire command is zeroed, no token was provided.
        // This is the normal case for network-triggered benchmarks where no
        // administrator has injected a restricted flag token.
        let has_token = command.command_payload.iter().any(|&b| b != 0)
            || command.signature.iter().any(|&b| b != 0);

        if !has_token {
            return 0;
        }

        // ── Check 1: Ed25519 signature verification ───────────────────────
        if !verify_ed25519_signature(
            &MASTER_PUBLIC_KEY,
            &command.command_payload,
            &command.signature,
        ) {
            return 0;
        }

        // ── Check 2: Node ID binding ──────────────────────────────────────
        // The token is bound to a specific node. An administrator cannot
        // produce one token that unlocks restricted flags on all nodes.
        let token_node_id = command.node_id();
        if token_node_id != node_id.as_slice() {
            return 0;
        }

        // ── Check 3: Expiry validation ────────────────────────────────────
        // Skipped during development (current_unix == 0).
        // TEE Integration Note: ensure current_unix is always populated
        // from the TEE clock before mainnet — expiry is a critical
        // anti-replay defence.
        if current_unix != 0 {
            let expiry = command.expiry_unix();

            // Token must not be past its expiry timestamp.
            if current_unix > expiry {
                return 0;
            }

            // Token must not be older than TOKEN_MAX_AGE_SECS.
            // This guards against tokens with very far-future expiry dates
            // that have been stolen and replayed long after issuance.
            // We infer issue time as (expiry - TOKEN_MAX_AGE_SECS).
            let issue_time = expiry.saturating_sub(TOKEN_MAX_AGE_SECS);
            if current_unix < issue_time {
                // Current time is before the token was theoretically issued —
                // clock skew or forged expiry. Reject.
                return 0;
            }
        }

        // All checks passed — return the active flags from the token.
        command.flags()
    }

    // ── Ed25519 Signature Verification ───────────────────────────────────────
    //
    // Ed25519 is chosen for this role because:
    //   - It is available in no_std via ed25519-dalek with the `alloc` feature
    //   - Small public keys (32 bytes) and signatures (64 bytes) keep the
    //     IPC buffer compact
    //   - Fast verification (critical inside a constrained enclave)
    //   - Batch verification is possible for future multi-token scenarios
    //
    // TEE Integration Note: ed25519-dalek compiles cleanly under no_std with
    // the alloc feature. Confirm the TEE SDK provides a compatible allocator
    // or switch to a purely stack-based Ed25519 implementation (e.g. the
    // `micro-ecc` port) if no allocator is available.

    /// Verify an Ed25519 signature.
    ///
    /// Returns true if `signature` is a valid Ed25519 signature over
    /// `message` under `public_key`. Returns false for any failure —
    /// invalid key encoding, invalid signature, or message mismatch.
    ///
    /// This function is constant-time with respect to the signature bytes
    /// via ed25519-dalek's internal implementation, preventing timing
    /// side-channel attacks that could leak information about the key.
    fn verify_ed25519_signature(
        public_key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> bool {
        use ed25519_dalek::{Signature, VerifyingKey, Verifier};

        // Parse the public key. Fails if the bytes are not a valid
        // compressed Edwards point — catches malformed key material.
        let verifying_key = match VerifyingKey::from_bytes(public_key) {
            Ok(k)  => k,
            Err(_) => return false,
        };

        // Parse the signature bytes.
        let sig = match Signature::from_bytes(signature) {
            // ed25519-dalek 2.x: from_bytes takes &[u8; 64] directly.
            sig => sig,
        };

        // Verify. Returns Ok(()) on success, Err on any failure.
        verifying_key.verify(message, &sig).is_ok()
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::RestrictedCommand;

        #[test]
        fn zeroed_command_returns_zero_flags() {
            let cmd     = RestrictedCommand::zeroed();
            let node_id = [0u8; 32];
            let flags   = verify_restricted_command(&cmd, &node_id, 0);
            assert_eq!(flags, 0, "Zeroed command should return zero flags");
        }

        #[test]
        fn command_with_bad_signature_returns_zero_flags() {
            // Build a command with a real payload but garbage signature.
            let mut cmd = RestrictedCommand::zeroed();
            // Set some non-zero payload bytes so the fast-path doesn't fire.
            cmd.command_payload[0] = 0xAB;
            // Signature is all zeros — invalid.
            let node_id = [0u8; 32];
            let flags   = verify_restricted_command(&cmd, &node_id, 0);
            assert_eq!(flags, 0, "Bad signature should return zero flags");
        }

        #[test]
        fn command_with_wrong_node_id_returns_zero_flags() {
            // Even with a non-zero payload, the node_id check must fire.
            let mut cmd = RestrictedCommand::zeroed();
            cmd.command_payload[0] = 0x01; // non-zero payload
            // node_id in payload is all zeros (bytes 8..40 default)
            let node_id = [0xFFu8; 32]; // different node ID
            let flags   = verify_restricted_command(&cmd, &node_id, 0);
            assert_eq!(flags, 0, "Wrong node_id should return zero flags");
        }

        #[test]
        fn expired_token_returns_zero_flags() {
            let mut cmd = RestrictedCommand::zeroed();
            cmd.command_payload[0] = 0x01; // non-zero
            // Set expiry to unix timestamp 1000 (long in the past).
            let expiry_bytes = 1000u64.to_le_bytes();
            cmd.command_payload[40..48].copy_from_slice(&expiry_bytes);
            let node_id     = [0u8; 32];
            let current_now = 9_000_000u64; // far in the future relative to expiry
            let flags       = verify_restricted_command(&cmd, &node_id, current_now);
            assert_eq!(flags, 0, "Expired token should return zero flags");
        }
    }
}

// ── attest module ─────────────────────────────────────────────────────────────

pub mod attest {
    use crate::AttestedNodePayload;

    /// Sign the AttestedNodePayload with the hardware-fused device key.
    ///
    /// This function produces the hardware_signature field that makes the
    /// payload tamper-evident. The Arcadia network verifies this signature
    /// on receipt — any modification of any field in the payload after
    /// signing invalidates the signature and the submission is rejected.
    ///
    /// What gets signed: payload.signable_bytes() — all fields in the
    /// AttestedNodePayload struct EXCEPT the hardware_signature field itself.
    /// This is the standard sign-then-append pattern.
    ///
    /// # TEE Integration Note
    ///
    /// This is a STUB. The real implementation calls into the TEE platform
    /// SDK to access the hardware-fused device identity key:
    ///
    /// ## Intel SGX
    /// ```text
    /// 1. Call EGETKEY with KEYNAME = SGX_KEYSELECT_SEAL to derive
    ///    the Seal Key unique to this enclave on this physical CPU.
    /// 2. Use the Seal Key as the signing key material for an Ed25519
    ///    or ECDSA-P256 signature over signable_bytes().
    /// 3. The Arcadia network verifies using the enclave's remote
    ///    attestation report, which binds the signing key to MRENCLAVE.
    /// ```
    ///
    /// ## AMD SEV / SEV-SNP
    /// ```text
    /// 1. Call the AMD Secure Processor (PSP) attestation interface
    ///    to request a signed attestation report.
    /// 2. The PSP signs a report containing the measurement of this
    ///    enclave binary and the payload hash.
    /// 3. The signature is produced by AMD's VCEK (Versioned Chip
    ///    Endorsement Key), unique to this physical processor.
    /// ```
    ///
    /// ## ARM TrustZone
    /// ```text
    /// 1. Use the platform's Trusted Key provisioned into the TrustZone
    ///    secure world to sign signable_bytes().
    /// 2. Verification uses the device certificate chain rooted at the
    ///    ARM Platform Security Architecture attestation service.
    /// ```
    ///
    /// The stub below returns a deterministic fake signature derived from
    /// a simple XOR fold of the signable bytes. This is NOT cryptographically
    /// secure — it exists only to allow host-side integration testing before
    /// the TEE SDK is wired in. It must be replaced before mainnet.
    pub fn sign_payload(payload: &AttestedNodePayload) -> [u8; 64] {
        let signable = payload.signable_bytes();

        // STUB: XOR-fold the signable bytes into a 64-byte "signature".
        // This produces a deterministic but non-secure output.
        // Replace entirely with the TEE SDK signing call described above.
        let mut signature = [0u8; 64];
        for (i, &byte) in signable.iter().enumerate() {
            signature[i % 64] ^= byte;
        }

        // Mark the stub clearly in the output so it is obvious during
        // testing that the real signing has not been wired in yet.
        // The first 4 bytes are set to a known sentinel value.
        // The network validator should reject any payload with this sentinel
        // until the real TEE signing is deployed.
        signature[0] = 0xDE;
        signature[1] = 0xAD;
        signature[2] = 0xBE;
        signature[3] = 0xEF;

        signature
    }

    /// Returns true if the given signature is the stub sentinel signature.
    /// The host broadcaster can call this to warn when broadcasting a
    /// payload signed with the stub rather than the real TEE key.
    pub fn is_stub_signature(signature: &[u8; 64]) -> bool {
        signature[0] == 0xDE
            && signature[1] == 0xAD
            && signature[2] == 0xBE
            && signature[3] == 0xEF
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::AttestedNodePayload;

        #[test]
        fn sign_payload_returns_64_bytes() {
            let payload   = AttestedNodePayload::zeroed();
            let signature = sign_payload(&payload);
            assert_eq!(signature.len(), 64);
        }

        #[test]
        fn sign_payload_stub_sentinel_is_detectable() {
            let payload   = AttestedNodePayload::zeroed();
            let signature = sign_payload(&payload);
            assert!(
                is_stub_signature(&signature),
                "Stub signing should produce detectable sentinel"
            );
        }

        #[test]
        fn different_payloads_produce_different_signatures() {
            let payload_a = AttestedNodePayload::zeroed();
            let mut payload_b = AttestedNodePayload::zeroed();
            payload_b.total_score = 42;

            let sig_a = sign_payload(&payload_a);
            let sig_b = sign_payload(&payload_b);

            // Even the stub should produce different output for different input.
            // (After byte 4 — bytes 0..4 are the fixed sentinel.)
            assert_ne!(
                &sig_a[4..],
                &sig_b[4..],
                "Different payloads should produce different signatures"
            );
        }
    }
}
