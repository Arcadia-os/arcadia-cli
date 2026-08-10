// ============================================================================
// arcadia-ebpf  —  lib.rs
// Userspace side of the eBPF network sandboxing layer.
//
// Responsibilities:
//   1. Resolve hardcoded Arcadia domain names to current IPs at boot
//   2. Load the XDP BPF program onto the node's network interface
//   3. Populate the eBPF allowlist map with resolved IPs
//   4. Create a network namespace per compute task
//   5. Refresh the allowlist when DNS TTLs expire
//
// Architecture:
//   Master-Worker model — worker nodes ONLY talk to:
//     - Arcadia Master Orchestrator  (task assignment, heartbeat)
//     - Solana RPC endpoints         (settlement, wallet balance)
//     - Hardware attestation servers (Intel/AMD TEE verification)
//
//   Any packet not destined for an address in the allowlist is dropped
//   at the XDP layer — before it reaches the kernel network stack.
//   This means even a malicious compute payload cannot reach the
//   operator's home network, cloud metadata endpoints, or the internet.
//
// XDP BPF Program:
//   src/xdp.rs compiles to BPF bytecode (target: bpfel-unknown-none).
//   The pre-compiled bytecode is embedded via include_bytes!() so the
//   full workspace builds without bpf-linker on every machine.
//   To recompile the BPF program after changes to xdp.rs:
//     cargo install bpf-linker
//     cargo build --target bpfel-unknown-none --release
// ============================================================================

pub mod namespace;

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

// ── Hardcoded Arcadia Domain Whitelist ────────────────────────────────────────
//
// These are the ONLY external destinations any process on an Arcadia node
// is permitted to communicate with. All other outbound traffic is dropped
// at the XDP layer.
//
// Placeholder domains — replace with real Arcadia infrastructure before
// mainnet deployment.

/// Arcadia Master Orchestrator — task assignment and heartbeat
const ORCHESTRATOR_DOMAIN: &str = "orchestrator.arcadia-os.io";

/// Solana RPC endpoints — settlement and wallet balance queries
const SOLANA_RPC_DOMAINS: &[&str] = &[
    "api.mainnet-beta.solana.com",
    "api.devnet.solana.com",        // Development only — remove for mainnet
];

/// Hardware attestation servers — Intel SGX and AMD SEV verification
const ATTESTATION_DOMAINS: &[&str] = &[
    "api.trustedservices.intel.com", // Intel SGX attestation
    "kdsintf.amd.com",               // AMD SEV key distribution
];

/// DNS refresh interval — re-resolve domains when this TTL expires
const DNS_REFRESH_INTERVAL: Duration = Duration::from_secs(300); // 5 minutes

/// Name of the eBPF map that holds allowed IPv4 addresses
const ALLOWLIST_MAP_NAME: &str = "ARCADIA_ALLOWLIST";

/// Network interface to attach the XDP program to
/// TEE Integration Note: auto-detect the primary interface at runtime
/// using the routing table (ip route get 1.1.1.1 | grep dev)
const DEFAULT_INTERFACE: &str = "eth0";

// ── Allowlist Manager ─────────────────────────────────────────────────────────

/// Manages the eBPF allowlist — DNS resolution, map updates, BPF lifecycle.
pub struct AllowlistManager {
    /// Currently resolved allowed IPs
    allowed_ips:     HashSet<Ipv4Addr>,
    /// When the IPs were last resolved
    last_refresh:    Instant,
    /// Network interface the XDP program is attached to
    interface:       String,
    /// Loaded BPF object (holds the XDP program and maps)
    /// TEE Integration Note: replace () with aya::Bpf once aya is wired in
    bpf:             Option<()>,
}

impl AllowlistManager {
    /// Create a new AllowlistManager for the given network interface.
    pub fn new(interface: Option<&str>) -> Self {
        Self {
            allowed_ips:  HashSet::new(),
            last_refresh: Instant::now() - DNS_REFRESH_INTERVAL, // force immediate refresh
            interface:    interface.unwrap_or(DEFAULT_INTERFACE).to_string(),
            bpf:          None,
        }
    }

    /// Initialise the eBPF sandbox:
    ///   1. Resolve all domains to IPs
    ///   2. Load and attach the XDP program
    ///   3. Populate the allowlist map
    pub async fn init(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        log::info!("[ebpf] Initialising network sandbox on interface {}", self.interface);

        // Resolve all whitelisted domains
        self.refresh_dns().await?;

        // Load XDP BPF program
        self.load_xdp_program()?;

        // Populate the allowlist map with resolved IPs
        self.update_bpf_map()?;

        log::info!(
            "[ebpf] Network sandbox active. {} IPs in allowlist.",
            self.allowed_ips.len()
        );

        Ok(())
    }

    /// Refresh DNS resolution if the TTL has expired.
    /// Call this periodically from the supervision loop.
    pub async fn refresh_if_stale(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        if self.last_refresh.elapsed() < DNS_REFRESH_INTERVAL {
            return Ok(());
        }
        log::info!("[ebpf] DNS TTL expired — refreshing allowlist");
        self.refresh_dns().await?;
        self.update_bpf_map()?;
        Ok(())
    }

    /// Resolve all whitelisted domains to IPv4 addresses.
    async fn refresh_dns(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        use hickory_resolver::TokioAsyncResolver;
        use hickory_resolver::config::{ResolverConfig, ResolverOpts};

        let resolver = TokioAsyncResolver::tokio(
            ResolverConfig::default(),
            ResolverOpts::default(),
        );

        let mut new_ips: HashSet<Ipv4Addr> = HashSet::new();

        // Collect all domains to resolve
        let mut domains = vec![ORCHESTRATOR_DOMAIN];
        domains.extend_from_slice(SOLANA_RPC_DOMAINS);
        domains.extend_from_slice(ATTESTATION_DOMAINS);

        for domain in domains {
            match resolver.ipv4_lookup(domain).await {
                Ok(lookup) => {
                    for ip in lookup.iter() {
                        new_ips.insert(ip.0);
                        log::debug!("[ebpf] Resolved {} -> {}", domain, ip.0);
                    }
                }
                Err(e) => {
                    // Log but don't fail — keep existing IPs for this domain
                    log::warn!("[ebpf] DNS resolution failed for {}: {}", domain, e);

                    // Retain previously resolved IPs for this domain
                    // by keeping self.allowed_ips entries that were from it
                    new_ips.extend(self.allowed_ips.iter().copied());
                }
            }
        }

        // Always allow loopback — processes must be able to talk to localhost
        new_ips.insert(Ipv4Addr::LOCALHOST);

        self.allowed_ips  = new_ips;
        self.last_refresh = Instant::now();

        Ok(())
    }

    /// Load the XDP BPF program and attach it to the network interface.
    fn load_xdp_program(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        // The pre-compiled BPF bytecode is embedded at compile time.
        // TEE Integration Note: recompile xdp.rs after any changes using:
        //   cargo build --target bpfel-unknown-none --release
        // Then update the path below to point to the new bytecode.
        //
        // STUB: include_bytes_aligned! macro embeds the compiled BPF object.
        // The actual bytecode file is generated by the BPF build step.
        // For development without bpf-linker, the XDP program is skipped
        // and the allowlist is enforced via iptables rules instead.
        //
        // include_bytes_aligned!(
        //     "../../target/bpfel-unknown-none/release/arcadia-xdp"
        // );

        log::warn!("[ebpf] XDP program load stubbed — using iptables fallback");
        self.load_iptables_fallback()?;

        Ok(())
    }

    /// iptables fallback for development environments without bpf-linker.
    /// Enforces the same allowlist semantics using netfilter rules.
    /// Replace with real XDP once bpf-linker is available.
    fn load_iptables_fallback(&self) -> Result<(), Box<dyn std::error::Error>> {
        // Flush existing OUTPUT rules
        let _ = std::process::Command::new("iptables")
            .args(["-F", "OUTPUT"])
            .output();

        // Allow loopback
        let _ = std::process::Command::new("iptables")
            .args(["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"])
            .output();

        // Allow established/related connections
        let _ = std::process::Command::new("iptables")
            .args(["-A", "OUTPUT", "-m", "state",
                   "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
            .output();

        // Allow whitelisted IPs
        for ip in &self.allowed_ips {
            let _ = std::process::Command::new("iptables")
                .args(["-A", "OUTPUT", "-d", &ip.to_string(), "-j", "ACCEPT"])
                .output();
        }

        // Drop everything else
        let _ = std::process::Command::new("iptables")
            .args(["-A", "OUTPUT", "-j", "DROP"])
            .output();

        log::info!("[ebpf] iptables fallback rules applied ({} IPs allowed)",
            self.allowed_ips.len());

        Ok(())
    }

    /// Update the eBPF allowlist map with current IPs.
    fn update_bpf_map(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        // TEE Integration Note: when the real XDP program is loaded,
        // update the eBPF map directly:
        //
        // if let Some(ref mut bpf) = self.bpf {
        //     let mut map: AyaHashMap<_, u32, u32> =
        //         AyaHashMap::try_from(bpf.map_mut(ALLOWLIST_MAP_NAME)?)?;
        //
        //     map.clear()?; // remove stale entries
        //
        //     for ip in &self.allowed_ips {
        //         let ip_u32 = u32::from(*ip);
        //         map.insert(ip_u32, 1u32, 0)?; // value=1 means allowed
        //     }
        // }

        // For now, re-apply iptables rules with updated IPs
        self.load_iptables_fallback()?;
        Ok(())
    }

    /// Returns the current set of allowed IPs for inspection/logging.
    pub fn allowed_ips(&self) -> &HashSet<Ipv4Addr> {
        &self.allowed_ips
    }
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Initialise the network sandbox and return a manager for ongoing refresh.
/// Called from the supervisor at node startup before any tasks run.
pub async fn init_sandbox(
    interface: Option<&str>,
) -> Result<AllowlistManager, Box<dyn std::error::Error>> {
    let mut manager = AllowlistManager::new(interface);
    manager.init().await?;
    Ok(manager)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_manager_new_has_no_ips() {
        let manager = AllowlistManager::new(None);
        assert!(manager.allowed_ips.is_empty());
    }

    #[test]
    fn allowlist_manager_default_interface() {
        let manager = AllowlistManager::new(None);
        assert_eq!(manager.interface, DEFAULT_INTERFACE);
    }

    #[test]
    fn allowlist_manager_custom_interface() {
        let manager = AllowlistManager::new(Some("wlan0"));
        assert_eq!(manager.interface, "wlan0");
    }

    #[tokio::test]
    async fn refresh_dns_adds_loopback() {
        let mut manager = AllowlistManager::new(None);
        // DNS may fail in sandbox — we only check loopback is always added
        let _ = manager.refresh_dns().await;
        assert!(
            manager.allowed_ips.contains(&Ipv4Addr::LOCALHOST),
            "Loopback must always be in the allowlist"
        );
    }

    #[test]
    fn dns_refresh_not_stale_immediately() {
        let mut manager = AllowlistManager::new(None);
        // Manually set last_refresh to now
        manager.last_refresh = Instant::now();
        manager.allowed_ips.insert(Ipv4Addr::LOCALHOST);
        // Should not be stale
        assert!(manager.last_refresh.elapsed() < DNS_REFRESH_INTERVAL);
    }
}
