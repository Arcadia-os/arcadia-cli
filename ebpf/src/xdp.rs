// ============================================================================
// arcadia-ebpf  —  xdp.rs
// XDP BPF packet filter — compiled to bpfel-unknown-none target.
//
// This file compiles to BPF bytecode, NOT to normal Rust.
// It runs inside the Linux kernel at the XDP hook point — the earliest
// possible point in the network receive path, before sk_buff allocation.
//
// The program checks every OUTBOUND packet's destination IP against the
// ARCADIA_ALLOWLIST map. If the destination is not in the map, the packet
// is dropped (XDP_DROP). If it is allowed, the packet passes (XDP_PASS).
//
// To compile this file:
//   1. cargo install bpf-linker
//   2. cargo build --target bpfel-unknown-none --release
//   3. The output binary is embedded by lib.rs via include_bytes_aligned!()
//
// Why XDP over iptables/netfilter:
//   - XDP runs before memory allocation for the packet — zero sk_buff cost
//   - Cannot be bypassed by userspace (unlike iptables which can be flushed)
//   - Significantly lower latency for the drop path
//   - The allowlist map is managed from userspace via aya — no kernel rebuild
// ============================================================================

// NOTE: This file is not compiled as part of the normal workspace build.
// It requires the bpfel-unknown-none target and the aya-bpf crate.
// The userspace side (lib.rs) uses the pre-compiled bytecode.
//
// When ready to compile:
//   Add to a separate Cargo.toml (ebpf-program/Cargo.toml):
//     [dependencies]
//     aya-bpf = "0.1"
//     aya-log-ebpf = "0.1"
//
// BPF program source (conceptual — not compiled in this workspace):
//
// use aya_bpf::{
//     bindings::xdp_action,
//     macros::{map, xdp},
//     maps::HashMap,
//     programs::XdpContext,
// };
//
// #[map]
// static ARCADIA_ALLOWLIST: HashMap<u32, u32> =
//     HashMap::with_max_entries(256, 0);
//
// #[xdp]
// pub fn arcadia_xdp_filter(ctx: XdpContext) -> u32 {
//     match try_filter(&ctx) {
//         Ok(action) => action,
//         Err(_)     => xdp_action::XDP_PASS, // fail open — don't drop on error
//     }
// }
//
// fn try_filter(ctx: &XdpContext) -> Result<u32, ()> {
//     let ethhdr = ptr_at::<EthHdr>(ctx, 0)?;
//     // Only filter IPv4
//     if unsafe { (*ethhdr).ether_type } != EtherType::Ipv4 as u16 {
//         return Ok(xdp_action::XDP_PASS);
//     }
//     let iphdr = ptr_at::<Ipv4Hdr>(ctx, EthHdr::LEN)?;
//     let dest_ip = unsafe { (*iphdr).dst_addr };
//     // Check allowlist
//     match unsafe { ARCADIA_ALLOWLIST.get(&dest_ip) } {
//         Some(_) => Ok(xdp_action::XDP_PASS),
//         None    => Ok(xdp_action::XDP_DROP),
//     }
// }

// This module exists as documentation and a placeholder.
// The real XDP program lives in a separate crate compiled to BPF bytecode.
// See: https://aya-rs.dev/book/ for the full build setup guide.

/// Placeholder — signals the XDP program is not yet compiled.
/// lib.rs checks this and falls back to iptables when false.
pub const XDP_PROGRAM_AVAILABLE: bool = false;
