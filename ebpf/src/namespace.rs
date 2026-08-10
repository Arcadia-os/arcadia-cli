// ============================================================================
// arcadia-ebpf  —  namespace.rs
// Network namespace isolation per compute task.
//
// Each compute task runs in its own Linux network namespace — a completely
// isolated network stack with its own interfaces, routing table, and
// firewall rules. The task cannot see the host network stack at all.
//
// The namespace has exactly one veth interface that is connected to the
// host via a veth pair. The host side of the pair has the eBPF XDP program
// attached, so all traffic from the task is filtered before it reaches
// the host network stack.
//
// Topology:
//   [Task process]
//       └─ veth0 (inside namespace, IP: 10.arcadia.0.X/24)
//             │
//   [Host namespace]
//       └─ veth-arc-X (host side, IP: 10.arcadia.0.1/24)
//             │
//       └─ XDP filter → drops non-whitelisted destinations
//             │
//       └─ Host eth0 → internet
// ============================================================================

use std::process::Command;
use nix::sched::{unshare, CloneFlags};
use nix::unistd::Pid;

/// A network namespace created for one compute task.
/// Dropped automatically when the task completes — cleans up veth pairs.
pub struct TaskNamespace {
    /// Unique ID for this namespace (derived from task ID)
    pub task_id:    String,
    /// Name of the host-side veth interface
    pub host_veth:  String,
    /// Name of the task-side veth interface
    pub task_veth:  String,
    /// IP assigned to the task inside the namespace
    pub task_ip:    String,
    /// Whether the namespace has been set up successfully
    pub active:     bool,
}

impl TaskNamespace {
    /// Create and configure a network namespace for a compute task.
    ///
    /// # Arguments
    /// * `task_id` — unique identifier for the task (used in interface names)
    /// * `slot`    — slot number (0-255) used for IP assignment
    pub fn create(task_id: &str, slot: u8) -> Result<Self, Box<dyn std::error::Error>> {
        // Truncate task_id to fit interface name length limit (15 chars)
        let short_id = &task_id[..task_id.len().min(6)];
        let host_veth = format!("veth-h-{}", short_id);
        let task_veth = format!("veth-t-{}", short_id);
        let ns_name   = format!("arcadia-{}", short_id);
        let task_ip   = format!("10.200.0.{}", slot);
        let host_ip   = "10.200.0.1";

        // Create the network namespace
        run_cmd("ip", &["netns", "add", &ns_name])?;

        // Create veth pair
        run_cmd("ip", &[
            "link", "add", &host_veth, "type", "veth",
            "peer", "name", &task_veth,
            "netns", &ns_name,
        ])?;

        // Configure host side
        run_cmd("ip", &["addr", "add", &format!("{}/24", host_ip),
                         "dev", &host_veth])?;
        run_cmd("ip", &["link", "set", &host_veth, "up"])?;

        // Configure task side (inside namespace)
        run_cmd("ip", &["netns", "exec", &ns_name,
                         "ip", "addr", "add", &format!("{}/24", task_ip),
                         "dev", &task_veth])?;
        run_cmd("ip", &["netns", "exec", &ns_name,
                         "ip", "link", "set", &task_veth, "up"])?;
        run_cmd("ip", &["netns", "exec", &ns_name,
                         "ip", "link", "set", "lo", "up"])?;

        // Default route inside namespace via host veth
        run_cmd("ip", &["netns", "exec", &ns_name,
                         "ip", "route", "add", "default",
                         "via", host_ip])?;

        // Enable IP forwarding on host (required for NAT)
        let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", "1");

        // NAT outbound traffic from namespace
        run_cmd("iptables", &[
            "-t", "nat", "-A", "POSTROUTING",
            "-s", &format!("{}/24", task_ip),
            "-j", "MASQUERADE",
        ])?;

        log::info!(
            "[namespace] Created namespace {} for task {} (IP: {})",
            ns_name, task_id, task_ip
        );

        Ok(Self {
            task_id:   task_id.to_string(),
            host_veth,
            task_veth,
            task_ip,
            active:    true,
        })
    }

    /// Execute a command inside this network namespace.
    /// Used by the task runner to launch compute payloads in isolation.
    pub fn exec_in_namespace(&self, program: &str, args: &[&str])
        -> Result<std::process::Child, Box<dyn std::error::Error>>
    {
        let short_id = &self.task_id[..self.task_id.len().min(6)];
        let ns_name  = format!("arcadia-{}", short_id);

        let mut cmd_args = vec!["netns", "exec", &ns_name, program];
        cmd_args.extend_from_slice(args);

        let child = Command::new("ip")
            .args(&cmd_args)
            .spawn()?;

        Ok(child)
    }

    /// Tear down the namespace and clean up all resources.
    fn teardown(&mut self) {
        if !self.active { return; }

        let short_id = &self.task_id[..self.task_id.len().min(6)];
        let ns_name  = format!("arcadia-{}", short_id);

        // Remove NAT rule
        let _ = Command::new("iptables")
            .args(["-t", "nat", "-D", "POSTROUTING",
                   "-s", &format!("{}/24", self.task_ip),
                   "-j", "MASQUERADE"])
            .output();

        // Remove host veth (removes the pair)
        let _ = Command::new("ip")
            .args(["link", "del", &self.host_veth])
            .output();

        // Delete the namespace
        let _ = Command::new("ip")
            .args(["netns", "del", &ns_name])
            .output();

        self.active = false;
        log::info!("[namespace] Torn down namespace {} for task {}", ns_name, self.task_id);
    }
}

impl Drop for TaskNamespace {
    fn drop(&mut self) {
        self.teardown();
    }
}

/// Run a system command, returning an error if it fails.
fn run_cmd(program: &str, args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new(program).args(args).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "Command failed: {} {:?}\n{}",
            program, args, stderr
        ).into());
    }
    Ok(())
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_id_truncation_is_safe() {
        // Interface names must be <= 15 chars
        // "veth-h-" = 7 chars + 6 chars of task_id = 13 chars — safe
        let task_id = "abcdefghijklmnop"; // 16 chars
        let short   = &task_id[..task_id.len().min(6)];
        let name    = format!("veth-h-{}", short);
        assert!(name.len() <= 15, "Interface name too long: {}", name);
    }

    #[test]
    fn ip_assignment_range() {
        // Slot 0..255 maps to 10.200.0.0/24
        for slot in 0u8..=255 {
            let ip = format!("10.200.0.{}", slot);
            assert!(ip.parse::<std::net::Ipv4Addr>().is_ok());
        }
    }

    #[test]
    fn namespace_name_format() {
        let task_id  = "task-abc";
        let short_id = &task_id[..task_id.len().min(6)];
        let ns_name  = format!("arcadia-{}", short_id);
        assert_eq!(ns_name, "arcadia-task-a");
    }
}
