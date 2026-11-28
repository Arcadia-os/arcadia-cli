use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};
use tracing::{info, warn};

const MAX_RTT_HISTORY: usize = 5;

/// Tracks the real-world latency of a single connected worker node.
pub struct NodeLatencyProfile {
    // The exact moment the Orchestrator dispatched the payload
    pub last_dispatch: Option<Instant>,
    // A sliding window of the last 5 Round Trip Times (RTT)
    pub rtt_history: VecDeque<Duration>,
}

impl NodeLatencyProfile {
    pub fn new() -> Self {
        Self {
            last_dispatch: None,
            rtt_history: VecDeque::with_capacity(MAX_RTT_HISTORY),
        }
    }
}

pub struct LatencyEngine {
    nodes: HashMap<String, NodeLatencyProfile>,
}

impl LatencyEngine {
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
        }
    }

    /// Step 1: The Dispatch (Start the Stopwatch)
    /// Called the exact millisecond the payload bytes are pushed to the network socket.
    pub fn mark_dispatch(&mut self, worker_id: &str) {
        let profile = self.nodes.entry(worker_id.to_string()).or_insert_with(NodeLatencyProfile::new);
        profile.last_dispatch = Some(Instant::now());
        info!("⏱️ Stopwatch started for Node {}", worker_id);
    }

    /// Step 2: The ACK (Stop the Stopwatch & Record)
    /// Called the exact millisecond the node acknowledges payload receipt.
    pub fn mark_ack(&mut self, worker_id: &str) -> Result<u64, String> {
        let profile = self.nodes.get_mut(worker_id).ok_or("Node not found in registry")?;

        if let Some(dispatch_time) = profile.last_dispatch.take() {
            let rtt = dispatch_time.elapsed();
            
            // Maintain the sliding window size of 5
            if profile.rtt_history.len() == MAX_RTT_HISTORY {
                profile.rtt_history.pop_front();
            }
            profile.rtt_history.push_back(rtt);

            let rtt_ms = rtt.as_millis() as u64;
            info!("📡 Node {} ACK received. RTT: {}ms", worker_id, rtt_ms);
            Ok(rtt_ms)
        } else {
            warn!("⚠️ Received ACK from Node {} without a recorded dispatch.", worker_id);
            Err("Unmatched ACK".to_string())
        }
    }

    /// Step 3: The Normalizer (Calculate the 0-13 Point Score)
    /// Converts the physical rolling average into the economic score.
    pub fn get_network_score(&self, worker_id: &str) -> u8 {
        if let Some(profile) = self.nodes.get(worker_id) {
            if profile.rtt_history.is_empty() {
                // Default to a safe middle-ground if no history exists yet
                return 6; 
            }

            let sum: Duration = profile.rtt_history.iter().sum();
            let avg_rtt = (sum.as_millis() as u64) / (profile.rtt_history.len() as u64);

            // The algorithmic pricing curve mapping
            match avg_rtt {
                0..=20 => 13,     // Elite tier (Datacenter / Fiber)
                21..=50 => 11,    // High tier
                51..=100 => 9,    // Standard tier
                101..=200 => 6,   // Acceptable tier
                201..=350 => 3,   // Throttled tier
                351..=500 => 1,   // Poor tier
                _ => 0,           // > 500ms (Fails QoS thresholds)
            }
        } else {
            0
        }
    }
}