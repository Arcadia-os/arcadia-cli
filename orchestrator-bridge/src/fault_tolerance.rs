use rusqlite::{params, Connection, Result as SqlResult};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};
use tracing::{info, warn, error};

#[derive(Clone, Debug, PartialEq)]
pub enum ChunkState {
    Queued,
    Assigned,
    Executing,
    Complete,
    Failed,
}

impl ChunkState {
    fn as_str(&self) -> &'static str {
        match self {
            ChunkState::Queued => "QUEUED",
            ChunkState::Assigned => "ASSIGNED",
            ChunkState::Executing => "EXECUTING",
            ChunkState::Complete => "COMPLETE",
            ChunkState::Failed => "FAILED",
        }
    }
}

pub struct JobChunk {
    pub chunk_id: String,
    pub state: ChunkState,
    pub assigned_node: Option<String>,
}

pub struct HeartbeatMonitor {
    node_last_seen: HashMap<String, Instant>,
    pub chunk_registry: HashMap<String, JobChunk>,
    pub priority_queue: VecDeque<String>,
    timeout_threshold: Duration,
    // The SQLite Database Connection
    db_conn: Connection,
}

impl HeartbeatMonitor {
    /// Initializes the monitor and sets up the local SQLite persistence
    pub fn new(timeout_seconds: u64, db_path: &str) -> SqlResult<Self> {
        let conn = Connection::open(db_path)?;
        
        // Create the persistent chunk table
        conn.execute(
            "CREATE TABLE IF NOT EXISTS chunk_state (
                chunk_id TEXT PRIMARY KEY,
                state TEXT NOT NULL,
                assigned_node TEXT
            )",
            [],
        )?;

        Ok(Self {
            node_last_seen: HashMap::new(),
            chunk_registry: HashMap::new(),
            priority_queue: VecDeque::new(),
            timeout_threshold: Duration::from_secs(timeout_seconds),
            db_conn: conn,
        })
    }

    pub fn record_heartbeat(&mut self, worker_id: &str) {
        self.node_last_seen.insert(worker_id.to_string(), Instant::now());
    }

    /// Updates both RAM and the SQLite Database atomically
    pub fn update_chunk_state(&mut self, chunk_id: &str, state: ChunkState, node: Option<String>) {
        // 1. Persist to SQLite
        let node_str = node.clone().unwrap_or_else(|| "NONE".to_string());
        let exec_result = self.db_conn.execute(
            "INSERT INTO chunk_state (chunk_id, state, assigned_node) 
             VALUES (?1, ?2, ?3)
             ON CONFLICT(chunk_id) DO UPDATE SET 
             state=excluded.state, assigned_node=excluded.assigned_node",
            params![chunk_id, state.as_str(), node_str],
        );

        if let Err(e) = exec_result {
            error!("🚨 Database write failed for chunk {}: {}", chunk_id, e);
            return;
        }

        // 2. Update RAM Registry
        self.chunk_registry.insert(chunk_id.to_string(), JobChunk {
            chunk_id: chunk_id.to_string(),
            state,
            assigned_node: node,
        });
    }

    pub fn sweep_for_dead_nodes(&mut self) {
        let now = Instant::now();
        let mut dead_nodes = Vec::new();

        for (worker_id, last_seen) in &self.node_last_seen {
            if now.duration_since(*last_seen) > self.timeout_threshold {
                dead_nodes.push(worker_id.clone());
            }
        }

        for worker_id in dead_nodes {
            warn!("🚨 Node {} flatlined! Initiating payload rescue.", worker_id);
            self.rescue_stranded_chunks(&worker_id);
            self.node_last_seen.remove(&worker_id);
        }
    }

    fn rescue_stranded_chunks(&mut self, dead_worker_id: &str) {
        let mut rescued_ids = Vec::new();

        for (chunk_id, chunk) in self.chunk_registry.iter() {
            if chunk.assigned_node.as_deref() == Some(dead_worker_id) 
                && chunk.state != ChunkState::Complete 
            {
                rescued_ids.push(chunk_id.clone());
            }
        }

        for chunk_id in rescued_ids {
            // Re-queue the chunk in both DB and RAM
            self.update_chunk_state(&chunk_id, ChunkState::Queued, None);
            self.priority_queue.push_front(chunk_id);
        }
    }
}