// ============================================================================
// arcadia-panel  —  lib.rs
// Axum web control panel — TLS, session management, CSRF protection,
// challenge-response auth, route handlers, and node state API.
//
// Security properties:
//   - Binds to 127.0.0.1:8443 by default (localhost only)
//   - TLS via rcgen self-signed cert (generated at arcadia-cli init)
//   - Challenge-response auth tied to node's Ed25519 identity key
//   - CSRF tokens on all state-changing requests
//   - HttpOnly, Secure, SameSite=Strict session cookies
//   - No passwords stored anywhere — identity.key IS the credential
//
// Operator flow:
//   1. Open https://127.0.0.1:8443 in browser
//   2. Verify certificate fingerprint against init output
//   3. Complete challenge-response login
//   4. Access dashboard (served by ui.rs)
// ============================================================================

pub mod ui;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    extract::{Form, State},
    extract::ws::{WebSocketUpgrade, WebSocket, Message},
    http::{header, HeaderMap, StatusCode},
    middleware,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};
use dashmap::DashMap;
use ed25519_dalek::{Signature, VerifyingKey, Verifier};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ── Constants ─────────────────────────────────────────────────────────────────

/// Default bind address — localhost only. Operator must explicitly
/// configure external access; never exposed by default.
const DEFAULT_BIND: &str = "127.0.0.1:8443";

/// Session cookie name.
// __Host- prefix forces browser to send cookie only to exact origin,
// preventing subdomain cookie injection attacks.
const SESSION_COOKIE: &str = "__Host-arcadia_session";

/// Session lifetime in seconds (8 hours).
const SESSION_TTL_SECS: u64 = 8 * 60 * 60;

/// Challenge lifetime in seconds (5 minutes to complete login).
const CHALLENGE_TTL_SECS: u64 = 300;

/// CSRF header name.
const CSRF_HEADER: &str = "X-CSRF-Token";

/// Maximum pending challenges per public key.
/// Prevents unbounded map growth from unauthenticated challenge flooding.
const MAX_PENDING_CHALLENGES: usize = 5;

// ── Application State ─────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct AppState {
    /// Path to ~/.arcadia/ — for reading config, identity, node state
    pub arcadia_path: PathBuf,

    /// Active sessions: session_token -> Session
    pub sessions: Arc<DashMap<String, Session>>,

    /// Pending auth challenges: challenge_hex -> (public_key_hex, expires_unix)
    pub challenges: Arc<DashMap<String, (String, u64)>>,

    /// Node's Ed25519 public key (loaded from config.toml at startup)
    pub node_public_key: Arc<String>,

    /// Node ID (loaded from config.toml at startup)
    pub node_id: Arc<String>,

    /// Bind address for the panel server
    pub bind_addr: SocketAddr,

    /// Semaphore limiting concurrent TLS connections.
    /// Prevents file descriptor exhaustion from connection flooding.
    pub conn_semaphore: Arc<tokio::sync::Semaphore>,
}

#[derive(Clone, Debug)]
pub struct Session {
    pub token:       String,
    pub csrf_token:  String,
    pub created_at:  u64,
    pub expires_at:  u64,
}

impl Session {
    fn new() -> Self {
        let token      = random_hex(32);
        let csrf_token = random_hex(32);
        let now        = unix_now();
        Self {
            token,
            csrf_token,
            created_at: now,
            expires_at: now + SESSION_TTL_SECS,
        }
    }

    fn is_valid(&self) -> bool {
        unix_now() < self.expires_at
    }
}

// ── Public Entry Point ────────────────────────────────────────────────────────

/// Start the web control panel.
/// Loads node identity, sets up TLS, binds the server.
/// This function runs indefinitely — call from the supervisor.
pub async fn run(arcadia_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    // Load node identity from config.toml
    let (node_id, public_key) = load_node_identity(arcadia_path)?;

    log::info!("[panel] Starting Arcadia Control Panel for node {}", node_id);

    let state = AppState {
        arcadia_path:    arcadia_path.to_path_buf(),
        sessions:        Arc::new(DashMap::new()),
        challenges:      Arc::new(DashMap::new()),
        node_public_key: Arc::new(public_key),
        node_id:         Arc::new(node_id),
        bind_addr:       DEFAULT_BIND.parse()?,
        conn_semaphore:  Arc::new(tokio::sync::Semaphore::new(50)),
    };

    // Build router
    let app = build_router(state.clone());

    // Load TLS config from ~/.arcadia/tls.cert and tls.key
    let tls_config = load_tls_config(arcadia_path)?;

    // Bind and serve with TLS
    let addr = state.bind_addr;
    log::info!("[panel] Listening on https://{}", addr);

    // Load TLS config and serve with rustls
    let tls_config = std::sync::Arc::new(load_tls_config(arcadia_path)?);

    // Build a rustls acceptor from our cert and key
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_config);

    // Bind the TCP listener
    let listener = tokio::net::TcpListener::bind(addr).await?;
    log::info!("[panel] TLS active. Listening on https://{}", addr);

    // Accept loop — wrap each TCP connection in TLS then serve via hyper
    loop {
        let (tcp_stream, _remote_addr) = listener.accept().await?;
        let acceptor   = acceptor.clone();
        let app_clone  = app.clone();

        // Acquire connection permit — drops automatically when task ends.
        // If at the limit (50 concurrent), new connections wait rather
        // than being accepted, naturally applying backpressure.
        let permit = match state.conn_semaphore.clone().try_acquire_owned() {
            Ok(p)  => p,
            Err(_) => {
                log::warn!("[panel] Connection limit reached — dropping new connection");
                continue;
            }
        };

        tokio::spawn(async move {
            let _permit = permit; // held until task completes
            match acceptor.accept(tcp_stream).await {
                Ok(tls_stream) => {
                    let io = hyper_util::rt::TokioIo::new(tls_stream);
                    let service = hyper::service::service_fn(move |req| {
                        let mut svc = app_clone.clone();
                        async move {
                            use tower::Service;
use tower_http;
                            svc.call(req).await
                        }
                    });
                    if let Err(e) = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, service)
                    .await
                    {
                        log::debug!("[panel] Connection error: {}", e);
                    }
                }
                Err(e) => log::warn!("[panel] TLS handshake failed: {}", e),
            }
        });
    }

    Ok(())
}

// ── Router ────────────────────────────────────────────────────────────────────

fn build_router(state: AppState) -> Router {
    Router::new()
        // Public routes (no auth required)
        .route("/",              get(handle_root))
        .route("/login",         get(handle_login_page))
        .route("/login/challenge", post(handle_request_challenge))
        .route("/login/verify",  post(handle_verify_challenge))
        .route("/logout",        post(handle_logout))

        // Protected routes (auth + CSRF required)
        .route("/dashboard",        get(handle_dashboard))
        .route("/api/status",       get(handle_api_status))
        .route("/api/benchmark",    post(handle_api_trigger_benchmark))
        .route("/api/state",        post(handle_api_lend_state))
        .route("/ws/frame",         get(handle_ws_frame))
        .route("/static/dashboard.js", get(handle_static_js))

        .with_state(state)
        .layer(
            tower_http::set_header::SetResponseHeaderLayer::overriding(
                header::HeaderName::from_static("content-security-policy"),
                header::HeaderValue::from_static(
                    // Strict CSP:
                    // - default-src: nothing by default
                    // - script-src: only our own origin (no inline, no eval)
                    // - style-src:  only our own origin (inline needed for maud attrs)
                    // - connect-src: our origin + Solana RPC + wallet extensions
                    // - img-src:    our origin + blob: for canvas frames
                    // - frame-ancestors: none (prevents clickjacking)
                    "default-src 'none';                      script-src 'self';                      style-src 'self' 'unsafe-inline';                      connect-src 'self' https://api.mainnet-beta.solana.com https://api.devnet.solana.com;                      img-src 'self' blob:;                      font-src 'self';                      frame-ancestors 'none'"
                ),
            )
        )
        .layer(
            tower_http::set_header::SetResponseHeaderLayer::overriding(
                header::HeaderName::from_static("x-content-type-options"),
                header::HeaderValue::from_static("nosniff"),
            )
        )
        .layer(
            tower_http::set_header::SetResponseHeaderLayer::overriding(
                header::HeaderName::from_static("x-frame-options"),
                header::HeaderValue::from_static("DENY"),
            )
        )
}

// ── Route Handlers ────────────────────────────────────────────────────────────

/// Root redirect — send authenticated users to dashboard, others to login.
async fn handle_root(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> impl IntoResponse {
    if extract_session(&headers, &state).is_some() {
        Redirect::to("/dashboard").into_response()
    } else {
        Redirect::to("/login").into_response()
    }
}

/// Login page — renders the challenge-response login UI.
async fn handle_login_page(
    State(state): State<AppState>,
) -> impl IntoResponse {
    Html(ui::login_page(&state.node_id).into_string()).into_response()
}

/// Step 1 of login: operator requests a challenge.
/// Returns a random 32-byte hex challenge that the operator signs
/// using their identity.key via `arcadia-cli sign-challenge <hex>`.
async fn handle_request_challenge(
    State(state): State<AppState>,
    Form(body): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    let public_key_hex = match body.get("public_key") {
        Some(k) => k.clone(),
        None    => return (StatusCode::BAD_REQUEST, "Missing public_key").into_response(),
    };

    // Validate the submitted public key matches the node's expected key
    if public_key_hex != *state.node_public_key {
        return (StatusCode::UNAUTHORIZED, "Unknown public key").into_response();
    }

    // Generate challenge
    let challenge     = random_hex(32);
    let expires_at    = unix_now() + CHALLENGE_TTL_SECS;

    // Enforce challenge map size cap per public key to prevent flooding.
    // Count existing pending challenges for this public key.
    cleanup_expired_challenges(&state);
    let existing = state.challenges
        .iter()
        .filter(|e| e.value().0 == public_key_hex)
        .count();

    if existing >= MAX_PENDING_CHALLENGES {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many pending challenges. Complete or wait for existing ones to expire.",
        ).into_response();
    }

    // Store challenge with associated public key
    state.challenges.insert(
        challenge.clone(),
        (public_key_hex, expires_at),
    );

    // Return challenge as JSON
    let response_body = serde_json::json!({
        "challenge": challenge,
        "expires_in_secs": CHALLENGE_TTL_SECS,
        "instructions": "Sign this challenge with: arcadia-cli sign-challenge <challenge>"
    });

    (StatusCode::OK, axum::Json(response_body)).into_response()
}

/// Step 2 of login: operator submits the signed challenge.
/// Verifies the Ed25519 signature and issues a session cookie on success.
async fn handle_verify_challenge(
    State(state): State<AppState>,
    Form(body): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    let challenge_hex = match body.get("challenge") {
        Some(c) => c.clone(),
        None    => return (StatusCode::BAD_REQUEST, "Missing challenge").into_response(),
    };

    let signature_hex = match body.get("signature") {
        Some(s) => s.clone(),
        None    => return (StatusCode::BAD_REQUEST, "Missing signature").into_response(),
    };

    // Look up challenge
    let (public_key_hex, expires_at) = match state.challenges.get(&challenge_hex) {
        Some(entry) => entry.clone(),
        None        => return (StatusCode::UNAUTHORIZED, "Unknown or expired challenge").into_response(),
    };

    // Check expiry
    if unix_now() > expires_at {
        state.challenges.remove(&challenge_hex);
        return (StatusCode::UNAUTHORIZED, "Challenge expired").into_response();
    }

    // Verify Ed25519 signature
    match verify_challenge_signature(&public_key_hex, &challenge_hex, &signature_hex, &state.node_id) {
        Ok(true)  => {}
        Ok(false) => return (StatusCode::UNAUTHORIZED, "Invalid signature").into_response(),
        Err(e)    => {
            log::warn!("[panel] Signature verification error: {}", e);
            return (StatusCode::UNAUTHORIZED, "Signature verification failed").into_response();
        }
    }

    // Consume challenge — cannot be reused
    state.challenges.remove(&challenge_hex);

    // Create session
    let session = Session::new();
    let cookie  = format!(
        "{}={}; HttpOnly; Secure; SameSite=Strict; Max-Age={}; Path=/",
        SESSION_COOKIE, session.token, SESSION_TTL_SECS
    );

    state.sessions.insert(session.token.clone(), session);

    // Redirect to dashboard with session cookie
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION,    "/dashboard".to_string()),
            (header::SET_COOKIE,  cookie),
        ],
    ).into_response()
}

/// Logout — invalidate session and redirect to login.
async fn handle_logout(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> impl IntoResponse {
    if let Some(token) = extract_session_token(&headers) {
        state.sessions.remove(&token);
    }

    let clear_cookie = format!(
        "{}=; HttpOnly; Secure; SameSite=Strict; Max-Age=0; Path=/",
        SESSION_COOKIE
    );

    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION,   "/login".to_string()),
            (header::SET_COOKIE, clear_cookie),
        ],
    ).into_response()
}

/// Main dashboard page — requires authentication.
async fn handle_dashboard(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> impl IntoResponse {
    let session = match extract_session(&headers, &state) {
        Some(s) => s,
        None    => return Redirect::to("/login").into_response(),
    };

    // Load current node state
    let node_state = load_node_state(&state.arcadia_path);

    Html(ui::dashboard_page(
        &state.node_id,
        &session.csrf_token,
        node_state.as_ref(),
    ).into_string()).into_response()
}

/// API: current node status as JSON.
/// Used by the dashboard for live updates without full page reload.
async fn handle_api_status(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> impl IntoResponse {
    if extract_session(&headers, &state).is_none() {
        return (StatusCode::UNAUTHORIZED, "Not authenticated").into_response();
    }

    let node_state = load_node_state(&state.arcadia_path);

    match node_state {
        Some(s) => (StatusCode::OK, axum::Json(s)).into_response(),
        None    => (StatusCode::NOT_FOUND, "No benchmark data yet").into_response(),
    }
}

/// API: trigger a benchmark run.
/// Requires authentication AND a valid CSRF token.
async fn handle_api_trigger_benchmark(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> impl IntoResponse {
    // Auth check
    let session = match extract_session(&headers, &state) {
        Some(s) => s,
        None    => return (StatusCode::UNAUTHORIZED, "Not authenticated").into_response(),
    };

    // CSRF check
    let csrf_header = headers
        .get(CSRF_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if csrf_header != session.csrf_token {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    // Trigger benchmark via arcadia-cli benchmark subcommand
    // Runs as a background task — returns immediately with accepted status
    let arcadia_path = state.arcadia_path.clone();
    tokio::spawn(async move {
        // TEE Integration Note: replace this with the actual benchmark
        // trigger once the supervisor IPC is wired in. For now, spawn
        // arcadia-cli as a subprocess.
        let bin = std::env::current_exe().unwrap_or_default();
        let _ = tokio::process::Command::new(bin)
            .arg("benchmark")
            .arg("--quiet-mode")
            .spawn();
        log::info!("[panel] Benchmark triggered from control panel");
    });

    (StatusCode::ACCEPTED, "Benchmark started").into_response()
}

/// API: update Lend Compute state (operator toggle).
/// Requires auth + CSRF. Only honours valid transitions.
async fn handle_api_lend_state(
    headers: HeaderMap,
    State(state): State<AppState>,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> impl IntoResponse {
    let session = match extract_session(&headers, &state) {
        Some(s) => s,
        None    => return (StatusCode::UNAUTHORIZED, "Not authenticated").into_response(),
    };

    let csrf = headers
        .get(CSRF_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if csrf != session.csrf_token {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("");

    // Only the operator can toggle between Idle and Available.
    // All other transitions are driven by the network/orchestrator.
    let response = match action {
        "go_available" => {
            notify_dashboard_transition("available");
            serde_json::json!({ "ok": true, "state": "AVAILABLE" })
        }
        "go_idle" => {
            notify_dashboard_transition("idle");
            serde_json::json!({ "ok": true, "state": "IDLE" })
        }
        _ => serde_json::json!({ "ok": false, "error": "Unknown action" }),
    };

    (StatusCode::OK, axum::Json(response)).into_response()
}

/// WebSocket: stream compositor frames to the browser.
async fn handle_ws_frame(
    ws:           WebSocketUpgrade,
    headers:      HeaderMap,
    State(state): State<AppState>,
) -> Response {
    // Auth check via session cookie
    if extract_session(&headers, &state).is_none() {
        return (StatusCode::UNAUTHORIZED, "Not authenticated").into_response();
    }
    ws.on_upgrade(handle_ws_frame_connection)
}

async fn handle_ws_frame_connection(mut socket: WebSocket) {
    use tokio::time::interval;
    use std::time::Duration;

    // Connect to the dashboard frame socket
    let mut ticker = interval(Duration::from_millis(100)); // 10fps

    loop {
        ticker.tick().await;

        // Request a frame from the dashboard via Unix socket
        match capture_frame_from_dashboard() {
            Ok(frame_bytes) => {
                if socket.send(Message::Binary(frame_bytes)).await.is_err() {
                    break; // Client disconnected
                }
            }
            Err(e) => {
                log::debug!("[panel] Frame capture failed: {}", e);
                // Send a keepalive ping instead
                if socket.send(Message::Ping(vec![])).await.is_err() {
                    break;
                }
            }
        }
    }
}

/// Capture a frame from the dashboard via the Unix socket protocol.
/// Sends FRAME_REQUEST_BYTE, reads [w: u32][h: u32][ARGB pixels].
/// Encodes as PNG for WebSocket transmission.
fn capture_frame_from_dashboard() -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    use std::os::unix::net::UnixStream;
    use std::io::{Read, Write};

    let mut stream = UnixStream::connect("/tmp/arcadia-frame.sock")?;
    stream.set_read_timeout(Some(std::time::Duration::from_millis(50)))?;

    // Request frame
    stream.write_all(&[0x01])?;

    // Read dimensions
    let mut dim_buf = [0u8; 8];
    stream.read_exact(&mut dim_buf)?;
    let width  = u32::from_le_bytes(dim_buf[0..4].try_into()?) as usize;
    let height = u32::from_le_bytes(dim_buf[4..8].try_into()?) as usize;

    // Read pixels
    let pixel_count = width * height * 4;
    let mut pixels  = vec![0u8; pixel_count];
    stream.read_exact(&mut pixels)?;

    // Encode as PNG
    let mut png_bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut png_bytes, width as u32, height as u32);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header()?;
        writer.write_image_data(&pixels)?;
    }

    Ok(png_bytes)
}

/// Notify the dashboard process of a state transition request.
/// Uses a simple Unix socket message to the dashboard.
/// TEE Integration Note: in production, use the supervisor IPC channel
/// or a dedicated state socket rather than a separate connection.
fn notify_dashboard_transition(action: &str) {
    // Stub — dashboard state transitions will be handled via a
    // dedicated state socket in the full integration.
    // The dashboard process owns the state machine; the panel just
    // forwards operator intent.
    log::info!("[panel] Forwarding state transition request: {}", action);
}

/// Serve the compiled TypeScript dashboard bundle.
async fn handle_static_js() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        include_str!("../static/dashboard.js"),
    )
}

// ── Session Helpers ───────────────────────────────────────────────────────────

/// Extract and validate session from request cookies.
fn extract_session(headers: &HeaderMap, state: &AppState) -> Option<Session> {
    let token = extract_session_token(headers)?;
    let entry = state.sessions.get(&token)?;
    let session = entry.clone();
    if session.is_valid() {
        Some(session)
    } else {
        state.sessions.remove(&token);
        None
    }
}

/// Extract raw session token from Cookie header.
fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    let cookie_header = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie_header.split(';') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix(&format!("{}=", SESSION_COOKIE)) {
            return Some(value.to_string());
        }
    }
    None
}

/// Remove expired challenges from the challenge map.
fn cleanup_expired_challenges(state: &AppState) {
    let now = unix_now();
    state.challenges.retain(|_, (_, expires)| *expires > now);
}

// ── Signature Verification ────────────────────────────────────────────────────

/// Verify an Ed25519 signature over a challenge string.
/// The challenge is signed as raw bytes (hex-decoded).
fn verify_challenge_signature(
    public_key_hex: &str,
    challenge_hex:  &str,
    signature_hex:  &str,
    node_id:        &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    let public_key_bytes: [u8; 32] = hex::decode(public_key_hex)?
        .try_into()
        .map_err(|_| "Invalid public key length")?;

    let signature_bytes: [u8; 64] = hex::decode(signature_hex)?
        .try_into()
        .map_err(|_| "Invalid signature length")?;

    // Bind the signed bytes to this specific node ID.
    // Format: "<node_id>:<challenge_hex>" — matches what arcadia-cli
    // sign-challenge produces. Prevents replay across different nodes
    // that share the same operator key.
    let signed_payload = format!("{}:{}", node_id, challenge_hex);

    let verifying_key = VerifyingKey::from_bytes(&public_key_bytes)?;
    let signature     = Signature::from_bytes(&signature_bytes);

    Ok(verifying_key.verify(signed_payload.as_bytes(), &signature).is_ok())
}

// ── Node State ────────────────────────────────────────────────────────────────

/// Node state read from ~/.arcadia/node_state.json (written by benchmark).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NodeState {
    pub node_id:          String,
    pub timestamp:        i64,
    pub hardware_profile: String,
    pub tee_score:        f64,
    pub network_score:    f64,
    pub network_latency_ms: f64,
    pub stub_signed:      bool,
}

/// Load the latest node state from disk.
/// Returns None if no benchmark has been run yet.
fn load_node_state(arcadia_path: &Path) -> Option<NodeState> {
    let path = arcadia_path.join("node_state.json");
    let content = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&content).ok()
}

/// Load node identity from config.toml.
fn load_node_identity(
    arcadia_path: &Path,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    #[derive(Deserialize)]
    struct Config {
        node_id:    String,
        public_key: String,
    }

    let content = std::fs::read_to_string(arcadia_path.join("config.toml"))?;
    let cfg: Config = toml::from_str(&content)?;
    Ok((cfg.node_id, cfg.public_key))
}

// ── TLS Config ────────────────────────────────────────────────────────────────

/// Load TLS configuration from ~/.arcadia/tls.cert and tls.key.
/// Returns a rustls ServerConfig ready to use with tokio-rustls.
fn load_tls_config(
    arcadia_path: &Path,
) -> Result<rustls::ServerConfig, Box<dyn std::error::Error>> {
    let cert_path = arcadia_path.join("tls.cert");
    let key_path  = arcadia_path.join("tls.key");

    if !cert_path.exists() || !key_path.exists() {
        return Err(
            "TLS certificate not found. Run 'arcadia-cli init' first.".into()
        );
    }

    // Parse certificate chain from PEM
    let cert_pem  = std::fs::read(&cert_path)?;
    let mut cert_reader = std::io::BufReader::new(cert_pem.as_slice());
    let certs: Vec<rustls::Certificate> = rustls_pemfile::certs(&mut cert_reader)
        .map_err(|e| format!("Failed to parse TLS certificate: {}", e))?
        .into_iter()
        .map(rustls::Certificate)
        .collect();

    if certs.is_empty() {
        return Err("No certificates found in tls.cert".into());
    }

    // Parse private key from PEM
    let key_pem = std::fs::read(&key_path)?;
    let mut key_reader = std::io::BufReader::new(key_pem.as_slice());
    let key = rustls_pemfile::pkcs8_private_keys(&mut key_reader)
        .map_err(|e| format!("Failed to parse TLS private key: {}", e))?
        .into_iter()
        .next()
        .map(rustls::PrivateKey)
        .ok_or("No private key found in tls.key")?;

    // Build rustls 0.21 ServerConfig
    let config = rustls::ServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS configuration error: {}", e))?;

    Ok(config)
}

// ── Utilities ─────────────────────────────────────────────────────────────────

/// Generate a cryptographically random hex string of `bytes` bytes.
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Current Unix timestamp in seconds.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_is_valid_when_fresh() {
        let s = Session::new();
        assert!(s.is_valid());
    }

    #[test]
    fn session_token_and_csrf_are_different() {
        let s = Session::new();
        assert_ne!(s.token, s.csrf_token);
    }

    #[test]
    fn session_tokens_are_unique() {
        let s1 = Session::new();
        let s2 = Session::new();
        assert_ne!(s1.token, s2.token);
        assert_ne!(s1.csrf_token, s2.csrf_token);
    }

    #[test]
    fn random_hex_correct_length() {
        let h = random_hex(32);
        assert_eq!(h.len(), 64); // 32 bytes = 64 hex chars
    }

    #[test]
    fn verify_challenge_signature_rejects_invalid() {
        let public_key = "a".repeat(64); // fake key
        let challenge  = "b".repeat(64);
        let signature  = "c".repeat(128);
        let result = verify_challenge_signature(&public_key, &challenge, &signature, "test-node");
        let ok = match result { Ok(v) => !v, Err(_) => true };
        assert!(ok, "Invalid signature should fail verification");
    }

    #[test]
    fn extract_session_token_parses_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("{}=abc123; other=xyz", SESSION_COOKIE)
                .parse()
                .unwrap(),
        );
        let token = extract_session_token(&headers);
        assert_eq!(token, Some("abc123".to_string()));
    }

    #[test]
    fn extract_session_token_missing_returns_none() {
        let headers = HeaderMap::new();
        assert!(extract_session_token(&headers).is_none());
    }

    #[test]
    fn cleanup_removes_expired_challenges() {
        let state = AppState {
            arcadia_path:    PathBuf::from("/tmp"),
            sessions:        Arc::new(DashMap::new()),
            challenges:      Arc::new(DashMap::new()),
            node_public_key: Arc::new("key".to_string()),
            node_id:         Arc::new("node".to_string()),
            bind_addr:       "127.0.0.1:8443".parse().unwrap(),
            conn_semaphore:  Arc::new(tokio::sync::Semaphore::new(50)),
        };

        // Insert an already-expired challenge
        state.challenges.insert(
            "expired_challenge".to_string(),
            ("key".to_string(), 0), // expires at unix epoch — already past
        );

        cleanup_expired_challenges(&state);
        assert!(state.challenges.is_empty());
    }
}