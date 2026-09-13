// ============================================================================
// arcadia-panel  —  ui.rs
// Pure Rust HTML components using maud.
//
// All HTML is generated at compile time via maud macros — no template files,
// no runtime rendering engine, no injection vulnerabilities.
//
// Components:
//   login_page()      — Challenge-response login form
//   dashboard_page()  — Main operator dashboard (skeleton for Month 4)
//   status_card()     — Node score and hardware profile widget
//   score_bar()       — Visual score bar component
// ============================================================================

use maud::{html, Markup, DOCTYPE};
use crate::NodeState;

// ── Shared Layout ─────────────────────────────────────────────────────────────

/// Base HTML layout wrapper — all pages use this.
fn layout(title: &str, content: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " — Arcadia Node" }
                style { (STYLES) }
            }
            body {
                header {
                    div.logo { "✦ ARCADIA OS" }
                    div.version { "Node Control Panel" }
                }
                main {
                    (content)
                }
                footer {
                    span { "Arcadia OS · Zero-Trust Decentralised Supercomputer" }
                }
            }
        }
    }
}

// ── Login Page ────────────────────────────────────────────────────────────────

/// Challenge-response login page.
/// Step 1: operator enters their public key → requests challenge
/// Step 2: operator signs challenge with arcadia-cli → submits signature
pub fn login_page(node_id: &str) -> Markup {
    layout("Login", html! {
        div.card {
            h1 { "Node Authentication" }
            p.muted {
                "Node: " code { (node_id) }
            }

            // Step 1: Request challenge
            div #step-1 {
                h2 { "Step 1 — Identify" }
                p { "Enter your node's public key to receive a signing challenge." }
                form #challenge-form action="/login/challenge" method="post" {
                    div.field {
                        label for="public_key" { "Public Key (hex)" }
                        input
                            type="text"
                            id="public_key"
                            name="public_key"
                            placeholder="64-character hex public key from arcadia-cli status"
                            autocomplete="off"
                            spellcheck="false";
                    }
                    button type="submit" { "Request Challenge →" }
                }
            }

            // Step 2: Submit signed challenge (shown after step 1)
            div #step-2 .hidden {
                h2 { "Step 2 — Sign & Verify" }
                p {
                    "Run this command in your terminal to sign the challenge:"
                }
                div.code-block {
                    code #cli-command { "arcadia-cli sign-challenge <challenge>" }
                }
                p { "Then paste the signature below:" }
                form #verify-form action="/login/verify" method="post" {
                    input type="hidden" id="challenge-input" name="challenge" value="";
                    div.field {
                        label for="signature" { "Signature (hex)" }
                        input
                            type="text"
                            id="signature"
                            name="signature"
                            placeholder="128-character hex signature"
                            autocomplete="off"
                            spellcheck="false";
                    }
                    button type="submit" .btn-primary { "Verify & Login →" }
                }
            }
        }

        // JavaScript for the two-step login flow
        //script {
          //  (maud::PreEscaped(LOGIN_SCRIPT))
        //}
        script src="/static/dashboard.js" {}
    })
}

// ── Dashboard Page ────────────────────────────────────────────────────────────

/// Main operator dashboard — full working UI.
pub fn dashboard_page(
    node_id:    &str,
    csrf_token: &str,
    state:      Option<&NodeState>,
) -> Markup {
    layout("Dashboard", html! {
        // Top bar
        div.topbar {
            div.node-id {
                span.label { "NODE" }
                code { (node_id) }
            }
            div.controls {
                button
                    id="benchmark-btn"
                    data-csrf=(csrf_token)
                    onclick="triggerBenchmark(this)"
                { "⚡ Benchmark" }
                form action="/logout" method="post" style="display:inline;" {
                    input type="hidden" name="_csrf" value=(csrf_token);
                    button type="submit" .btn-secondary { "Logout" }
                }
            }
        }

        // Status message
        div #status-message .hidden {}

        // Main grid
        div.grid-3 {
            // ── Lend Compute State Machine ──────────────────────────────────
            div.card #lend-card {
                div.card-header {
                    span.card-title { "LEND COMPUTE" }
                    span #state-badge .badge style="background:#8B949E" { "IDLE" }
                }

                // State description
                p #state-description .muted { "Node offline from task pool" }

                // Toggle switch
                div.toggle-row {
                    span #toggle-label .muted { "Offline" }
                    label.switch {
                        input
                            type="checkbox"
                            id="lend-toggle"
                            data-csrf=(csrf_token)
                            onchange="handleLendToggle(this)";
                        span.slider {}
                    }
                    span #toggle-label-on .muted { "Available" }
                }

                // State flow indicator
                div.state-flow {
                    div #flow-idle   .flow-node .flow-active { "IDLE" }
                    div.flow-arrow { "→" }
                    div #flow-avail  .flow-node { "AVAILABLE" }
                    div.flow-arrow { "→" }
                    div #flow-active .flow-node { "ACTIVE" }
                }

                // Lock message (shown when operator cannot intervene)
                div #lock-message .hidden {
                    span.tag.warn { "⚠ Task in progress — cannot change state" }
                }
            }

            // ── Score Display ───────────────────────────────────────────────
            div.card {
                div.card-header {
                    span.card-title { "NODE SCORE" }
                    @if let Some(s) = state {
                        span.badge
                            style={ "background:" (score_color_css(s.tee_score + s.network_score, 93.0)) }
                        {
                            (format!("{:.1}/93", s.tee_score + s.network_score))
                        }
                    } @else {
                        span.badge style="background:#8B949E" { "—" }
                    }
                }

                @if let Some(s) = state {
                    // TEE Score
                    div.score-row {
                        span.score-label { "TEE" }
                        div.score-bar-bg {
                            div.score-bar-fill
                                style={
                                    "width:" ((s.tee_score / 80.0 * 100.0) as u32) "%;background:"
                                    (score_color_css(s.tee_score, 80.0))
                                } {}
                        }
                        span.score-val { (format!("{:.1}/80", s.tee_score)) }
                    }
                    // Network Score
                    div.score-row {
                        span.score-label { "NET" }
                        div.score-bar-bg {
                            div.score-bar-fill
                                style={
                                    "width:" ((s.network_score / 13.0 * 100.0) as u32) "%;background:"
                                    (score_color_css(s.network_score, 13.0))
                                } {}
                        }
                        span.score-val { (format!("{:.1}/13", s.network_score)) }
                    }
                    // Profile
                    div.card-meta {
                        span.tag { (&s.hardware_profile) }
                        @if s.stub_signed {
                            span.tag.warn { "⚠ Stub Sig" }
                        }
                    }
                    // Timestamp
                    p.muted style="font-size:11px;margin-top:8px;" {
                        "Last: "
                        (chrono::DateTime::from_timestamp(s.timestamp, 0)
                            .map(|dt| dt.format("%H:%M %d %b").to_string())
                            .unwrap_or_else(|| "Unknown".to_string()))
                    }
                } @else {
                    div.empty-state style="padding:20px 0;" {
                        p.muted { "No benchmark data yet." }
                        button
                            data-csrf=(csrf_token)
                            onclick="triggerBenchmark(this)"
                        { "⚡ Run Benchmark" }
                    }
                }
            }

            // ── Wallet ──────────────────────────────────────────────────────
            div.card {
                div.card-header {
                    span.card-title { "WALLET" }
                    span #wallet-badge .badge style="background:#8B949E" { "Not connected" }
                }

                div #wallet-disconnected {
                    p.muted { "Connect your wallet to track earnings." }
                    div.wallet-btns {
                        button onclick="connectWallet('phantom')" .btn-phantom {
                            "👻 Phantom"
                        }
                        button onclick="connectWallet('metamask')" .btn-metamask {
                            "🦊 MetaMask"
                        }
                    }
                }

                div #wallet-connected .hidden {
                    p #wallet-address style="font-size:11px;color:var(--muted);word-break:break-all;" {}
                    div.wallet-balance-row {
                        span.score-label { "Balance" }
                        span #wallet-balance .score-val { "—" }
                    }
                    div.wallet-balance-row {
                        span.score-label { "Earned" }
                        span #wallet-earned .score-val style="color:var(--green);" { "—" }
                    }
                    p.muted style="font-size:11px;margin-top:8px;" {
                        "Withdrawals via "
                        a href="https://market.arcadia-os.io" target="_blank"
                            style="color:var(--accent);"
                        { "Arcadia Market Portal" }
                    }
                }
            }
        }

        // ── Display Preview ─────────────────────────────────────────────────
        // Live compositor output streamed from the dashboard process
        div.card {
            div.card-header {
                span.card-title { "DISPLAY OUTPUT" }
                span #stream-status .badge style="background:#8B949E" { "Connecting..." }
            }
            div #display-preview style="text-align:center;padding:10px 0;" {
                canvas
                    id="frame-canvas"
                    width="960"
                    height="540"
                    style="width:100%;border:1px solid var(--border);border-radius:4px;background:#000;";
            }
        }

        script src="/static/dashboard.js" {}
    })
}

// ── Components ────────────────────────────────────────────────────────────────

/// Score card with visual progress bar.
fn score_card(
    title:    &str,
    score:    f64,
    max:      f64,
    profile:  &str,
    is_stub:  bool,
) -> Markup {
    let pct     = ((score / max) * 100.0).min(100.0) as u32;
    let color   = score_color(score, max);

    html! {
        div.card {
            div.card-header {
                span.card-title { (title) }
                span.badge style={"background:" (color)} {
                    (format!("{:.1}", score)) " / " (max as u32)
                }
            }
            (score_bar(pct, color))
            div.card-meta {
                span.tag { (profile) }
                @if is_stub {
                    span.tag.warn { "⚠ Stub Signature" }
                }
            }
        }
    }
}

/// Network latency card.
fn network_card(score: f64, latency_ms: f64) -> Markup {
    let pct   = ((score / 13.0) * 100.0).min(100.0) as u32;
    let color = score_color(score, 13.0);

    html! {
        div.card {
            div.card-header {
                span.card-title { "Network Score" }
                span.badge style={"background:" (color)} {
                    (format!("{:.1}", score)) " / 13"
                }
            }
            (score_bar(pct, color))
            div.card-meta {
                span.tag {
                    (format!("{:.1} ms latency", latency_ms))
                }
            }
        }
    }
}

/// Visual progress bar component.
fn score_bar(pct: u32, color: &str) -> Markup {
    html! {
        div.score-bar-bg {
            div.score-bar-fill
                style={"width:" (pct) "%; background:" (color)} {}
        }
    }
}

/// Returns a CSS colour string based on score percentage.
fn score_color_css(score: f64, max: f64) -> &'static str {
    let pct = score / max;
    if      pct >= 0.75 { "#3FB950" }
    else if pct >= 0.50 { "#D29922" }
    else                { "#F85149" }
}

fn score_color(score: f64, max: f64) -> &'static str {
    let pct = score / max;
    if      pct >= 0.75 { "#3FB950" } // green
    else if pct >= 0.50 { "#D29922" } // yellow
    else                { "#F85149" } // red
}

// ── Styles ────────────────────────────────────────────────────────────────────



// ── Client-Side Scripts ───────────────────────────────────────────────────────

const STYLES: &str = r#"
:root {
    --bg:       #0D1117;
    --surface:  #161B22;
    --border:   #30363D;
    --text:     #E6EDF3;
    --muted:    #8B949E;
    --accent:   #58A6FF;
    --green:    #3FB950;
    --yellow:   #D29922;
    --red:      #F85149;
    --radius:   8px;
    --font:     'SF Mono', 'Consolas', monospace;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { background:var(--bg); color:var(--text); font-family:var(--font);
       font-size:14px; min-height:100vh; display:flex; flex-direction:column; }
header { display:flex; align-items:center; justify-content:space-between;
         padding:16px 24px; border-bottom:1px solid var(--border);
         background:var(--surface); }
.logo { font-size:18px; font-weight:bold; color:var(--accent); letter-spacing:2px; }
.version { color:var(--muted); font-size:12px; }
main { flex:1; padding:24px; max-width:1200px; margin:0 auto; width:100%; }
footer { text-align:center; padding:16px; color:var(--muted); font-size:12px;
         border-top:1px solid var(--border); }
.card { background:var(--surface); border:1px solid var(--border);
        border-radius:var(--radius); padding:20px; margin-bottom:16px; }
.card h1,.card h2 { margin-bottom:12px; }
.card p { color:var(--muted); margin-bottom:12px; }
.card-header { display:flex; justify-content:space-between; align-items:center;
               margin-bottom:12px; }
.card-title { font-weight:bold; }
.card-meta { margin-top:10px; display:flex; gap:8px; flex-wrap:wrap; }
.badge { padding:4px 10px; border-radius:20px; font-size:12px;
         font-weight:bold; color:#000; }
.tag { padding:3px 8px; border-radius:4px; font-size:11px;
       background:var(--border); color:var(--muted); }
.tag.warn { background:#2D1F00; color:var(--yellow); }
.grid-2 { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
.grid-3 { display:grid; grid-template-columns:1fr 1fr 1fr; gap:16px; }
.topbar { display:flex; justify-content:space-between; align-items:center;
          padding:12px 20px; background:var(--surface); border:1px solid var(--border);
          border-radius:var(--radius); margin-bottom:16px; }
.node-id .label { font-size:10px; color:var(--muted); letter-spacing:1px; margin-right:8px; }
.controls { display:flex; gap:10px; align-items:center; }
.field { margin-bottom:14px; }
.field label { display:block; margin-bottom:6px; color:var(--muted); font-size:12px; }
input[type="text"] { width:100%; background:var(--bg); border:1px solid var(--border);
                     border-radius:4px; color:var(--text); padding:8px 12px;
                     font-family:var(--font); font-size:13px; }
input[type="text"]:focus { outline:none; border-color:var(--accent); }
button { background:var(--accent); color:#000; border:none; border-radius:4px;
         padding:8px 16px; font-family:var(--font); font-size:13px;
         font-weight:bold; cursor:pointer; }
button:hover { opacity:0.85; }
button:disabled { opacity:0.5; cursor:not-allowed; }
.btn-secondary { background:var(--border); color:var(--text); }
.btn-phantom  { background:#AB9FF2; color:#000; }
.btn-metamask { background:#F6851B; color:#000; }
.code-block { background:var(--bg); border:1px solid var(--border);
              border-radius:4px; padding:12px; margin:10px 0; }
.code-block code { color:var(--accent); }
.muted  { color:var(--muted); }
.hidden { display:none !important; }
.empty-state { text-align:center; padding:20px; }
.score-row { display:flex; align-items:center; gap:8px; margin-bottom:10px; }
.score-label { width:40px; font-size:11px; color:var(--muted); flex-shrink:0; }
.score-val { width:60px; text-align:right; font-size:12px; font-weight:bold; flex-shrink:0; }
.score-bar-bg { flex:1; background:var(--border); border-radius:4px;
                height:8px; overflow:hidden; }
.score-bar-fill { height:100%; border-radius:4px; transition:width 0.4s ease; }
.toggle-row { display:flex; align-items:center; gap:12px;
              margin:16px 0; justify-content:center; }
.switch { position:relative; display:inline-block; width:52px; height:28px; }
.switch input { opacity:0; width:0; height:0; }
.slider { position:absolute; cursor:pointer; top:0; left:0; right:0; bottom:0;
          background:var(--border); transition:.3s; border-radius:28px; }
.slider:before { position:absolute; content:""; height:20px; width:20px;
                 left:4px; bottom:4px; background:white;
                 transition:.3s; border-radius:50%; }
input:checked + .slider { background:var(--accent); }
input:checked + .slider:before { transform:translateX(24px); }
input:disabled + .slider { opacity:0.4; cursor:not-allowed; }
.state-flow { display:flex; align-items:center; gap:6px;
              margin-top:16px; justify-content:center; flex-wrap:wrap; }
.flow-node { padding:4px 10px; border:1px solid var(--border);
             border-radius:4px; font-size:11px; color:var(--muted); }
.flow-active { background:var(--accent); border-color:var(--accent);
               color:#000; font-weight:bold; }
.flow-arrow { color:var(--muted); font-size:11px; }
.wallet-btns { display:flex; gap:10px; margin-top:12px; }
.wallet-balance-row { display:flex; align-items:center; gap:8px; margin-bottom:8px; }
#status-message { padding:12px 16px; border-radius:4px; margin-bottom:16px;
                  background:var(--surface); border:1px solid var(--accent);
                  color:var(--accent); }
code { color:var(--accent); }
@media (max-width:900px) {
    .grid-3 { grid-template-columns:1fr; }
    .grid-2 { grid-template-columns:1fr; }
    .topbar { flex-direction:column; gap:10px; }
}
"#;
/*
const LOGIN_SCRIPT: &str = r#"
document.getElementById('challenge-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pk   = document.getElementById('public_key').value.trim();
    const resp = await fetch('/login/challenge', {
        method:  'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body:    'public_key=' + encodeURIComponent(pk),
    });

    if (!resp.ok) {
        alert('Error: ' + await resp.text());
        return;
    }

    const data = await resp.json();
    const challenge = data.challenge;

    // Show step 2 with the challenge
    document.getElementById('step-1').classList.add('hidden');
    document.getElementById('step-2').classList.remove('hidden');
    document.getElementById('cli-command').textContent =
        'arcadia-cli sign-challenge ' + challenge;
    document.getElementById('challenge-input').value = challenge;
});
"#;
*/
const DASHBOARD_SCRIPT: &str = include_str!("../static/dashboard.js");

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_page_renders_without_panic() {
        let html = login_page("test-node-id");
        let s    = html.into_string();
        assert!(s.contains("Node Authentication"));
        assert!(s.contains("test-node-id"));
        assert!(s.contains("public_key"));
    }

    #[test]
    fn dashboard_page_renders_without_state() {
        let html = dashboard_page("node-123", "csrf-abc", None);
        let s    = html.into_string();
        assert!(s.contains("LEND COMPUTE"), "Should contain lend card: {}", &s[..200]);
        assert!(s.contains("node-123"));
        assert!(s.contains("WALLET"));
    }

    #[test]
    fn dashboard_page_renders_with_state() {
        let state = NodeState {
            node_id:            "node-123".to_string(),
            timestamp:          1700000000,
            hardware_profile:   "CPU-Bound".to_string(),
            tee_score:          72.5,
            network_score:      10.0,
            network_latency_ms: 45.0,
            stub_signed:        true,
        };
        let html = dashboard_page("node-123", "csrf-abc", Some(&state));
        let s    = html.into_string();
        assert!(s.contains("72.5"));
        assert!(s.contains("CPU-Bound"));
        assert!(s.contains("Stub Sig")); // badge text is truncated in new UI
    }

    #[test]
    fn score_color_green_for_high_score() {
        assert_eq!(score_color(78.0, 80.0), "#3FB950");
    }

    #[test]
    fn score_color_yellow_for_mid_score() {
        assert_eq!(score_color(44.0, 80.0), "#D29922");
    }

    #[test]
    fn score_color_red_for_low_score() {
        assert_eq!(score_color(20.0, 80.0), "#F85149");
    }
}
