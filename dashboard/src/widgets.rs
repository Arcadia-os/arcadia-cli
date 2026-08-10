// ============================================================================
// arcadia-dashboard  —  widgets.rs
// UI components rendered onto compositor surfaces.
//
// Each function takes a Surface and draws a specific dashboard panel.
// All drawing uses the render primitives from arcadia-display.
// ============================================================================

use arcadia_display::{Color, Rect, Surface};
use arcadia_display::render::{
    draw_text, draw_hline, draw_rect_outline, draw_progress_bar, text_width, CHAR_H, CHAR_W
};
use crate::{LendState, AvailableSubstate, ActiveSubstate, NodeScores, WalletState, WalletType};

// ── Header ────────────────────────────────────────────────────────────────────

/// Render the top header bar — Arcadia logo and node ID.
pub fn render_header(surface: &mut Surface, node_id: &str) {
    surface.clear(Color::ARCADIA_BG);

    // Bottom border line
    draw_hline(surface, 0, surface.rect.h - 1, surface.rect.w, Color::ARCADIA_FG);

    // Logo
    let logo = "✦ ARCADIA OS";
    draw_text(surface, 16, 20, logo, Color::ARCADIA_FG);

    // Node ID — right aligned
    let label    = "NODE: ";
    let id_short = if node_id.len() > 24 { &node_id[..24] } else { node_id };
    let full     = format!("{}{}", label, id_short);
    let full_w   = text_width(&full);
    let x        = surface.rect.w.saturating_sub(full_w + 16);
    draw_text(surface, x, 20, label, Color::GRAY);
    draw_text(surface, x + text_width(label), 20, id_short, Color::WHITE);
}

// ── Lend Compute State Machine ─────────────────────────────────────────────────

/// Render the Lend Compute state machine panel.
pub fn render_lend_state(surface: &mut Surface, state: &LendState) {
    surface.clear(Color::ARCADIA_BG);

    // Panel border
    draw_rect_outline(surface, Rect::new(0, 0, surface.rect.w, surface.rect.h), Color::ARCADIA_FG);

    // Title
    draw_text(surface, 12, 12, "LEND COMPUTE", Color::ARCADIA_FG);
    draw_hline(surface, 12, 24, surface.rect.w - 24, Color::ARCADIA_FG);

    // State badge — large centred block
    let badge_y = 36;
    let label   = state.label();
    let color   = state.color();
    let badge_w = text_width(label) + 24;
    let badge_x = (surface.rect.w / 2).saturating_sub(badge_w / 2);

    surface.fill_rect(Rect::new(badge_x, badge_y, badge_w, CHAR_H + 10), color);
    draw_text(surface, badge_x + 12, badge_y + 5, label, Color::ARCADIA_BG);

    // Substate description
    let description = state_description(state);
    let desc_y      = badge_y + CHAR_H + 20;
    let desc_x      = (surface.rect.w / 2).saturating_sub(text_width(description) / 2);
    draw_text(surface, desc_x, desc_y, description, Color::GRAY);

    // State flow diagram — shows the three main states with current highlighted
    render_state_flow(surface, state);

    // Toggle instruction
    let instruction = if state.can_go_available() {
        "Toggle ON  → go Available"
    } else if state.can_go_idle() {
        "Toggle OFF → go Idle"
    } else {
        "Locked — task in progress"
    };
    let instr_color = if state.is_locked() { Color::YELLOW } else { Color::GRAY };
    let instr_y     = surface.rect.h - 20;
    draw_text(surface, 12, instr_y, instruction, instr_color);
}

fn state_description(state: &LendState) -> &'static str {
    match state {
        LendState::Idle                                     => "Node offline from task pool",
        LendState::Available(AvailableSubstate::Searching)  => "Waiting for task assignment",
        LendState::Available(AvailableSubstate::Matched)    => "Task assigned, preparing...",
        LendState::Active(ActiveSubstate::Executing)        => "Running compute task",
        LendState::Active(ActiveSubstate::Verifying)        => "Output being verified",
        LendState::Active(ActiveSubstate::Settling)         => "Processing payment...",
    }
}

/// Draw the three-state flow: IDLE → AVAILABLE → ACTIVE
fn render_state_flow(surface: &mut Surface, current: &LendState) {
    let flow_y   = surface.rect.h - 60;
    let states   = ["IDLE", "AVAILABLE", "ACTIVE"];
    let total_w  = surface.rect.w.saturating_sub(24);
    let cell_w   = total_w / 3;

    for (i, &name) in states.iter().enumerate() {
        let x = 12 + (i as u32 * cell_w);

        let is_current = match (i, current) {
            (0, LendState::Idle)         => true,
            (1, LendState::Available(_)) => true,
            (2, LendState::Active(_))    => true,
            _                            => false,
        };

        let color = if is_current { Color::ARCADIA_FG } else { Color::GRAY };
        let box_w = cell_w.saturating_sub(8);

        if is_current {
            surface.fill_rect(Rect::new(x, flow_y, box_w, CHAR_H + 8), color);
            draw_text(surface, x + 4, flow_y + 4, name, Color::ARCADIA_BG);
        } else {
            draw_rect_outline(surface, Rect::new(x, flow_y, box_w, CHAR_H + 8), color);
            draw_text(surface, x + 4, flow_y + 4, name, color);
        }

        // Arrow between states
        if i < 2 {
            let arrow_x = x + box_w + 2;
            draw_text(surface, arrow_x, flow_y + 4, "→", Color::GRAY);
        }
    }
}

// ── Score Display ─────────────────────────────────────────────────────────────

/// Render the node score panel.
pub fn render_scores(surface: &mut Surface, scores: &NodeScores) {
    surface.clear(Color::ARCADIA_BG);
    draw_rect_outline(surface, Rect::new(0, 0, surface.rect.w, surface.rect.h), Color::ARCADIA_FG);

    draw_text(surface, 12, 12, "NODE SCORE", Color::ARCADIA_FG);
    draw_hline(surface, 12, 24, surface.rect.w - 24, Color::ARCADIA_FG);

    // TEE Score — main score, out of 80
    let tee_label = format!("TEE  {:.1}/80", scores.tee_score);
    draw_text(surface, 12, 34, &tee_label, Color::WHITE);
    let tee_pct   = ((scores.tee_score / 80.0) * 100.0).min(100.0) as u32;
    draw_progress_bar(
        surface,
        Rect::new(12, 46, surface.rect.w - 24, 10),
        tee_pct, 100,
        score_color(scores.tee_score, 80.0),
        Color::ARCADIA_BG,
        Color::GRAY,
    );

    // Network Score — out of 13
    let net_label = format!("NET  {:.1}/13", scores.network_score);
    draw_text(surface, 12, 64, &net_label, Color::WHITE);
    let net_pct   = ((scores.network_score / 13.0) * 100.0).min(100.0) as u32;
    draw_progress_bar(
        surface,
        Rect::new(12, 76, surface.rect.w - 24, 10),
        net_pct, 100,
        score_color(scores.network_score, 13.0),
        Color::ARCADIA_BG,
        Color::GRAY,
    );

    // Trust Score — out of 7
    let trust_label = format!("TRUST {:.1}/7", scores.trust_score);
    draw_text(surface, 12, 94, &trust_label, Color::WHITE);
    let trust_pct   = ((scores.trust_score / 7.0) * 100.0).min(100.0) as u32;
    draw_progress_bar(
        surface,
        Rect::new(12, 106, surface.rect.w - 24, 10),
        trust_pct, 100,
        score_color(scores.trust_score, 7.0),
        Color::ARCADIA_BG,
        Color::GRAY,
    );

    // Total composite score
    let total       = scores.tee_score + scores.network_score + scores.trust_score;
    let total_label = format!("TOTAL {:.1}/100", total);
    let total_color = score_color(total, 100.0);
    draw_hline(surface, 12, 122, surface.rect.w - 24, Color::GRAY);
    draw_text(surface, 12, 128, &total_label, total_color);

    // Hardware profile badge
    if !scores.hardware_profile.is_empty() {
        let profile = scores.hardware_profile.as_str();
        let px      = surface.rect.w.saturating_sub(text_width(profile) + 16);
        draw_text(surface, px, 128, profile, Color::GRAY);
    }

    // Last benchmark time
    if let Some(ts) = scores.last_benchmark {
        if let Some(dt) = chrono::DateTime::from_timestamp(ts, 0) {
            let time_str = format!("Last: {}", dt.format("%H:%M %d %b"));
            draw_text(surface, 12, surface.rect.h - 20, &time_str, Color::GRAY);
        }
    }
}

fn score_color(score: f64, max: f64) -> Color {
    let pct = score / max;
    if      pct >= 0.75 { Color::GREEN }
    else if pct >= 0.50 { Color::YELLOW }
    else                { Color::RED }
}

// ── Wallet ────────────────────────────────────────────────────────────────────

/// Render the wallet panel.
pub fn render_wallet(
    surface:  &mut Surface,
    wallet:   &WalletState,
    earnings: &Option<String>,
) {
    surface.clear(Color::ARCADIA_BG);
    draw_rect_outline(surface, Rect::new(0, 0, surface.rect.w, surface.rect.h), Color::ARCADIA_FG);
    draw_text(surface, 12, 12, "WALLET", Color::ARCADIA_FG);
    draw_hline(surface, 12, 24, surface.rect.w - 24, Color::ARCADIA_FG);

    match &wallet.address {
        None => {
            // Not connected
            let msg   = "No wallet connected";
            let msg_w = text_width(msg);
            let cx    = (surface.rect.w / 2).saturating_sub(msg_w / 2);
            draw_text(surface, cx, 40, msg, Color::GRAY);

            let hint   = "Connect via control panel";
            let hint_w = text_width(hint);
            let hx     = (surface.rect.w / 2).saturating_sub(hint_w / 2);
            draw_text(surface, hx, 56, hint, Color::GRAY);
        }
        Some(addr) => {
            // Wallet type badge
            let wallet_name = match wallet.wallet_type {
                WalletType::Phantom  => "PHANTOM",
                WalletType::MetaMask => "METAMASK",
                WalletType::None     => "WALLET",
            };
            let badge_color = match wallet.wallet_type {
                WalletType::Phantom  => Color::ARCADIA_FG,
                WalletType::MetaMask => Color::YELLOW,
                WalletType::None     => Color::GRAY,
            };
            let bw = text_width(wallet_name) + 16;
            surface.fill_rect(Rect::new(12, 32, bw, CHAR_H + 8), badge_color);
            draw_text(surface, 20, 36, wallet_name, Color::ARCADIA_BG);

            // Address — truncated
            let short_addr = if addr.len() > 32 {
                format!("{}...{}", &addr[..8], &addr[addr.len()-6..])
            } else {
                addr.clone()
            };
            draw_text(surface, bw + 20, 36, &short_addr, Color::WHITE);

            // Balance
            let balance_str = wallet.balance.as_deref().unwrap_or("Loading...");
            let balance_label = format!("Balance: {}", balance_str);
            draw_text(surface, 12, 56, &balance_label, Color::WHITE);

            // Pending rewards
            if let Some(rewards) = &wallet.pending_rewards {
                let rewards_label = format!("Pending: {}", rewards);
                draw_text(surface, 12, 72, &rewards_label, Color::GREEN);
            }

            // Session earnings
            if let Some(earned) = earnings {
                let earned_label = format!("This session: {}", earned);
                draw_text(surface, 12, 88, &earned_label, Color::ARCADIA_FG);
            }
        }
    }
}

// ── Footer ────────────────────────────────────────────────────────────────────

/// Render the footer stats bar.
pub fn render_footer(surface: &mut Surface, tasks_completed: u64) {
    surface.clear(Color::ARCADIA_BG);
    draw_hline(surface, 0, 0, surface.rect.w, Color::ARCADIA_FG);

    let tasks_str = format!("Tasks completed: {}", tasks_completed);
    draw_text(surface, 16, 12, &tasks_str, Color::GRAY);

    // Right side — version
    let version   = "Arcadia OS v0.4.0";
    let version_w = text_width(version);
    let vx        = surface.rect.w.saturating_sub(version_w + 16);
    draw_text(surface, vx, 12, version, Color::GRAY);
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use arcadia_display::Rect;

    fn make_surface(w: u32, h: u32) -> Surface {
        Surface::new(Rect::new(0, 0, w, h), Color::ARCADIA_BG, 0)
    }

    #[test]
    fn render_header_does_not_panic() {
        let mut s = make_surface(800, 60);
        render_header(&mut s, "node-test-123");
    }

    #[test]
    fn render_header_short_node_id() {
        let mut s = make_surface(800, 60);
        render_header(&mut s, "abc");
    }

    #[test]
    fn render_lend_state_idle() {
        let mut s = make_surface(400, 200);
        render_lend_state(&mut s, &LendState::Idle);
    }

    #[test]
    fn render_lend_state_available() {
        let mut s = make_surface(400, 200);
        render_lend_state(&mut s, &LendState::Available(AvailableSubstate::Searching));
    }

    #[test]
    fn render_lend_state_active() {
        let mut s = make_surface(400, 200);
        render_lend_state(&mut s, &LendState::Active(ActiveSubstate::Executing));
    }

    #[test]
    fn render_scores_zero_does_not_panic() {
        let mut s = make_surface(400, 200);
        render_scores(&mut s, &NodeScores::default());
    }

    #[test]
    fn render_scores_full_does_not_panic() {
        let mut s = make_surface(400, 200);
        let scores = NodeScores {
            tee_score:        80.0,
            network_score:    13.0,
            trust_score:      7.0,
            hardware_profile: "GPU-Bound".to_string(),
            cpu_gflops:       125.0,
            mem_bandwidth:    45.0,
            gpu_score:        20.0,
            last_benchmark:   Some(1700000000),
        };
        render_scores(&mut s, &scores);
    }

    #[test]
    fn render_wallet_no_connection() {
        let mut s = make_surface(800, 120);
        render_wallet(&mut s, &WalletState::default(), &None);
    }

    #[test]
    fn render_wallet_phantom_connected() {
        let mut s = make_surface(800, 120);
        let wallet = WalletState {
            address:         Some("7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU".to_string()),
            balance:         Some("1.234 SOL".to_string()),
            pending_rewards: Some("0.05 SOL".to_string()),
            wallet_type:     WalletType::Phantom,
        };
        render_wallet(&mut s, &wallet, &Some("0.12 SOL".to_string()));
    }

    #[test]
    fn render_footer_does_not_panic() {
        let mut s = make_surface(1920, 40);
        render_footer(&mut s, 42);
    }

    #[test]
    fn score_color_thresholds() {
        assert_eq!(score_color(60.0, 80.0), Color::GREEN);  // 75%
        assert_eq!(score_color(40.0, 80.0), Color::YELLOW); // 50%
        assert_eq!(score_color(20.0, 80.0), Color::RED);    // 25%
    }
}
