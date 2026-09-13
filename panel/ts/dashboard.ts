// ============================================================================
// arcadia-panel  —  dashboard.ts
// Zero-trust browser-side dashboard logic.
//
// Security principles enforced throughout:
//   - No `any` types — all data explicitly typed and runtime-validated
//   - All API responses validated at runtime before use (types are erased
//     at runtime — TypeScript alone cannot protect against malicious server)
//   - CSRF token required on every mutating request
//   - Wallet APIs called only after explicit operator action
//   - No eval(), no Function(), no dynamic imports
//   - DOM writes use textContent not innerHTML — XSS impossible
//   - WebSocket reconnects with exponential backoff — no tight loops
//
// Build:
//   cd panel/ts && tsc
//   Output: panel/static/dashboard.js (committed to repo)
//
// The compiled output is embedded in ui.rs as a const &str and served
// by the Rust panel with a strict Content-Security-Policy header.
// ============================================================================

"use strict";

// ── API Types ─────────────────────────────────────────────────────────────────

interface NodeState {
    readonly node_id:           string;
    readonly timestamp:         number;
    readonly hardware_profile:  string;
    readonly tee_score:         number;
    readonly network_score:     number;
    readonly network_latency_ms: number;
    readonly stub_signed:       boolean;
}

interface StateResponse {
    readonly ok:     boolean;
    readonly state?: string;
    readonly error?: string;
}

interface WalletInfo {
    readonly address: string;
    readonly balance: string;
    readonly type:    "PHANTOM" | "METAMASK";
}

// ── Runtime Validators ────────────────────────────────────────────────────────
// TypeScript types are erased at runtime. These functions validate actual
// server responses before we touch any field — zero-trust applies to our
// own server responses too.

function validateNodeState(data: unknown): NodeState {
    if (typeof data !== "object" || data === null) {
        throw new Error("NodeState: expected object");
    }
    const d = data as Record<string, unknown>;

    if (typeof d["node_id"]           !== "string") throw new Error("NodeState: invalid node_id");
    if (typeof d["timestamp"]         !== "number") throw new Error("NodeState: invalid timestamp");
    if (typeof d["hardware_profile"]  !== "string") throw new Error("NodeState: invalid hardware_profile");
    if (typeof d["tee_score"]         !== "number") throw new Error("NodeState: invalid tee_score");
    if (typeof d["network_score"]     !== "number") throw new Error("NodeState: invalid network_score");
    if (typeof d["network_latency_ms"] !== "number") throw new Error("NodeState: invalid network_latency_ms");
    if (typeof d["stub_signed"]       !== "boolean") throw new Error("NodeState: invalid stub_signed");

    // Bounds validation — scores cannot exceed their maximums
    if (d["tee_score"]     < 0 || d["tee_score"]     > 80)  throw new Error("NodeState: tee_score out of range");
    if (d["network_score"] < 0 || d["network_score"] > 13)  throw new Error("NodeState: network_score out of range");

    return d as unknown as NodeState;
}

function validateStateResponse(data: unknown): StateResponse {
    if (typeof data !== "object" || data === null) {
        throw new Error("StateResponse: expected object");
    }
    const d = data as Record<string, unknown>;
    if (typeof d["ok"] !== "boolean") throw new Error("StateResponse: invalid ok");
    if (d["state"] !== undefined && typeof d["state"] !== "string") {
        throw new Error("StateResponse: invalid state");
    }
    if (d["error"] !== undefined && typeof d["error"] !== "string") {
        throw new Error("StateResponse: invalid error");
    }
    return d as unknown as StateResponse;
}

// ── State Machine ─────────────────────────────────────────────────────────────

type LendStateLabel =
    | "IDLE"
    | "AVAILABLE"
    | "MATCHED"
    | "EXECUTING"
    | "VERIFYING"
    | "SETTLING";

const STATE_COLORS: Readonly<Record<LendStateLabel, string>> = {
    IDLE:      "#8B949E",
    AVAILABLE: "#58A6FF",
    MATCHED:   "#D29922",
    EXECUTING: "#3FB950",
    VERIFYING: "#D29922",
    SETTLING:  "#58A6FF",
} as const;

const STATE_DESCRIPTIONS: Readonly<Record<LendStateLabel, string>> = {
    IDLE:      "Node offline from task pool",
    AVAILABLE: "Waiting for task assignment",
    MATCHED:   "Task assigned, preparing...",
    EXECUTING: "Running compute task",
    VERIFYING: "Output being verified",
    SETTLING:  "Processing payment...",
} as const;

const LOCKED_STATES: ReadonlySet<LendStateLabel> = new Set([
    "MATCHED", "EXECUTING", "VERIFYING", "SETTLING"
]);

let currentState: LendStateLabel = "IDLE";

function isValidState(value: string): value is LendStateLabel {
    return value in STATE_COLORS;
}

function applyState(state: LendStateLabel): void {
    currentState = state;

    const badge   = document.getElementById("state-badge");
    const desc    = document.getElementById("state-description");
    const toggle  = document.getElementById("lend-toggle") as HTMLInputElement | null;
    const lockMsg = document.getElementById("lock-message");

    const color = STATE_COLORS[state];

    if (badge instanceof HTMLElement) {
        // textContent is XSS-safe — never use innerHTML
        badge.textContent      = state;
        badge.style.background = color;
        badge.style.color      = "#000";
    }

    if (desc instanceof HTMLElement) {
        desc.textContent = STATE_DESCRIPTIONS[state];
    }

    const isLocked = LOCKED_STATES.has(state);

    if (toggle !== null) {
        toggle.disabled = isLocked;
        toggle.checked  = state !== "IDLE";
    }

    if (lockMsg instanceof HTMLElement) {
        lockMsg.classList.toggle("hidden", !isLocked);
    }

    // State flow nodes
    setFlowActive("flow-idle",   state === "IDLE");
    setFlowActive("flow-avail",  state === "AVAILABLE" || state === "MATCHED");
    setFlowActive("flow-active", state === "EXECUTING" || state === "VERIFYING" || state === "SETTLING");
}

function setFlowActive(id: string, active: boolean): void {
    const el = document.getElementById(id);
    if (el instanceof HTMLElement) {
        el.classList.toggle("flow-active", active);
    }
}

// ── Lend Toggle ───────────────────────────────────────────────────────────────

async function handleLendToggle(toggle: HTMLInputElement): Promise<void> {
    const csrf = toggle.getAttribute("data-csrf");
    if (csrf === null || csrf.length !== 64) {
        // CSRF token must be present and correct length (32 bytes = 64 hex chars)
        showStatus("Security error: missing CSRF token", "error");
        toggle.checked = !toggle.checked;
        return;
    }

    const action = toggle.checked ? "go_available" : "go_idle";
    toggle.disabled = true;

    try {
        const resp = await fetch("/api/state", {
            method:  "POST",
            headers: {
                "Content-Type": "application/json",
                "X-CSRF-Token": csrf,
            },
            body: JSON.stringify({ action }),
            // Credentials: same-origin only — never send to cross-origin
            credentials: "same-origin",
        });

        if (!resp.ok) {
            showStatus(`Request failed: ${resp.status.toString()}`, "error");
            toggle.checked = !toggle.checked;
            return;
        }

        const raw  = await resp.json() as unknown;
        const data = validateStateResponse(raw);

        if (data.ok && data.state !== undefined) {
            const newState = data.state;
            if (isValidState(newState)) {
                applyState(newState);
                showStatus(`✓ State: ${newState}`, "success");
            } else {
                throw new Error(`Unknown state received: ${newState}`);
            }
        } else {
            showStatus(`✗ ${data.error ?? "Unknown error"}`, "error");
            toggle.checked = !toggle.checked;
        }
    } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : "Unknown error";
        showStatus(`✗ ${msg}`, "error");
        toggle.checked = !toggle.checked;
    } finally {
        toggle.disabled = false;
    }
}

// ── Benchmark ─────────────────────────────────────────────────────────────────

async function triggerBenchmark(btn: HTMLButtonElement): Promise<void> {
    const csrf = btn.getAttribute("data-csrf");
    if (csrf === null || csrf.length !== 64) {
        showStatus("Security error: missing CSRF token", "error");
        return;
    }

    btn.disabled     = true;
    btn.textContent  = "⏳ Running...";

    try {
        const resp = await fetch("/api/benchmark", {
            method:      "POST",
            headers:     { "X-CSRF-Token": csrf },
            credentials: "same-origin",
        });

        if (resp.status === 202) {
            showStatus("✓ Benchmark started. Results appear in ~30s.", "success");
        } else {
            const text = await resp.text();
            // Sanitise server text before display — use textContent not innerHTML
            showStatus(`✗ Error: ${text}`, "error");
        }
    } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : "Unknown error";
        showStatus(`✗ ${msg}`, "error");
    } finally {
        btn.disabled    = false;
        btn.textContent = "⚡ Benchmark";
    }
}

// ── Wallet Connection ─────────────────────────────────────────────────────────
// Wallet APIs are browser extension injections — we validate their presence
// strictly before calling anything on them.

async function connectWallet(type: "phantom" | "metamask"): Promise<void> {
    // Enforce HTTPS — wallet APIs must not be called over plain HTTP
    if (location.protocol !== "https:" && location.hostname !== "localhost") {
        showStatus("Wallet connection requires HTTPS", "error");
        return;
    }

    try {
        if (type === "phantom") {
            await connectPhantom();
        } else {
            await connectMetaMask();
        }
    } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : "Unknown error";
        showStatus(`✗ Wallet error: ${msg}`, "error");
    }
}

// Phantom wallet provider interface
interface PhantomProvider {
    readonly isPhantom: boolean;
    connect(): Promise<{ publicKey: { toString(): string } }>;
}

// MetaMask / EIP-1193 provider interface
interface EIP1193Provider {
    readonly isMetaMask: boolean;
    request(args: { method: string; params?: unknown[] }): Promise<unknown>;
}

async function connectPhantom(): Promise<void> {
    const phantom = (window as unknown as { solana?: PhantomProvider }).solana;
    if (phantom === undefined || !phantom.isPhantom) {
        showStatus("Phantom not installed. Get it at phantom.app", "error");
        return;
    }

    const resp    = await phantom.connect();
    const address = resp.publicKey.toString();

    // Validate address format — Solana base58, 32-44 chars
    if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(address)) {
        throw new Error("Invalid Solana address format received from Phantom");
    }

    const balance = await fetchSolBalance(address);
    showWallet({ address, balance, type: "PHANTOM" });
}

async function connectMetaMask(): Promise<void> {
    const eth = (window as unknown as { ethereum?: EIP1193Provider }).ethereum;
    if (eth === undefined || !eth.isMetaMask) {
        showStatus("MetaMask not installed. Get it at metamask.io", "error");
        return;
    }

    const accounts = await eth.request({ method: "eth_requestAccounts" });

    // Validate response — must be non-empty array of strings
    if (!Array.isArray(accounts) || accounts.length === 0) {
        throw new Error("No accounts returned from MetaMask");
    }

    const address = accounts[0];
    if (typeof address !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
        throw new Error("Invalid Ethereum address format received from MetaMask");
    }

    const balance = await fetchEthBalance(address, eth);
    showWallet({ address, balance, type: "METAMASK" });
}

async function fetchSolBalance(address: string): Promise<string> {
    // Solana RPC is in our eBPF allowlist — this call is permitted
    try {
        const resp = await fetch("https://api.mainnet-beta.solana.com", {
            method:  "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                jsonrpc: "2.0",
                id:      1,
                method:  "getBalance",
                params:  [address],
            }),
        });

        if (!resp.ok) return "— SOL";

        const data = await resp.json() as unknown;
        if (
            typeof data === "object" && data !== null &&
            "result" in data &&
            typeof (data as Record<string, unknown>)["result"] === "object" &&
            (data as Record<string, unknown>)["result"] !== null
        ) {
            const result = (data as Record<string, unknown>)["result"] as Record<string, unknown>;
            const value  = result["value"];
            if (typeof value === "number") {
                return (value / 1e9).toFixed(4) + " SOL";
            }
        }
        return "— SOL";
    } catch {
        return "— SOL";
    }
}

async function fetchEthBalance(
    address: string,
    eth:     EIP1193Provider,
): Promise<string> {
    try {
        const hex = await eth.request({
            method: "eth_getBalance",
            params: [address, "latest"],
        });
        if (typeof hex !== "string" || !/^0x[0-9a-fA-F]+$/.test(hex)) {
            return "— ETH";
        }
        const wei = parseInt(hex, 16);
        return (wei / 1e18).toFixed(4) + " ETH";
    } catch {
        return "— ETH";
    }
}

function showWallet(info: WalletInfo): void {
    const badge     = document.getElementById("wallet-badge");
    const disconn   = document.getElementById("wallet-disconnected");
    const conn      = document.getElementById("wallet-connected");
    const addrEl    = document.getElementById("wallet-address");
    const balanceEl = document.getElementById("wallet-balance");

    const badgeColor = info.type === "PHANTOM" ? "#AB9FF2" : "#F6851B";

    if (badge instanceof HTMLElement) {
        badge.textContent      = info.type;
        badge.style.background = badgeColor;
        badge.style.color      = "#000";
    }
    if (disconn instanceof HTMLElement) disconn.classList.add("hidden");
    if (conn    instanceof HTMLElement) conn.classList.remove("hidden");

    // Truncate address for display — never show full address untruncated
    const short = info.address.length > 20
        ? `${info.address.slice(0, 8)}...${info.address.slice(-6)}`
        : info.address;

    // textContent is XSS-safe
    if (addrEl    instanceof HTMLElement) addrEl.textContent    = short;
    if (balanceEl instanceof HTMLElement) balanceEl.textContent = info.balance;
}

// ── WebSocket Frame Stream ─────────────────────────────────────────────────────

let wsFrame:          WebSocket | null = null;
let wsReconnectDelay: number           = 1000; // ms, doubles on each failure
const WS_MAX_DELAY:   number           = 30000; // cap at 30s

function startFrameStream(): void {
    const canvas = document.getElementById("frame-canvas");
    const status = document.getElementById("stream-status");

    if (!(canvas instanceof HTMLCanvasElement)) return;

    const ctx = canvas.getContext("2d");
    if (ctx === null) return;

    // Only wss: in production — ws: allowed on localhost for development
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const url   = `${proto}//${location.host}/ws/frame`;

    wsFrame            = new WebSocket(url);
    wsFrame.binaryType = "arraybuffer";

    wsFrame.onopen = (): void => {
        wsReconnectDelay = 1000; // reset backoff on successful connect
        if (status instanceof HTMLElement) {
            status.textContent      = "Live";
            status.style.background = "#3FB950";
        }
    };

    wsFrame.onmessage = (evt: MessageEvent<unknown>): void => {
        if (!(evt.data instanceof ArrayBuffer)) return;

        // Server sends PNG-encoded frames as binary messages
        const blob = new Blob([evt.data], { type: "image/png" });
        const url  = URL.createObjectURL(blob);
        const img  = new Image();

        img.onload = (): void => {
            ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
            URL.revokeObjectURL(url);
        };

        img.onerror = (): void => {
            URL.revokeObjectURL(url);
        };

        img.src = url;
    };

    wsFrame.onclose = (): void => {
        if (status instanceof HTMLElement) {
            status.textContent      = "Reconnecting...";
            status.style.background = "#D29922";
        }
        // Exponential backoff — prevents tight reconnect loops
        setTimeout((): void => {
            wsReconnectDelay = Math.min(wsReconnectDelay * 2, WS_MAX_DELAY);
            startFrameStream();
        }, wsReconnectDelay);
    };

    wsFrame.onerror = (): void => {
        if (status instanceof HTMLElement) {
            status.textContent      = "Error";
            status.style.background = "#F85149";
        }
        // onclose fires after onerror — reconnect handled there
    };
}

// ── Live Status Polling ───────────────────────────────────────────────────────

const POLL_INTERVAL_MS: number = 10_000;
let   pollTimer:         ReturnType<typeof setTimeout> | null = null;

async function pollStatus(): Promise<void> {
    try {
        const resp = await fetch("/api/status", {
            credentials: "same-origin",
            headers:     { "Accept": "application/json" },
        });

        if (resp.ok) {
            const raw  = await resp.json() as unknown;
            const data = validateNodeState(raw);
            updateScoreBars(data);
        }
    } catch {
        // Silent — polling failure does not need user notification
    } finally {
        pollTimer = setTimeout((): void => { void pollStatus(); }, POLL_INTERVAL_MS);
    }
}

function updateScoreBars(data: NodeState): void {
    const teePct = Math.min(Math.max((data.tee_score / 80) * 100, 0), 100);
    const netPct = Math.min(Math.max((data.network_score / 13) * 100, 0), 100);

    const bars = document.querySelectorAll(".score-bar-fill");
    const teeBar = bars[0];
    const netBar = bars[1];

    if (teeBar instanceof HTMLElement) {
        teeBar.style.width = `${teePct.toFixed(1)}%`;
    }
    if (netBar instanceof HTMLElement) {
        netBar.style.width = `${netPct.toFixed(1)}%`;
    }
}

// ── Status Messages ───────────────────────────────────────────────────────────

let statusTimer: ReturnType<typeof setTimeout> | null = null;

function showStatus(text: string, type: "success" | "error"): void {
    const msg = document.getElementById("status-message");
    if (!(msg instanceof HTMLElement)) return;

    // textContent is XSS-safe — never use innerHTML for user-visible messages
    msg.textContent          = text;
    msg.style.borderColor    = type === "error" ? "var(--red)" : "var(--accent)";
    msg.style.color          = type === "error" ? "var(--red)" : "var(--accent)";
    msg.classList.remove("hidden");

    // Clear previous timer
    if (statusTimer !== null) clearTimeout(statusTimer);
    statusTimer = setTimeout((): void => {
        msg.classList.add("hidden");
    }, 5000);
}

// ── Login Page ────────────────────────────────────────────────────────────────

function initLoginPage(): void {
    const challengeForm = document.getElementById('challenge-form');
    if (!(challengeForm instanceof HTMLFormElement)) return;

    challengeForm.addEventListener('submit', async (e: Event): Promise<void> => {
        e.preventDefault();

        const pkInput = document.getElementById('public_key');
        if (!(pkInput instanceof HTMLInputElement)) return;
        const pk = pkInput.value.trim();

        const resp = await fetch('/login/challenge', {
            method:      'POST',
            headers:     { 'Content-Type': 'application/x-www-form-urlencoded' },
            body:        'public_key=' + encodeURIComponent(pk),
            credentials: 'same-origin',
        });

        if (!resp.ok) {
            showStatus('Error: ' + await resp.text(), 'error');
            return;
        }

        const data = await resp.json() as unknown;
        if (typeof data !== 'object' || data === null) return;
        const d = data as Record<string, unknown>;
        const challenge = d['challenge'];
        if (typeof challenge !== 'string') return;

        const step1 = document.getElementById('step-1');
        const step2 = document.getElementById('step-2');
        const cliCommand = document.getElementById('cli-command');
        const challengeInput = document.getElementById('challenge-input');

        if (step1 instanceof HTMLElement) step1.classList.add('hidden');
        if (step2 instanceof HTMLElement) step2.classList.remove('hidden');
        if (cliCommand instanceof HTMLElement) {
            cliCommand.textContent = 'arcadia-cli sign-challenge ' + challenge;
        }
        if (challengeInput instanceof HTMLInputElement) {
            challengeInput.value = challenge;
        }
    });
}

// ── Init ──────────────────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", (): void => {
    initLoginPage();
    applyState("IDLE");
    startFrameStream();
    void pollStatus();
});