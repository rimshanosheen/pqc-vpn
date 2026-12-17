// Dev-only demo backend: `npm run dev`, then open http://localhost:1420/?demo
// in a normal browser. It stands in for the Rust side through Tauri's own
// IPC mocks and plays a scripted session, so the dashboard can be checked
// (and screenshotted) without a server, WireGuard or admin rights.
//
// Never bundled into the app: main.tsx imports it only when
// `import.meta.env.DEV` is true and the URL contains `?demo`.

import { mockIPC } from "@tauri-apps/api/mocks";
import { emit } from "@tauri-apps/api/event";
import type { ClientConfig, ConnectionStatus, RouteMode, TickView } from "./types";

const TICK_S = 5;
// ?demo&blocked starts as if an earlier run had ended unexpectedly.
let status: ConnectionStatus = location.search.includes("blocked") ? "blocked" : "disconnected";
let timers: number[] = [];
let rotation = { rlAgent: true, intervalMin: 60 };

function setStatus(s: ConnectionStatus) {
  status = s;
  void emit("vpn-status", s);
}

/** A scripted session for the Week 12 cryptoperiod agent: always
 *  ML-KEM-1024. Sustained retransmits push the threat up, the policy wants
 *  to rotate, the gate confirms it after 3 ticks, the key rotates, and the
 *  cooldown then runs down; a second rotation follows later. */
function tickAt(n: number): TickView {
  return rotation.rlAgent ? agentTick(n) : timerTick(n);
}

/** The agent switched off: the same traffic, but only the timer rotates. */
function timerTick(n: number): TickView {
  return {
    ...agentTick(n),
    raw_choice: "ML-KEM-1024",
    gate_reason: "agent off: waiting for the rotation timer",
    action: "stay",
    outcome: "unchanged",
    keys_changed: false,
    key_age_s: n * TICK_S,
    psk_rotations: 0,
    rekey_cooldown_ticks: 0,
    challenger_streak: 0,
    rl_agent: false,
    rekey_interval_s: rotation.intervalMin * 60,
  };
}

function agentTick(n: number): TickView {
  const hostile = n >= 5 && n <= 16;
  const threat = hostile ? Math.min(1, 0.35 + (n - 5) * 0.09) : 0.03 + 0.02 * Math.sin(n);
  const wantRotate = (n >= 7 && n <= 9) || n === 22;
  const rotated = n === 9 || n === 22;
  const inForce = "ML-KEM-1024";
  const keyAge = n >= 22 ? (n - 22) * TICK_S : n >= 9 ? (n - 9) * TICK_S : 1240 + n * TICK_S;
  const probs: [number, number, number, number] = wantRotate ? [0.02, 0.03, 0.1, 0.85] : [0.01, 0.02, 0.94, 0.03];
  return {
    tick: n,
    in_force: inForce,
    raw_choice: wantRotate ? "rekey-now" : "ML-KEM-1024",
    probs,
    gate_reason: rotated
      ? "rekey requested and cooldown clear"
      : wantRotate
        ? "challenger on streak, not yet confirmed"
        : "policy agrees with in-force",
    action: rotated ? "rekey at ML-KEM-1024" : "stay",
    outcome: rotated ? "rekeyed at ML-KEM-1024" : "unchanged",
    keys_changed: rotated,
    state: [0.31, 0.42, 0.18, 0.05, 0.5, keyAge / 3600, threat],
    threat,
    anomalous: threat >= 0.5, // core::anomaly::ANOMALOUS_THREAT_THRESHOLD
    layer1_ready: n >= 3,
    layer2_active: true,
    layer3_active: n % 7 !== 0,
    new_connections: hostile ? 6 : 2,
    failed_connections: hostile ? 1 : 0,
    distinct_ports: hostile ? 4 : 2,
    retransmit_rate: hostile ? 0.18 + 0.01 * (n % 4) : 0.01,
    dns_server: "10.250.64.73",
    upload_bytes_per_sec: 18_400 + 900 * (n % 5),
    download_bytes_per_sec: 1_240_000 + 52_000 * (n % 4),
    session_id: n >= 22 ? "2b4d6f8a0c1e3a5b7d9f1b3d5f7a9c0e" : n >= 9 ? "7c1e0b9a44d2f6e18a3b5c7d9e0f1a2b" : "f5d56108612dc4bf5b2bd0b8e52ef655",
    psk_rotations: n >= 22 ? 2 : n >= 9 ? 1 : 0,
    tunnel_up: true,
    wg_handshake_age_s: (n * TICK_S) % 120,
    // ?demo&relaydown: the relay loses the server after the first minute.
    relay_connected: !(location.search.includes("relaydown") && n > 12),
    key_age_s: keyAge,
    key_age_cap_s: 3600,
    rekey_cooldown_ticks: n >= 22 ? Math.max(0, 12 - (n - 22)) : n >= 9 ? Math.max(0, 12 - (n - 9)) : 0,
    challenger_streak: wantRotate && !rotated ? n - 6 : 0,
    confirm_ticks: 3,
    tick_seconds: TICK_S,
    rl_agent: true,
    rekey_interval_s: null,
  };
}

function startSession(routing: RouteMode) {
  setStatus("connecting");
  timers.push(
    window.setTimeout(() => {
      setStatus("connected");
      void emit("vpn-event", {
        kind: "connected",
        in_force: "ML-KEM-1024",
        session_id: "f5d56108612dc4bf5b2bd0b8e52ef655",
        assigned_ip: "10.8.0.2",
        tunnel: "wireguard",
        routing,
        relay: "168.144.73.113:443",
        client_pubkey: "hvTrsQ9puttDtXPo9aoHH27c9yGuWunWfseLW+pkFHQ=",
        kill_switch: true,
        allow_lan: false,
      });
      // Replay the first ticks quickly so there is history to look at,
      // then run in real time.
      let n = 0;
      const next = () => void emit("vpn-event", { kind: "tick", ...tickAt(++n) });
      for (let i = 0; i < 12; i++) timers.push(window.setTimeout(next, 60 * i));
      timers.push(window.setInterval(next, TICK_S * 1000));
    }, 700),
  );
}

function stopSession() {
  timers.forEach((t) => (clearTimeout(t), clearInterval(t)));
  timers = [];
  void emit("vpn-event", { kind: "stopped" });
  setStatus("disconnected");
}

const defaultConfig: ClientConfig = {
  server_addr: "168.144.73.113:51821",
  verifying_key_hex: "472e194b…(demo)",
  tunnel: "wireguard",
  relay_addr: "168.144.73.113:443",
  routing: "full",
  rl_agent: true,
  rekey_interval_min: 60,
  allow_lan: false,
};

mockIPC(
  (cmd, payload) => {
    switch (cmd) {
      case "connection_status":
        return status;
      case "default_config":
        return defaultConfig;
      case "connect": {
        const { config } = payload as { config: ClientConfig };
        rotation = { rlAgent: config.rl_agent, intervalMin: config.rekey_interval_min };
        startSession(config.routing);
        return "connecting";
      }
      case "set_key_rotation":
        rotation = payload as typeof rotation;
        return null;
      case "plugin:app|version":
        return "0.1.0";
      case "restore_internet":
        setStatus("disconnected");
        return "disconnected";
      case "disconnect":
        stopSession();
        return "disconnected";
      case "device_snapshot":
        return {
          cpu_load: 0.31,
          ram_available_fraction: 0.42,
          latency_ms: 54,
          upload_rate_bytes_per_sec: 18_400,
          connection_type: "WifiOrUnknown",
        };
      default:
        return null;
    }
  },
  { shouldMockEvents: true },
);

// Week 11: stand in for Member 2's status page (PROTOCOL.md Appendix C),
// which in the real app is only reachable through the tunnel.
const DEMO_KEY = "hvTrsQ9puttDtXPo9aoHH27c9yGuWunWfseLW+pkFHQ=";
const startedAt = Date.now() - 3 * 3600_000;
const realFetch = window.fetch.bind(window);
window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = String(input instanceof Request ? input.url : input);
  if (!url.endsWith("/status.json")) return realFetch(input, init);
  if (status !== "connected") throw new TypeError("Failed to fetch");
  const now = Date.now();
  const doc = {
    v: 1,
    server_time_ms: now,
    health: "ok",
    server: {
      version: "0.1.0",
      commit: "a5fbd0c",
      started_ms: startedAt,
      uptime_s: Math.round((now - startedAt) / 1000),
      psk_install: "wg set wg0",
      tunnel_cidr: "10.8.0.0/24",
      max_peers: 64,
    },
    counts: { peers: 3, tunnels_up: 2 },
    peers: [
      {
        peer: DEMO_KEY,
        assigned_ip: "10.8.0.2",
        algo: "ML-KEM-1024",
        tunnel: "up",
        last_wg_handshake_s: 14,
        rx_bytes: 482_113,
        tx_bytes: 1_204_551,
        session_age_s: 140,
        last_pqc_s: 95,
        rekeys: 1,
      },
    ],
    recent_events: [
      { v: 1, ts_ms: now - 140_000, event: "handshake", peer: DEMO_KEY, algo: "ML-KEM-1024" },
      { v: 1, ts_ms: now - 139_000, event: "tunnel_up", peer: DEMO_KEY },
      { v: 1, ts_ms: now - 95_000, event: "rekey", peer: DEMO_KEY, algo: "ML-KEM-1024" },
    ],
  };
  return new Response(JSON.stringify(doc), { headers: { "content-type": "application/json" } });
};
