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
let status: ConnectionStatus = "disconnected";
let timers: number[] = [];

function setStatus(s: ConnectionStatus) {
  status = s;
  void emit("vpn-status", s);
}

/** A scripted session: quiet, then sustained retransmits push the threat
 *  up, the policy asks for ML-KEM-768, the gate confirms it after 3 ticks,
 *  and later a rekey fires and its cooldown runs down. */
function tickAt(n: number): TickView {
  const hostile = n >= 5 && n <= 16;
  const threat = hostile ? Math.min(1, 0.35 + (n - 5) * 0.09) : 0.03 + 0.02 * Math.sin(n);
  const want768 = n >= 7;
  const renegotiated = n === 9;
  const rekeyed = n === 18;
  const inForce = n >= 9 ? "ML-KEM-768" : "ML-KEM-512";
  const keyAge = n >= 18 ? (n - 18) * TICK_S : n >= 9 ? (n - 9) * TICK_S : 1240 + n * TICK_S;
  const probs: [number, number, number, number] =
    n === 18 ? [0.02, 0.1, 0.03, 0.85] : want768 ? [0.08, 0.86, 0.04, 0.02] : [0.97, 0.02, 0.005, 0.005];
  return {
    tick: n,
    in_force: inForce,
    raw_choice: n === 18 ? "rekey-now" : want768 ? "ML-KEM-768" : "ML-KEM-512",
    probs,
    gate_reason: renegotiated
      ? "challenger confirmed for the full streak"
      : rekeyed
        ? "rekey requested and cooldown clear"
        : want768 && n < 9
          ? "challenger on streak, not yet confirmed"
          : "policy agrees with in-force",
    action: renegotiated ? "renegotiate to ML-KEM-768" : rekeyed ? "rekey at ML-KEM-768" : "stay",
    outcome: renegotiated ? "renegotiated to ML-KEM-768" : rekeyed ? "rekeyed at ML-KEM-768" : "unchanged",
    keys_changed: renegotiated || rekeyed,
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
    session_id: n >= 9 ? "7c1e0b9a44d2f6e18a3b5c7d9e0f1a2b" : "f5d56108612dc4bf5b2bd0b8e52ef655",
    psk_rotations: n >= 18 ? 2 : n >= 9 ? 1 : 0,
    tunnel_up: true,
    wg_handshake_age_s: (n * TICK_S) % 120,
    relay_connected: true,
    key_age_s: keyAge,
    key_age_cap_s: 3600,
    rekey_cooldown_ticks: n >= 18 ? Math.max(0, 12 - (n - 18)) : 0,
    challenger_streak: want768 && n < 9 ? n - 6 : 0,
    confirm_ticks: 3,
    tick_seconds: TICK_S,
  };
}

function startSession(routing: RouteMode) {
  setStatus("connecting");
  timers.push(
    window.setTimeout(() => {
      setStatus("connected");
      void emit("vpn-event", {
        kind: "connected",
        in_force: "ML-KEM-512",
        session_id: "f5d56108612dc4bf5b2bd0b8e52ef655",
        assigned_ip: "10.8.0.2",
        tunnel: "wireguard",
        routing,
        relay: "168.144.73.113:443",
        client_pubkey: "hvTrsQ9puttDtXPo9aoHH27c9yGuWunWfseLW+pkFHQ=",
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
  routing: "split",
};

mockIPC(
  (cmd, payload) => {
    switch (cmd) {
      case "connection_status":
        return status;
      case "default_config":
        return defaultConfig;
      case "connect":
        startSession((payload as { config: ClientConfig }).config.routing);
        return "connecting";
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
        algo: "ML-KEM-768",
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
      { v: 1, ts_ms: now - 140_000, event: "handshake", peer: DEMO_KEY, algo: "ML-KEM-512" },
      { v: 1, ts_ms: now - 139_000, event: "tunnel_up", peer: DEMO_KEY },
      { v: 1, ts_ms: now - 95_000, event: "rekey", peer: DEMO_KEY, algo: "ML-KEM-768" },
    ],
  };
  return new Response(JSON.stringify(doc), { headers: { "content-type": "application/json" } });
};
