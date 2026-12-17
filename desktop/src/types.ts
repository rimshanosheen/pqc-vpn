// TypeScript mirrors of the Rust types the backend sends
// (src-tauri/src/lib.rs and src-tauri/src/vpn.rs). Keep in step with them.

/** `ConnectionStatus` in lib.rs. */
export type ConnectionStatus = "disconnected" | "connecting" | "connected" | "blocked";

/** `vpn::TunnelMode`. */
export type TunnelMode = "wireguard" | "dry_run";

/** `vpn::RouteMode`. */
export type RouteMode = "split" | "full";

/** `vpn::ClientConfig`. */
export type ClientConfig = {
  server_addr: string;
  verifying_key_hex: string;
  tunnel: TunnelMode;
  relay_addr: string | null;
  routing: RouteMode;
  /** Whether the RL agent times key rotation; off means a fixed timer. */
  rl_agent: boolean;
  /** That timer, in minutes: one of settings.ts's REKEY_INTERVALS_MIN. */
  rekey_interval_min: number;
  /** Lets printers and other local devices be reached outside the tunnel. */
  allow_lan: boolean;
};

/** `vpn::TickView`: one 5-second control-loop tick. */
export type TickView = {
  tick: number;
  in_force: string;
  raw_choice: string;
  /** Softmax over ML-KEM-512, -768, -1024, rekey-now. */
  probs: [number, number, number, number];
  gate_reason: string;
  action: string;
  outcome: string;
  keys_changed: boolean;
  /** The 7-dim state vector the policy saw. */
  state: number[];
  threat: number;
  anomalous: boolean;
  layer1_ready: boolean;
  layer2_active: boolean;
  layer3_active: boolean;
  new_connections: number;
  failed_connections: number;
  distinct_ports: number;
  retransmit_rate: number;
  dns_server: string | null;
  upload_bytes_per_sec: number;
  download_bytes_per_sec: number;
  session_id: string;
  psk_rotations: number;
  tunnel_up: boolean;
  wg_handshake_age_s: number | null;
  relay_connected: boolean | null;
  key_age_s: number;
  key_age_cap_s: number;
  rekey_cooldown_ticks: number;
  challenger_streak: number;
  confirm_ticks: number;
  tick_seconds: number;
  /** Who decided this tick: the agent, or (false) the fixed timer. */
  rl_agent: boolean;
  rekey_interval_s: number | null;
};

export type ConnectedInfo = {
  in_force: string;
  session_id: string;
  assigned_ip: string;
  tunnel: TunnelMode;
  routing: RouteMode;
  relay: string | null;
  client_pubkey: string;
  /** Whether traffic outside the tunnel is blocked (Windows only so far). */
  kill_switch: boolean;
  allow_lan: boolean;
};

/** `vpn::SessionEvent` (serde tag = "kind"). */
export type SessionEvent =
  | ({ kind: "connected" } & ConnectedInfo)
  | ({ kind: "tick" } & TickView)
  | { kind: "error"; message: string }
  | { kind: "stopped" };

/** `DeviceSnapshot` in lib.rs. */
export type DeviceSnapshot = {
  cpu_load: number;
  ram_available_fraction: number;
  latency_ms: number | null;
  upload_rate_bytes_per_sec: number;
  connection_type: string;
};
