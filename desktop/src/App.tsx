// QryptVPN desktop dashboard (Week 10, Member 1).
//
// Everything on screen comes from the Rust core in-process: Tauri commands
// for config and connect/disconnect, and one `vpn-event` per 5-second tick
// carrying what the agent saw and did (src-tauri/src/vpn.rs, TickView).
// Nothing here polls the server.

import { useEffect, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  ClientConfig,
  ConnectedInfo,
  ConnectionStatus,
  DeviceSnapshot,
  SessionEvent,
  TickView,
} from "./types";
import { ServerCard } from "./ServerStatus";
import "./App.css";

const STATUS_LABEL: Record<ConnectionStatus, string> = {
  disconnected: "Disconnected",
  connecting: "Connecting…",
  connected: "Protected",
};

const ACTIONS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "rekey-now"];
/** Index of "rekey-now" in the policy's 4 outputs: the agent's "rotate". */
const ROTATE = 3;
const LEVEL_NOTE: Record<string, string> = {
  "ML-KEM-512": "NIST level 1",
  "ML-KEM-768": "NIST level 3",
  "ML-KEM-1024": "NIST level 5",
};
const STATE_NAMES = ["CPU", "RAM free", "Latency", "Upload", "Link", "Key age", "Threat"];
/** WireGuard re-handshakes about every 2 min; core re-keys after 180 s
 *  without one (core::session::DEAD_TUNNEL_AFTER). */
// `core::anomaly::ANOMALOUS_THREAT_THRESHOLD`: the badge and THREAT "elevated".
const THREAT_ELEVATED = 0.5;
const WG_STALE_S = 150;
const WG_DEAD_S = 180;
const HISTORY = 60;

const percent = (f: number) => `${Math.round(f * 100)}%`;

function fmtDuration(totalS: number): string {
  const s = Math.max(0, Math.floor(totalS));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
  return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, "0")}m`;
}

/** Re-renders every `ms` so countdowns move between ticks. */
function useNow(ms: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(id);
  }, [ms]);
  return now;
}

type Point = { threat: number; keysChanged: boolean; tick: number };

function App() {
  const [status, setStatus] = useState<ConnectionStatus>("disconnected");
  const [pending, setPending] = useState(false);
  const [config, setConfig] = useState<ClientConfig | null>(null);
  const [info, setInfo] = useState<ConnectedInfo | null>(null);
  const [connectedAt, setConnectedAt] = useState<number | null>(null);
  const [tick, setTick] = useState<TickView | null>(null);
  const [tickAt, setTickAt] = useState(0);
  const [history, setHistory] = useState<Point[]>([]);
  const [log, setLog] = useState<{ at: string; text: string; tone?: "bad" | "key" }[]>([]);
  const [device, setDevice] = useState<DeviceSnapshot | null>(null);
  const [deviceLoading, setDeviceLoading] = useState(false);
  const now = useNow(500);

  const addLog = (text: string, tone?: "bad" | "key") =>
    setLog((l) => [{ at: new Date().toLocaleTimeString(), text, tone }, ...l].slice(0, 40));

  useEffect(() => {
    invoke<ConnectionStatus>("connection_status").then(setStatus);
    invoke<ClientConfig>("default_config").then(setConfig);

    const unStatus = listen<ConnectionStatus>("vpn-status", (e) => setStatus(e.payload));
    const unEvent = listen<SessionEvent>("vpn-event", (e) => {
      const ev = e.payload;
      switch (ev.kind) {
        case "connected":
          setInfo(ev);
          setConnectedAt(Date.now());
          addLog(`connected at ${ev.in_force} (the agent's choice), tunnel IP ${ev.assigned_ip}`, "key");
          break;
        case "tick":
          setTick(ev);
          setTickAt(Date.now());
          setHistory((h) =>
            [...h, { threat: ev.threat, keysChanged: ev.keys_changed, tick: ev.tick }].slice(-HISTORY),
          );
          if (ev.keys_changed) addLog(`tick ${ev.tick}: ${ev.outcome}`, "key");
          else if (ev.outcome !== "unchanged") addLog(`tick ${ev.tick}: ${ev.outcome}`, "bad");
          else if (ev.anomalous) addLog(`tick ${ev.tick}: anomalous traffic, threat ${ev.threat.toFixed(2)}`, "bad");
          break;
        case "error":
          addLog(ev.message, "bad");
          break;
        case "stopped":
          addLog("session stopped");
          setInfo(null);
          setConnectedAt(null);
          break;
      }
    });
    return () => {
      unStatus.then((f) => f());
      unEvent.then((f) => f());
    };
  }, []);

  async function toggleConnection() {
    setPending(true);
    try {
      if (status === "disconnected") {
        setTick(null);
        setHistory([]);
        setStatus(await invoke<ConnectionStatus>("connect", { config }));
      } else {
        setStatus(await invoke<ConnectionStatus>("disconnect"));
      }
    } catch (err) {
      addLog(`${err}`, "bad");
    } finally {
      setPending(false);
    }
  }

  async function refreshDevice() {
    setDeviceLoading(true);
    try {
      setDevice(await invoke<DeviceSnapshot>("device_snapshot"));
    } finally {
      setDeviceLoading(false);
    }
  }

  const sinceTick = tick ? (now - tickAt) / 1000 : 0;
  const live = status === "connected" && tick !== null;

  return (
    <main className="app">
      <header className="topbar">
        <div className="brand">
          <span className="brand__mark" aria-hidden>
            Q
          </span>
          <div>
            <h1>QryptVPN</h1>
            <p>Post-quantum tunnel · algorithm chosen by an RL agent</p>
          </div>
        </div>
        <div className="topbar__right">
          <div className={`status status--${status}`}>
            <span className="status__dot" />
            {STATUS_LABEL[status]}
            {info && status === "connected" && <span className="status__ip">{info.assigned_ip}</span>}
          </div>
          <button
            className={`connect-button ${status !== "disconnected" ? "connect-button--off" : ""}`}
            onClick={toggleConnection}
            disabled={pending || !config}
          >
            {status === "disconnected" ? "Connect" : "Disconnect"}
          </button>
        </div>
      </header>

      {config && status === "disconnected" && <Settings config={config} onChange={setConfig} />}

      {status !== "disconnected" && !tick && (
        <section className="card card--wide waiting">
          {status === "connecting"
            ? "Reading the device, letting the agent pick an algorithm, running the PQC handshake…"
            : "Connected. Waiting for the first 5-second tick…"}
        </section>
      )}

      {tick && (
        <div className={`grid ${live ? "" : "grid--stale"}`}>
          <ConnectionCard tick={tick} info={info} connectedAt={connectedAt} now={now} sinceTick={sinceTick} />
          <AlgorithmCard tick={tick} />
          <ThreatCard tick={tick} history={history} />
          <RotationCard tick={tick} sinceTick={live ? sinceTick : 0} />
        </div>
      )}

      {/* The status page answers only inside the tunnel, so not in dry-run mode. */}
      {tick && info && status === "connected" && info.tunnel === "wireguard" && <ServerCard info={info} />}

      {log.length > 0 && (
        <section className="card card--wide">
          <h2>Events</h2>
          <ul className="log">
            {log.map((l, i) => (
              <li key={i} className={l.tone ? `log--${l.tone}` : ""}>
                <time>{l.at}</time> {l.text}
              </li>
            ))}
          </ul>
        </section>
      )}

      <section className="card card--wide">
        <div className="card__head">
          <h2>This device</h2>
          <button className="ghost" onClick={refreshDevice} disabled={deviceLoading}>
            {deviceLoading ? "Reading…" : "Refresh"}
          </button>
        </div>
        {device ? (
          <dl className="kv kv--row">
            <Kv k="CPU load" v={percent(device.cpu_load)} />
            <Kv k="RAM available" v={percent(device.ram_available_fraction)} />
            <Kv k="Latency" v={device.latency_ms === null ? "unreachable" : `${device.latency_ms.toFixed(0)} ms`} />
            <Kv k="Upload" v={`${(device.upload_rate_bytes_per_sec / 1000).toFixed(1)} KB/s`} />
            <Kv k="Connection" v={device.connection_type} />
          </dl>
        ) : (
          <p className="muted">Not read yet. Refresh reads CPU, RAM, latency and link type live.</p>
        )}
      </section>
    </main>
  );
}

function Kv({ k, v, tone }: { k: string; v: ReactNode; tone?: "ok" | "warn" | "bad" }) {
  return (
    <div className="kv__item">
      <dt>{k}</dt>
      <dd className={tone ? `tone--${tone}` : ""}>{v}</dd>
    </div>
  );
}

function Settings({ config, onChange }: { config: ClientConfig; onChange: (c: ClientConfig) => void }) {
  const relayOn = config.relay_addr !== null;
  const wireguard = config.tunnel === "wireguard";
  return (
    <section className="card card--wide">
      <h2>Server</h2>
      <div className="settings">
        <label className="field">
          Handshake address
          <input value={config.server_addr} onChange={(e) => onChange({ ...config, server_addr: e.target.value })} />
        </label>
        <label className="field">
          Pinned server key (ML-DSA-65, hex)
          <textarea
            rows={2}
            value={config.verifying_key_hex}
            onChange={(e) => onChange({ ...config, verifying_key_hex: e.target.value })}
          />
        </label>
        <div className="toggles">
          <label className="check">
            <input
              type="checkbox"
              checked={wireguard}
              onChange={(e) => onChange({ ...config, tunnel: e.target.checked ? "wireguard" : "dry_run" })}
            />
            <span>
              Bring up the WireGuard tunnel
              <small>Needs WireGuard installed and the app run as administrator. Off: handshakes only.</small>
            </span>
          </label>
          <label className={`check ${wireguard ? "" : "check--disabled"}`}>
            <input
              type="checkbox"
              disabled={!wireguard}
              checked={relayOn}
              onChange={(e) =>
                onChange({
                  ...config,
                  relay_addr: e.target.checked ? config.server_addr.replace(/:\d+$/, ":443") : null,
                })
              }
            />
            <span>
              Send WireGuard over the TCP relay
              <small>For networks that block WireGuard's UDP (campus Wi-Fi, hotspots).</small>
            </span>
          </label>
          {relayOn && wireguard && (
            <label className="field field--inline">
              Relay
              <input
                value={config.relay_addr ?? ""}
                onChange={(e) => onChange({ ...config, relay_addr: e.target.value })}
              />
            </label>
          )}
          <label className={`check ${wireguard ? "" : "check--disabled"}`}>
            <input
              type="checkbox"
              disabled={!wireguard}
              checked={config.routing === "full"}
              onChange={(e) => onChange({ ...config, routing: e.target.checked ? "full" : "split" })}
            />
            <span>
              Route all traffic through the VPN
              <small>
                Full tunnel: every IPv4 connection except the server's own address goes through the tunnel, with DNS
                1.1.1.1. Off: only the tunnel network (10.8.0.0/24).
              </small>
            </span>
          </label>
        </div>
      </div>
    </section>
  );
}

function ConnectionCard(props: {
  tick: TickView;
  info: ConnectedInfo | null;
  connectedAt: number | null;
  now: number;
  sinceTick: number;
}) {
  const { tick, info, connectedAt, now, sinceTick } = props;
  const dryRun = info?.tunnel === "dry_run";
  const wgAge = tick.wg_handshake_age_s === null ? null : tick.wg_handshake_age_s + sinceTick;
  const wgTone = wgAge === null ? undefined : wgAge >= WG_DEAD_S ? "bad" : wgAge >= WG_STALE_S ? "warn" : "ok";
  return (
    <section className="card">
      <h2>Connection</h2>
      <dl className="kv">
        <Kv k="Tunnel IP" v={info?.assigned_ip ?? "—"} />
        <Kv
          k="Tunnel"
          v={
            dryRun
              ? "dry run (no local interface)"
              : `WireGuard ${tick.tunnel_up ? "up" : "down"} · ${info?.routing === "full" ? "all traffic" : "split (10.8.0.0/24)"}`
          }
          tone={dryRun ? undefined : tick.tunnel_up ? "ok" : "bad"}
        />
        <Kv
          k="WireGuard handshake"
          v={
            wgAge === null
              ? "n/a"
              : wgAge >= WG_DEAD_S
                ? `${fmtDuration(wgAge)} ago · re-keying`
                : `${fmtDuration(wgAge)} ago`
          }
          tone={wgTone}
        />
        <Kv
          k="Relay"
          v={
            tick.relay_connected === null
              ? "off (direct UDP)"
              : `${tick.relay_connected ? "connected" : "reconnecting…"} · ${info?.relay ?? ""}`
          }
          tone={tick.relay_connected === null ? undefined : tick.relay_connected ? "ok" : "warn"}
        />
        <Kv k="Session" v={<code>{tick.session_id.slice(0, 12)}…</code>} />
        <Kv k="Connected for" v={connectedAt ? fmtDuration((now - connectedAt) / 1000) : "—"} />
        {info && <Kv k="Client key" v={<code title={info.client_pubkey}>{info.client_pubkey.slice(0, 12)}…</code>} />}
      </dl>
    </section>
  );
}

function AlgorithmCard({ tick }: { tick: TickView }) {
  const challenging = tick.challenger_streak > 0;
  return (
    <section className="card">
      <div className="card__head">
        <h2>Key exchange</h2>
        <span className="muted small">X25519 + ML-KEM hybrid</span>
      </div>
      <div className="algo">
        <div className="algo__name">{tick.in_force}</div>
        <div className="muted small">{LEVEL_NOTE[tick.in_force] ?? ""} · in force</div>
      </div>
      {/* Week 12 (Member 3): the shipped agent always uses ML-KEM-1024 and
          decides every tick whether to rotate the key. Its 4 outputs are
          unchanged: index 3 ("rekey-now") is rotate, the rest mean keep. */}
      <p className="muted small">
        The agent's job: every {tick.tick_seconds} s, keep this key or rotate it now. The level stays at ML-KEM-1024.
      </p>
      <div className="bars">
        {[
          { name: "keep key", p: 1 - tick.probs[ROTATE], top: tick.raw_choice !== ACTIONS[ROTATE] },
          { name: "rotate now", p: tick.probs[ROTATE], top: tick.raw_choice === ACTIONS[ROTATE] },
        ].map((b) => (
          <div key={b.name} className={`bar ${b.top ? "bar--top" : ""}`}>
            <span>{b.name}</span>
            <div className="bar__track">
              <div className="bar__fill" style={{ width: percent(b.p) }} />
            </div>
            <span>{percent(b.p)}</span>
          </div>
        ))}
      </div>
      <p className="gate">
        <strong>Decision gate:</strong> {tick.gate_reason}
        {challenging && (
          <span className="streak" title="The gate waits for the policy to agree this many ticks in a row">
            {Array.from({ length: tick.confirm_ticks }, (_, i) => (
              <i key={i} className={i < tick.challenger_streak ? "on" : ""} />
            ))}
            {tick.challenger_streak}/{tick.confirm_ticks}
          </span>
        )}
      </p>
    </section>
  );
}

function ThreatCard({ tick, history }: { tick: TickView; history: Point[] }) {
  const tone = tick.threat >= THREAT_ELEVATED ? "bad" : tick.threat >= 0.3 ? "warn" : "ok";
  return (
    <section className="card">
      <div className="card__head">
        <h2>Threat</h2>
        {tick.anomalous && <span className="badge badge--bad">anomalous</span>}
      </div>
      <div className="threat">
        <span className={`threat__score tone--${tone}`}>{tick.threat.toFixed(2)}</span>
        <Sparkline points={history} />
      </div>
      <div className="layers">
        <Layer name="L1 · Z-score baseline" on={tick.layer1_ready} note={tick.layer1_ready ? "always on" : "warming up"} />
        <Layer name="L2 · signatures" on={tick.layer2_active} note={tick.layer2_active ? "CPU < 70%" : "gated off: CPU ≥ 70%"} />
        <Layer name="L3 · Isolation Forest" on={tick.layer3_active} note={tick.layer3_active ? "CPU < 40%" : "gated off or no packets"} />
      </div>
      <dl className="kv kv--row kv--small">
        <Kv k="Retransmits" v={percent(tick.retransmit_rate)} />
        <Kv k="New conns" v={`${tick.new_connections} (${tick.failed_connections} failed)`} />
        <Kv k="Dest ports" v={tick.distinct_ports} />
        <Kv k="DNS" v={tick.dns_server ?? "?"} />
      </dl>
    </section>
  );
}

function Layer({ name, on, note }: { name: string; on: boolean; note: string }) {
  return (
    <div className={`layer ${on ? "layer--on" : ""}`}>
      <span className="layer__dot" />
      <span className="layer__name">{name}</span>
      <span className="layer__note">{note}</span>
    </div>
  );
}

function Sparkline({ points }: { points: Point[] }) {
  const w = 220;
  const h = 48;
  if (points.length < 2) return <svg className="spark" width={w} height={h} />;
  const step = w / (HISTORY - 1);
  const x0 = w - (points.length - 1) * step;
  const xy = points.map((p, i) => [x0 + i * step, h - 2 - p.threat * (h - 4)] as const);
  const line = xy.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const area = `${line} L${xy[xy.length - 1][0].toFixed(1)},${h} L${xy[0][0].toFixed(1)},${h} Z`;
  return (
    <svg className="spark" width={w} height={h} viewBox={`0 0 ${w} ${h}`} aria-label="threat, last 5 minutes">
      <line x1="0" x2={w} y1={h - 2 - THREAT_ELEVATED * (h - 4)} y2={h - 2 - THREAT_ELEVATED * (h - 4)} className="spark__limit" />
      <path d={area} className="spark__area" />
      <path d={line} className="spark__line" />
      {points.map((p, i) =>
        p.keysChanged ? <circle key={p.tick} cx={xy[i][0]} cy={xy[i][1]} r="3.5" className="spark__key" /> : null,
      )}
    </svg>
  );
}

function RotationCard({ tick, sinceTick }: { tick: TickView; sinceTick: number }) {
  const age = tick.key_age_s + sinceTick;
  const frac = Math.min(1, age / tick.key_age_cap_s);
  const cooldownS = Math.max(0, tick.rekey_cooldown_ticks * tick.tick_seconds - sinceTick);
  const nextDecision = Math.max(0, tick.tick_seconds - sinceTick);
  return (
    <section className="card">
      <h2>Key rotation</h2>
      <div className="rotation">
        <div className="rotation__age">
          <span className="big">{fmtDuration(age)}</span>
          <span className="muted small">since the keys last rotated</span>
        </div>
        <div className="meter" title="TIME_SINCE_REKEY, the key-age input the policy sees">
          <div className="meter__fill" style={{ width: percent(frac) }} />
        </div>
        <div className="muted small">
          policy input {frac.toFixed(2)} · saturates at {fmtDuration(tick.key_age_cap_s)}. The agent decides
          when to rekey, weighing key age against threat, link type and CPU.
        </div>
      </div>
      <dl className="kv">
        <Kv
          k="Rekey cooldown"
          v={cooldownS > 0 ? `${Math.ceil(cooldownS)}s left` : "clear"}
          tone={cooldownS > 0 ? "warn" : "ok"}
        />
        <Kv k="Next decision" v={`in ${Math.ceil(nextDecision)}s`} />
        <Kv k="PSK rotations" v={tick.psk_rotations} />
        <Kv k="Last action" v={tick.outcome === "unchanged" ? "stay" : tick.outcome} />
      </dl>
      <div className="state-row" title="The 7-dim state vector the policy saw this tick">
        {STATE_NAMES.map((name, i) => (
          <span key={name}>
            {name} <b>{tick.state[i].toFixed(2)}</b>
          </span>
        ))}
      </div>
    </section>
  );
}

export default App;
