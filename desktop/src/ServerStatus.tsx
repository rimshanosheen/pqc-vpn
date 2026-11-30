// Week 11 (Member 1): the server's own view, read from Member 2's status
// page (server/PROTOCOL.md Appendix C, API v1). The page listens on the
// tunnel address only (http://10.8.0.1:8080), so a successful read is itself
// proof that traffic is going through the post-quantum tunnel. CORS is open,
// so the webview fetches it directly; no Rust command is involved.

import { useEffect, useState } from "react";
import { openUrl } from "@tauri-apps/plugin-opener";
import type { ConnectedInfo } from "./types";

/** `/status.json`, Appendix C. Additive fields keep `v: 1`. */
export type ServerStatusDoc = {
  v: number;
  server_time_ms: number;
  health: "ok" | "degraded" | string;
  server: {
    version: string;
    commit: string;
    started_ms: number;
    uptime_s: number;
    psk_install: string;
    tunnel_cidr: string;
    max_peers: number;
  };
  counts: { peers: number; tunnels_up: number | null };
  peers: ServerPeer[];
  recent_events: ServerEvent[];
};

export type ServerPeer = {
  peer: string;
  assigned_ip: string;
  algo: string;
  /** `null` when the server can't read `wg show` (health `degraded`). */
  tunnel: "up" | "down" | "never" | null;
  last_wg_handshake_s: number | null;
  rx_bytes: number | null;
  tx_bytes: number | null;
  session_age_s: number;
  last_pqc_s: number;
  rekeys: number;
};

/** A session-log record (Appendix B); only these fields are relied on. */
export type ServerEvent = { v: number; ts_ms: number; event: string; peer?: string; algo?: string } & Record<
  string,
  unknown
>;

const POLL_MS = 5000;
const TIMEOUT_MS = 3000;

/** The status page sits on the tunnel's gateway: `a.b.c.1:8080`. */
export function statusBaseUrl(assignedIp: string): string {
  const [a, b, c] = assignedIp.split(".");
  return `http://${a}.${b}.${c}.1:8080`;
}

type Poll = { doc: ServerStatusDoc | null; error: string | null; at: number | null };

/** Polls `/status.json` every 5 s while `base` is set. */
export function useServerStatus(base: string | null): Poll {
  const [poll, setPoll] = useState<Poll>({ doc: null, error: null, at: null });
  useEffect(() => {
    if (!base) {
      setPoll({ doc: null, error: null, at: null });
      return;
    }
    let cancelled = false;
    const read = async () => {
      const abort = new AbortController();
      const timer = window.setTimeout(() => abort.abort(), TIMEOUT_MS);
      try {
        const res = await fetch(`${base}/status.json`, { signal: abort.signal, cache: "no-store" });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const doc = (await res.json()) as ServerStatusDoc;
        if (doc.v !== 1) throw new Error(`unsupported status API v${doc.v}`);
        if (!cancelled) setPoll({ doc, error: null, at: Date.now() });
      } catch (e) {
        const msg = abort.signal.aborted ? "no answer within 3 s" : String(e instanceof Error ? e.message : e);
        // Keep the last good document on screen; just flag that it's stale.
        if (!cancelled) setPoll((p) => ({ ...p, error: msg }));
      } finally {
        window.clearTimeout(timer);
      }
    };
    void read();
    const id = window.setInterval(read, POLL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(id);
    };
  }, [base]);
  return poll;
}

function fmtAge(s: number | null): string {
  if (s === null) return "—";
  if (s < 60) return `${Math.round(s)}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

function fmtBytes(n: number | null): string {
  if (n === null) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(1)} MiB`;
}

const TUNNEL_TONE = { up: "ok", down: "bad", never: "warn" } as const;

export function ServerCard({ info }: { info: ConnectedInfo }) {
  const base = statusBaseUrl(info.assigned_ip);
  const { doc, error, at } = useServerStatus(base);
  const me = doc?.peers.find((p) => p.peer === info.client_pubkey) ?? null;
  const myEvents = (doc?.recent_events ?? []).filter((e) => e.peer === info.client_pubkey).slice(-6).reverse();

  const open = () => {
    openUrl(`${base}/`).catch(() => window.open(`${base}/`, "_blank"));
  };

  return (
    <section className="card card--wide">
      <div className="card__head">
        <h2>Server</h2>
        <button className="ghost" onClick={open}>
          Open status page
        </button>
      </div>
      <p className="muted server__note">
        Read live from <code>{base}/status.json</code>, which only answers inside the post-quantum tunnel.
        {error && (
          <span className="tone--warn">
            {" "}
            {doc ? `Last read ${fmtAge((Date.now() - (at ?? 0)) / 1000)} ago; now failing: ${error}.` : `Unreachable: ${error}.`}
          </span>
        )}
      </p>

      {doc && (
        <>
          <dl className="kv kv--row">
            <div className="kv__item">
              <dt>Health</dt>
              <dd className={doc.health === "ok" ? "tone--ok" : "tone--warn"}>{doc.health}</dd>
            </div>
            <div className="kv__item">
              <dt>Server</dt>
              <dd>
                v{doc.server.version} <code>{doc.server.commit}</code>
              </dd>
            </div>
            <div className="kv__item">
              <dt>Uptime</dt>
              <dd>{fmtAge(doc.server.uptime_s)}</dd>
            </div>
            <div className="kv__item">
              <dt>Peers</dt>
              <dd>
                {doc.counts.peers} known · {doc.counts.tunnels_up ?? "?"} tunnels up · max {doc.server.max_peers}
              </dd>
            </div>
          </dl>

          <h3 className="server__sub">This laptop, as the server sees it</h3>
          {me ? (
            <dl className="kv kv--row">
              <div className="kv__item">
                <dt>Algorithm</dt>
                <dd className={me.algo === info.in_force ? "" : "tone--warn"}>{me.algo}</dd>
              </div>
              <div className="kv__item">
                <dt>Tunnel</dt>
                <dd className={me.tunnel ? `tone--${TUNNEL_TONE[me.tunnel]}` : ""}>
                  {me.tunnel ?? "unknown"} · handshake {fmtAge(me.last_wg_handshake_s)} ago
                </dd>
              </div>
              <div className="kv__item">
                <dt>Traffic</dt>
                <dd>
                  ↓ {fmtBytes(me.rx_bytes)} · ↑ {fmtBytes(me.tx_bytes)}
                </dd>
              </div>
              <div className="kv__item">
                <dt>Session</dt>
                <dd>
                  {fmtAge(me.session_age_s)} · {me.rekeys} rekey{me.rekeys === 1 ? "" : "s"} · last PQC{" "}
                  {fmtAge(me.last_pqc_s)} ago
                </dd>
              </div>
            </dl>
          ) : (
            <p className="muted">This laptop's key isn't in the server's peer list yet.</p>
          )}

          {myEvents.length > 0 && (
            <ul className="log">
              {myEvents.map((e, i) => (
                <li key={i} className={e.event === "rekey" || e.event === "handshake" ? "log--key" : ""}>
                  <time>{new Date(e.ts_ms).toLocaleTimeString()}</time> server: {e.event}
                  {e.algo ? ` · ${e.algo}` : ""}
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </section>
  );
}
