import { fmtDuration, fmtRate } from "../format";
import { ServerCard } from "../ServerStatus";
import type { Vpn } from "../useVpn";
import { Card, Kv, Page, Waiting } from "../ui";

/** WireGuard re-handshakes about every 2 min; core re-keys after 180 s
 *  without one (core::session::DEAD_TUNNEL_AFTER). */
const WG_STALE_S = 150;
const WG_DEAD_S = 180;

export function Connection({ vpn, now }: { vpn: Vpn; now: number }) {
  const { tick, info, connectedAt } = vpn;
  return (
    <Page title="Connection" intro="The tunnel between this computer and the QryptVPN server.">
      {tick && info ? (
        <>
          <TunnelCard vpn={vpn} now={now} />
          <Card title="Session">
            <dl className="kv">
              <Kv k="Key exchange" v={`X25519 + ${tick.in_force}`} />
              <Kv k="Connected for" v={connectedAt ? fmtDuration((now - connectedAt) / 1000) : "—"} />
              <Kv k="Session" v={<code>{tick.session_id.slice(0, 12)}…</code>} />
              <Kv k="Client key" v={<code title={info.client_pubkey}>{info.client_pubkey.slice(0, 12)}…</code>} />
              <Kv k="Download, whole device" v={fmtRate(tick.download_bytes_per_sec)} />
              <Kv k="Upload, whole device" v={fmtRate(tick.upload_bytes_per_sec)} />
            </dl>
          </Card>
          {/* The status page answers only inside the tunnel, so not in dry-run mode. */}
          {info.tunnel === "wireguard" && <ServerCard info={info} />}
        </>
      ) : (
        <Waiting connected={vpn.status === "connected"} what="the tunnel's details" />
      )}
    </Page>
  );
}

function TunnelCard({ vpn, now }: { vpn: Vpn; now: number }) {
  const tick = vpn.tick!;
  const info = vpn.info!;
  const dryRun = info.tunnel === "dry_run";
  const wgAge = tick.wg_handshake_age_s === null ? null : tick.wg_handshake_age_s + (now - vpn.tickAt) / 1000;
  const wgTone = wgAge === null ? undefined : wgAge >= WG_DEAD_S ? "bad" : wgAge >= WG_STALE_S ? "warn" : "ok";
  return (
    <Card title="Tunnel">
      <dl className="kv">
        <Kv k="Tunnel IP" v={info.assigned_ip} />
        <Kv
          k="WireGuard"
          v={dryRun ? "dry run (no local interface)" : tick.tunnel_up ? "up" : "down"}
          tone={dryRun ? undefined : tick.tunnel_up ? "ok" : "bad"}
        />
        {!dryRun && <Kv k="Traffic in the tunnel" v={info.kill_switch ? "all internet traffic" : "IPv4 internet traffic"} />}
        {!dryRun && (
          <Kv
            k="Traffic outside it"
            v={info.kill_switch ? (info.allow_lan ? "blocked, except local devices" : "blocked") : "not blocked"}
            tone={info.kill_switch ? "ok" : "warn"}
          />
        )}
        <Kv
          k="Last WireGuard handshake"
          v={wgAge === null ? "n/a" : `${fmtDuration(wgAge)} ago${wgAge >= WG_DEAD_S ? ", re-keying" : ""}`}
          tone={wgTone}
        />
        <Kv
          k="TCP relay"
          v={
            tick.relay_connected === null
              ? dryRun
                ? "off"
                : "off (direct UDP)"
              : `${tick.relay_connected ? "connected" : "reconnecting…"} · ${info.relay ?? ""}`
          }
          tone={tick.relay_connected === null ? undefined : tick.relay_connected ? "ok" : "warn"}
        />
      </dl>
    </Card>
  );
}
