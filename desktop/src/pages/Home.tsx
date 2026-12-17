import type { ConnectionStatus } from "../types";
import { fmtClock, fmtDuration } from "../format";
import type { Vpn } from "../useVpn";
import { LogoMark } from "../Logo";
import { Icon, Switch } from "../ui";

const HEADING: Record<ConnectionStatus, string> = {
  disconnected: "Not connected",
  connecting: "Connecting…",
  connected: "Connected",
  blocked: "Internet blocked",
};

function subtitle(vpn: Vpn): string {
  if (vpn.status === "connecting") return "Running the post-quantum handshake with the server.";
  if (vpn.status === "disconnected") return "Your traffic is not going through QryptVPN.";
  if (vpn.info?.tunnel === "dry_run") return "Handshake only. No tunnel is carrying your traffic.";
  if (vpn.status === "blocked")
    return "The VPN stopped unexpectedly, so QryptVPN is keeping your traffic from going out unprotected.";
  const guarded = vpn.info?.kill_switch;
  if (vpn.reconnecting)
    return guarded
      ? "The connection to the server was lost. Your traffic is blocked until it is back."
      : "The connection to the server was lost. Your traffic may not be protected.";
  // Only the kill switch makes "all" true (killswitch.rs).
  if (!guarded) return "IPv4 internet traffic is sent to the encrypted tunnel. Other traffic is not blocked.";
  return vpn.info?.allow_lan
    ? "All your internet traffic goes through the encrypted tunnel. Local devices are reached directly."
    : "All your internet traffic goes through the encrypted tunnel.";
}

export function Home({ vpn, now, openSettings }: { vpn: Vpn; now: number; openSettings: () => void }) {
  const { status, info, connectedAt } = vpn;
  const verb = status === "disconnected" ? "Connect" : status === "blocked" ? "Reconnect" : status === "connecting" ? "Cancel" : "Disconnect";
  return (
    <div className="home">
      {vpn.error && (
        <div className="alert" role="alert">
          <span>{vpn.error}</span>
          <button className="icon-button" onClick={vpn.dismissError} aria-label="Dismiss">
            <Icon name="close" />
          </button>
        </div>
      )}

      {/* One button: the brand Q, with what pressing it does underneath. */}
      <button
        className={`power power--${vpn.reconnecting ? "connecting" : status}`}
        onClick={vpn.toggleConnection}
        disabled={vpn.pending || !vpn.config}
      >
        <LogoMark size={210} ringClass="power__ring" />
        <span className="power__label">{verb}</span>
      </button>

      <div className="home__status" aria-live="polite">
        <h1>{vpn.reconnecting ? "Reconnecting…" : HEADING[status]}</h1>
        <p>{subtitle(vpn)}</p>
        {status === "blocked" && (
          <button className="ghost" onClick={vpn.restoreInternet} disabled={vpn.pending}>
            Restore internet without the VPN
          </button>
        )}
      </div>
      <p className="home__meta">
        {status === "connected" && info ? (
          <>
            <span className="pill">Post-quantum · {vpn.tick?.in_force ?? info.in_force}</span>
            {connectedAt && <span className="clock">{fmtClock((now - connectedAt) / 1000)}</span>}
          </>
        ) : (
          <span className="pill pill--off">Post-quantum ready</span>
        )}
      </p>

      <AgentSwitch vpn={vpn} now={now} openSettings={openSettings} />
    </div>
  );
}

function AgentSwitch({ vpn, now, openSettings }: { vpn: Vpn; now: number; openSettings: () => void }) {
  const { config, tick, lastRotation } = vpn;
  if (!config) return null;
  const on = config.rl_agent;
  const minutes = config.rekey_interval_min;
  const age = tick ? tick.key_age_s + (now - vpn.tickAt) / 1000 : null;
  const left = age === null ? null : minutes * 60 - age;
  const failed = tick !== null && !tick.keys_changed && tick.outcome !== "unchanged";

  return (
    <section className={`agent ${on ? "agent--on" : ""}`}>
      <div className="agent__top">
        <div>
          <h2>RL agent</h2>
          <p>
            {on
              ? "The AI decides when to change your encryption key."
              : `Off. Your key changes every ${minutes === 60 ? "hour" : `${minutes} minutes`}.`}
          </p>
        </div>
        <Switch
          checked={on}
          onChange={(next) => vpn.setKeyRotation(next, minutes)}
          label="Let the RL agent time key changes"
        />
      </div>
      {(age !== null || !on) && (
        <div className="agent__more">
          <dl className="agent__facts">
            {age !== null && (
              <div>
                <dt>Current key</dt>
                <dd>{fmtDuration(age)} old</dd>
              </div>
            )}
            {on && tick && (
              <div>
                <dt>Last decision</dt>
                <dd className={failed ? "tone--bad" : ""}>
                  {failed ? "Change failed" : tick.keys_changed ? "Changed the key" : "Keep this key"}
                </dd>
              </div>
            )}
            {on && lastRotation && (
              <div>
                <dt>Last change</dt>
                <dd>{lastRotation.at}</dd>
              </div>
            )}
            {!on && left !== null && (
              <div>
                <dt>Next change</dt>
                <dd className={failed ? "tone--bad" : ""}>
                  {failed ? "Failed, will retry" : left > 0 ? `in ${fmtDuration(left)}` : "due now"}
                </dd>
              </div>
            )}
          </dl>
          {!on && (
            <button className="link" onClick={openSettings}>
              Change interval
            </button>
          )}
        </div>
      )}
    </section>
  );
}
