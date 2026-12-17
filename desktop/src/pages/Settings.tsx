import { useState } from "react";
import type { ClientConfig } from "../types";
import { applyTheme, loadTheme, REKEY_INTERVALS_MIN, type ThemeChoice } from "../settings";
import type { Vpn } from "../useVpn";
import { Card, Page, Row, Switch } from "../ui";

export function Settings({ vpn }: { vpn: Vpn }) {
  const [theme, setTheme] = useState<ThemeChoice>(loadTheme);
  const { config, defaults } = vpn;
  if (!config || !defaults) return null;

  const set = (patch: Partial<ClientConfig>) => vpn.updateConfig({ ...config, ...patch });
  // These are read once, at connect.
  const locked = vpn.status === "connecting" || vpn.status === "connected";
  const wireguard = config.tunnel === "wireguard";
  const relayOn = config.relay_addr !== null;

  return (
    <Page title="Settings" intro="Your choices are saved on this computer.">
      <Card title="Key changes">
        <Row title="RL agent" note="Lets the AI decide when to change your encryption key.">
          <Switch
            checked={config.rl_agent}
            onChange={(on) => vpn.setKeyRotation(on, config.rekey_interval_min)}
            label="RL agent"
          />
        </Row>
        <Row
          title="Rekey interval"
          note={config.rl_agent ? "Turn the RL agent off to use a fixed interval." : "How often your encryption key changes."}
        >
          <select
            aria-label="Rekey interval"
            disabled={config.rl_agent}
            value={config.rekey_interval_min}
            onChange={(e) => vpn.setKeyRotation(false, Number(e.target.value))}
          >
            {REKEY_INTERVALS_MIN.map((m) => (
              <option key={m} value={m}>
                {m === 60 ? "Every hour" : `Every ${m} minutes`}
              </option>
            ))}
          </select>
        </Row>
      </Card>

      <Card title="Appearance">
        <Row title="Theme" note="System follows your computer's light or dark setting.">
          <div className="segmented" role="group" aria-label="Theme">
            {(["system", "light", "dark"] as const).map((t) => (
              <button
                key={t}
                aria-pressed={theme === t}
                onClick={() => {
                  setTheme(t);
                  applyTheme(t);
                }}
              >
                {t[0].toUpperCase() + t.slice(1)}
              </button>
            ))}
          </div>
        </Row>
      </Card>

      <Card title="Network" aside={locked && <span className="note">Disconnect to change this</span>}>
        <Row
          title="Send WireGuard over the TCP relay"
          note="For networks that block WireGuard's UDP, such as campus Wi-Fi and hotspots."
        >
          <Switch
            checked={relayOn}
            disabled={locked || !wireguard}
            onChange={(on) => set({ relay_addr: on ? config.server_addr.replace(/:\d+$/, ":443") : null })}
            label="Send WireGuard over the TCP relay"
          />
        </Row>
        <Row
          title="Allow local devices"
          note="Reach printers and file shares while connected (Windows). Others on the same network can see that traffic."
        >
          <Switch
            checked={config.allow_lan}
            disabled={locked || !wireguard}
            onChange={(on) => set({ allow_lan: on })}
            label="Allow local devices"
          />
        </Row>
      </Card>

      <details className="card advanced">
        <summary>Advanced</summary>
        <fieldset disabled={locked}>
          <Row
            title="Bring up the WireGuard tunnel"
            note="Needs WireGuard and administrator rights. Off: handshakes only, and no traffic is protected."
          >
            <Switch
              checked={wireguard}
              disabled={locked}
              onChange={(on) => set({ tunnel: on ? "wireguard" : "dry_run" })}
              label="Bring up the WireGuard tunnel"
            />
          </Row>
          <label className="field">
            Server address
            <input value={config.server_addr} onChange={(e) => set({ server_addr: e.target.value })} spellCheck={false} />
          </label>
          {relayOn && (
            <label className="field">
              Relay address
              <input
                value={config.relay_addr ?? ""}
                onChange={(e) => set({ relay_addr: e.target.value })}
                spellCheck={false}
              />
            </label>
          )}
          <button
            className="ghost"
            onClick={() =>
              set({
                server_addr: defaults.server_addr,
                relay_addr: defaults.relay_addr,
                tunnel: defaults.tunnel,
              })
            }
          >
            Restore default server
          </button>
        </fieldset>
      </details>
    </Page>
  );
}
