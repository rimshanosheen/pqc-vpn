import { fmtDuration, percent } from "../format";
import type { Vpn } from "../useVpn";
import { Card, Kv, Page, Switch, Waiting } from "../ui";

/** Index of "rekey-now" in the policy's 4 outputs: the agent's "change the
 *  key". The other three all mean keep (Week 12). */
const ROTATE = 3;
const LEVEL_NOTE: Record<string, string> = {
  "ML-KEM-512": "NIST level 1",
  "ML-KEM-768": "NIST level 3",
  "ML-KEM-1024": "NIST level 5",
};
const STATE_NAMES = ["CPU", "RAM free", "Latency", "Upload", "Link", "Key age", "Threat"];

export function Agent({ vpn, now }: { vpn: Vpn; now: number }) {
  const { tick, config } = vpn;
  if (!config) return null;
  const on = config.rl_agent;
  // The session picks a switch up on its next tick; until then the numbers
  // on hand are the other mode's.
  const switching = tick !== null && tick.rl_agent !== on;
  return (
    <Page
      title="RL agent"
      intro="Every 5 seconds the agent looks at this device and its traffic, then keeps the current key or changes it."
    >
      <section className="card">
        <div className="row row--bare">
          <div className="row__text">
            <strong>{on ? "The agent is on" : "The agent is off"}</strong>
            <small>
              {on
                ? "It only chooses when to change the key. ML-KEM-1024 stays in use either way."
                : `Keys change every ${config.rekey_interval_min} minutes. ML-KEM-1024 and threat detection stay on.`}
            </small>
          </div>
          <Switch
            checked={on}
            onChange={(next) => vpn.setKeyRotation(next, config.rekey_interval_min)}
            label="Let the RL agent time key changes"
          />
        </div>
      </section>
      {!tick ? (
        <Waiting connected={vpn.status === "connected"} what="its decisions" />
      ) : switching ? (
        <section className="card empty">Switching on the next reading, within about 5 seconds.</section>
      ) : (
        <>
          <div className="grid">
            {on && <DecisionCard vpn={vpn} />}
            <KeyCard vpn={vpn} now={now} />
          </div>
          {on && (
            <Card title="What the agent saw">
              <dl className="inputs">
                {STATE_NAMES.map((name, i) => (
                  <div key={name}>
                    <dt>{name}</dt>
                    <dd>{tick.state[i].toFixed(2)}</dd>
                    <dd className="meter" aria-hidden>
                      <span className="meter__fill" style={{ width: percent(Math.min(1, tick.state[i])) }} />
                    </dd>
                  </div>
                ))}
              </dl>
              <p className="note">Each input is scaled from 0 to 1 before the agent reads it.</p>
            </Card>
          )}
        </>
      )}
    </Page>
  );
}

function DecisionCard({ vpn }: { vpn: Vpn }) {
  const tick = vpn.tick!;
  const rotate = tick.raw_choice === "rekey-now";
  return (
    <Card title="Its latest choice">
      <p className="figure">{rotate ? "Change the key" : "Keep the key"}</p>
      <div className="bars">
        {[
          { name: "Keep", p: 1 - tick.probs[ROTATE], top: !rotate },
          { name: "Change", p: tick.probs[ROTATE], top: rotate },
        ].map((b) => (
          <div key={b.name} className={`bar ${b.top ? "bar--top" : ""}`}>
            <span>{b.name}</span>
            <div className="meter">
              <div className="meter__fill" style={{ width: percent(b.p) }} />
            </div>
            <span>{percent(b.p)}</span>
          </div>
        ))}
      </div>
      <p className="note">
        <strong>Safety gate:</strong> {tick.gate_reason}
        {tick.challenger_streak > 0 && ` (${tick.challenger_streak} of ${tick.confirm_ticks})`}
      </p>
    </Card>
  );
}

function KeyCard({ vpn, now }: { vpn: Vpn; now: number }) {
  const tick = vpn.tick!;
  const since = (now - vpn.tickAt) / 1000;
  const age = tick.key_age_s + since;
  const limit = tick.rl_agent ? tick.key_age_cap_s : vpn.config!.rekey_interval_min * 60;
  const cooldown = Math.max(0, tick.rekey_cooldown_ticks * tick.tick_seconds - since);
  const last = vpn.lastRotation;
  return (
    <Card title="Current key">
      <p className="figure">
        {fmtDuration(age)} <small>old</small>
      </p>
      <div className="meter">
        <div className="meter__fill" style={{ width: percent(Math.min(1, age / limit)) }} />
      </div>
      <p className="note">
        {tick.rl_agent
          ? `The agent can change it at any time. After ${Math.round(limit / 60)} minutes it changes regardless.`
          : `The timer changes it after ${Math.round(limit / 60)} minutes.`}
      </p>
      <dl className="kv">
        <Kv k="Algorithm" v={`${tick.in_force} (${LEVEL_NOTE[tick.in_force] ?? "unknown level"})`} />
        <Kv k="Changes this session" v={tick.psk_rotations} />
        <Kv k="Last change" v={last ? `${last.at}, threat ${last.threat.toFixed(2)}` : "none yet"} />
        <Kv k="Cooldown" v={cooldown > 0 ? `${Math.ceil(cooldown)}s left` : "clear"} />
      </dl>
    </Card>
  );
}
