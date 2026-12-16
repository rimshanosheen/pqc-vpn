import { percent } from "../format";
import { HISTORY, type Point, type Vpn } from "../useVpn";
import { Card, Kv, Page, Waiting } from "../ui";

/** `core::anomaly::ANOMALOUS_THREAT_THRESHOLD`: the badge and the dashed line. */
const THREAT_ELEVATED = 0.5;
const INTRO = "Three detectors score this device's traffic from 0 to 1 every 5 seconds.";

export function Threats({ vpn }: { vpn: Vpn }) {
  const { tick, history } = vpn;
  if (!tick) {
    return (
      <Page title="Threats" intro={INTRO}>
        <Waiting connected={vpn.status === "connected"} what="the threat score" />
      </Page>
    );
  }
  const tone = tick.threat >= THREAT_ELEVATED ? "bad" : tick.threat >= 0.3 ? "warn" : "ok";
  const word = tone === "bad" ? "Unusual traffic" : tone === "warn" ? "Slightly raised" : "Normal";
  return (
    <Page title="Threats" intro={INTRO}>
      <Card title="Threat score" aside={tick.anomalous && <span className="badge">Anomalous</span>}>
        <div className="threat">
          <p className={`figure tone--${tone}`}>
            {tick.threat.toFixed(2)} <small>{word}</small>
          </p>
          <Sparkline points={history} />
        </div>
        <p className="note">
          Last 5 minutes. Above the dashed line (0.5), traffic counts as anomalous. Dots are key changes.
        </p>
      </Card>
      <div className="grid">
        <Card title="Detectors">
          <Layer name="Baseline (Z-score)" on={tick.layer1_ready} note={tick.layer1_ready ? "running" : "learning"} />
          <Layer
            name="Attack signatures"
            on={tick.layer2_active}
            note={tick.layer2_active ? "running" : "paused, CPU at 70% or more"}
          />
          <Layer
            name="Isolation Forest"
            on={tick.layer3_active}
            note={tick.layer3_active ? "running" : "paused, CPU at 40% or more, or no packets"}
          />
        </Card>
        <Card title="Traffic signals">
          <dl className="kv">
            <Kv k="Retransmitted packets" v={percent(tick.retransmit_rate)} />
            <Kv k="New connections" v={`${tick.new_connections} (${tick.failed_connections} failed)`} />
            <Kv k="Destination ports" v={tick.distinct_ports} />
            <Kv k="DNS server" v={tick.dns_server ?? "unknown"} />
          </dl>
        </Card>
      </div>
    </Page>
  );
}

function Layer({ name, on, note }: { name: string; on: boolean; note: string }) {
  return (
    <div className={`layer ${on ? "layer--on" : ""}`}>
      <span className="layer__dot" />
      <span>{name}</span>
      <small>{note}</small>
    </div>
  );
}

function Sparkline({ points }: { points: Point[] }) {
  const w = 480;
  const h = 96;
  if (points.length < 2) return <svg className="spark" viewBox={`0 0 ${w} ${h}`} aria-hidden />;
  const y = (t: number) => h - 6 - t * (h - 12);
  const step = (w - 12) / (HISTORY - 1);
  const x0 = w - 6 - (points.length - 1) * step;
  const xy = points.map((p, i) => [x0 + i * step, y(p.threat)] as const);
  const line = xy.map(([px, py], i) => `${i ? "L" : "M"}${px.toFixed(1)},${py.toFixed(1)}`).join(" ");
  const area = `${line} L${xy[xy.length - 1][0].toFixed(1)},${h} L${xy[0][0].toFixed(1)},${h} Z`;
  return (
    <svg className="spark" viewBox={`0 0 ${w} ${h}`} role="img" aria-label="Threat score, last 5 minutes">
      <line x1="0" x2={w} y1={y(THREAT_ELEVATED)} y2={y(THREAT_ELEVATED)} className="spark__limit" />
      <path d={area} className="spark__area" />
      <path d={line} className="spark__line" />
      {points.map((p, i) =>
        p.keysChanged ? <circle key={p.tick} cx={xy[i][0]} cy={xy[i][1]} r="5" className="spark__key" /> : null,
      )}
    </svg>
  );
}
