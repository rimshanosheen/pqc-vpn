import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { DeviceSnapshot } from "../types";
import { fmtRate, percent } from "../format";
import type { Vpn } from "../useVpn";
import { Card, Kv, Page } from "../ui";

const LINK: Record<string, string> = { Wired: "Wired", WifiOrUnknown: "Wi-Fi or unknown", Cellular: "Cellular" };

export function Activity({ vpn }: { vpn: Vpn }) {
  const [device, setDevice] = useState<DeviceSnapshot | null>(null);
  const [loading, setLoading] = useState(false);

  async function refresh() {
    setLoading(true);
    try {
      setDevice(await invoke<DeviceSnapshot>("device_snapshot"));
    } finally {
      setLoading(false);
    }
  }

  return (
    <Page title="Activity" intro="What happened since you opened the app, and how this device is doing.">
      <Card
        title="This device"
        aside={
          <button className="ghost" onClick={refresh} disabled={loading}>
            {loading ? "Reading…" : device ? "Read again" : "Read now"}
          </button>
        }
      >
        {device ? (
          <dl className="kv kv--row">
            <Kv k="CPU load" v={percent(device.cpu_load)} />
            <Kv k="RAM available" v={percent(device.ram_available_fraction)} />
            <Kv k="Latency" v={device.latency_ms === null ? "unreachable" : `${device.latency_ms.toFixed(0)} ms`} />
            <Kv k="Upload" v={fmtRate(device.upload_rate_bytes_per_sec)} />
            <Kv k="Network" v={LINK[device.connection_type] ?? device.connection_type} />
          </dl>
        ) : (
          <p className="note">Reads CPU, RAM, latency and network type once.</p>
        )}
      </Card>
      <Card title="Events">
        {vpn.log.length ? (
          <ul className="log log--tall">
            {vpn.log.map((l) => (
              <li key={l.id} className={l.tone ? `log--${l.tone}` : ""}>
                <time>{l.at}</time>
                <span>{l.text}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="note">Nothing yet. Connections, key changes and unusual traffic appear here.</p>
        )}
      </Card>
    </Page>
  );
}
