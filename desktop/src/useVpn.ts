// The app's one connection to the Rust core: Tauri commands for config and
// connect/disconnect, and one `vpn-event` per 5-second tick carrying what the
// agent saw and did (src-tauri/src/vpn.rs, TickView).

import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { ClientConfig, ConnectedInfo, ConnectionStatus, SessionEvent, TickView } from "./types";
import { loadConfig, saveConfig } from "./settings";

export const HISTORY = 60;
const LOG_LINES = 200;

export type Point = { threat: number; keysChanged: boolean; tick: number };
export type LogLine = { id: number; at: string; text: string; tone?: "bad" | "key" };
export type Rotation = { at: string; threat: number };

/** Re-renders every `ms` so countdowns move between ticks. */
export function useNow(ms: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(id);
  }, [ms]);
  return now;
}

export function useVpn() {
  const [status, setStatus] = useState<ConnectionStatus>("disconnected");
  const [pending, setPending] = useState(false);
  const [defaults, setDefaults] = useState<ClientConfig | null>(null);
  const [config, setConfig] = useState<ClientConfig | null>(null);
  const [info, setInfo] = useState<ConnectedInfo | null>(null);
  const [connectedAt, setConnectedAt] = useState<number | null>(null);
  const [tick, setTick] = useState<TickView | null>(null);
  const [tickAt, setTickAt] = useState(0);
  const [history, setHistory] = useState<Point[]>([]);
  const [lastRotation, setLastRotation] = useState<Rotation | null>(null);
  const [log, setLog] = useState<LogLine[]>([]);
  const [error, setError] = useState<string | null>(null);
  const logId = useRef(0);

  const addLog = useCallback((text: string, tone?: LogLine["tone"]) => {
    const line = { id: ++logId.current, at: new Date().toLocaleTimeString(), text, tone };
    setLog((l) => [line, ...l].slice(0, LOG_LINES));
  }, []);

  const fail = useCallback(
    (message: string) => {
      setError(message);
      addLog(message, "bad");
    },
    [addLog],
  );

  useEffect(() => {
    invoke<ConnectionStatus>("connection_status").then(setStatus);
    invoke<ClientConfig>("default_config").then((d) => {
      setDefaults(d);
      setConfig(loadConfig(d));
    });

    const unStatus = listen<ConnectionStatus>("vpn-status", (e) => setStatus(e.payload));
    const unEvent = listen<SessionEvent>("vpn-event", (e) => {
      const ev = e.payload;
      switch (ev.kind) {
        case "connected":
          setInfo(ev);
          setConnectedAt(Date.now());
          addLog(`connected at ${ev.in_force}, tunnel IP ${ev.assigned_ip}`, "key");
          break;
        case "tick":
          setTick(ev);
          setTickAt(Date.now());
          setHistory((h) =>
            [...h, { threat: ev.threat, keysChanged: ev.keys_changed, tick: ev.tick }].slice(-HISTORY),
          );
          if (ev.keys_changed) {
            setLastRotation({ at: new Date().toLocaleTimeString(), threat: ev.threat });
            addLog(`tick ${ev.tick}: ${ev.outcome} (${ev.gate_reason})`, "key");
          } else if (ev.outcome !== "unchanged") addLog(`tick ${ev.tick}: ${ev.outcome}`, "bad");
          else if (ev.anomalous) addLog(`tick ${ev.tick}: anomalous traffic, threat ${ev.threat.toFixed(2)}`, "bad");
          break;
        case "error":
          fail(ev.message);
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
  }, [addLog, fail]);

  const updateConfig = useCallback(
    (next: ClientConfig) => {
      setConfig(next);
      if (defaults) saveConfig(next, defaults);
    },
    [defaults],
  );

  async function toggleConnection() {
    setPending(true);
    setError(null);
    try {
      if (status === "disconnected" || status === "blocked") {
        setTick(null);
        setHistory([]);
        setLastRotation(null);
        setStatus(await invoke<ConnectionStatus>("connect", { config }));
      } else {
        setStatus(await invoke<ConnectionStatus>("disconnect"));
      }
    } catch (err) {
      fail(`${err}`);
    } finally {
      setPending(false);
    }
  }

  /** Lifts the block a session left behind when it ended unexpectedly. */
  async function restoreInternet() {
    setPending(true);
    setError(null);
    try {
      setStatus(await invoke<ConnectionStatus>("restore_internet"));
      addLog("normal internet access restored");
    } catch (err) {
      fail(`${err}`);
    } finally {
      setPending(false);
    }
  }

  /** Agent on/off and the timer's interval; a running session follows from
   *  its next tick. The screen changes only once the backend has agreed. */
  async function setKeyRotation(rlAgent: boolean, intervalMin: number) {
    if (!config) return;
    try {
      await invoke("set_key_rotation", { rlAgent, intervalMin });
      updateConfig({ ...config, rl_agent: rlAgent, rekey_interval_min: intervalMin });
      addLog(
        rlAgent ? "RL agent on: it decides when to change the key" : `RL agent off: key changes every ${intervalMin} min`,
      );
    } catch (err) {
      fail(`${err}`);
    }
  }

  return {
    status,
    /** Connected, but nothing is getting through: the tunnel is down, or the
     *  relay that carries it has lost the server. The core is retrying. */
    reconnecting:
      status === "connected" &&
      info?.tunnel === "wireguard" &&
      tick !== null &&
      (!tick.tunnel_up || tick.relay_connected === false),
    pending,
    defaults,
    config,
    updateConfig,
    info,
    connectedAt,
    tick: status === "connected" ? tick : null,
    tickAt,
    history,
    lastRotation,
    log,
    error,
    dismissError: () => setError(null),
    toggleConnection,
    restoreInternet,
    setKeyRotation,
  };
}

export type Vpn = ReturnType<typeof useVpn>;
