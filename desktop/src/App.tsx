// QryptVPN desktop app: the window's shell (sidebar + the open tab).
//
// Everything on screen comes from the Rust core in-process, through
// useVpn.ts. The one exception is the server card on the Connection tab
// (ServerStatus.tsx), which reads the server's status page over the tunnel.

import { useEffect, useRef, useState } from "react";
import { useNow, useVpn } from "./useVpn";
import { LogoMark, Wordmark } from "./Logo";
import { Icon, type IconName } from "./ui";
import { Home } from "./pages/Home";
import { Connection } from "./pages/Connection";
import { Agent } from "./pages/Agent";
import { Threats } from "./pages/Threats";
import { Activity } from "./pages/Activity";
import { Settings } from "./pages/Settings";
import { About } from "./pages/About";
import "./App.css";

const TABS = [
  ["home", "Home"],
  ["connection", "Connection"],
  ["agent", "RL agent"],
  ["threats", "Threats"],
  ["activity", "Activity"],
  ["settings", "Settings"],
  ["about", "About"],
] as const satisfies readonly (readonly [IconName, string])[];
type Tab = (typeof TABS)[number][0];

const STATUS = { disconnected: "Not connected", connecting: "Connecting…", connected: "Connected", blocked: "Internet blocked" };

function App() {
  const vpn = useVpn();
  const now = useNow(500);
  const statusText = vpn.reconnecting ? "Reconnecting…" : STATUS[vpn.status];
  const [tab, setTab] = useState<Tab>("home");
  const [collapsed, setCollapsed] = useState(false);
  const content = useRef<HTMLElement>(null);

  useEffect(() => {
    content.current?.scrollTo(0, 0);
  }, [tab]);

  return (
    <div className={`shell ${collapsed ? "shell--collapsed" : ""}`}>
      <aside className="sidebar">
        <div className="sidebar__top">
          {collapsed ? <LogoMark size={34} /> : <Wordmark width={132} />}
          <button
            className="icon-button"
            onClick={() => setCollapsed((c) => !c)}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            <Icon name="panel" />
          </button>
        </div>
        <nav>
          {TABS.map(([id, label]) => (
            <button
              key={id}
              className="tab"
              aria-current={tab === id ? "page" : undefined}
              aria-label={label}
              title={collapsed ? label : undefined}
              onClick={() => setTab(id)}
            >
              <Icon name={id} />
              <span className="sidebar__label">{label}</span>
              {id === "threats" && vpn.tick?.anomalous && <i className="tab__alert" title="Unusual traffic" />}
            </button>
          ))}
        </nav>
        <div className={`sidebar__status sidebar__status--${vpn.reconnecting ? "connecting" : vpn.status}`} title={statusText}>
          <i />
          <span className="sidebar__label">{statusText}</span>
        </div>
      </aside>

      <main className="content" ref={content}>
        {tab === "home" && <Home vpn={vpn} now={now} openSettings={() => setTab("settings")} />}
        {tab === "connection" && <Connection vpn={vpn} now={now} />}
        {tab === "agent" && <Agent vpn={vpn} now={now} />}
        {tab === "threats" && <Threats vpn={vpn} />}
        {tab === "activity" && <Activity vpn={vpn} />}
        {tab === "settings" && <Settings vpn={vpn} />}
        {tab === "about" && <About />}
      </main>
    </div>
  );
}

export default App;
