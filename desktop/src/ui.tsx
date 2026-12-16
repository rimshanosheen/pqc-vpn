// Small shared pieces: icons and form/value primitives.

import type { ReactNode } from "react";

export type Tone = "ok" | "warn" | "bad";

const ICONS = {
  home: "M4 11l8-7 8 7v9h-5v-6H9v6H4z",
  connection: "M5 12a7 7 0 0 1 14 0M8.5 13a3.5 3.5 0 0 1 7 0M12 13v7M9 20h6",
  agent: "M7 7h10v10H7zM10 10h4v4h-4zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4",
  threats: "M12 3l8 3v6c0 4.5-3.3 7.6-8 9-4.7-1.4-8-4.5-8-9V6zM12 8v5M12 16v.01",
  activity: "M3 12h4l3-8 4 16 3-8h4",
  settings: "M4 7h9M17 7h3M4 17h3M11 17h9M15 4.5v5M9 14.5v5",
  about: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 11v5M12 8v.01",
  panel: "M4 5h16v14H4zM9 5v14",
  close: "M6 6l12 12M18 6L6 18",
} as const;
export type IconName = keyof typeof ICONS;

export function Icon({ name }: { name: IconName }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" aria-hidden>
      <path d={ICONS[name]} />
    </svg>
  );
}

export function Page({ title, intro, children }: { title: string; intro: string; children: ReactNode }) {
  return (
    <div className="page">
      <header className="page__head">
        <h1>{title}</h1>
        <p>{intro}</p>
      </header>
      {children}
    </div>
  );
}

export function Card({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section className="card">
      <div className="card__head">
        <h2>{title}</h2>
        {aside}
      </div>
      {children}
    </section>
  );
}

export function Kv({ k, v, tone }: { k: string; v: ReactNode; tone?: Tone }) {
  return (
    <div className="kv__item">
      <dt>{k}</dt>
      <dd className={tone ? `tone--${tone}` : ""}>{v}</dd>
    </div>
  );
}

export function Switch(props: { checked: boolean; onChange: (on: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={props.checked}
      aria-label={props.label}
      className="switch"
      disabled={props.disabled}
      onClick={() => props.onChange(!props.checked)}
    >
      <span />
    </button>
  );
}

/** A settings line: text on the left, its control on the right. */
export function Row({ title, note, children }: { title: string; note: string; children: ReactNode }) {
  return (
    <div className="row">
      <div className="row__text">
        <strong>{title}</strong>
        <small>{note}</small>
      </div>
      {children}
    </div>
  );
}

/** What a live tab shows before there is a tick to show. */
export function Waiting({ connected, what }: { connected: boolean; what: string }) {
  return (
    <section className="card empty">
      {connected ? "Waiting for the first reading, about 5 seconds." : `Connect from Home to see ${what}.`}
    </section>
  );
}
