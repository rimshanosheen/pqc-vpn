// What the app remembers between runs, in the webview's localStorage.
//
// Only fields the user changed are stored, so a new release that ships a
// different server address or pinned key still takes effect for everyone who
// never touched those fields.

import { getCurrentWindow } from "@tauri-apps/api/window";
import type { ClientConfig } from "./types";

/** Mirrors `vpn::REKEY_INTERVALS_MIN`; the backend rejects anything else. */
export const REKEY_INTERVALS_MIN = [10, 15, 30, 60];

const CONFIG_KEY = "qrypt.config";
const THEME_KEY = "qrypt.theme";

function read(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function write(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Storage unavailable: the choice just lasts for this run.
  }
}

export function loadConfig(defaults: ClientConfig): ClientConfig {
  try {
    const saved = JSON.parse(read(CONFIG_KEY) ?? "{}") as Partial<ClientConfig>;
    // Not choices in the app: always the backend's full tunnel, and the
    // server key it shipped with (which the backend enforces too).
    const config = {
      ...defaults,
      ...saved,
      routing: defaults.routing,
      verifying_key_hex: defaults.verifying_key_hex,
    };
    if (!REKEY_INTERVALS_MIN.includes(config.rekey_interval_min)) {
      config.rekey_interval_min = defaults.rekey_interval_min;
    }
    return config;
  } catch {
    return defaults;
  }
}

export function saveConfig(config: ClientConfig, defaults: ClientConfig) {
  const changed = Object.entries(config).filter(([k, v]) => v !== defaults[k as keyof ClientConfig]);
  write(CONFIG_KEY, JSON.stringify(Object.fromEntries(changed)));
}

export type ThemeChoice = "system" | "light" | "dark";

export function loadTheme(): ThemeChoice {
  const t = read(THEME_KEY);
  return t === "light" || t === "dark" ? t : "system";
}

const systemDark = window.matchMedia("(prefers-color-scheme: dark)");
let choice: ThemeChoice = "system";

function paint() {
  const dark = choice === "dark" || (choice === "system" && systemDark.matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}
systemDark.addEventListener("change", paint);

/** Applies a theme to the page and to the window's title bar. */
export function applyTheme(next: ThemeChoice) {
  choice = next;
  write(THEME_KEY, next);
  paint();
  try {
    getCurrentWindow()
      .setTheme(next === "system" ? null : next)
      .catch(() => {});
  } catch {
    // Not inside Tauri (plain browser): there is no title bar to set.
  }
}
