export const percent = (f: number) => `${Math.round(f * 100)}%`;

export function fmtDuration(totalS: number): string {
  const s = Math.max(0, Math.floor(totalS));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
  return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, "0")}m`;
}

/** `hh:mm:ss`, for the connected timer. */
export function fmtClock(totalS: number): string {
  const s = Math.max(0, Math.floor(totalS));
  return [Math.floor(s / 3600), Math.floor(s / 60) % 60, s % 60].map((n) => String(n).padStart(2, "0")).join(":");
}

export function fmtRate(bytesPerSec: number): string {
  const kb = bytesPerSec / 1000;
  return kb < 1000 ? `${kb.toFixed(1)} KB/s` : `${(kb / 1000).toFixed(1)} MB/s`;
}
