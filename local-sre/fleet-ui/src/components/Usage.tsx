import type { ComponentChildren } from "preact";
import type { App, ServerSettings, ServerSummary, Usage } from "../api";
import { SERVER_STATE } from "../util";
import type { Tone } from "./bits";
import { serverRule } from "./Rules";

// A figure is drawn against the alert rule behind it: red where the rule fires, amber within 10 points of it.
const DEFAULT_LIMIT: Record<string, number> = {
  host_cpu: 90,
  host_memory: 80,
  host_swap: 80,
  disk_space: 90,
  app_cpu: 80,
  app_memory_limit: 90,
};

/** The threshold of one of the server's rules: its own value when the server reported its rules, else the default. */
export function limit(rule: string, st?: ServerSettings | null): number {
  const v = st && st.defaults[rule] ? serverRule(st, rule).current.threshold : undefined;
  return typeof v === "number" ? v : DEFAULT_LIMIT[rule];
}

export function pctTone(value: number | null | undefined, at: number): Tone {
  if (value == null) return "idle";
  if (value >= at) return "bad";
  if (value >= at - 10) return "warn";
  return "ok";
}

export const pct = (v: number) => `${v > 0 && v < 10 ? v.toFixed(1) : Math.round(v)}%`;

/** A percentage with a thin bar under the same row; the number is always written, the color only adds to it. */
export function Meter({ value, at, note, stale }: { value: number | null | undefined; at: number; note?: ComponentChildren; stale?: boolean }) {
  if (value == null) return <span class="muted">–</span>;
  const tone = pctTone(value, at);
  return (
    <div class={`meter meter-${tone} ${stale ? "is-stale" : ""}`} title={`alert at ${at}%`}>
      <div class="meter-row">
        <span class="meter-value">{pct(value)}</span>
        <span class="meter-bar" aria-hidden="true">
          <span style={{ width: `${Math.min(100, Math.max(0, value))}%` }} />
        </span>
      </div>
      {note && <div class="meter-note">{note}</div>}
    </div>
  );
}

/** A figure card with a bar: CPU, memory, a disk. */
export function Gauge({ label, value, at, note, stale }: {
  label: string;
  value: number | null | undefined;
  at?: number;
  note?: ComponentChildren;
  stale?: boolean;
}) {
  const tone = at != null ? pctTone(value, at) : "idle";
  return (
    <div class={`stat gauge meter-${tone} ${stale ? "is-stale" : ""}`} title={at != null ? `alert at ${at}%` : undefined}>
      <div class="stat-label">{label}</div>
      <div class="stat-value">{value == null ? <span class="muted">–</span> : pct(value)}</div>
      {note && <div class="stat-note">{note}</div>}
      <div class="meter-bar gauge-bar" aria-hidden="true">
        <span style={{ width: `${value == null ? 0 : Math.min(100, Math.max(0, value))}%` }} />
      </div>
    </div>
  );
}

/** What is wrong with a server right now, in a few words each; empty when nothing is. */
export function serverIssues(s: ServerSummary, st?: ServerSettings | null): string[] {
  const out: string[] = [];
  if (s.state !== "ok" && s.state !== "new") out.push(SERVER_STATE[s.state] ?? s.state);
  if (s.watcher && s.watcher !== "running") out.push(`watcher ${s.watcher}`);
  const u: Usage | null = s.usage;
  if (u && !u.stale) {
    if (u.cpu_pct != null && u.cpu_pct >= limit("host_cpu", st)) out.push("CPU high");
    if (u.mem_used_pct != null && u.mem_used_pct >= limit("host_memory", st)) out.push("memory high");
    if (u.swap_used_pct != null && u.swap_used_pct >= limit("host_swap", st)) out.push("swap high");
    if (u.disk?.used_pct != null && u.disk.used_pct >= limit("disk_space", st)) out.push(`${u.disk.mount} nearly full`);
  }
  return out;
}

export const isUp = (state: string) => state === "running" || state === "active";

/** What needs a look at an app; ignored (not watched) apps never do. */
export function appIssues(a: App, st?: ServerSettings | null): string[] {
  if (a.ignored) return [];
  const out: string[] = [];
  if (!isUp(a.state)) out.push(a.state);
  if (a.open_incidents) out.push(`${a.open_incidents} open incident${a.open_incidents === 1 ? "" : "s"}`);
  if (a.cpu_pct != null && a.cpu_pct >= limit("app_cpu", st)) out.push("CPU high");
  if (a.mem_limit_pct != null && a.mem_limit_pct >= limit("app_memory_limit", st)) out.push("near memory limit");
  return out;
}

/** "1.2.0" < "1.10.0": an agent older than the one this control plane installs. */
export function olderAgent(version: string | null, latest: string | undefined): boolean {
  if (!version || !latest) return false;
  const a = version.split(".").map((n) => parseInt(n, 10) || 0);
  const b = latest.split(".").map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) < (b[i] ?? 0);
  }
  return false;
}
