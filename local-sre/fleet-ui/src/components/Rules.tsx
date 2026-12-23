// Alert rules: what each one means, in words, and editing them for a server or for one app.
// The agent's own rules are in holmes_node/config.py; the server reports its defaults with its config.
import { useState } from "preact/hooks";
import type { Patch, RuleSettings, ServerSettings, Severity } from "../api";
import { ruleName } from "../util";
import { SeverityBadge } from "./bits";

interface RuleInfo {
  label: string;
  hint?: string;
  scope: "server" | "app";
}

/** In the order an engineer thinks of them. Rules the UI doesn't know yet still show, under their own name. */
export const RULES: Record<string, RuleInfo> = {
  host_memory: { label: "Memory use", scope: "server" },
  host_cpu: { label: "CPU use", scope: "server" },
  host_swap: { label: "Swap use", scope: "server" },
  host_memory_pressure: { label: "Memory pressure", hint: "the share of time processes wait for memory", scope: "server" },
  host_io_pressure: { label: "Disk I/O pressure", hint: "the share of time processes wait for the disks", scope: "server" },
  disk_space: { label: "Disk space, each disk", scope: "server" },
  disk_inodes: { label: "Inodes, each disk", hint: "how many files a disk can still hold", scope: "server" },
  app_memory_limit: { label: "Memory, of the app's own limit", hint: "only apps that have a memory limit", scope: "app" },
  app_cpu: { label: "CPU, of the whole server", scope: "app" },
  app_memory_pressure: { label: "Memory pressure", hint: "the share of time the app waits for memory", scope: "app" },
  oom_kill: { label: "Killed for lack of memory (OOM)", hint: "for apps and for the server itself", scope: "app" },
  container_died: { label: "Container stopped with an error", scope: "app" },
  unit_failed: { label: "Service failed", scope: "app" },
  app_restarted: { label: "Restarted", hint: "not when a container exited cleanly (code 0) and was started again", scope: "app" },
  restart_loop: { label: "Keeps restarting", scope: "app" },
  error_burst: { label: "Sudden burst of errors in its logs", scope: "app" },
};

export const ruleLabel = (rule: string) => RULES[rule]?.label ?? ruleName(rule);

const SEVERITIES: Severity[] = ["low", "medium", "high", "critical"];

/** The settings an engineer can change, with how they are shown. Durations are edited in minutes. */
const FIELDS: Record<string, { label: string; unit: string; minutes?: boolean; quiet?: string }> = {
  threshold: { label: "Fires above", unit: "%" },
  for_seconds: { label: "for at least", unit: "min", minutes: true },
  resolve_threshold: { label: "Clears below", unit: "%" },
  resolve_for_seconds: { label: "for at least", unit: "min", minutes: true, quiet: "Clears after a calm" },
  cooldown_seconds: { label: "Repeats within", unit: "min, counted but not alerted again", minutes: true },
  restarts: { label: "Restarts", unit: "" },
  window_seconds: { label: "within", unit: "min", minutes: true },
  min_per_minute: { label: "At least", unit: "error lines a minute" },
  baseline_factor: { label: "and at least", unit: "× the app's usual rate" },
};

function dur(seconds: unknown): string {
  const s = Number(seconds ?? 0);
  if (s < 60) return `${s} s`;
  if (s < 7200) return `${+(s / 60).toFixed(1)} min`;
  return `${+(s / 3600).toFixed(1)} h`;
}

/** What a rule does, in one line. */
export function sentence(rule: string, s: RuleSettings): string {
  if (s.enabled === false) return "Off";
  if ("threshold" in s) {
    return `Above ${s.threshold}% for ${dur(s.for_seconds)} · clears below ${s.resolve_threshold ?? s.threshold}% for ${dur(s.resolve_for_seconds)}`;
  }
  if (rule === "restart_loop") {
    return `${s.restarts} restarts within ${dur(s.window_seconds)} · clears after ${dur(s.resolve_for_seconds)} without one`;
  }
  if (rule === "error_burst") {
    return `${s.min_per_minute}+ error lines a minute and ${s.baseline_factor}× the usual rate · clears after ${dur(s.resolve_for_seconds)} calmer`;
  }
  if ("cooldown_seconds" in s) return `At once · repeats within ${dur(s.cooldown_seconds)} are counted, not alerted again`;
  return "At once";
}

export function orderedRules(defaults: Record<string, RuleSettings>, scope: "server" | "app"): string[] {
  const known = Object.keys(RULES).filter((r) => r in defaults && RULES[r].scope === scope);
  const where = (r: string) => (defaults[r].scope === "host" || defaults[r].scope === "disk" ? "server" : "app");
  const unknown = Object.keys(defaults).filter((r) => !(r in RULES) && where(r) === scope);
  return [...known, ...unknown];
}

/** A rule for the whole server: the default, what the server's file changes, and the result. */
export function serverRule(st: ServerSettings, rule: string) {
  const base = st.defaults[rule] ?? {};
  const override = st.config.rules?.[rule] ?? {};
  return { base, override, current: { ...base, ...override } as RuleSettings };
}

/** A rule for one app: the server's rule is its starting point. */
export function appRule(st: ServerSettings, app: string, rule: string) {
  const base = serverRule(st, rule).current;
  const override = st.config.apps?.[app]?.rules?.[rule] ?? {};
  return { base, override, current: { ...base, ...override } as RuleSettings };
}

const editable = (s: RuleSettings) => Object.keys(FIELDS).filter((k) => k in s);

/** The form for one rule. Saves only what changed; a value set back to its starting point is removed. */
export function RuleEditor({
  rule,
  base,
  current,
  overridden,
  onSave,
  onReset,
  onClose,
  what,
}: {
  rule: string;
  base: RuleSettings;
  current: RuleSettings;
  overridden: boolean;
  onSave: (values: Record<string, number | string | boolean | null>) => Promise<void>;
  onReset: () => Promise<void>;
  onClose: () => void;
  what: string; // "the default" or "the server's rule"
}) {
  const fields = editable(current);
  const shown = (key: string) => {
    const v = Number(current[key] ?? 0);
    return String(FIELDS[key].minutes ? +(v / 60).toFixed(2) : v);
  };
  const [form, setForm] = useState<Record<string, string>>(() => Object.fromEntries(fields.map((k) => [k, shown(k)])));
  const [severity, setSeverity] = useState(String(current.severity ?? "medium"));
  const [enabled, setEnabled] = useState(current.enabled !== false);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const save = async (e: Event) => {
    e.preventDefault();
    const next: Record<string, number | string | boolean> = { severity, enabled };
    for (const key of fields) {
      const n = Number(form[key].replace(",", "."));
      if (form[key].trim() === "" || !Number.isFinite(n) || n < 0) {
        setError(`${FIELDS[key].label}: a number of 0 or more`);
        return;
      }
      next[key] = FIELDS[key].minutes ? Math.round(n * 60) : n;
    }
    if ("threshold" in next && "resolve_threshold" in next && Number(next.resolve_threshold) > Number(next.threshold)) {
      setError("It must clear at or below where it fires, or it would open and close all the time.");
      return;
    }
    const values: Record<string, number | string | boolean | null> = {};
    for (const [key, value] of Object.entries(next)) {
      const now = key === "enabled" ? current.enabled !== false : current[key];
      if (value === now) continue;
      const start = key === "enabled" ? base.enabled !== false : base[key];
      values[key] = value === start ? null : value;
    }
    if (!Object.keys(values).length) {
      onClose();
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await onSave(values);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const reset = async () => {
    setSaving(true);
    setError(null);
    try {
      await onReset();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const quiet = rule === "restart_loop" || rule === "error_burst";
  return (
    <form class="rule-form" onSubmit={save}>
      <label class="check">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled((e.target as HTMLInputElement).checked)} />
        On
      </label>
      <div class="rule-fields">
        {fields.map((key) => (
          <label key={key} class="field">
            <span>{key === "resolve_for_seconds" && quiet ? FIELDS[key].quiet : FIELDS[key].label}</span>
            <input
              type="number"
              min="0"
              step="any"
              inputMode="decimal"
              value={form[key]}
              disabled={!enabled}
              onInput={(e) => setForm({ ...form, [key]: (e.target as HTMLInputElement).value })}
            />
            <span class="muted">{FIELDS[key].unit}</span>
          </label>
        ))}
        <label class="field">
          <span>Severity</span>
          <select value={severity} disabled={!enabled} onChange={(e) => setSeverity((e.target as HTMLSelectElement).value)}>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <span class="muted">{severity === "high" || severity === "critical" ? "the AI investigates it at once" : ""}</span>
        </label>
      </div>
      {error && <div class="err small">{error}</div>}
      <div class="actions">
        <button type="submit" class="btn primary" disabled={saving}>
          Save
        </button>
        <button type="button" class="btn ghost" onClick={onClose} disabled={saving}>
          Cancel
        </button>
        {overridden && (
          <button type="button" class="btn ghost" onClick={reset} disabled={saving} title={sentence(rule, base)}>
            Back to {what}
          </button>
        )}
      </div>
    </form>
  );
}

/** One rule as a table row, with its editor below it when open. */
export function RuleRow({
  rule,
  base,
  current,
  override,
  locked,
  app,
  send,
  what,
  startOpen = false,
  onClose,
}: {
  rule: string;
  base: RuleSettings;
  current: RuleSettings;
  override: RuleSettings;
  locked: boolean;
  app: string | null;
  send: (patch: Patch) => Promise<void>;
  what: string;
  startOpen?: boolean;
  onClose?: () => void;
}) {
  const [open, setOpen] = useState(startOpen);
  const changed = Object.keys(override).length > 0;
  const off = current.enabled === false;
  const close = () => {
    setOpen(false);
    onClose?.();
  };
  return (
    <>
      <tr class={off ? "is-off" : ""}>
        <td>
          <b>{ruleLabel(rule)}</b>
          {RULES[rule]?.hint && <div class="muted small">{RULES[rule].hint}</div>}
        </td>
        <td>
          {sentence(rule, current)}
          {changed && (
            <div class="muted small" title={`${what}: ${sentence(rule, base)}`}>
              changed here · {what}: {sentence(rule, base)}
            </div>
          )}
        </td>
        <td>{off ? <span class="muted">-</span> : <SeverityBadge severity={(current.severity as Severity) ?? "medium"} />}</td>
        <td class="num">
          {!locked && !open && (
            <button type="button" class="btn ghost small-btn" onClick={() => setOpen(true)}>
              Change
            </button>
          )}
        </td>
      </tr>
      {open && (
        <tr class="detail-row">
          <td colSpan={4}>
            <RuleEditor
              rule={rule}
              base={base}
              current={current}
              overridden={changed}
              what={what}
              onClose={close}
              onSave={(values) => send({ op: "rule", rule, app, values })}
              onReset={() => send({ op: "rule", rule, app, reset: true })}
            />
          </td>
        </tr>
      )}
    </>
  );
}

/** The whole server's rules: the server itself, then every app (unless changed for one app). */
export function ServerRules({
  st,
  locked,
  send,
}: {
  st: ServerSettings;
  locked: boolean;
  send: (patch: Patch) => Promise<void>;
}) {
  const groups: [string, string[]][] = [
    ["The server", orderedRules(st.defaults, "server")],
    ["Every app, unless changed for one app (under Apps)", orderedRules(st.defaults, "app")],
  ];
  return (
    <div class="table-wrap">
      <table class="table rules">
        <thead>
          <tr>
            <th>Alert</th>
            <th>When</th>
            <th>Severity</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {groups.map(([title, rules]) => [
            <tr key={title} class="group">
              <td colSpan={4}>{title}</td>
            </tr>,
            ...rules.map((rule) => {
              const r = serverRule(st, rule);
              return (
                <RuleRow key={rule} rule={rule} {...r} locked={locked} app={null} send={send} what="default" />
              );
            }),
          ])}
        </tbody>
      </table>
    </div>
  );
}
