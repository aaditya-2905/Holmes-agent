import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import { api, type EvidenceContent, type Signal } from "../api";
import { ruleName, size, when } from "../util";
import { Chart, type Point } from "./Chart";
import { Notice, Spinner } from "./bits";

const pct = (v: number) => `${Math.round(v * 10) / 10}%`;
const bytes = (v: number) => size(v);
const plain = (v: number) => (Math.round(v * 100) / 100).toString();

// What to draw from each kind of metrics file, in this order. The key is the field in the samples, which is
// also the "metric" of the rule that watches it (holmes_node/config.py), so the rule's threshold fits the scale.
const HOST: [string, string, (v: number) => string, number | undefined][] = [
  ["cpu_pct", "CPU used", pct, 100],
  ["mem_used_pct", "Memory used", pct, 100],
  ["swap_used_pct", "Swap used", pct, 100],
  ["load1", "Load (1 min)", plain, undefined],
  ["psi_memory", "Memory pressure (time stalled)", pct, 100],
  ["psi_cpu", "CPU pressure (time stalled)", pct, 100],
  ["psi_io", "I/O pressure (time stalled)", pct, 100],
];
const APP: [string, string, (v: number) => string, number | undefined][] = [
  ["memory_bytes", "Memory", bytes, undefined],
  ["mem_limit_pct", "Memory, % of its limit", pct, 100],
  ["cpu_host_pct", "CPU, % of the host", pct, 100],
  ["psi_memory", "Memory pressure (time stalled)", pct, 100],
];
const RULE_METRIC: Record<string, [string, string]> = {
  host_memory: ["host", "mem_used_pct"],
  host_cpu: ["host", "cpu_pct"],
  host_swap: ["host", "swap_used_pct"],
  host_memory_pressure: ["host", "psi_memory"],
  host_io_pressure: ["host", "psi_io"],
  app_memory_limit: ["app", "mem_limit_pct"],
  app_cpu: ["app", "cpu_host_pct"],
  app_memory_pressure: ["app", "psi_memory"],
};

const num = (v: unknown): number | null => (typeof v === "number" && isFinite(v) ? v : null);

function Metrics({ content, signal }: { content: EvidenceContent; signal: Signal }) {
  const samples = content.samples ?? [];
  const scope = content.name.startsWith("app_") ? "app" : "host";
  const [ruleScope, ruleKey] = RULE_METRIC[signal.rule] ?? [];
  const threshold = num(signal.threshold);
  const charts = (scope === "app" ? APP : HOST)
    .map(([key, title, format, max]) => ({
      key,
      title,
      format,
      max,
      points: samples.map((s) => ({ ts: num(s.ts) ?? 0, v: num(s[key]) })) as Point[],
    }))
    .filter((c) => c.points.some((p) => p.v != null));
  if (scope === "host") {
    const mounts = new Map<string, Point[]>();
    for (const s of samples) {
      for (const d of Array.isArray(s.disks) ? s.disks : []) {
        const mount = String((d as any)?.mount ?? "");
        if (!mounts.has(mount)) mounts.set(mount, []);
        mounts.get(mount)!.push({ ts: num(s.ts) ?? 0, v: num((d as any)?.used_pct) });
      }
    }
    for (const [mount, points] of [...mounts].slice(0, 4)) {
      charts.push({ key: `disk:${mount}`, title: `Disk ${mount} used`, format: pct, max: 100, points });
    }
  }
  if (!samples.length || !charts.length) return <p class="muted">No samples in this file.</p>;
  // The measure the rule watches comes first.
  const fired = (key: string) =>
    (ruleScope === scope && ruleKey === key) || (signal.rule === "disk_space" && key === `disk:${signal.subject.id}`);
  charts.sort((a, b) => Number(fired(b.key)) - Number(fired(a.key)));
  const firstTs = num(samples[0]?.ts);
  const lastTs = num(samples[samples.length - 1]?.ts);
  return (
    <div>
      <p class="muted small">
        {samples.length} samples{firstTs && lastTs ? `, ${when(firstTs)} to ${when(lastTs)}` : ""} (the server's
        clock). The dashed lines mark when the rule fired and its threshold.
      </p>
      <div class="charts">
        {charts.map((c) => (
          <Chart
            key={c.key}
            title={c.title}
            points={c.points}
            format={c.format}
            max={c.max}
            trigger={signal.ts}
            threshold={threshold != null && fired(c.key) ? threshold : undefined}
          />
        ))}
      </div>
    </div>
  );
}

const ERROR = /\b(error|err|fatal|panic|exception|traceback|critical|crit|emerg|alert|failed|failure|oom|out of memory|killed|segfault|refused|denied|timeout|timed out)\b/i;
const WARN = /\b(warn|warning|deprecated|retry|retrying|slow)\b/i;

function LogView({ text }: { text: string }) {
  const [filter, setFilter] = useState("");
  const [errorsOnly, setErrorsOnly] = useState(false);
  const lines = useMemo(() => text.replace(/\n$/, "").split("\n"), [text]);
  const shown = useMemo(() => {
    let match: (l: string) => boolean = () => true;
    if (filter) {
      try {
        const re = new RegExp(filter, "i");
        match = (l) => re.test(l);
      } catch {
        const f = filter.toLowerCase();
        match = (l) => l.toLowerCase().includes(f);
      }
    }
    return lines
      .map((l, i) => ({ l, i, level: ERROR.test(l) ? "err" : WARN.test(l) ? "warn" : "" }))
      .filter((x) => match(x.l) && (!errorsOnly || x.level === "err"));
  }, [lines, filter, errorsOnly]);
  const errors = useMemo(() => lines.filter((l) => ERROR.test(l)).length, [lines]);
  // Logs are read from the end: the newest lines, around the incident, are there.
  const box = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [text, filter, errorsOnly]);
  return (
    <div>
      <div class="log-tools">
        <input
          type="search"
          placeholder="Filter lines (text or regular expression)"
          value={filter}
          onInput={(e) => setFilter((e.target as HTMLInputElement).value)}
        />
        <label class="check">
          <input type="checkbox" checked={errorsOnly} onChange={(e) => setErrorsOnly((e.target as HTMLInputElement).checked)} />
          Errors only ({errors})
        </label>
        <span class="muted small">
          {shown.length} of {lines.length} lines
        </span>
      </div>
      <div class="log" role="log" ref={box}>
        {shown.slice(-5000).map(({ l, i, level }) => (
          <div key={i} class={`log-line ${level}`}>
            <span class="ln">{i + 1}</span>
            <span class="lt">{l || " "}</span>
          </div>
        ))}
        {!shown.length && <div class="muted log-empty">No lines match.</div>}
      </div>
    </div>
  );
}

function Viewer({ incident, signal, file }: { incident: number; signal: Signal; file: string }) {
  const [content, setContent] = useState<EvidenceContent | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [raw, setRaw] = useState(false);
  useEffect(() => {
    setContent(null);
    setError(null);
    setRaw(false);
    api.evidence(incident, signal.id, file).then(setContent, (e) => setError(e.message));
  }, [incident, signal.id, file]);
  if (error) return <Notice kind="bad">{error}</Notice>;
  if (!content) {
    return (
      <p class="muted">
        <Spinner /> Loading {file}…
      </p>
    );
  }
  return (
    <div class="viewer">
      {content.truncated && <Notice kind="warn">Showing the last 1 MB of {size(content.size)}.</Notice>}
      {content.kind === "metrics" && (
        <div class="viewer-switch">
          <button type="button" class={`seg ${!raw ? "on" : ""}`} onClick={() => setRaw(false)}>
            Charts
          </button>
          <button type="button" class={`seg ${raw ? "on" : ""}`} onClick={() => setRaw(true)}>
            Table
          </button>
        </div>
      )}
      {content.kind === "metrics" && !raw ? (
        <Metrics content={content} signal={signal} />
      ) : content.kind === "metrics" ? (
        <MetricsTable samples={content.samples ?? []} />
      ) : content.kind === "log" ? (
        <LogView text={content.text ?? ""} />
      ) : (
        <pre class="pre">{content.text}</pre>
      )}
    </div>
  );
}

function MetricsTable({ samples }: { samples: Record<string, unknown>[] }) {
  const columns = [...new Set(samples.flatMap((s) => Object.keys(s)))].filter(
    (k) => k !== "ts" && samples.some((s) => s[k] == null || typeof s[k] !== "object"),
  );
  const hasDisks = samples.some((s) => Array.isArray(s.disks));
  return (
    <div class="table-wrap">
      <table class="table mono">
        <thead>
          <tr>
            <th>time</th>
            {columns.map((c) => (
              <th key={c}>{c}</th>
            ))}
            {hasDisks && <th>disks used %</th>}
          </tr>
        </thead>
        <tbody>
          {samples.map((s, i) => (
            <tr key={i}>
              <td>{when(num(s.ts))}</td>
              {columns.map((c) => (
                <td key={c}>{s[c] == null ? "-" : String(s[c])}</td>
              ))}
              {hasDisks && (
                <td>
                  {(Array.isArray(s.disks) ? s.disks : [])
                    .map((d: any) => `${d?.mount}=${d?.used_pct}`)
                    .join(" ")}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const FILE_LABEL: Record<string, string> = {
  "signal.json": "signal",
  "host_metrics.json": "host metrics",
  "app_metrics.json": "app metrics",
  "app.json": "app state",
  "processes.txt": "top processes",
  "host_journal.log": "system journal",
  "kernel.log": "kernel log",
};

function fileLabel(name: string): string {
  if (FILE_LABEL[name]) return FILE_LABEL[name];
  const m = name.match(/^logs_(before|after)_(\d+)_(\w+)\.log$/);
  if (m) return `app log ${m[1]} (${m[3]}${m[2] !== "00" ? ` ${Number(m[2]) + 1}` : ""})`;
  return name;
}

/** The evidence of every signal of the incident; one file open at a time. */
export function Evidence({ incident, signals }: { incident: number; signals: Signal[] }) {
  const withFiles = signals.filter((s) => s.files.length);
  const pending = signals.some((s) => s.evidence === "pending");
  const first = withFiles[0];
  const preferred = first?.files.find((f) => f.name.endsWith("_metrics.json")) ?? first?.files[0];
  const [open, setOpen] = useState<{ signal: string; file: string } | null>(
    first && preferred ? { signal: first.id, file: preferred.name } : null,
  );
  if (!withFiles.length) {
    return <p class="muted">{pending ? "Still being pulled from the server…" : "No evidence was captured for these signals."}</p>;
  }
  const openSignal = withFiles.find((s) => s.id === open?.signal);
  return (
    <div>
      {pending && <Notice>More evidence is still being pulled from the server (the logs from after the event take a few minutes).</Notice>}
      {withFiles.map((s) => (
        <div class="ev-group" key={s.id}>
          <div class="ev-head">
            <b>{ruleName(s.rule)}</b> · {s.subject.kind === "host" ? "host" : s.subject.name} · {when(s.ts)}
            {s.repeat && <span class="muted"> (repeat)</span>}
          </div>
          <div class="ev-files">
            {s.files.map((f) => {
              const on = open?.signal === s.id && open?.file === f.name;
              return (
                <button
                  type="button"
                  key={f.name}
                  class={`chip ${on ? "on" : ""}`}
                  aria-pressed={on}
                  title={`${f.name}, ${size(f.size)}`}
                  onClick={() => setOpen(on ? null : { signal: s.id, file: f.name })}
                >
                  {fileLabel(f.name)}
                </button>
              );
            })}
          </div>
        </div>
      ))}
      {open && openSignal && <Viewer incident={incident} signal={openSignal} file={open.file} />}
    </div>
  );
}
