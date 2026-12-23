import { useEffect, useState } from "preact/hooks";
import { api, type Overview } from "../api";
import { Command, IncidentListHead, IncidentRow, Notice, PageHeader, Spinner, Stat } from "../components/bits";
import { href, usePoll, useTick } from "../util";

const VIEWS = [
  ["open", "Open"],
  ["resolved", "Resolved"],
  ["all", "All"],
] as const;

export function IncidentsPage({ query, overview, servers }: { query: URLSearchParams; overview: Overview | null; servers: string[] }) {
  const now = useTick();
  const view = query.get("view") || "open";
  const severity = query.get("severity") || "";
  const server = query.get("server") || "";
  const app = query.get("app") || "";
  const q = query.get("q") || "";
  const [text, setText] = useState(q);
  useEffect(() => setText(q), [q]);

  const params = { view, severity, server, app, q };
  const { data, error } = usePoll(
    () => api.incidents(Object.fromEntries(Object.entries(params).filter(([, v]) => v))),
    10000,
    [view, severity, server, app, q],
  );
  const go = (change: Record<string, string>) => {
    location.hash = href.incidents({ ...params, view: params.view === "open" ? "" : params.view, ...change });
  };

  // Search as you type, a moment after the last key.
  useEffect(() => {
    if (text === q) return;
    const t = window.setTimeout(() => go({ q: text }), 300);
    return () => window.clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text]);

  const filtered = !!(severity || server || app || q);
  const o = overview;
  return (
    <div class="page">
      <PageHeader title="Incidents" sub="What your servers reported, most severe first. One problem is one incident." />
      {o && o.servers.total > 0 && (
        <div class="stats">
          <Stat label="Open" value={o.incidents.open} tone={o.incidents.open ? "warn" : "ok"} note={o.incidents.open ? "need a look" : "all quiet"} />
          <Stat
            label="High or critical"
            value={o.incidents.critical + o.incidents.high}
            tone={o.incidents.critical + o.incidents.high ? "bad" : "ok"}
            note={o.incidents.critical ? `${o.incidents.critical} critical` : "investigated by the AI"}
          />
          <Stat
            label="Servers"
            value={
              <>
                {o.servers.total - o.servers.problems}
                <span class="stat-of"> / {o.servers.total}</span>
              </>
            }
            tone={o.servers.problems ? "bad" : "ok"}
            note={o.servers.problems ? `${o.servers.problems} with a problem` : "all connected"}
          />
          <Stat
            label="AI reports, 24 h"
            value={o.ai.investigations_24h}
            tone={o.ai.state === "ready" ? "ok" : "warn"}
            note={o.ai.state === "ready" ? (o.ai.model ?? "").split("/").pop() : "AI is off"}
          />
        </div>
      )}
      <div class="toolbar">
        <div class="segs" role="tablist">
          {VIEWS.map(([v, label]) => (
            <button
              type="button"
              role="tab"
              key={v}
              aria-selected={view === v}
              class={`seg ${view === v ? "on" : ""}`}
              onClick={() => go({ view: v === "open" ? "" : v })}
            >
              {label}
              {data && v !== "all" ? <span class="seg-count">{data.counts[v]}</span> : null}
            </button>
          ))}
        </div>
        <input
          type="search"
          class="search"
          placeholder="Search title, server, app or #number"
          value={text}
          onInput={(e) => setText((e.target as HTMLInputElement).value)}
        />
        <select value={severity} onChange={(e) => go({ severity: (e.target as HTMLSelectElement).value })} aria-label="Severity">
          <option value="">Any severity</option>
          <option value="critical">Critical</option>
          <option value="high,critical">High or critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select value={server} onChange={(e) => go({ server: (e.target as HTMLSelectElement).value })} aria-label="Server">
          <option value="">All servers</option>
          {servers.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        {filtered && (
          <button type="button" class="link" onClick={() => go({ severity: "", server: "", app: "", q: "" })}>
            Clear filters
          </button>
        )}
      </div>
      {app && (
        <p class="muted small">
          Only incidents of the app <code>{app}</code>.
        </p>
      )}
      {error && <Notice kind="bad">{error}</Notice>}
      {!data && !error && (
        <p class="muted">
          <Spinner /> Loading…
        </p>
      )}
      {data && data.incidents.length === 0 && (
        <div class="empty">
          {o && o.servers.total === 0 ? (
            <>
              <h2>No servers yet</h2>
              <p class="muted">Install the agent on your first server and add it, with one command on the control plane:</p>
              <Command text={o.cmd === "./fleet" ? "./fleet install web-01 you@10.0.0.5" : `${o.cmd} add web-01 holmes@10.0.0.5`} />
            </>
          ) : filtered ? (
            <>
              <h2>Nothing matches</h2>
              <p class="muted">No incidents match these filters.</p>
            </>
          ) : view === "open" ? (
            <>
              <div class="empty-icon" aria-hidden="true">✓</div>
              <h2>All quiet</h2>
              <p class="muted">No open incidents. New ones appear here as soon as a server reports a problem.</p>
            </>
          ) : (
            <p class="muted">No incidents yet.</p>
          )}
        </div>
      )}
      {data && data.incidents.length > 0 && (
        <div class="inc-list">
          <IncidentListHead />
          {data.incidents.map((inc) => (
            <IncidentRow key={inc.id} inc={inc} now={now} />
          ))}
        </div>
      )}
      {data?.limited && <p class="muted small">Showing the first {data.incidents.length}; filter to narrow it down.</p>}
    </div>
  );
}
