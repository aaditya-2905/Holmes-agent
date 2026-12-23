import { useEffect, useState } from "preact/hooks";
import { api, type Overview } from "../api";
import { Command, IncidentRow, Notice, Spinner } from "../components/bits";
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
  return (
    <div class="page">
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
              {data && v !== "all" ? <span class="count">{data.counts[v]}</span> : null}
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
          {overview && overview.servers.total === 0 ? (
            <>
              <h2>No servers yet</h2>
              <p>Add the first one on the control plane, then install the agent on it as the command explains:</p>
              <Command text={`${overview.cmd} add web-01 holmes@10.0.0.5`} />
            </>
          ) : filtered ? (
            <p>No incidents match these filters.</p>
          ) : view === "open" ? (
            <>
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
          {data.incidents.map((inc) => (
            <IncidentRow key={inc.id} inc={inc} now={now} />
          ))}
        </div>
      )}
      {data?.limited && <p class="muted small">Showing the first {data.incidents.length}; filter to narrow it down.</p>}
    </div>
  );
}
