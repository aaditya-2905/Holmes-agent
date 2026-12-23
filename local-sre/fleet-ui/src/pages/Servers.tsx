import { useState } from "preact/hooks";
import { api, type App, type ServerSummary } from "../api";
import { Ago, Command, IncidentRow, Notice, Spinner } from "../components/bits";
import { SERVER_STATE, href, size, usePoll, useTick, when } from "../util";

function StateBadge({ s }: { s: Pick<ServerSummary, "state"> }) {
  const kind = s.state === "ok" ? "ok" : s.state === "new" ? "plain" : "bad";
  return <span class={`badge state-${kind}`}>{SERVER_STATE[s.state] ?? s.state}</span>;
}

export function ServersPage({ cmd }: { cmd: string }) {
  const now = useTick();
  const { data, error } = usePoll(() => api.servers(), 15000, []);
  return (
    <div class="page">
      {error && <Notice kind="bad">{error}</Notice>}
      {!data && !error && (
        <p class="muted">
          <Spinner /> Loading…
        </p>
      )}
      {data && data.servers.length > 0 && (
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>Server</th>
                <th>Status</th>
                <th class="num">Open incidents</th>
                <th class="num">Apps</th>
                <th>Agent</th>
                <th>Last pull</th>
              </tr>
            </thead>
            <tbody>
              {data.servers.map((s) => (
                <tr key={s.name} class="clickable" onClick={() => (location.hash = href.server(s.name))}>
                  <td>
                    <a href={href.server(s.name)}>
                      <b>{s.name}</b>
                    </a>
                    <div class="muted small">
                      {s.address}
                      {s.os ? ` · ${s.os}` : ""}
                    </div>
                  </td>
                  <td>
                    <StateBadge s={s} />
                    {s.state !== "ok" && s.since && (
                      <div class="muted small">
                        since <Ago ts={s.since} now={now} />
                      </div>
                    )}
                    {s.watcher && s.watcher !== "running" && <div class="err small">watcher {s.watcher}</div>}
                    {s.missing > 0 && <div class="warn-text small">{s.missing} thing(s) it can't see</div>}
                  </td>
                  <td class="num">
                    {s.open_incidents ? (
                      <a href={href.incidents({ server: s.name })} onClick={(e) => e.stopPropagation()}>
                        {s.open_incidents}
                      </a>
                    ) : (
                      <span class="muted">0</span>
                    )}
                  </td>
                  <td class="num">{s.apps}</td>
                  <td>{s.agent_version ?? "-"}</td>
                  <td>
                    <Ago ts={s.last_ok_at} now={now} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {data && (
        <section class="card">
          <h2>{data.servers.length ? "Add another server" : "Add your first server"}</h2>
          <p class="muted">
            On the control plane, give it a name and the user that runs the agent there. It checks the server's host key
            and tells you how to install the agent (no root needed).
          </p>
          <Command text={`${cmd} add web-01 holmes@10.0.0.5`} />
        </section>
      )}
    </div>
  );
}

function appMemory(a: App): string {
  if (a.memory_bytes == null) return "-";
  return a.memory_limit_bytes ? `${size(a.memory_bytes)} of ${size(a.memory_limit_bytes)}` : size(a.memory_bytes);
}

function AppRow({ a, server }: { a: App; server: string }) {
  const [open, setOpen] = useState(false);
  const unreadable = a.log_sources.filter((s) => !s.readable).length;
  return (
    <>
      <tr class="clickable" onClick={() => setOpen(!open)} aria-expanded={open}>
        <td>
          <span class="caret">{open ? "▾" : "▸"}</span> <b>{a.name}</b>
          {a.role !== "app" && <span class="muted small"> (system)</span>}
          <div class="muted small">
            {a.runtime} {a.kind}
            {a.owner ? ` · user ${a.owner}` : ""}
          </div>
        </td>
        <td>
          <span class={`badge ${a.state === "running" || a.state === "active" ? "state-ok" : a.state === "failed" || a.state === "exited" ? "state-bad" : "plain"}`}>
            {a.state}
          </span>
        </td>
        <td>{appMemory(a)}</td>
        <td class="num">{a.restart_count ?? "-"}</td>
        <td>
          {a.log_sources.length}
          {unreadable > 0 && <span class="warn-text small"> ({unreadable} unreadable)</span>}
        </td>
        <td class="num">
          {a.open_incidents ? (
            <a href={href.incidents({ server, app: a.id })} onClick={(e) => e.stopPropagation()}>
              {a.open_incidents}
            </a>
          ) : (
            <span class="muted">0</span>
          )}
        </td>
      </tr>
      {open && (
        <tr class="detail-row">
          <td colSpan={6}>
            <dl class="kv">
              <dt>App id</dt>
              <dd>
                <code>{a.id}</code>
              </dd>
              {a.image && (
                <>
                  <dt>Image</dt>
                  <dd>{a.image}</dd>
                </>
              )}
              {a.unit && (
                <>
                  <dt>Unit</dt>
                  <dd>{a.unit}</dd>
                </>
              )}
              {a.started_at && (
                <>
                  <dt>Started</dt>
                  <dd>{a.started_at}</dd>
                </>
              )}
              {a.exit_code != null && (
                <>
                  <dt>Exit code</dt>
                  <dd>{a.exit_code}</dd>
                </>
              )}
              {a.oom_kills ? (
                <>
                  <dt>OOM kills</dt>
                  <dd>{a.oom_kills}</dd>
                </>
              ) : null}
            </dl>
            <h3>Log sources (found automatically)</h3>
            {a.log_sources.length === 0 ? (
              <p class="muted small">None found.</p>
            ) : (
              <ul class="sources">
                {a.log_sources.map((s, i) => (
                  <li key={i}>
                    <span class="badge plain">{s.kind}</span> <code>{s.ref}</code>{" "}
                    <span class="muted small">found via {s.via.replace(/_/g, " ")}</span>
                    {!s.readable && <div class="warn-text small">not readable{s.note ? `: ${s.note}` : ""}</div>}
                  </li>
                ))}
              </ul>
            )}
          </td>
        </tr>
      )}
    </>
  );
}

export function ServerPage({ name }: { name: string }) {
  const now = useTick();
  const [system, setSystem] = useState(false);
  const { data: s, error } = usePoll(() => api.server(name), 15000, [name]);
  if (!s) {
    return (
      <div class="page">
        <a class="back" href={href.servers()}>
          ← Servers
        </a>
        {error ? <Notice kind="bad">{error}</Notice> : <p class="muted"><Spinner /> Loading…</p>}
      </div>
    );
  }
  const missing = s.capabilities.filter((c) => !c.available);
  const apps = s.app_list.filter((a) => system || a.role === "app");
  const hiddenSystem = s.app_list.filter((a) => a.role !== "app").length;
  return (
    <div class="page">
      <a class="back" href={href.servers()}>
        ← Servers
      </a>
      <header class="inc-header">
        <div class="inc-badges">
          <StateBadge s={s} />
        </div>
        <h1>{s.name}</h1>
        <div class="facts">
          <span>{s.address}</span>
          {s.hostname && <span>host name {s.hostname}</span>}
          {s.os && <span>{s.os}</span>}
          {s.kernel && <span>kernel {s.kernel}</span>}
          {s.cpus != null && <span>{s.cpus} CPUs</span>}
          {s.memory_bytes != null && <span>{size(s.memory_bytes)} RAM</span>}
          {s.agent_version && <span>holmes-node {s.agent_version}</span>}
          <span>
            last pull <Ago ts={s.last_ok_at} now={now} />
          </span>
        </div>
      </header>
      {s.error && (
        <Notice kind="bad">
          {SERVER_STATE[s.state] ?? "Problem"}
          {s.since ? ` since ${when(s.since)}` : ""}: {s.error}
        </Notice>
      )}
      {s.watcher && s.watcher !== "running" && (
        <Notice kind="bad">
          The agent's watcher {s.watcher === "never started" ? "has never started" : `is ${s.watcher}`}: nothing on this
          server is being watched. On the server, as the agent's
          user: <code>systemctl --user status holmes-node</code> (or <code>systemctl status holmes-node</code> if it was
          installed as a system service)
        </Notice>
      )}
      {s.missed_signals > 0 && (
        <Notice kind="warn">{s.missed_signals} signal(s) were lost on the server before they could be pulled.</Notice>
      )}

      {missing.length > 0 && (
        <section class="card">
          <h2>What the agent can't see ({missing.length})</h2>
          <p class="muted small">Grant these on the server to get fuller evidence. Nothing here needs root at run time.</p>
          <ul class="caps">
            {missing.map((c) => (
              <li key={c.name}>
                <b>{c.name.replace(/_/g, " ")}</b>
                {c.detail && <span class="muted"> · {c.detail}</span>}
                {c.hint && <div class="small">To fix: {c.hint}</div>}
              </li>
            ))}
          </ul>
        </section>
      )}

      <section class="card">
        <div class="card-head">
          <h2>Apps ({apps.length})</h2>
          {hiddenSystem > 0 && (
            <label class="check">
              <input type="checkbox" checked={system} onChange={(e) => setSystem((e.target as HTMLInputElement).checked)} />
              Show {hiddenSystem} OS service(s)
            </label>
          )}
        </div>
        {s.inventory_at && <p class="muted small">As found {when(s.inventory_at)}. Select an app for its log sources.</p>}
        {apps.length === 0 ? (
          <p class="muted">{s.inventory_at ? "No apps found." : "Not pulled yet."}</p>
        ) : (
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>App</th>
                  <th>State</th>
                  <th>Memory</th>
                  <th class="num">Restarts</th>
                  <th>Logs</th>
                  <th class="num">Open incidents</th>
                </tr>
              </thead>
              <tbody>
                {apps.map((a) => (
                  <AppRow key={a.id} a={a} server={s.name} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section class="card">
        <div class="card-head">
          <h2>Recent incidents</h2>
          <a href={href.incidents({ server: s.name, view: "all" })}>All of {s.name}'s incidents</a>
        </div>
        {s.incidents.length === 0 ? (
          <p class="muted">None.</p>
        ) : (
          <div class="inc-list">
            {s.incidents.map((inc) => (
              <IncidentRow key={inc.id} inc={inc} now={now} showServer={false} />
            ))}
          </div>
        )}
      </section>

      {s.capabilities.some((c) => c.available) && (
        <details class="card">
          <summary>What the agent can see</summary>
          <ul class="caps">
            {s.capabilities
              .filter((c) => c.available)
              .map((c) => (
                <li key={c.name}>
                  <b>{c.name.replace(/_/g, " ")}</b>
                  {c.detail && <span class="muted"> · {c.detail}</span>}
                </li>
              ))}
          </ul>
          <p class="muted small">Host key fingerprint (pinned): {s.fingerprint}</p>
        </details>
      )}
    </div>
  );
}
