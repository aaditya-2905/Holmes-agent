// One app on one server: how it is, its live logs, its files, its alert rules and its incidents.
import { useState } from "preact/hooks";
import { api, type App, type Change, type ServerDetail } from "../api";
import { AppAlerts, AppState, LogSources, RUNTIME, shortImage, startedAt, type Send } from "../components/Apps";
import { Ago, Card, Facts, IncidentListHead, IncidentRow, Notice, PageHeader, Spinner, Stat, Tabs } from "../components/bits";
import { FileBrowser, parentPath } from "../components/Files";
import { LookBar, LookFailed, LookLoading, Output, useLook } from "../components/Look";
import { TextLines } from "../components/TextLines";
import { isUp, limit, Meter, pct } from "../components/Usage";
import { href, size, usePoll, useTick, when } from "../util";
import { lockReason } from "./Servers";

type AppTab = "overview" | "logs" | "files" | "alerts" | "incidents";
const TABS: AppTab[] = ["overview", "logs", "files", "alerts", "incidents"];
const pending = (c: Change) => c.status === "waiting" || c.status === "applying";
const isContainer = (a: App) => a.kind === "container";
const isService = (a: App) => a.runtime === "systemd" || a.runtime === "systemd-user";

/** What container_inspect says (holmes_node/tools.py container_summary). */
interface Inspect {
  name: string;
  image: string | null;
  command: string;
  state: Record<string, any>;
  health: { status: string | null; failing_streak: number | null; last_checks: { start: string | null; exit_code: number | null; output: string }[] } | null;
  restart_count: number | null;
  restart_policy: { Name?: string; MaximumRetryCount?: number } | null;
  limits: { Memory?: number | null; NanoCpus?: number | null; CpuQuota?: number | null; CpuPeriod?: number | null; PidsLimit?: number | null };
  mounts: { type: string | null; source: string | null; destination: string | null; rw: boolean | null }[];
  ports: Record<string, { HostIp: string; HostPort: string }[] | null> | null;
  networks: string[];
  working_dir?: string | null;
  user?: string | null;
  env_names?: string[];
}

function useInspect(s: ServerDetail, a: App) {
  const state = useLook(s.name, "container_inspect", isContainer(a) ? { app: a.id } : null);
  const data = state.look?.result?.parsed as Inspect | null | undefined;
  return { state, data: data && typeof data === "object" ? data : null };
}

function portsText(ports: Inspect["ports"]): string[] {
  return Object.entries(ports ?? {}).map(([inside, bound]) =>
    bound && bound.length
      ? `${[...new Set(bound.map((b) => `${b.HostIp === "0.0.0.0" || b.HostIp === "::" || !b.HostIp ? "" : `${b.HostIp}:`}${b.HostPort}`))].join(", ")} → ${inside}`
      : `${inside} (not published)`,
  );
}

function Container({ s, a, onFiles }: { s: ServerDetail; a: App; onFiles: (path: string) => void }) {
  const { state, data } = useInspect(s, a);
  return (
    <Card title="Container" actions={<LookBar state={state} />}>
      <LookLoading state={state} what="the container" />
      {state.error && <LookFailed error={state.error} server={s.name} />}
      {data && (
        <div class="container-facts">
          <Facts
            items={[
              ["Image", data.image ? <span class="mono-text break">{data.image}</span> : null],
              ["Command", data.command ? <code class="break">{data.command}</code> : null],
              ["Working folder", data.working_dir ? <code>{data.working_dir}</code> : null],
              ["Runs as", data.user ? `user ${data.user}` : "the image's default user"],
              ["Started", data.state?.StartedAt ? startedAt(data.state.StartedAt) : null],
              ["Last exit", data.state?.Running ? null : data.state?.ExitCode != null ? `code ${data.state.ExitCode}${data.state.OOMKilled ? " (out of memory)" : ""}` : null],
              ["Health", data.health?.status ? `${data.health.status}${data.health.failing_streak ? `, failing ${data.health.failing_streak}× in a row` : ""}` : "no health check"],
              ["Restart policy", data.restart_policy?.Name ? `${data.restart_policy.Name}${data.restart_policy.MaximumRetryCount ? ` (at most ${data.restart_policy.MaximumRetryCount})` : ""}` : "none"],
              ["Memory limit", data.limits?.Memory ? size(data.limits.Memory) : "none"],
              ["CPU limit", data.limits?.NanoCpus ? `${(data.limits.NanoCpus / 1e9).toFixed(2)} CPUs` : data.limits?.CpuQuota && data.limits.CpuPeriod ? `${(data.limits.CpuQuota / data.limits.CpuPeriod).toFixed(2)} CPUs` : "none"],
              ["Ports", portsText(data.ports).length ? portsText(data.ports).join(" · ") : "none published"],
              ["Networks", data.networks.join(", ") || null],
            ]}
          />
          {data.health?.last_checks?.length ? (
            <details class="calls">
              <summary>Last health checks</summary>
              <ul>
                {data.health.last_checks.map((h, i) => (
                  <li key={i}>
                    exit {h.exit_code} {h.start ? `· ${startedAt(h.start)}` : ""}
                    {h.output && <pre class="pre">{h.output}</pre>}
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
          {data.mounts.length > 0 && (
            <>
              <h3>Mounts</h3>
              <table class="table compact">
                <thead>
                  <tr>
                    <th>In the container</th>
                    <th>From</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {data.mounts.map((m, i) => (
                    <tr key={i}>
                      <td>
                        {m.destination ? (
                          <button type="button" class="link mono-text" onClick={() => onFiles(m.destination!)}>
                            {m.destination}
                          </button>
                        ) : "–"}
                      </td>
                      <td>
                        {m.type === "bind" && m.source ? (
                          <a class="mono-text" href={href.server(s.name, "system", { view: "files", path: m.source })}
                            title="Open on the server">
                            {m.source}
                          </a>
                        ) : (
                          <span class="muted">{m.type === "volume" ? `volume${m.source ? ` ${m.source.split("/").slice(-2, -1)[0] ?? ""}` : ""}` : m.type}</span>
                        )}
                      </td>
                      <td class="muted small">{m.rw === false ? "read-only" : "read-write"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
          {data.env_names && data.env_names.length > 0 && (
            <>
              <h3>Environment variables ({data.env_names.length})</h3>
              <p class="muted small">Names only: their values are never read off the server.</p>
              <div class="chips">
                {data.env_names.map((n) => (
                  <code key={n} class="chip-code">
                    {n}
                  </code>
                ))}
              </div>
            </>
          )}
          {data.env_names === undefined && (
            <p class="muted small">Environment variable names come with agent 0.5.0 and its Docker gateway (./fleet install).</p>
          )}
        </div>
      )}
    </Card>
  );
}

function ServiceStatus({ s, a }: { s: ServerDetail; a: App }) {
  const args = a.unit ? { unit: a.unit, ...(a.runtime === "systemd-user" ? { user: true } : {}) } : null;
  const state = useLook(s.name, "service_status", args);
  return (
    <Card title="Service status" actions={<LookBar state={state} />}>
      {!a.unit && <p class="muted">No unit known for this service.</p>}
      <LookLoading state={state} what="its status" />
      {state.error && <LookFailed error={state.error} server={s.name} />}
      {state.look?.result && <Output text={state.look.result.output} />}
    </Card>
  );
}

function Overview({ s, a, onFiles }: { s: ServerDetail; a: App; onFiles: (path: string) => void }) {
  const st = s.settings;
  return (
    <>
      <div class="stats">
        <Stat label="CPU" value={a.cpu_pct != null ? pct(a.cpu_pct) : <span class="muted">–</span>}
          tone={a.cpu_pct == null ? undefined : a.cpu_pct >= limit("app_cpu", st) ? "bad" : "ok"} note="of the whole server, now" />
        <div class="stat">
          <div class="stat-label">Memory</div>
          <div class="stat-value">{a.memory_bytes != null ? size(a.memory_bytes) : <span class="muted">–</span>}</div>
          {a.memory_limit_bytes && a.mem_limit_pct != null ? (
            <Meter value={a.mem_limit_pct} at={limit("app_memory_limit", st)} note={`of its ${size(a.memory_limit_bytes)} limit`} />
          ) : null}
        </div>
        <Stat label="Restarts" value={a.restart_count ?? <span class="muted">–</span>}
          tone={a.restart_count ? "warn" : undefined} note={a.started_at ? `running since ${startedAt(a.started_at)}` : undefined} />
        <Stat label={a.oom_kills ? "Out-of-memory kills" : "Processes"} value={a.oom_kills || a.pids || <span class="muted">–</span>}
          tone={a.oom_kills ? "bad" : undefined} note={a.oom_kills ? "the kernel killed it for memory" : undefined} />
      </div>
      <div class="overview-cols">
        <div class="overview-main">
          {isContainer(a) && <Container s={s} a={a} onFiles={onFiles} />}
          {isService(a) && <ServiceStatus s={s} a={a} />}
        </div>
        <div class="overview-side">
          <Card title="Details">
            <Facts
              items={[
                ["Kind", RUNTIME[a.runtime] ?? `${a.runtime} ${a.kind}`],
                ["Compose", a.project ? `${a.project}${a.service ? ` / ${a.service}` : ""}` : null],
                ["Image", a.image && !isContainer(a) ? <span class="mono-text break" title={a.image}>{shortImage(a.image)}</span> : null],
                ["Unit", a.unit ? <code>{a.unit}</code> : null],
                ["About", a.description || null],
                ["Runs as", isContainer(a) ? null : a.owner],
                ["Exit code", a.exit_code],
                ["Watched", a.ignored ? "no: nothing about it opens an incident" : "yes"],
                ["App id", <code class="break">{a.id}</code>],
              ]}
            />
          </Card>
          <Card title="Ask the AI">
            <p class="muted small">How it is doing, why it is slow, what an error means, how it is set up. The AI looks with
              the same read-only tools.</p>
            <a class="btn" href={href.ask({ server: s.name, app: a.id })}>
              Ask about {a.name}
            </a>
          </Card>
        </div>
      </div>
    </>
  );
}

function Logs({ s, a }: { s: ServerDetail; a: App }) {
  const readable = a.log_sources.map((src, i) => ({ ...src, i })).filter((src) => src.readable);
  const [source, setSource] = useState<number | null>(readable[0]?.i ?? null);
  const [lines, setLines] = useState(1000);
  const [live, setLive] = useState(true);
  const state = useLook(s.name, "logs", source == null ? null : { app: a.id, source, lines }, live ? 5000 : undefined);
  const got = state.look?.result?.sources?.[0];
  const unreadable = a.log_sources.filter((src) => !src.readable);
  if (!a.log_sources.length) {
    return (
      <Notice kind="info">
        No log sources were found for {a.name}. Add a log file or pattern under{" "}
        <a href={href.app(s.name, a.id, "alerts")}>Alerts and logs</a>.
      </Notice>
    );
  }
  return (
    <Card flush>
      <div class="card-pad">
        <div class="log-head">
          {readable.length > 1 ? (
            <select value={source ?? ""} onChange={(e) => setSource(Number((e.target as HTMLSelectElement).value))} aria-label="Log source">
              {readable.map((src) => (
                <option key={src.i} value={src.i}>
                  {src.kind}: {src.ref.length > 70 ? `…${src.ref.slice(-70)}` : src.ref}
                </option>
              ))}
            </select>
          ) : readable.length === 1 ? (
            <span class="log-source">
              <span class="badge plain">{readable[0].kind}</span> <code>{readable[0].kind === "container" ? a.name : readable[0].ref}</code>
            </span>
          ) : null}
          <select value={lines} onChange={(e) => setLines(Number((e.target as HTMLSelectElement).value))} aria-label="Lines">
            {[200, 1000, 5000].map((n) => (
              <option key={n} value={n}>
                Last {n} lines
              </option>
            ))}
          </select>
          <label class="check live-check" title="read again every 5 s">
            <input type="checkbox" checked={live} onChange={(e) => setLive((e.target as HTMLInputElement).checked)} />
            <span class={`live-dot ${live ? "on" : ""}`} aria-hidden="true" />
            Live
          </label>
          <span class="log-head-end">
            <span class="muted small">
              {state.loading && !state.look ? <><Spinner /> Reading…</> : state.look?.done_at ? `Read ${when(state.look.done_at)}` : ""}
            </span>
            <button type="button" class="btn small-btn" onClick={state.reload} disabled={state.loading}>
              Refresh
            </button>
          </span>
        </div>
        {unreadable.length > 0 && (
          <p class="warn-text small">
            {unreadable.length} source{unreadable.length === 1 ? " isn't" : "s aren't"} readable by the agent:{" "}
            {unreadable.map((u) => `${u.ref}${u.note ? ` (${u.note})` : ""}`).join("; ")}
          </p>
        )}
        {readable.length === 0 && <Notice kind="warn">None of {a.name}'s log sources can be read by the agent's user.</Notice>}
        {state.error && <LookFailed error={state.error} server={s.name} />}
        {got && !got.readable && <Notice kind="warn">{got.note}</Notice>}
        {got?.readable && <TextLines text={got.text ?? ""} tail tall empty="No log lines." />}
        <p class="muted small">Secrets are masked on the server before the lines leave it.</p>
      </div>
    </Card>
  );
}

function Files({ s, a, query, go }: { s: ServerDetail; a: App; query: URLSearchParams; go: (q: Record<string, string | null>) => void }) {
  const { data } = useInspect(s, a);
  const unit = isService(a) && a.unit ? { unit: a.unit, ...(a.runtime === "systemd-user" ? { user: true } : {}) } : null;
  const cfg = useLook(s.name, "service_config", unit);
  // the configuration files its unit points at (EnvironmentFile=-/etc/default/cron, --config /etc/x.conf …)
  const named = [...new Set((cfg.look?.result?.output ?? "").match(/\/etc\/[\w@.+-]+(?:\/[\w@.+-]+)*/g) ?? [])]
    .filter((f) => !f.startsWith("/etc/systemd/"))
    .slice(0, 20);
  if (isContainer(a)) {
    const start = data?.working_dir || "/";
    const places: [string, string, string][] = [["/", "The container's root", ""]];
    if (data?.working_dir && data.working_dir !== "/") places.push([data.working_dir, "Its working folder", ""]);
    places.push(["/etc", "Configuration", ""]);
    for (const m of data?.mounts ?? []) if (m.destination && !places.some(([p]) => p === m.destination)) places.push([m.destination, "Mounted", ""]);
    const binds = (data?.mounts ?? []).filter((m) => m.type === "bind" && m.source);
    return (
      <>
        <FileBrowser
          server={s.name}
          scope={{ kind: "container", app: a.id, name: a.name }}
          path={query.get("path") || start}
          file={query.get("file")}
          places={places}
          onNavigate={({ path, file }) => go({ path, file: file ?? null })}
        />
        {binds.length > 0 && (
          <Card title="Mounted from the server">
            <p class="muted small">These folders and files live on {s.name} itself; open them there too.</p>
            <ul class="found">
              {binds.map((m) => (
                <li key={m.source!}>
                  <a class="mono-text" href={href.server(s.name, "system", { view: "files", path: m.source })}>
                    {m.source}
                  </a>{" "}
                  <span class="muted small">→ {m.destination}</span>
                </li>
              ))}
            </ul>
          </Card>
        )}
      </>
    );
  }
  return (
    <>
      <Card title="Unit file" actions={<LookBar state={cfg} />}>
        <p class="muted small">How systemd runs {a.name}: its unit file and drop-ins, as systemd reads them.</p>
        <LookLoading state={cfg} what="the unit file" />
        {cfg.error && <LookFailed error={cfg.error} server={s.name} />}
        {cfg.look?.result && <TextLines text={cfg.look.result.output} levels={false} />}
      </Card>
      <Card title="Its configuration">
        {named.length > 0 && (
          <>
            <p class="muted small">Files under /etc that its unit names:</p>
            <ul class="found">
              {named.map((f) => (
                <li key={f}>
                  <a class="mono-text" href={href.server(s.name, "system", { view: "files", path: parentPath(f), file: f })}>
                    {f}
                  </a>
                </li>
              ))}
            </ul>
          </>
        )}
        <p class="muted small">
          Services keep their configuration on the server, usually under /etc.{" "}
          <a href={href.server(s.name, "system", { view: "files", path: "/etc" })}>Browse /etc on {s.name}</a>
        </p>
      </Card>
    </>
  );
}

export function AppPage({ server, appId, tab, query }: { server: string; appId: string; tab?: string; query: URLSearchParams }) {
  const now = useTick();
  const { data: s, error, reload } = usePoll(
    () => api.server(server),
    (d) => (d && d.changes.some(pending) ? 1500 : 15000),
    [server],
  );
  const current: AppTab = TABS.includes(tab as AppTab) ? (tab as AppTab) : "overview";
  const crumbs: [string, string?][] = [["Servers", href.servers()], [server, href.server(server)], ["Apps", href.server(server, "apps")]];
  if (!s) {
    return (
      <div class="page">
        <PageHeader crumbs={crumbs} title={appId.split(":").pop() ?? appId} />
        {error ? <Notice kind="bad">{error}</Notice> : <p class="muted"><Spinner /> Loading…</p>}
      </div>
    );
  }
  const a = s.app_list.find((x) => x.id === appId);
  if (!a) {
    return (
      <div class="page">
        <PageHeader crumbs={crumbs} title={appId.split(":").pop() ?? appId} />
        <Notice kind="warn">
          {server} doesn't run an app with the id <code>{appId}</code> now (it may have been removed or renamed).{" "}
          <a href={href.server(server, "apps")}>See {server}'s apps</a>
        </Notice>
      </div>
    );
  }
  const locked = lockReason(s);
  const saving = s.changes.filter(pending);
  const send: Send = async (patch) => {
    await api.setting(server, patch);
    await reload();
  };
  const incidents = s.incidents.filter((i) => i.subjects.some((sub) => sub.kind === "app" && sub.id === a.id));
  const open = incidents.filter((i) => i.status !== "resolved").length;
  const go = (t: AppTab, q?: Record<string, string | null>) => (location.hash = href.app(server, a.id, t === "overview" ? undefined : t, q));
  const kind = RUNTIME[a.runtime] ?? `${a.runtime} ${a.kind}`;
  return (
    <div class="page">
      <PageHeader
        crumbs={[...crumbs, [a.name]]}
        title={a.name}
        badges={
          <>
            <span class={`badge state state-${isUp(a.state) ? "ok" : a.state === "failed" || a.state === "exited" ? "bad" : "idle"}`}>
              <AppState state={a.state} />
            </span>
            {a.ignored && <span class="badge plain">not watched</span>}
            {open > 0 && <span class="badge sev-high">{open} open incident{open === 1 ? "" : "s"}</span>}
          </>
        }
        sub={
          <>
            <span>{kind}</span>
            {a.project && <span>{a.project}{a.service ? ` / ${a.service}` : ""}</span>}
            {a.image && <span class="mono-text" title={a.image}>{shortImage(a.image)}</span>}
            {a.unit && !a.image && <span class="mono-text">{a.unit}</span>}
            <span>
              on <a href={href.server(server)}>{server}</a>
            </span>
          </>
        }
        actions={
          <a class="btn" href={href.ask({ server, app: a.id })}>
            Ask the AI
          </a>
        }
      />
      {saving.length > 0 && (
        <Notice kind="info">
          <Spinner /> Saving to {server}: {saving[saving.length - 1].summary}
        </Notice>
      )}
      <Tabs<AppTab>
        value={current}
        onChange={(t) => go(t)}
        tabs={[
          { id: "overview", label: "Overview" },
          { id: "logs", label: "Logs" },
          { id: "files", label: isContainer(a) ? "Files" : "Unit file" },
          { id: "alerts", label: "Alerts and logs" },
          { id: "incidents", label: "Incidents", count: open || null, alert: open > 0 },
        ]}
      />
      {current === "overview" && <Overview s={s} a={a} onFiles={(path) => go("files", { path })} />}
      {current === "logs" && <Logs key={a.id} s={s} a={a} />}
      {current === "files" && <Files s={s} a={a} query={query} go={(q) => go("files", q)} />}
      {current === "alerts" && (
        <>
          {locked && <Notice kind="warn">{locked}</Notice>}
          <div class="grid-2 align-start">
            <Card title={`Alerts for ${a.name}`}>
              <AppAlerts a={a} s={s} locked={!!locked || saving.length > 0} send={send} />
            </Card>
            <Card title="Log sources">
              <LogSources a={a} s={s} locked={!!locked || saving.length > 0} send={send} />
            </Card>
          </div>
        </>
      )}
      {current === "incidents" && (
        <Card flush title="Incidents" actions={<a href={href.incidents({ server, app: a.id, view: "all" })}>All of {a.name}'s incidents →</a>}>
          {incidents.length === 0 ? (
            <p class="muted card-pad">None among {server}'s recent incidents.</p>
          ) : (
            <div class="inc-list bare">
              <IncidentListHead showServer={false} />
              {incidents.map((inc) => (
                <IncidentRow key={inc.id} inc={inc} now={now} showServer={false} />
              ))}
            </div>
          )}
        </Card>
      )}
      <p class="muted small page-foot">
        Apps found {when(s.inventory_at)} · last pulled <Ago ts={s.last_ok_at} now={now} />
      </p>
    </div>
  );
}
