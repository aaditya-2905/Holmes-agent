import { useEffect, useRef, useState } from "preact/hooks";
import { api, type Change, type ServerDetail, type ServerSettings, type ServerSummary } from "../api";
import { AppsTab, type Send } from "../components/Apps";
import { SYSTEM_VIEWS, SystemTab, type SystemView } from "../components/System";
import { Ago, Card, Command, Dot, Facts, IncidentListHead, IncidentRow, Menu, MenuItem, Notice, PageHeader, Spinner, Stat, Tabs, type Tone } from "../components/bits";
import { Overview } from "../components/Overview";
import { ServerRules, ruleLabel } from "../components/Rules";
import { Meter, limit, olderAgent, serverIssues } from "../components/Usage";
import { SERVER_STATE, href, size, usePoll, useTick, when } from "../util";

export function serverTone(s: Pick<ServerSummary, "state" | "watcher">): Tone {
  if (s.state === "new") return "idle";
  if (s.state !== "ok") return "bad";
  return s.watcher && s.watcher !== "running" ? "warn" : "ok";
}

function StateBadge({ s }: { s: Pick<ServerSummary, "state" | "watcher"> }) {
  const tone = serverTone(s);
  return (
    <span class={`badge state state-${tone}`}>
      <Dot tone={tone} />
      {SERVER_STATE[s.state] ?? s.state}
    </span>
  );
}

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
const pending = (c: Change) => c.status === "waiting" || c.status === "applying";

/** Wait for the puller to carry out a change (it looks for new ones every second). */
async function settle(id: number, alive: () => boolean = () => true): Promise<Change> {
  const until = Date.now() + 5 * 60 * 1000;
  for (;;) {
    const change = await api.change(id);
    if (!pending(change)) return change;
    if (!alive()) throw new Error("stopped waiting: the page was closed");
    if (Date.now() > until) throw new Error(`still waiting for the puller after 5 min (change #${id}); is it running?`);
    await new Promise((r) => window.setTimeout(r, 1000));
  }
}

// ---------------------------------------------------------------- add a server

type AddStep =
  | { step: "form"; error?: string }
  | { step: "scanning" }
  | { step: "confirm"; fingerprint: string; label: string; compare: string }
  | { step: "adding" }
  | { step: "done"; result: Record<string, any> };

function AddServer({ first, cmd, pullerRunning, startHint, onAdded }: {
  first: boolean;
  cmd: string;
  pullerRunning: boolean;
  startHint: string;
  onAdded: () => void;
}) {
  const [name, setName] = useState("");
  const [address, setAddress] = useState("");
  const [state, setState] = useState<AddStep>({ step: "form" });
  const mounted = useRef(true);
  useEffect(() => () => void (mounted.current = false), []);
  const alive = () => mounted.current;

  const scan = async (e: Event) => {
    e.preventDefault();
    setState({ step: "scanning" });
    try {
      const { change } = await api.addServer("scan", name.trim(), address.trim());
      const done = await settle(change, alive);
      if (done.status === "failed") return setState({ step: "form", error: done.error ?? "failed" });
      const key = (done.result?.keys ?? [])[0];
      setState({ step: "confirm", fingerprint: done.result?.fingerprint, label: key?.label ?? "", compare: done.result?.compare });
    } catch (err) {
      setState({ step: "form", error: message(err) });
    }
  };

  const add = async (fingerprint: string) => {
    setState({ step: "adding" });
    try {
      const { change } = await api.addServer("add", name.trim(), address.trim(), fingerprint);
      const done = await settle(change, alive);
      if (done.status === "failed") return setState({ step: "form", error: done.error ?? "failed" });
      setState({ step: "done", result: done.result ?? {} });
      onAdded();
    } catch (err) {
      setState({ step: "form", error: message(err) });
    }
  };

  const again = () => {
    setName("");
    setAddress("");
    setState({ step: "form" });
  };
  const n = name.trim().toLowerCase();
  const addr = address.trim();
  const user = addr.split("@").slice(0, -1).join("@") || "the agent's user";
  const host = (addr.split("@").pop() ?? "").replace(/:\d+$/, "");

  return (
    <section class="card">
      <div class="card-head">
        <h2>{first ? "Add your first server" : "Add a server"}</h2>
      </div>
      {!pullerRunning && (
        <Notice kind="warn">
          The puller is not running, so this would wait. Start it on the control plane: <Command text={startHint} />
        </Notice>
      )}
      {(state.step === "form" || state.step === "scanning") && (
        <form class="add-form" onSubmit={scan}>
          <label class="field">
            <span>Name</span>
            <input value={name} onInput={(e) => setName((e.target as HTMLInputElement).value)} placeholder="web-01"
              required autocomplete="off" spellcheck={false} disabled={state.step === "scanning"} />
          </label>
          <label class="field wide">
            <span>User and address</span>
            <input value={address} onInput={(e) => setAddress((e.target as HTMLInputElement).value)}
              placeholder="holmes@10.0.0.5" required autocomplete="off" spellcheck={false}
              disabled={state.step === "scanning"} />
          </label>
          <button type="submit" class="btn primary" disabled={state.step === "scanning" || !n || !addr}>
            {state.step === "scanning" ? <><Spinner /> Reading its host key…</> : "Next: check its host key"}
          </button>
          {state.step === "form" && state.error && <div class="err small form-wide">{state.error}</div>}
          <p class="muted small form-wide">
            The user is the one that runs the agent on that server (no root needed). Another SSH port: <code>holmes@10.0.0.5:2222</code>.
            The same from the control plane: <code>{cmd} add web-01 holmes@10.0.0.5</code>
          </p>
          {cmd === "./fleet" && (
            <p class="muted small form-wide">
              Agent not installed there yet? One command on the control plane installs it with your own login and adds
              the server, with nothing to compare: <code>./fleet install web-01 you@10.0.0.5</code>
            </p>
          )}
        </form>
      )}
      {state.step === "confirm" && (
        <div>
          <p>
            <b>{n}</b> ({addr}) presents this host key:
          </p>
          <p class="fingerprint">
            <span class="badge plain">{state.label}</span> <code>{state.fingerprint}</code>
          </p>
          <p class="muted">
            Compare it on the server (any admin login): <Command text={state.compare} />
          </p>
          <p class="muted small">If it is different, don't add it: something may be between you and the server.</p>
          <div class="actions">
            <button type="button" class="btn primary" onClick={() => add(state.fingerprint)}>
              It's the same: add {n}
            </button>
            <button type="button" class="btn ghost" onClick={() => setState({ step: "form" })}>
              Cancel
            </button>
          </div>
        </div>
      )}
      {state.step === "adding" && (
        <p class="muted">
          <Spinner /> Adding {n} and connecting…
        </p>
      )}
      {state.step === "done" && (
        <div>
          {state.result.connected ? (
            <Notice kind="ok">
              Connected: holmes-node {state.result.agent_version} on {state.result.hostname}, {state.result.apps} app(s)
              found, {state.result.signals} signal(s) pulled. <a href={href.server(n)}>Open {n}</a>
            </Notice>
          ) : state.result.install ? (
            <>
              <Notice kind="warn">{n} is added, but it doesn't accept the control plane yet: install the agent there.</Notice>
              <p>
                Copy the <code>holmes_node</code> folder to {host} and, as the user {user}, run:
              </p>
              <Command text={state.result.install} />
              {cmd === "./fleet" && (
                <p class="muted small">
                  Or, on the control plane, with your own login to {host}: <code>./fleet install {n} you@{host}</code>
                </p>
              )}
              <p class="muted small">
                The puller tries again every 30 s; <a href={href.server(n)}>{n}'s page</a> shows when it connects.
              </p>
            </>
          ) : (
            <Notice kind="warn">
              {n} is added, but not connected yet: {state.result.error}. The puller tries again every 30 s;{" "}
              <a href={href.server(n)}>{n}'s page</a> shows why it can't connect.
            </Notice>
          )}
          <button type="button" class="btn ghost" onClick={again}>
            Add another server
          </button>
        </div>
      )}
    </section>
  );
}

function ServerRow({ s, now, latest }: { s: ServerSummary; now: number; latest: string }) {
  const u = s.usage;
  const issues = serverIssues(s).filter((i) => i !== SERVER_STATE[s.state]);
  const old = olderAgent(s.agent_version, latest);
  return (
    <tr class="clickable" onClick={() => (location.hash = href.server(s.name))}>
      <td>
        <a class="row-title" href={href.server(s.name)}>
          {s.name}
        </a>
        <div class="muted small nowrap">{s.address}</div>
        {s.os && <div class="muted small nowrap">{s.os}</div>}
      </td>
      <td>
        <StateBadge s={s} />
        {s.state !== "ok" && s.since && (
          <div class="muted small">
            since <Ago ts={s.since} now={now} />
          </div>
        )}
        {issues.map((i) => (
          <div key={i} class="warn-text small">
            {i}
          </div>
        ))}
      </td>
      {u ? (
        <>
          <td class="meter-cell">
            <Meter value={u.cpu_pct} at={limit("host_cpu")} stale={u.stale}
              note={s.cpus ? `${s.cpus} CPUs${u.load1 != null ? ` · load ${u.load1.toFixed(1)}` : ""}` : undefined} />
          </td>
          <td class="meter-cell">
            <Meter value={u.mem_used_pct} at={limit("host_memory")} stale={u.stale}
              note={u.mem_total_bytes ? `of ${size(u.mem_total_bytes)}` : undefined} />
          </td>
          <td class="meter-cell">
            {u.disk ? (
              <Meter value={u.disk.used_pct} at={limit("disk_space")} stale={u.stale}
                note={`${u.disk.mount} · ${size(u.disk.free_bytes)} free`} />
            ) : (
              <span class="muted">–</span>
            )}
          </td>
        </>
      ) : (
        <td colSpan={3} class="muted small">
          {s.state === "new" ? "Not pulled yet"
            : s.watcher && s.watcher !== "running" ? "No usage: the agent's watcher isn't running"
            : old ? `Update the agent (${s.agent_version}) to see usage` : "No usage reported yet"}
        </td>
      )}
      <td class="num">{s.apps}</td>
      <td class="num">
        {s.open_incidents ? (
          <a class="num-link hot" href={href.incidents({ server: s.name })} onClick={(e) => e.stopPropagation()}>
            {s.open_incidents}
          </a>
        ) : (
          <span class="muted">0</span>
        )}
      </td>
      <td class="nowrap">
        <Ago ts={s.last_ok_at} now={now} />
        <div class="muted small">
          agent {s.agent_version ?? "–"}
          {old && <span class="warn-text"> · update</span>}
        </div>
      </td>
    </tr>
  );
}

export function ServersPage({ cmd, startHint }: { cmd: string; startHint: string }) {
  const now = useTick();
  const [adding, setAdding] = useState(false);
  const { data, error, reload } = usePoll(() => api.servers(), 15000, []);
  const servers = data?.servers ?? [];
  const total = servers.length;
  const connected = servers.filter((s) => s.state === "ok").length;
  const needLook = servers.filter((s) => serverIssues(s).length > 0 || s.open_incidents > 0);
  const openIncidents = servers.reduce((n, s) => n + s.open_incidents, 0);
  const apps = servers.reduce((n, s) => n + s.apps, 0);
  const outdated = servers.filter((s) => olderAgent(s.agent_version, data?.agent_latest));
  const showAdd = adding || (data != null && total === 0);
  return (
    <div class="page">
      <PageHeader
        title="Servers"
        sub={data ? (total ? `${total} watched · ${connected} connected` : "None yet") : undefined}
        actions={
          total > 0 ? (
            <button type="button" class={`btn ${adding ? "" : "primary"}`} onClick={() => setAdding(!adding)}>
              {adding ? "Close" : "Add server"}
            </button>
          ) : null
        }
      />
      {error && <Notice kind="bad">{error}</Notice>}
      {!data && !error && (
        <p class="muted">
          <Spinner /> Loading…
        </p>
      )}
      {data && showAdd && (
        <AddServer first={!total} cmd={cmd} pullerRunning={data.puller.running} startHint={startHint} onAdded={reload} />
      )}
      {data && total > 0 && (
        <>
          <div class="stats">
            <Stat label="Connected" value={<>{connected}<span class="stat-of"> / {total}</span></>}
              tone={connected === total ? "ok" : "bad"} note={connected === total ? "all pulled in the last minute" : `${total - connected} can't be reached`} />
            <Stat label="Need a look" value={needLook.length} tone={needLook.length ? "warn" : "ok"}
              note={needLook.length ? needLook.map((s) => s.name).join(", ") : "nothing high, nothing open"} />
            <Stat label="Open incidents" value={openIncidents} tone={openIncidents ? "warn" : "ok"}
              note={openIncidents ? <a href={href.incidents()}>see them →</a> : "none"} />
            <Stat label="Apps watched" value={apps}
              note={outdated.length ? `${outdated.length} agent${outdated.length === 1 ? "" : "s"} to update to ${data.agent_latest}` : `agents up to date (${data.agent_latest})`} />
          </div>
          <Card flush>
            <div class="table-wrap">
              <table class="table servers">
                <thead>
                  <tr>
                    <th>Server</th>
                    <th>Status</th>
                    <th>CPU</th>
                    <th>Memory</th>
                    <th>Fullest disk</th>
                    <th class="num">Apps</th>
                    <th class="num">Incidents</th>
                    <th>Last pull</th>
                  </tr>
                </thead>
                <tbody>
                  {servers.map((s) => (
                    <ServerRow key={s.name} s={s} now={now} latest={data.agent_latest} />
                  ))}
                </tbody>
              </table>
            </div>
            <p class="muted small card-foot">
              Usage as of each server's last pull (every 30 s). Amber within 10 points of an alert rule, red at it.
            </p>
          </Card>
        </>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ one server

/** Why the settings can't be changed from here, or null. */
export function lockReason(s: ServerDetail): string | null {
  const st = s.settings;
  if (!st) return `${s.name}'s alert rules show up here after its next pull.`;
  if (st.error) return `The config file on ${s.name} is not valid, so it can't be changed from here: ${st.error}. Fix ${st.path} on the server.`;
  if (!st.remote_changes) return `${s.name} doesn't allow changes from the control plane ("remote_changes": false in ${st.path}). Change that file on the server.`;
  if (!Object.keys(st.defaults).length) return `The agent on ${s.name} is too old to report its rules; update it to change them here.`;
  return null;
}

const CHANGE_STATE: Record<Change["status"], string> = { waiting: "waiting", applying: "saving", done: "saved", failed: "not saved" };

function Changes({ changes, now }: { changes: Change[]; now: number }) {
  return (
    <ul class="changes">
      {changes.map((c) => (
        <li key={c.id}>
          <span class={`badge ${c.status === "done" ? "state-ok" : c.status === "failed" ? "state-bad" : "plain"}`}>
            {CHANGE_STATE[c.status]}
          </span>{" "}
          {c.summary}
          <span class="muted small">
            {" "}
            · {c.requested_by}, <Ago ts={c.requested_at} now={now} />
          </span>
          {c.error && <div class="err small">{c.error}</div>}
        </li>
      ))}
    </ul>
  );
}

function RemoveServer({ name, onCancel }: { name: string; onCancel: () => void }) {
  const [error, setError] = useState<string | null>(null);
  const remove = async () => {
    try {
      await api.removeServer(name);
      location.hash = href.servers();
    } catch (err) {
      setError(message(err));
    }
  };
  return (
    <div class="confirm-box danger">
      <p>
        <b>Stop watching {name}?</b> Its incidents, reports and evidence are kept. The agent stays installed on the server
        until you uninstall it there; to watch it again, add it again.
      </p>
      <div class="actions">
        <button type="button" class="btn danger-solid" onClick={remove}>
          Remove {name}
        </button>
        <button type="button" class="btn" onClick={onCancel}>
          Cancel
        </button>
      </div>
      {error && <div class="err small">{error}</div>}
    </div>
  );
}

type ServerTab = "overview" | "apps" | "system" | "incidents" | "settings";
const SERVER_TABS: ServerTab[] = ["overview", "apps", "system", "incidents", "settings"];
/** links from before the tabs were merged */
const OLD_TABS: Record<string, ServerTab> = { rules: "settings", agent: "settings" };

export function ServerPage({ name, tab: given, query, cmd, startHint }: {
  name: string;
  tab?: string;
  query: URLSearchParams;
  cmd: string;
  startHint: string;
}) {
  const now = useTick();
  const tab: ServerTab = SERVER_TABS.includes(given as ServerTab) ? (given as ServerTab) : OLD_TABS[given ?? ""] ?? "overview";
  const setTab = (t: ServerTab) => (location.hash = href.server(name, t === "overview" ? undefined : t));
  const view = query.get("view");
  const systemView: SystemView = SYSTEM_VIEWS.some(([v]) => v === view) ? (view as SystemView) : "processes";
  const [removing, setRemoving] = useState(false);
  const [unmuting, setUnmuting] = useState<string | null>(null);
  const [unmuteError, setUnmuteError] = useState<string | null>(null);
  const { data: s, error, reload } = usePoll(
    () => api.server(name),
    (d) => (d && d.changes.some(pending) ? 1500 : 15000),
    [name],
  );
  if (!s) {
    return (
      <div class="page">
        <PageHeader crumbs={[["Servers", href.servers()], [name]]} title={name} />
        {error ? <Notice kind="bad">{error}</Notice> : <p class="muted"><Spinner /> Loading…</p>}
      </div>
    );
  }
  const missing = s.capabilities.filter((c) => !c.available);
  const ownApps = s.app_list.filter((a) => a.role === "app").length;
  const locked = lockReason(s);
  const saving = s.changes.filter(pending);
  const newest = s.changes[0];
  const lastFailed = newest?.status === "failed" && now - (newest.done_at ?? 0) < 600 ? newest : null;
  // one change at a time: the next one starts from what the server has after the last one
  const editLocked = !!locked || saving.length > 0;
  const changedRules = Object.keys(s.settings?.config.rules ?? {}).length;
  const changedApps = Object.values(s.settings?.config.apps ?? {}).filter((a) => a.ignore || Object.keys(a.rules ?? {}).length).length;
  const openIncidents = s.incidents.filter((i) => i.status !== "resolved").length;
  const issues = serverIssues(s, s.settings);
  const send: Send = async (patch) => {
    await api.setting(name, patch);
    await reload();
  };
  const unmute = async (fingerprint: string) => {
    if (unmuting) return;
    setUnmuting(fingerprint);
    setUnmuteError(null);
    try {
      await api.unmuteOne(s.name, fingerprint);
      await reload();
    } catch (e) {
      setUnmuteError(`Not unmuted: ${message(e)}`);
    } finally {
      setUnmuting(null);
    }
  };

  return (
    <div class="page">
      <PageHeader
        crumbs={[["Servers", href.servers()], [s.name]]}
        title={s.name}
        badges={
          <>
            <StateBadge s={s} />
            {s.watcher && s.watcher !== "running" && <span class="badge sev-high">watcher {s.watcher}</span>}
          </>
        }
        sub={
          <>
            <span class="mono-text">{s.address}</span>
            {s.os && <span>{s.os}</span>}
            {s.hostname && <span>{s.hostname}</span>}
            {s.last_ok_at ? (
              <span>
                pulled <Ago ts={s.last_ok_at} now={now} />
              </span>
            ) : null}
          </>
        }
        actions={
          <>
          <a class="btn" href={href.ask({ server: s.name })} title="Ask about this server: the AI looks with read-only tools">
            Ask the AI
          </a>
          <Menu>
            <MenuItem onClick={() => setTab("settings")} hint="what it can see, the pinned host key">
              Agent and connection
            </MenuItem>
            <MenuItem danger onClick={() => setRemoving(true)} hint="incidents and evidence are kept">
              Remove server
            </MenuItem>
          </Menu>
          </>
        }
      />
      {removing && <RemoveServer name={s.name} onCancel={() => setRemoving(false)} />}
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
      {saving.length > 0 && (
        <Notice kind="info">
          <Spinner /> Saving to {s.name}: {saving[saving.length - 1].summary}
          {!s.puller.running && (
            <>
              {" "}
              · it waits until the puller runs: <Command text={startHint} />
            </>
          )}
        </Notice>
      )}
      {unmuteError && <Notice kind="bad">{unmuteError}</Notice>}
      {lastFailed && (
        <Notice kind="bad">
          Not saved: {lastFailed.summary}. {lastFailed.error}
        </Notice>
      )}

      <Tabs<ServerTab>
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "overview", label: "Overview", alert: issues.length > 0 },
          { id: "apps", label: "Apps", count: ownApps },
          { id: "system", label: "System" },
          { id: "incidents", label: "Incidents", count: openIncidents || null, alert: openIncidents > 0 },
          { id: "settings", label: "Settings", count: (changedRules + changedApps + s.mutes.length) || null, alert: missing.length > 0 },
        ]}
      />

      {tab === "overview" && (
        <Overview s={s} now={now} cmd={cmd} />
      )}

      {tab === "apps" && <AppsTab s={s} />}

      {tab === "system" && <SystemTab s={s} view={systemView} query={query} />}

      {tab === "incidents" && (
        <Card
          flush
          title="Recent incidents"
          actions={<a href={href.incidents({ server: s.name, view: "all" })}>All of {s.name}'s incidents →</a>}
        >
          {s.incidents.length === 0 ? (
            <p class="muted card-pad">None.</p>
          ) : (
            <div class="inc-list bare">
              <IncidentListHead showServer={false} />
              {s.incidents.map((inc) => (
                <IncidentRow key={inc.id} inc={inc} now={now} showServer={false} />
              ))}
            </div>
          )}
        </Card>
      )}

      {tab === "settings" && (
        <>
          <div class="jump" role="navigation" aria-label="Settings sections">
            {([
              ["set-rules", "Alert rules"],
              ...(s.mutes.length ? [["set-mutes", `Muted alerts (${s.mutes.length})`]] : []),
              ...(s.changes.length ? [["set-changes", `Changes (${s.changes.length})`]] : []),
              ["set-agent", missing.length ? `Agent (${missing.length} to grant)` : "Agent and connection"],
            ] as [string, string][]).map(([id, label]) => (
              <button key={id} type="button" class="chip" onClick={() => document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" })}>
                {label}
              </button>
            ))}
          </div>
          {locked && <Notice kind="warn">{locked}</Notice>}
          <div id="set-rules" class="anchor" />
          <Card
            flush
            title="Alert rules"
            actions={
              <span class="muted small">
                {changedRules ? `${changedRules} changed on ${s.name}` : "the defaults"}
                {changedApps ? `, ${changedApps} app(s) with their own` : ""}
              </span>
            }
          >
            {s.settings && Object.keys(s.settings.defaults).length > 0 && (
              <ServerRules st={s.settings} locked={editLocked} send={send} />
            )}
            <p class="muted small card-foot">
              {s.settings?.at && <>As {s.name} reported them {when(s.settings.at)}. </>}
              {!locked &&
                `Changes go to ${s.name}, which checks them again; its agent uses them within one check (10 s). To change a rule for one app only, or to stop watching an app, open the app under Apps.`}
            </p>
          </Card>
          {s.mutes.length > 0 && <div id="set-mutes" class="anchor" />}
          {s.mutes.length > 0 && (
            <Card flush title={`Muted alerts (${s.mutes.length})`} actions={<span class="muted small">marked as noise: recorded, but they open no incident</span>}>
              <table class="table">
                <thead>
                  <tr>
                    <th>Alert</th>
                    <th>Muted</th>
                    <th class="num">Since then</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {s.mutes.map((m) => (
                    <tr key={m.fingerprint}>
                      <td>
                        <b>{ruleLabel(m.rule)}</b>
                        <div class="muted small">{m.subject.kind === "host" ? "the server" : `${m.subject.kind} ${m.subject.id}`}</div>
                      </td>
                      <td>
                        by {m.created_by}, <Ago ts={m.created_at} now={now} />
                        <div class="small">
                          from <a href={href.incident(m.incident_id)}>#{m.incident_id}</a>
                        </div>
                      </td>
                      <td class="num">
                        {m.hits}
                        {m.last_hit_at ? (
                          <div class="muted small">
                            last <Ago ts={m.last_hit_at} now={now} />
                          </div>
                        ) : null}
                      </td>
                      <td class="num">
                        <button type="button" class="btn small-btn" disabled={unmuting !== null} onClick={() => unmute(m.fingerprint)}>
                          Unmute
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          )}
          {s.changes.length > 0 && <div id="set-changes" class="anchor" />}
          {s.changes.length > 0 && (
            <Card title={`Changes made from here (${s.changes.length})`}>
              <Changes changes={s.changes} now={now} />
            </Card>
          )}
          <h2 id="set-agent" class="section-title anchor">Agent and connection</h2>
          {missing.length > 0 && (
            <Card title={`What the agent can't see (${missing.length})`} class="card-warn">
              <p class="muted small">Grant these on the server to get fuller evidence. Nothing here needs root at run time.</p>
              <ul class="caps">
                {missing.map((c) => (
                  <li key={c.name}>
                    <div>
                      <Dot tone="warn" /> <b>{capName(c.name)}</b>
                    </div>
                    {c.detail && <div class="muted small">{c.detail}</div>}
                    {c.hint && <div class="small cap-fix">To fix: {c.hint}</div>}
                  </li>
                ))}
              </ul>
            </Card>
          )}
          <div class="grid-2">
            <Card title="What the agent can see">
              <ul class="caps">
                {s.capabilities
                  .filter((c) => c.available)
                  .map((c) => (
                    <li key={c.name}>
                      <div>
                        <Dot tone="ok" /> <b>{capName(c.name)}</b>
                      </div>
                      {c.detail && <div class="muted small">{c.detail}</div>}
                    </li>
                  ))}
              </ul>
            </Card>
            <Card title="Connection">
              <Facts
                items={[
                  ["Address", <span class="mono-text">{s.address}</span>],
                  ["Agent", s.agent_version ? `holmes-node ${s.agent_version}` : null],
                  ["Newest agent", olderAgent(s.agent_version, s.agent_latest) ? s.agent_latest : null],
                  ["Watcher", s.watcher],
                  ["AI may restart", restartsText(s, cmd)],
                  ["Added", when(s.added_at)],
                  ["Last pull", <Ago ts={s.last_ok_at} now={now} />],
                  ["Host key", <span class="mono-text break">{s.fingerprint}</span>],
                ]}
              />
            </Card>
          </div>
        </>
      )}
    </div>
  );
}

/** What the AI may restart on the server once a fix is approved, in words. */
function restartsText(s: ServerDetail, cmd: string) {
  const actions: ServerSettings["actions"] = s.settings?.actions;
  const install = `${cmd} install ${s.name} you@HOST`;
  if (!actions) {
    const [major, minor] = (s.agent_version ?? "0.0").split(".").map(Number);
    if (major === 0 && minor < 3) return `nothing (the agent is ${s.agent_version}: update it with ${install})`;
    return "not known yet (read with the next settings pull)";
  }
  if (actions.problem) return `nothing: ${actions.problem}`;
  const parts = [
    ...(actions.restart_containers === "all" ? ["every container"] : actions.restart_containers),
    ...actions.restart_units,
  ];
  return parts.length ? parts.join(", ") : `nothing (allow with ${install} --allow-restarts …)`;
}

function capName(name: string): string {
  if (name.startsWith("container_api:")) return `Containers (${name.slice("container_api:".length)})`;
  const known: Record<string, string> = {
    cgroup_v2: "Resources of every app (cgroup v2)",
    systemd: "Services (systemd)",
    system_journal: "System journal",
    other_users_services: "Other users' services",
    app_logs: "App log files",
    podman_api: "Rootless Podman containers",
  };
  return known[name] ?? name.replace(/_/g, " ");
}
