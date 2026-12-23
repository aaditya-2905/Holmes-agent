import { useState } from "preact/hooks";
import { api, type App, type Change, type Patch, type ServerDetail, type ServerSummary } from "../api";
import { Ago, Card, Command, Dot, Facts, IncidentListHead, IncidentRow, Menu, MenuItem, Notice, PageHeader, Spinner, Stat, Tabs, type Tone } from "../components/bits";
import { RuleRow, ServerRules, appRule, orderedRules, ruleLabel } from "../components/Rules";
import { SERVER_STATE, href, size, usePoll, useTick, when } from "../util";

function serverTone(s: Pick<ServerSummary, "state" | "watcher">): Tone {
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

const RUNTIME: Record<string, string> = {
  docker: "Docker container",
  podman: "Podman container",
  systemd: "systemd service",
  "systemd-user": "user service",
};

/** "registry/team/app:3f2a…" for an image named by a long digest-like tag; the full name is in the details. */
function shortImage(image: string): string {
  const name = image.split("/").pop() ?? image;
  const [repo, tag] = name.split(/[:@]/, 2);
  return tag && tag.length > 20 ? `${repo}:${tag.slice(0, 12)}…` : name;
}

/** The container runtime's start time, in the browser's time zone; as given when it doesn't parse. */
function startedAt(value: string): string {
  const t = Date.parse(value);
  return Number.isNaN(t) ? value : new Date(t).toLocaleString();
}

function AppState({ state }: { state: string }) {
  const tone: Tone = state === "running" || state === "active" ? "ok" : state === "failed" || state === "exited" || state === "dead" ? "bad" : "idle";
  return (
    <span class={`state-text tone-${tone}`}>
      <Dot tone={tone} />
      {state}
    </span>
  );
}

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
const pending = (c: Change) => c.status === "waiting" || c.status === "applying";

/** Wait for the puller to carry out a change (it looks for new ones every second). */
async function settle(id: number): Promise<Change> {
  for (;;) {
    const change = await api.change(id);
    if (!pending(change)) return change;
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

  const scan = async (e: Event) => {
    e.preventDefault();
    setState({ step: "scanning" });
    try {
      const { change } = await api.addServer("scan", name.trim(), address.trim());
      const done = await settle(change);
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
      const done = await settle(change);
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

export function ServersPage({ cmd, startHint }: { cmd: string; startHint: string }) {
  const now = useTick();
  const [adding, setAdding] = useState(false);
  const { data, error, reload } = usePoll(() => api.servers(), 15000, []);
  const total = data?.servers.length ?? 0;
  const connected = data?.servers.filter((s) => s.state === "ok").length ?? 0;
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
        <Card flush>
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
                    <a class="row-title" href={href.server(s.name)}>
                      {s.name}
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
                    {s.missing > 0 && <div class="warn-text small">{s.missing} thing{s.missing === 1 ? "" : "s"} it can't see</div>}
                  </td>
                  <td class="num">
                    {s.open_incidents ? (
                      <a class="num-link hot" href={href.incidents({ server: s.name })} onClick={(e) => e.stopPropagation()}>
                        {s.open_incidents}
                      </a>
                    ) : (
                      <span class="muted">0</span>
                    )}
                  </td>
                  <td class="num">{s.apps}</td>
                  <td>{s.agent_version ? <span class="mono-text">{s.agent_version}</span> : "-"}</td>
                  <td>
                    <Ago ts={s.last_ok_at} now={now} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ one server

function appMemory(a: App): string {
  if (a.memory_bytes == null) return "-";
  return a.memory_limit_bytes ? `${size(a.memory_bytes)} of ${size(a.memory_limit_bytes)}` : size(a.memory_bytes);
}

/** Why the settings can't be changed from here, or null. */
function lockReason(s: ServerDetail): string | null {
  const st = s.settings;
  if (!st) return `${s.name}'s alert rules show up here after its next pull.`;
  if (st.error) return `The config file on ${s.name} is not valid, so it can't be changed from here: ${st.error}. Fix ${st.path} on the server.`;
  if (!st.remote_changes) return `${s.name} doesn't allow changes from the control plane ("remote_changes": false in ${st.path}). Change that file on the server.`;
  if (!Object.keys(st.defaults).length) return `The agent on ${s.name} is too old to report its rules; update it to change them here.`;
  return null;
}

function LinkButton({ onClick, children, disabled }: { onClick: () => void; children: string; disabled?: boolean }) {
  return (
    <button type="button" class="link" onClick={onClick} disabled={disabled}>
      {children}
    </button>
  );
}

type Send = (patch: Patch) => Promise<void>;

function AppAlerts({ a, s, locked, send }: { a: App; s: ServerDetail; locked: boolean; send: Send }) {
  const [adding, setAdding] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const st = s.settings;
  if (!st || !Object.keys(st.defaults).length) return null;
  const rules = orderedRules(st.defaults, "app");
  const changed = rules.filter((r) => Object.keys(appRule(st, a.id, r).override).length);
  const others = rules.filter((r) => !changed.includes(r));
  const shown = adding && !changed.includes(adding) ? [...changed, adding] : changed;
  const ignore = async (value: boolean) => {
    setError(null);
    try {
      await send({ op: "ignore", app: a.id, value });
    } catch (err) {
      setError(message(err));
    }
  };
  return (
    <>
      <h3>Alerts for {a.name}</h3>
      <label class="check">
        <input type="checkbox" checked={!a.ignored} disabled={locked} onChange={(e) => ignore(!(e.target as HTMLInputElement).checked)} />
        Watch {a.name} and open incidents for it
      </label>
      {error && <div class="err small">{error}</div>}
      {a.ignored ? (
        <p class="muted small">Off: the agent doesn't watch {a.name}, so nothing about it opens an incident. The AI can still read its logs.</p>
      ) : (
        <>
          {shown.length === 0 ? (
            <p class="muted small">Uses {s.name}'s alert rules.</p>
          ) : (
            <div class="table-wrap">
              <table class="table rules">
                <tbody>
                  {shown.map((rule) => (
                    <RuleRow key={rule} rule={rule} {...appRule(st, a.id, rule)} locked={locked} app={a.id} send={send}
                      what={`${s.name}'s rule`} startOpen={rule === adding} onClose={() => setAdding(null)} />
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {!locked && !adding && others.length > 0 && (
            <select class="add-rule" value="" aria-label={`Change a rule for ${a.name} only`}
              onChange={(e) => setAdding((e.target as HTMLSelectElement).value || null)}>
              <option value="">Change a rule for {a.name} only…</option>
              {others.map((r) => (
                <option key={r} value={r}>
                  {ruleLabel(r)}
                </option>
              ))}
            </select>
          )}
        </>
      )}
    </>
  );
}

function LogSources({ a, s, locked, send }: { a: App; s: ServerDetail; locked: boolean; send: Send }) {
  const [path, setPath] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const off = s.settings?.config.logs?.[a.id]?.disable ?? [];
  const run = async (patch: Patch, done?: () => void) => {
    setBusy(true);
    setError(null);
    try {
      await send(patch);
      done?.();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  };
  const add = (e: Event) => {
    e.preventDefault();
    if (path.trim()) void run({ op: "log_add", app: a.id, path: path.trim() }, () => setPath(""));
  };
  const canEdit = !locked && !busy;
  return (
    <>
      <h3>Log sources</h3>
      {a.log_sources.length === 0 && off.length === 0 ? (
        <p class="muted small">None found.</p>
      ) : (
        <ul class="sources">
          {a.log_sources.map((src, i) => (
            <li key={i}>
              <span class="badge plain">{src.kind}</span> <code>{src.ref}</code>{" "}
              <span class="muted small">{src.via === "override" ? "added here" : `found via ${src.via.replace(/_/g, " ")}`}</span>
              {canEdit && (
                <>
                  {" · "}
                  {src.via === "override" ? (
                    <LinkButton onClick={() => run({ op: "log_remove", app: a.id, path: src.ref })}>Remove</LinkButton>
                  ) : (
                    <LinkButton onClick={() => run({ op: "log_disable", app: a.id, ref: src.ref, value: true })}>Turn off</LinkButton>
                  )}
                </>
              )}
              {!src.readable && <div class="warn-text small">not readable{src.note ? `: ${src.note}` : ""}</div>}
            </li>
          ))}
          {off.map((ref) => (
            <li key={`off-${ref}`} class="is-off">
              <span class="badge plain">off</span> <code>{ref}</code> <span class="muted small">turned off here</span>
              {canEdit && (
                <>
                  {" · "}
                  <LinkButton onClick={() => run({ op: "log_disable", app: a.id, ref, value: false })}>Turn back on</LinkButton>
                </>
              )}
            </li>
          ))}
        </ul>
      )}
      {!locked && (
        <>
          <form class="inline-form" onSubmit={add}>
            <input value={path} onInput={(e) => setPath((e.target as HTMLInputElement).value)} placeholder="/srv/billing/logs/*.log"
              spellcheck={false} aria-label={`Another log file or pattern for ${a.name}`} />
            <button type="submit" class="btn" disabled={busy || !path.trim()}>
              Add a log
            </button>
          </form>
          <p class="muted small">
            A log file (<code>.log</code>, <code>.out</code>, <code>.err</code>) or a pattern of them, or anything in a{" "}
            <code>log/</code> or <code>logs/</code> folder, under /var/log, /opt, /srv, /home, /var/lib, /var/www or
            /usr/local. The server checks it again and refuses anything else.
          </p>
        </>
      )}
      {error && <div class="err small">{error}</div>}
    </>
  );
}

function AppRow({ a, s, locked, send }: { a: App; s: ServerDetail; locked: boolean; send: Send }) {
  const [open, setOpen] = useState(false);
  const unreadable = a.log_sources.filter((src) => !src.readable).length;
  return (
    <>
      <tr class="clickable" onClick={() => setOpen(!open)} aria-expanded={open}>
        <td>
          <div class="app-name">
            <span class={`caret ${open ? "open" : ""}`} aria-hidden="true" />
            <span class="row-title">{a.name}</span>
            {a.role !== "app" && <span class="badge plain tag">system</span>}
            {a.ignored && <span class="badge plain tag">not watched</span>}
          </div>
          <div class="muted small app-sub">
            {RUNTIME[a.runtime] ?? `${a.runtime} ${a.kind}`}
            {a.image ? ` · ${shortImage(a.image)}` : a.owner ? ` · user ${a.owner}` : ""}
          </div>
        </td>
        <td>
          <AppState state={a.state} />
        </td>
        <td>{appMemory(a)}</td>
        <td class="num">{a.restart_count ?? "-"}</td>
        <td>
          {a.log_sources.length}
          {unreadable > 0 && <span class="warn-text small"> ({unreadable} unreadable)</span>}
        </td>
        <td class="num">
          {a.open_incidents ? (
            <a href={href.incidents({ server: s.name, app: a.id })} onClick={(e) => e.stopPropagation()}>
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
            <div class="app-detail">
            <dl class="kv">
              <dt>App id</dt>
              <dd>
                <code>{a.id}</code>
              </dd>
              {a.description && (
                <>
                  <dt>About</dt>
                  <dd>{a.description}</dd>
                </>
              )}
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
                  <dd>{startedAt(a.started_at)}</dd>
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
            {a.owner && (
              <p class="muted small">Runs as {a.owner}.</p>
            )}
            <div class="app-detail-cols">
              <div>
                <AppAlerts a={a} s={s} locked={locked} send={send} />
              </div>
              <div>
                <LogSources a={a} s={s} locked={locked} send={send} />
              </div>
            </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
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

type ServerTab = "apps" | "incidents" | "rules" | "agent";

export function ServerPage({ name, startHint }: { name: string; startHint: string }) {
  const now = useTick();
  const [system, setSystem] = useState(false);
  const [tab, setTab] = useState<ServerTab>("apps");
  const [removing, setRemoving] = useState(false);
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
  const apps = s.app_list.filter((a) => system || a.role === "app");
  const hiddenSystem = s.app_list.filter((a) => a.role !== "app").length;
  const locked = lockReason(s);
  const saving = s.changes.filter(pending);
  const newest = s.changes[0];
  const lastFailed = newest?.status === "failed" && now - (newest.done_at ?? 0) < 600 ? newest : null;
  // one change at a time: the next one starts from what the server has after the last one
  const editLocked = !!locked || saving.length > 0;
  const changedRules = Object.keys(s.settings?.config.rules ?? {}).length;
  const changedApps = Object.values(s.settings?.config.apps ?? {}).filter((a) => a.ignore || Object.keys(a.rules ?? {}).length).length;
  const openIncidents = s.incidents.filter((i) => i.status !== "resolved").length;
  const send: Send = async (patch) => {
    await api.setting(name, patch);
    await reload();
  };
  const unmute = async (fingerprint: string) => {
    await api.unmuteOne(s.name, fingerprint);
    await reload();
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
          </>
        }
        actions={
          <Menu>
            <MenuItem onClick={() => setTab("agent")} hint="what it can see, the pinned host key">
              Agent and connection
            </MenuItem>
            <MenuItem danger onClick={() => setRemoving(true)} hint="incidents and evidence are kept">
              Remove server
            </MenuItem>
          </Menu>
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
      {lastFailed && (
        <Notice kind="bad">
          Not saved: {lastFailed.summary}. {lastFailed.error}
        </Notice>
      )}

      <div class="stats compact">
        <Stat label="CPUs" value={s.cpus ?? "-"} />
        <Stat label="Memory" value={s.memory_bytes != null ? size(s.memory_bytes) : "-"} />
        <Stat label="Apps" value={s.app_list.filter((a) => a.role === "app").length} note={hiddenSystem ? `+ ${hiddenSystem} OS services` : undefined} />
        <Stat label="Open incidents" value={openIncidents} tone={openIncidents ? "warn" : "ok"} />
        <Stat label="Agent" value={s.agent_version ?? "-"} note={s.kernel ? `kernel ${s.kernel}` : undefined} />
        <Stat label="Last pull" value={<Ago ts={s.last_ok_at} now={now} />} tone={s.state === "ok" ? "ok" : "bad"} />
      </div>

      <Tabs<ServerTab>
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "apps", label: "Apps", count: apps.length },
          { id: "incidents", label: "Incidents", count: s.incidents.length },
          { id: "rules", label: "Alert rules", count: (changedRules + changedApps + s.mutes.length) || null },
          { id: "agent", label: "Agent", alert: missing.length > 0 },
        ]}
      />

      {tab === "apps" && (
        <Card
          flush
          title={`Apps (${apps.length})`}
          actions={
            <>
              {s.inventory_at && <span class="muted small">found {when(s.inventory_at)}</span>}
              {hiddenSystem > 0 && (
                <label class="check">
                  <input type="checkbox" checked={system} onChange={(e) => setSystem((e.target as HTMLInputElement).checked)} />
                  Show {hiddenSystem} OS services
                </label>
              )}
            </>
          }
        >
          {apps.length === 0 ? (
            <p class="muted card-pad">{s.inventory_at ? "No apps found." : "Not pulled yet."}</p>
          ) : (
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
                  <AppRow key={a.id} a={a} s={s} locked={editLocked} send={send} />
                ))}
              </tbody>
            </table>
          )}
          <p class="muted small card-foot">Select an app for its details, its own alert rules and its log sources.</p>
        </Card>
      )}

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

      {tab === "rules" && (
        <>
          {locked && <Notice kind="warn">{locked}</Notice>}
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
                `Changes go to ${s.name}, which checks them again; its agent uses them within one check (10 s). To change a rule for one app only, or to stop watching an app, select the app under Apps.`}
            </p>
          </Card>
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
                        <button type="button" class="btn small-btn" onClick={() => unmute(m.fingerprint)}>
                          Unmute
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          )}
          {s.changes.length > 0 && (
            <Card title={`Changes made from here (${s.changes.length})`}>
              <Changes changes={s.changes} now={now} />
            </Card>
          )}
        </>
      )}

      {tab === "agent" && (
        <>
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
                  ["Host name", s.hostname],
                  ["System", s.os],
                  ["Kernel", s.kernel],
                  ["Agent", s.agent_version ? `holmes-node ${s.agent_version}` : null],
                  ["Watcher", s.watcher],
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
