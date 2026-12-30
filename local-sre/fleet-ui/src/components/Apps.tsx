import { useState } from "preact/hooks";
import type { App, Patch, ServerDetail } from "../api";
import { href, size, when } from "../util";
import { Card, Dot, type Tone } from "./bits";
import { RuleRow, appRule, orderedRules, ruleLabel } from "./Rules";
import { appIssues, isUp, limit, Meter, pct } from "./Usage";

/** Enter or Space on a focused row opens it, like a click (rows hold links and buttons, so not role=button). */
function onKey(e: KeyboardEvent, act: () => void) {
  if (e.target !== e.currentTarget) return;
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    act();
  }
}

export type Send = (patch: Patch) => Promise<void>;

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

export const RUNTIME: Record<string, string> = {
  docker: "Docker container",
  podman: "Podman container",
  systemd: "systemd service",
  "systemd-user": "user service",
};

/** "registry/team/app:3f2a…" for an image named by a long digest-like tag; the full name is in the details. */
export function shortImage(image: string): string {
  const name = image.split("/").pop() ?? image;
  const [repo, tag] = name.split(/[:@]/, 2);
  return tag && tag.length > 20 ? `${repo}:${tag.slice(0, 12)}…` : name;
}

/** The container runtime's start time, in the browser's time zone; as given when it doesn't parse. */
export function startedAt(value: string): string {
  // systemd's "Wed 2026-12-30 10:22:39 IST": a zone's short name can't be converted, so it is kept, without the clutter
  const unit = value.match(/^[A-Z][a-z]{2} (\d{4}-\d\d-\d\d \d\d:\d\d):\d\d (\S+)$/);
  if (unit) return `${unit[1]} ${unit[2]}`;
  const t = Date.parse(value);
  return Number.isNaN(t) ? value : new Date(t).toLocaleString();
}

export function AppState({ state }: { state: string }) {
  const tone: Tone = isUp(state) ? "ok" : state === "failed" || state === "exited" || state === "dead" ? "bad" : "idle";
  return (
    <span class={`state-text tone-${tone}`}>
      <Dot tone={tone} />
      {state}
    </span>
  );
}

function LinkButton({ onClick, children, disabled }: { onClick: () => void; children: string; disabled?: boolean }) {
  return (
    <button type="button" class="link" onClick={onClick} disabled={disabled}>
      {children}
    </button>
  );
}

// ------------------------------------------------------------------ groups

interface Group {
  key: string;
  title: string;
  kind: string; // what the group is, after its name
  apps: App[];
  inHeader: boolean; // the runtime is said by the group: not repeated on each row
}

const isContainer = (a: App) => a.kind === "container" || a.runtime === "docker" || a.runtime === "podman";
const byName = (a: App, b: App) => a.name.localeCompare(b.name);

/** Containers by their Compose project, then other containers, services, and (when shown) the OS's own services. */
function groupApps(apps: App[]): Group[] {
  const projects = new Map<string, App[]>();
  const loose: App[] = [];
  const services: App[] = [];
  const os: App[] = [];
  for (const a of apps) {
    if (a.role !== "app") os.push(a);
    else if (a.project) projects.set(a.project, [...(projects.get(a.project) ?? []), a]);
    else if (isContainer(a)) loose.push(a);
    else services.push(a);
  }
  const groups: Group[] = [...projects.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, list]) => ({ key: `p:${name}`, title: name, kind: "Compose project", apps: list, inHeader: true }));
  groups.push({ key: "containers", title: "Other containers", kind: "", apps: loose, inHeader: false });
  groups.push({ key: "services", title: "Services", kind: "systemd", apps: services, inHeader: false });
  groups.push({ key: "os", title: "OS services", kind: "not alerted on one by one", apps: os, inHeader: false });
  return groups.filter((g) => g.apps.length).map((g) => ({ ...g, apps: [...g.apps].sort(byName) }));
}

function sum(values: (number | null)[]): number | null {
  const known = values.filter((v): v is number => v != null);
  return known.length ? known.reduce((a, b) => a + b, 0) : null;
}

// ------------------------------------------------------------- app details

export function AppAlerts({ a, s, locked, send }: { a: App; s: ServerDetail; locked: boolean; send: Send }) {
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

export function LogSources({ a, s, locked, send }: { a: App; s: ServerDetail; locked: boolean; send: Send }) {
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

function AppRow({ a, s, group }: { a: App; s: ServerDetail; group: Group }) {
  const unreadable = a.log_sources.filter((src) => !src.readable).length;
  const issues = appIssues(a, s.settings);
  const sub = [
    // the group already says what it runs on: Compose containers, systemd services
    group.inHeader || (group.key === "services" && a.runtime === "systemd") ? null : RUNTIME[a.runtime] ?? `${a.runtime} ${a.kind}`,
    a.image ? shortImage(a.image) : a.description || (a.owner ? `user ${a.owner}` : null),
  ].filter(Boolean);
  const to = href.app(s.name, a.id);
  return (
    <tr class={`clickable ${issues.length ? "has-issue" : ""}`} onClick={() => (location.hash = to)}>
      <td>
        <div class="app-name">
          <a class="row-title" href={to} onClick={(e) => e.stopPropagation()}>
            {a.name}
          </a>
          {a.ignored && <span class="badge plain tag">not watched</span>}
          {unreadable > 0 && <span class="badge plain tag warn-tag">{unreadable === 1 ? "a log" : `${unreadable} logs`} unreadable</span>}
        </div>
        {sub.length > 0 && <div class="muted small app-sub" title={a.image ?? a.description ?? undefined}>{sub.join(" · ")}</div>}
      </td>
      <td>
        <AppState state={a.state} />
        {issues.filter((i) => i !== a.state && !i.includes("incident")).map((i) => (
          <div key={i} class="warn-text small">{i}</div>
        ))}
      </td>
      <td class="num">
        {a.cpu_pct == null ? (
          <span class="muted">–</span>
        ) : (
          <span class={a.cpu_pct >= limit("app_cpu", s.settings) ? "crit-text" : ""}>{pct(a.cpu_pct)}</span>
        )}
      </td>
      <td>
        {a.memory_limit_bytes && a.mem_limit_pct != null ? (
          <Meter value={a.mem_limit_pct} at={limit("app_memory_limit", s.settings)}
            note={`${size(a.memory_bytes)} of ${size(a.memory_limit_bytes)}`} />
        ) : a.memory_bytes != null ? (
          size(a.memory_bytes)
        ) : (
          <span class="muted">–</span>
        )}
      </td>
      <td class="num">{a.restart_count || <span class="muted">{a.restart_count === 0 ? 0 : "–"}</span>}</td>
      <td class="num">
        {a.open_incidents ? (
          <a class="num-link hot" href={href.incidents({ server: s.name, app: a.id })} onClick={(e) => e.stopPropagation()}>
            {a.open_incidents}
          </a>
        ) : (
          <span class="muted">0</span>
        )}
      </td>
      <td class="row-go">
        <a href={href.app(s.name, a.id, "logs")} onClick={(e) => e.stopPropagation()} aria-label={`${a.name}'s logs`}>
          Logs
        </a>
      </td>
    </tr>
  );
}

function GroupRows({ g, s, collapsed, toggle }: {
  g: Group;
  s: ServerDetail;
  collapsed: boolean;
  toggle: () => void;
}) {
  const memory = sum(g.apps.map((a) => a.memory_bytes));
  const cpu = sum(g.apps.map((a) => a.cpu_pct));
  const problems = g.apps.filter((a) => appIssues(a, s.settings).length).length;
  const up = g.apps.filter((a) => isUp(a.state)).length;
  return (
    <tbody class="app-group">
      <tr class="group-row clickable" onClick={toggle} aria-expanded={!collapsed} tabIndex={0}
        onKeyDown={(e) => onKey(e, toggle)}>
        <td colSpan={7}>
          <div class="group-head">
            <span class={`caret ${collapsed ? "" : "open"}`} aria-hidden="true" />
            <span class="group-title">{g.title}</span>
            {g.kind && <span class="group-kind">{g.kind}</span>}
            <span class="group-facts">
              <span>
                {up === g.apps.length ? `${g.apps.length} running` : `${up} of ${g.apps.length} running`}
              </span>
              {cpu != null && <span>{pct(cpu)} CPU</span>}
              {memory != null && <span>{size(memory)}</span>}
            </span>
            {problems > 0 && (
              <span class="badge sev-high group-alert">
                {problems} need{problems === 1 ? "s" : ""} a look
              </span>
            )}
          </div>
        </td>
      </tr>
      {!collapsed && g.apps.map((a) => <AppRow key={a.id} a={a} s={s} group={g} />)}
    </tbody>
  );
}

// ---------------------------------------------------------------- the tab

type Show = "all" | "attention";

export function AppsTab({ s }: { s: ServerDetail }) {
  const [text, setText] = useState("");
  const [show, setShow] = useState<Show>("all");
  const [system, setSystem] = useState(false);
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const osCount = s.app_list.filter((a) => a.role !== "app").length;
  const own = s.app_list.filter((a) => a.role === "app");
  const attention = s.app_list.filter((a) => (system || a.role === "app") && appIssues(a, s.settings).length);
  const q = text.trim().toLowerCase();
  const shown = s.app_list.filter(
    (a) =>
      (system || a.role === "app") &&
      (show === "all" || appIssues(a, s.settings).length > 0) &&
      (!q || [a.name, a.id, a.image, a.project, a.unit, a.description].some((v) => v?.toLowerCase().includes(q))),
  );
  const groups = groupApps(shown);
  const toggle = (key: string) => {
    const next = new Set(collapsed);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    setCollapsed(next);
  };
  const filtered = q || show !== "all";

  return (
    <>
      <div class="toolbar">
        <div class="segs" role="tablist">
          <button type="button" role="tab" aria-selected={show === "all"} class={`seg ${show === "all" ? "on" : ""}`} onClick={() => setShow("all")}>
            All<span class="seg-count">{own.length + (system ? osCount : 0)}</span>
          </button>
          <button type="button" role="tab" aria-selected={show === "attention"} class={`seg ${show === "attention" ? "on" : ""}`} onClick={() => setShow("attention")}>
            Needs a look<span class="seg-count">{attention.length}</span>
          </button>
        </div>
        <input
          type="search"
          class="search"
          placeholder="Filter by name, image, project or unit"
          value={text}
          onInput={(e) => setText((e.target as HTMLInputElement).value)}
        />
        {osCount > 0 && (
          <label class="check">
            <input type="checkbox" checked={system} onChange={(e) => setSystem((e.target as HTMLInputElement).checked)} />
            Show {osCount} OS services
          </label>
        )}
        <span class="toolbar-end muted small">
          {s.inventory_at ? `As of ${when(s.usage?.at ?? s.inventory_at)}` : ""}
        </span>
      </div>

      <Card flush>
        {groups.length === 0 ? (
          <p class="muted card-pad">
            {!s.inventory_at ? "Not read yet." : show === "attention" && !q ? "Nothing needs a look." : filtered ? "No app matches." : "No apps found."}
          </p>
        ) : (
          <div class="table-wrap">
            <table class="table apps">
              <colgroup>
                <col />
                <col class="w-state" />
                <col class="w-cpu" />
                <col class="w-mem" />
                <col class="w-num" />
                <col class="w-num" />
                <col class="w-go" />
              </colgroup>
              <thead>
                <tr>
                  <th>App</th>
                  <th>State</th>
                  <th class="num">CPU</th>
                  <th>Memory</th>
                  <th class="num">Restarts</th>
                  <th class="num">Incidents</th>
                  <th><span class="sr-only">Go to</span></th>
                </tr>
              </thead>
              {groups.map((g) => (
                <GroupRows key={g.key} g={g} s={s} collapsed={collapsed.has(g.key)} toggle={() => toggle(g.key)} />
              ))}
            </table>
          </div>
        )}
        <p class="muted small card-foot">
          CPU is a share of the whole server.
        </p>
      </Card>
    </>
  );
}
