// A server, seen for yourself: processes, ports, disks, services, timers, the journal and its files. Every view is
// read live through the agent (looks.py), with the same read-only tools and masking the AI has.
import { Fragment, type ComponentChildren } from "preact";
import { useEffect, useMemo, useState } from "preact/hooks";
import type { App, ServerDetail } from "../api";
import { href, size } from "../util";
import { Card, Notice, Stat } from "./bits";
import { DiskTable } from "./Overview";
import { FileBrowser, HOST_PLACES, parentPath } from "./Files";
import { LookBar, LookFailed, LookLoading, Output, useLook, type LookState } from "./Look";
import { TextLines } from "./TextLines";
import { isUp, limit } from "./Usage";

export type SystemView = "processes" | "ports" | "disks" | "services" | "timers" | "journal" | "files";

export const SYSTEM_VIEWS: [SystemView, string, string][] = [
  ["processes", "Processes", "what runs, and what it uses"],
  ["ports", "Ports", "what listens, and who connects"],
  ["disks", "Disks", "space, and what takes it"],
  ["services", "Services", "systemd units and their state"],
  ["timers", "Timers", "scheduled jobs"],
  ["journal", "Journal", "system and kernel logs"],
  ["files", "Files", "configuration, masked"],
];

/** "3-04:05:06" (ps etime) in words. */
function elapsed(text: string): string {
  const m = text.match(/^(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+)$/);
  if (!m) return text;
  const [d, h, min, s] = [m[1], m[2], m[3], m[4]].map((v) => (v ? parseInt(v, 10) : 0));
  if (d) return `${d} d ${h} h`;
  if (h) return `${h} h ${min} min`;
  if (min) return `${min} min`;
  return `${s} s`;
}

function ViewHead({ title, children }: { title: string; children?: ComponentChildren }) {
  return (
    <div class="view-head">
      <h2>{title}</h2>
      {children && <p class="muted small">{children}</p>}
    </div>
  );
}

function Segs<T extends string | number>({ value, options, onChange, label }: {
  value: T;
  options: [T, string][];
  onChange: (v: T) => void;
  label: string;
}) {
  return (
    <div class="segs" role="group" aria-label={label}>
      {options.map(([v, text]) => (
        <button key={String(v)} type="button" class={`seg ${value === v ? "on" : ""}`} aria-pressed={value === v}
          onClick={() => onChange(v)}>
          {text}
        </button>
      ))}
    </div>
  );
}

function Live({ on, onChange, every }: { on: boolean; onChange: (v: boolean) => void; every: string }) {
  return (
    <label class="check live-check" title={`read again every ${every}`}>
      <input type="checkbox" checked={on} onChange={(e) => onChange((e.target as HTMLInputElement).checked)} />
      <span class={`live-dot ${on ? "on" : ""}`} aria-hidden="true" />
      Live
    </label>
  );
}

function Failed({ state, server }: { state: LookState; server: string }) {
  return state.error ? <LookFailed error={state.error} server={server} /> : null;
}

// ------------------------------------------------------------- processes

interface Proc {
  pid: number;
  user: string;
  cpu: number | null;
  mem: number | null;
  rss_kb: number | null;
  elapsed: string;
  stat: string;
  command: string;
}

function Processes({ s }: { s: ServerDetail }) {
  const [sort, setSort] = useState<"cpu" | "memory">("cpu");
  const [count, setCount] = useState(50);
  const [live, setLive] = useState(false);
  const [text, setText] = useState("");
  const [open, setOpen] = useState<number | null>(null);
  const state = useLook(s.name, "processes", { sort, limit: count }, live ? 5000 : undefined);
  const rows: Proc[] = state.look?.result?.parsed?.rows ?? [];
  const q = text.trim().toLowerCase();
  const shown = q ? rows.filter((r) => `${r.pid} ${r.user} ${r.command}`.toLowerCase().includes(q)) : rows;
  const cpus = s.cpus ?? 1;
  return (
    <>
      <ViewHead title="Processes">
        The busiest processes{s.cpus ? ` (CPU is % of one core; ${s.cpus} cores = ${s.cpus * 100}%)` : ""}. Command lines are
        masked by the server.
      </ViewHead>
      <LookBar state={state}>
        <Segs label="Sort by" value={sort} onChange={setSort} options={[["cpu", "By CPU"], ["memory", "By memory"]]} />
        <select value={count} onChange={(e) => setCount(Number((e.target as HTMLSelectElement).value))} aria-label="How many">
          {[25, 50, 100, 200].map((n) => (
            <option key={n} value={n}>
              Top {n}
            </option>
          ))}
        </select>
        <input type="search" class="search" placeholder="Filter: name, user or PID" value={text}
          onInput={(e) => setText((e.target as HTMLInputElement).value)} aria-label="Filter processes" />
        <Live on={live} onChange={setLive} every="5 s" />
      </LookBar>
      <LookLoading state={state} what="the processes" />
      <Failed state={state} server={s.name} />
      {rows.length > 0 && (
        <Card flush>
          <div class="table-wrap">
            <table class="table procs">
              <thead>
                <tr>
                  <th class="num">PID</th>
                  <th>User</th>
                  <th class="num">CPU</th>
                  <th class="num">Memory</th>
                  <th>Running for</th>
                  <th>Command</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={r.pid} class={`clickable ${open === r.pid ? "is-open" : ""}`} onClick={() => setOpen(open === r.pid ? null : r.pid)}>
                    <td class="num mono-text">{r.pid}</td>
                    <td class="nowrap">{r.user}</td>
                    <td class={`num ${r.cpu != null && r.cpu / cpus >= limit("host_cpu", s.settings) ? "crit-text" : ""}`}>
                      {r.cpu != null ? `${r.cpu.toFixed(1)}%` : "–"}
                    </td>
                    <td class="num nowrap">
                      {r.rss_kb != null ? size(r.rss_kb * 1024) : "–"}
                      <div class="muted small">{r.mem != null ? `${r.mem.toFixed(1)}%` : ""}</div>
                    </td>
                    <td class="nowrap muted">{elapsed(r.elapsed)}</td>
                    <td class={`cmd-cell ${open === r.pid ? "open" : ""}`} title={open === r.pid ? undefined : r.command}>
                      <code>{r.command}</code>
                    </td>
                  </tr>
                ))}
                {shown.length === 0 && (
                  <tr>
                    <td colSpan={6} class="muted">No process matches.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <p class="muted small card-foot">Select a row to see its whole command line.</p>
        </Card>
      )}
    </>
  );
}

// ------------------------------------------------------------------ ports

interface PortRow {
  proto: string;
  state: string;
  address: string;
  port: number | null;
  processes: { name: string; pid: number }[];
}

/** Where a port listens, in words: "all addresses", "this server only (127.0.0.1, ::1)", or the addresses. */
function where(addresses: string[]): string {
  const all = addresses.some((a) => ["0.0.0.0", "*", "::", "[::]"].includes(a));
  if (all) return "all addresses";
  const local = addresses.filter((a) => a.startsWith("127.") || a === "::1" || a === "[::1]").map((a) => a.split("%")[0]);
  const other = addresses.filter((a) => !(a.startsWith("127.") || a === "::1" || a === "[::1]"));
  return [...other, ...(local.length ? [`this server only (${local.join(", ")})`] : [])].join(", ");
}

function Check({ server, tool, args, label }: { server: string; tool: string; args: Record<string, unknown>; label: string }) {
  const [asked, setAsked] = useState(false);
  const key = JSON.stringify(args);
  useEffect(() => setAsked(false), [key, tool]);
  const state = useLook(server, tool, asked ? args : null);
  return (
    <div class="check-run">
      <button type="button" class="btn small-btn" onClick={() => (asked ? state.reload() : setAsked(true))} disabled={state.loading}>
        {state.loading ? "Checking…" : label}
      </button>
      {state.error && <LookFailed error={state.error} server={server} />}
      {state.look?.result && <Output text={state.look.result.output} />}
    </div>
  );
}

function PortDetail({ s, port, tcp }: { s: ServerDetail; port: number; tcp: boolean }) {
  const state = useLook(s.name, "connections", tcp ? { port } : null);
  return (
    <div class="port-detail">
      {tcp ? (
        <>
          <h3>Who is connected to port {port}</h3>
          <LookLoading state={state} what="the connections" />
          <Failed state={state} server={s.name} />
          {state.look?.result && <Output text={state.look.result.output} empty="No connections." />}
          <h3>Check it from the server itself</h3>
          <p class="muted small">These connect to 127.0.0.1 on {s.name}: nothing leaves the server.</p>
          <div class="check-grid">
            <Check server={s.name} tool="port_check" args={{ port }} label="Does it accept connections?" />
            <Check server={s.name} tool="http_check" args={{ port }} label="Answer over HTTP" />
            <Check server={s.name} tool="http_check" args={{ port, https: true }} label="Answer over HTTPS" />
            <Check server={s.name} tool="cert_check" args={{ port }} label="Its TLS certificate" />
          </div>
        </>
      ) : (
        <p class="muted small">UDP: no connections to count, and nothing to check.</p>
      )}
    </div>
  );
}

function Ports({ s }: { s: ServerDetail }) {
  const state = useLook(s.name, "ports", {});
  const [open, setOpen] = useState<string | null>(null);
  const rows: PortRow[] = state.look?.result?.parsed?.rows ?? [];
  const grouped = useMemo(() => {
    const map = new Map<string, { port: number | null; proto: string; addresses: string[]; processes: string[] }>();
    for (const r of rows) {
      const key = `${r.proto}:${r.port}`;
      const g = map.get(key) ?? { port: r.port, proto: r.proto, addresses: [], processes: [] };
      if (!g.addresses.includes(r.address)) g.addresses.push(r.address);
      for (const p of r.processes) if (!g.processes.includes(p.name)) g.processes.push(p.name);
      map.set(key, g);
    }
    return [...map.entries()].sort(([, a], [, b]) => (a.port ?? 0) - (b.port ?? 0) || a.proto.localeCompare(b.proto));
  }, [rows]);
  const hidden = rows.length > 0 && rows.some((r) => r.processes.length === 0);
  return (
    <>
      <ViewHead title="Ports">
        What listens for connections on {s.name}. Select one to see who is connected and to check it.
      </ViewHead>
      <LookBar state={state} />
      <LookLoading state={state} what="the ports" />
      <Failed state={state} server={s.name} />
      {grouped.length > 0 && (
        <Card flush>
          <div class="table-wrap">
            <table class="table ports">
              <thead>
                <tr>
                  <th>Port</th>
                  <th>Protocol</th>
                  <th>Listening on</th>
                  <th>Process</th>
                </tr>
              </thead>
              <tbody>
                {grouped.map(([key, g]) => (
                  <Fragment key={key}>
                    <tr class={`clickable ${open === key ? "is-open" : ""}`} onClick={() => setOpen(open === key ? null : key)}
                      aria-expanded={open === key}>
                      <td>
                        <span class="caret-wrap">
                          <span class={`caret ${open === key ? "open" : ""}`} aria-hidden="true" />
                          <b class="mono-text">{g.port}</b>
                        </span>
                      </td>
                      <td class="muted">{g.proto.toUpperCase()}</td>
                      <td>{where(g.addresses)}</td>
                      <td>{g.processes.length ? g.processes.join(", ") : <span class="muted">not visible to the agent</span>}</td>
                    </tr>
                    {open === key && g.port != null && (
                      <tr class="detail-row">
                        <td colSpan={4}>
                          <PortDetail s={s} port={g.port} tcp={g.proto === "tcp"} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
          {hidden && (
            <p class="muted small card-foot">
              A process shows only where the agent's user may see it (its own, or with the right permission); the port is
              listed either way.
            </p>
          )}
        </Card>
      )}
      <Interfaces s={s} />
    </>
  );
}

function Interfaces({ s }: { s: ServerDetail }) {
  const [open, setOpen] = useState(false);
  const net = useLook(s.name, "network", open ? {} : null);
  const routes = useLook(s.name, "routes", open ? {} : null);
  const rows: { name: string; state: string; addresses: string[] }[] = net.look?.result?.parsed?.rows ?? [];
  return (
    <details class="card plain-details" open={open} onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
      <summary>Network interfaces and routes</summary>
      {open && (
        <div class="card-pad">
          <LookLoading state={net} what="the interfaces" />
          <Failed state={net} server={s.name} />
          {rows.length > 0 && (
            <table class="table">
              <thead>
                <tr>
                  <th>Interface</th>
                  <th>State</th>
                  <th>Addresses</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.name}>
                    <td class="mono-text">{r.name}</td>
                    <td class={r.state === "UP" ? "" : "muted"}>{r.state}</td>
                    <td class="mono-text small">{r.addresses.join("  ") || "–"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <h3>Routes</h3>
          <Failed state={routes} server={s.name} />
          {routes.look?.result && <Output text={routes.look.result.output} />}
        </div>
      )}
    </details>
  );
}

// ------------------------------------------------------------------ disks

const SPACE_PLACES = ["/var/lib", "/var/log", "/home", "/opt", "/srv", "/tmp", "/usr/local"];

function Space({ s }: { s: ServerDetail }) {
  const [path, setPathRaw] = useState("/var/lib");
  const [all, setAll] = useState(false);
  const setPath = (p: string) => {
    setPathRaw(p);
    setAll(false);
  };
  const state = useLook(s.name, "dir_sizes", { path });
  const rows: { bytes: number; path: string }[] = state.look?.result?.parsed?.rows ?? [];
  const items = rows.filter((r) => r.path !== path);
  const total = rows.find((r) => r.path === path)?.bytes;
  const top = Math.max(1, ...items.map((r) => r.bytes));
  return (
    <Card title="What takes the space" actions={total != null ? <span class="muted small">{path}: {size(total)}</span> : undefined}>
      <div class="places">
        {path !== "/" && !SPACE_PLACES.includes(path) && (
          <button type="button" class="chip" onClick={() => setPath(parentPath(path))}>
            ↰ {parentPath(path)}
          </button>
        )}
        {SPACE_PLACES.map((p) => (
          <button key={p} type="button" class={`chip ${path === p ? "on" : ""}`} onClick={() => setPath(p)}>
            {p}
          </button>
        ))}
      </div>
      <LookBar state={state} />
      <LookLoading state={state} what={`the sizes in ${path}`} />
      <Failed state={state} server={s.name} />
      {items.length > 0 && (
        <table class="table sizes">
          <tbody>
            {(all ? items : items.slice(0, 12)).map((r) => (
              <tr key={r.path} class="clickable" onClick={() => setPath(r.path)}>
                <td>
                  <button type="button" class="link mono-text" onClick={(e) => { e.stopPropagation(); setPath(r.path); }}>
                    {r.path.startsWith(path + "/") ? r.path.slice(path.length + 1) : r.path}/
                  </button>
                </td>
                <td class="size-bar-cell">
                  <span class="size-bar" aria-hidden="true">
                    <span style={{ width: `${(r.bytes / top) * 100}%` }} />
                  </span>
                </td>
                <td class="num nowrap">{size(r.bytes)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {items.length > 12 && (
        <button type="button" class="link small" onClick={() => setAll(!all)}>
          {all ? "Show the largest 12" : `Show all ${items.length} folders`}
        </button>
      )}
      {state.look?.result?.parsed?.notes?.length > 0 && (
        <p class="muted small">Some folders couldn't be read by the agent's user, so the sizes may be low.</p>
      )}
    </Card>
  );
}

interface DiskSummary {
  socket: string;
  error?: string;
  images: { count: number; bytes: number; unused: number; unused_bytes: number };
  largest_images: { name: string; bytes: number; containers: number | null }[];
  containers: { count: number; bytes: number; stopped: number };
  largest_containers: { name: string; bytes: number; state: string }[];
  volumes: { count: number; bytes: number; unused: number; unused_bytes: number };
  largest_volumes: { name: string; bytes: number; containers: number | null }[];
  build_cache: { count: number; bytes: number; unused_bytes: number };
}

function Largest({ title, rows, note }: { title: string; rows: { name: string; bytes: number }[]; note: (r: any) => string }) {
  if (!rows.length) return null;
  return (
    <div>
      <h3>{title}</h3>
      <table class="table compact">
        <tbody>
          {rows.slice(0, 6).map((r) => (
            <tr key={r.name}>
              <td class="mono-text small break">{r.name}</td>
              <td class="muted small nowrap">{note(r)}</td>
              <td class="num nowrap">{size(r.bytes)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DockerDisk({ s }: { s: ServerDetail }) {
  const state = useLook(s.name, "docker_disk", {});
  const data: DiskSummary[] = Array.isArray(state.look?.result?.parsed) ? state.look!.result!.parsed : [];
  return (
    <Card title="Containers' disk use" actions={<span class="muted small">images, volumes, build cache</span>}>
      <LookBar state={state} />
      <LookLoading state={state} what="Docker's disk use (it adds everything up, which can take a moment)" />
      <Failed state={state} server={s.name} />
      {data.map((d) =>
        d.error ? (
          <LookFailed key={d.socket} error={d.error} server={s.name} />
        ) : (
          <div key={d.socket} class="docker-disk">
            <div class="stats">
              <Stat label="Images" value={size(d.images.bytes)} note={`${d.images.count} · ${d.images.unused} unused (${size(d.images.unused_bytes)})`} />
              <Stat label="Containers" value={size(d.containers.bytes)} note={`${d.containers.count} · their own changes`} />
              <Stat label="Volumes" value={size(d.volumes.bytes)} note={`${d.volumes.count} · ${d.volumes.unused} unused (${size(d.volumes.unused_bytes)})`} />
              <Stat label="Build cache" value={size(d.build_cache.bytes)} note={`${size(d.build_cache.unused_bytes)} not in use`} />
            </div>
            <div class="largest">
              <Largest title="Largest images" rows={d.largest_images} note={(r) => (r.containers ? `${r.containers} container(s)` : "unused")} />
              <Largest title="Largest volumes" rows={d.largest_volumes} note={(r) => (r.containers ? "in use" : "unused")} />
              <Largest title="Largest containers" rows={d.largest_containers.filter((c) => c.bytes > 0)} note={(r) => r.state} />
            </div>
            <p class="muted small">
              "Unused" is what nothing uses now: what <code>docker image prune -a</code> or <code>docker volume prune</code>{" "}
              would delete. Check before you run them; a volume holds data.
            </p>
          </div>
        ),
      )}
    </Card>
  );
}

function Disks({ s }: { s: ServerDetail }) {
  const u = s.usage;
  const containers = s.app_list.some((a) => a.kind === "container");
  return (
    <>
      <ViewHead title="Disks">Each local file system, and what takes its space.</ViewHead>
      <Card flush title="File systems" actions={u?.at ? <span class="muted small">as of the last pull</span> : undefined}>
        <DiskTable s={s} />
      </Card>
      <Space s={s} />
      {containers && <DockerDisk s={s} />}
    </>
  );
}

// --------------------------------------------------------------- services

function Services({ s }: { s: ServerDetail }) {
  const [system, setSystem] = useState(false);
  const [text, setText] = useState("");
  const all = s.app_list.filter((a) => a.runtime === "systemd" || a.runtime === "systemd-user");
  const os = all.filter((a) => a.role !== "app").length;
  const q = text.trim().toLowerCase();
  const shown = all
    .filter((a) => (system || a.role === "app") && (!q || `${a.name} ${a.unit} ${a.description}`.toLowerCase().includes(q)))
    .sort((a, b) => Number(isUp(a.state)) - Number(isUp(b.state)) || a.name.localeCompare(b.name));
  const down = all.filter((a) => !isUp(a.state) && (system || a.role === "app"));
  const failed = useLook(s.name, "failed_units", {});
  const failedText = (failed.look?.result?.output ?? "").trim();
  const noneFailed = /^0 loaded units listed/m.test(failedText) || failedText === "";
  return (
    <>
      <ViewHead title="Services">
        systemd services the agent found on {s.name}. Select one for its status, unit file and logs.
      </ViewHead>
      <div class="toolbar">
        <input type="search" class="search" placeholder="Filter services" value={text}
          onInput={(e) => setText((e.target as HTMLInputElement).value)} aria-label="Filter services" />
        {os > 0 && (
          <label class="check">
            <input type="checkbox" checked={system} onChange={(e) => setSystem((e.target as HTMLInputElement).checked)} />
            Show {os} OS services
          </label>
        )}
        <span class="toolbar-end muted small">{down.length ? `${down.length} not running` : "all running"}</span>
      </div>
      <Card flush>
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>Service</th>
                <th>State</th>
                <th class="num">Memory</th>
                <th class="num">Restarts</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((a: App) => (
                <tr key={a.id} class="clickable" onClick={() => (location.hash = href.app(s.name, a.id))}>
                  <td>
                    <a class="row-title" href={href.app(s.name, a.id)} onClick={(e) => e.stopPropagation()}>
                      {a.name}
                    </a>
                    {a.runtime === "systemd-user" && <span class="badge plain tag">user {a.owner}</span>}
                    {a.ignored && <span class="badge plain tag">not watched</span>}
                    <div class="muted small ellipsis">{a.description || a.unit}</div>
                  </td>
                  <td>
                    <span class={`state-text tone-${isUp(a.state) ? "ok" : a.state === "failed" ? "bad" : "idle"}`}>
                      <span class={`dot tone-${isUp(a.state) ? "ok" : a.state === "failed" ? "bad" : "idle"}`} aria-hidden="true" />
                      {a.state}
                    </span>
                  </td>
                  <td class="num">{a.memory_bytes != null ? size(a.memory_bytes) : <span class="muted">–</span>}</td>
                  <td class="num">{a.restart_count ?? <span class="muted">–</span>}</td>
                </tr>
              ))}
              {shown.length === 0 && (
                <tr>
                  <td colSpan={4} class="muted">{all.length ? "No service matches." : "No services found."}</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>
      <Card title="Failed units" actions={<span class="muted small">systemctl --failed, every unit</span>}>
        <LookLoading state={failed} what="the failed units" />
        <Failed state={failed} server={s.name} />
        {failed.look?.result && (noneFailed ? <p class="muted">None: no unit has failed.</p> : <Output text={failedText} />)}
      </Card>
    </>
  );
}

// ------------------------------------------------------------------ timers

interface Timer {
  next: string;
  left: string;
  last: string;
  passed: string;
  unit: string;
  activates: string;
}

function Timers({ s }: { s: ServerDetail }) {
  const [user, setUser] = useState(false);
  const state = useLook(s.name, "timers", user ? { user: true } : {});
  const rows: Timer[] = state.look?.result?.parsed?.rows ?? [];
  const parsed = state.look?.result?.parsed;
  return (
    <>
      <ViewHead title="Timers">Jobs systemd runs on a schedule: when each ran last and runs next.</ViewHead>
      <LookBar state={state}>
        <Segs label="Whose timers" value={user ? "user" : "system"} onChange={(v) => setUser(v === "user")}
          options={[["system", "System"], ["user", "The agent user's"]]} />
      </LookBar>
      <LookLoading state={state} what="the timers" />
      <Failed state={state} server={s.name} />
      {parsed && (
        <Card flush>
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>Timer</th>
                  <th>Next run</th>
                  <th>Last run</th>
                  <th>Runs</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((t) => (
                  <tr key={t.unit}>
                    <td class="mono-text">{t.unit.replace(/\.timer$/, "")}</td>
                    <td class="nowrap">
                      {t.left ? <>in {t.left}</> : <span class="muted">not scheduled</span>}
                      <div class="muted small">{t.next}</div>
                    </td>
                    <td class="nowrap">
                      {t.passed || <span class="muted">never</span>}
                      <div class="muted small">{t.last}</div>
                    </td>
                    <td class="mono-text small muted">{t.activates}</td>
                  </tr>
                ))}
                {rows.length === 0 && (
                  <tr>
                    <td colSpan={4} class="muted">No timers.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Card>
      )}
      {state.look?.result && !parsed && <Output text={state.look.result.output} />}
    </>
  );
}

// ----------------------------------------------------------------- journal

const SINCE: [number, string][] = [[15, "15 min"], [60, "1 hour"], [360, "6 hours"], [1440, "24 hours"], [10080, "7 days"]];

function Journal({ s }: { s: ServerDetail }) {
  const [source, setSource] = useState<"journal" | "kernel">("journal");
  const [unit, setUnit] = useState("");
  const [priority, setPriority] = useState("");
  const [minutes, setMinutes] = useState(60);
  const [lines, setLines] = useState(1000);
  const [grep, setGrep] = useState("");
  const [asked, setAsked] = useState("");
  const [live, setLive] = useState(false);
  const units = s.app_list.filter((a) => a.runtime === "systemd" && a.unit).map((a) => a.unit!).sort();
  const args = source === "kernel"
    ? { minutes, lines }
    : { minutes, lines, ...(unit ? { unit } : {}), ...(priority ? { priority } : {}), ...(asked ? { grep: asked } : {}) };
  const state = useLook(s.name, source, args, live ? 10000 : undefined);
  const journalCap = s.capabilities.find((c) => c.name === "system_journal");
  return (
    <>
      <ViewHead title="Journal">The system's own logs: services, the kernel, logins, cron. Newest last.</ViewHead>
      {journalCap && !journalCap.available && (
        <Notice kind="warn">
          The agent can't read the whole system journal{journalCap.hint ? `: ${journalCap.hint}` : ""}. It sees only its
          own entries until then.
        </Notice>
      )}
      <div class="journal-form">
        <Segs label="Which log" value={source} onChange={setSource} options={[["journal", "System journal"], ["kernel", "Kernel"]]} />
        {source === "journal" && (
          <>
            <select value={unit} onChange={(e) => setUnit((e.target as HTMLSelectElement).value)} aria-label="Service">
              <option value="">Every service</option>
              {units.map((u) => (
                <option key={u} value={u}>
                  {u}
                </option>
              ))}
            </select>
            <select value={priority} onChange={(e) => setPriority((e.target as HTMLSelectElement).value)} aria-label="Level">
              <option value="">Any level</option>
              <option value="err">Errors and worse</option>
              <option value="warning">Warnings and worse</option>
              <option value="notice">Notices and worse</option>
            </select>
          </>
        )}
        <select value={minutes} onChange={(e) => setMinutes(Number((e.target as HTMLSelectElement).value))} aria-label="How far back">
          {SINCE.map(([m, label]) => (
            <option key={m} value={m}>
              Last {label}
            </option>
          ))}
        </select>
        <select value={lines} onChange={(e) => setLines(Number((e.target as HTMLSelectElement).value))} aria-label="At most">
          {[200, 1000, 5000].map((n) => (
            <option key={n} value={n}>
              {n} lines
            </option>
          ))}
        </select>
        {source === "journal" && (
          <form class="goto" onSubmit={(e) => { e.preventDefault(); setAsked(grep.trim()); }}>
            <input value={grep} onInput={(e) => setGrep((e.target as HTMLInputElement).value)} placeholder="Search the whole journal"
              spellcheck={false} aria-label="Search on the server" />
            <button type="submit" class="btn small-btn">Search</button>
          </form>
        )}
        <Live on={live} onChange={setLive} every="10 s" />
      </div>
      <LookBar state={state} />
      <LookLoading state={state} what="the journal" />
      <Failed state={state} server={s.name} />
      {state.look?.result && <TextLines text={state.look.result.output} tail tall empty="No entries in this time." />}
    </>
  );
}

// -------------------------------------------------------------------- tab

export function SystemTab({ s, view, query }: { s: ServerDetail; view: SystemView; query: URLSearchParams }) {
  const go = (v: SystemView, q?: Record<string, string | null>) => (location.hash = href.server(s.name, "system", { view: v, ...q }));
  const reachable = s.state === "ok";
  return (
    <div class="system">
      <nav class="system-nav" aria-label={`${s.name}'s system`}>
        {SYSTEM_VIEWS.map(([id, label, hint]) => (
          <a key={id} href={href.server(s.name, "system", { view: id })} class={view === id ? "on" : ""}
            aria-current={view === id ? "page" : undefined}>
            <span class="system-nav-label">{label}</span>
            <span class="system-nav-hint">{hint}</span>
          </a>
        ))}
      </nav>
      <div class="system-main">
        {!reachable && (
          <Notice kind="warn">
            {s.name} can't be reached right now, so nothing can be read from it. The last pull's figures are on the
            Overview.
          </Notice>
        )}
        {view === "processes" && <Processes s={s} />}
        {view === "ports" && <Ports s={s} />}
        {view === "disks" && <Disks s={s} />}
        {view === "services" && <Services s={s} />}
        {view === "timers" && <Timers s={s} />}
        {view === "journal" && <Journal s={s} />}
        {view === "files" && (
          <>
            <ViewHead title="Files">
              Configuration on {s.name}: listed and read by the agent's user, secrets masked. Keys, password files and
              .env files are never shown.
            </ViewHead>
            <FileBrowser
              server={s.name}
              scope={{ kind: "host" }}
              path={query.get("path") || "/"}
              file={query.get("file")}
              places={query.get("path") || query.get("file") ? HOST_PLACES.slice(0, 7).map(([p, l, h]) => [p, l, h]) : []}
              onNavigate={({ path, file }) => go("files", { path, file: file ?? null })}
            />
          </>
        )}
      </div>
    </div>
  );
}
