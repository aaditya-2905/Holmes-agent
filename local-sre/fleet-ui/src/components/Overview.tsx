import type { ServerDetail } from "../api";
import { duration, href, size, when } from "../util";
import { Ago, Card, Command, Facts, Notice, SeverityBadge, StatusBadge, shortTitle } from "./bits";
import { Chart, type Point } from "./Chart";
import { Gauge, isUp, limit, Meter, olderAgent, pct } from "./Usage";

/** How to update the agent: ./fleet install upgrades it in place (containers); else its installer on the server. */
function UpdateHint({ s, cmd }: { s: ServerDetail; cmd: string }) {
  if (cmd !== "./fleet") {
    return (
      <>
        Copy the new <code>holmes_node</code> folder to {s.name} and run its <code>install.sh</code> again as the agent's user.
      </>
    );
  }
  const host = s.address.split("@").pop() ?? s.address;
  return (
    <>
      On the control plane, with your own login to {s.name}: <Command text={`./fleet install ${s.name} you@${host}`} />
    </>
  );
}

export function Overview({ s, now, cmd, onApps, onIncidents }: {
  s: ServerDetail;
  now: number;
  cmd: string;
  onApps: () => void;
  onIncidents: () => void;
}) {
  const u = s.usage;
  const st = s.settings;
  const old = olderAgent(s.agent_version, s.agent_latest);
  const apps = s.app_list.filter((a) => a.role === "app");
  const busiest = [...apps]
    .filter((a) => a.memory_bytes != null || a.cpu_pct != null)
    .sort((a, b) => (b.memory_bytes ?? 0) - (a.memory_bytes ?? 0))
    .slice(0, 6);
  const open = s.incidents.filter((i) => i.status !== "resolved");
  const recent = (open.length ? open : s.incidents).slice(0, 5);
  const memUsed = u?.mem_total_bytes != null && u.mem_available_bytes != null ? u.mem_total_bytes - u.mem_available_bytes : null;
  const series = (values: (number | null)[]): Point[] => {
    const end = u?.at ?? now;
    const step = u?.trend.step ?? 60;
    return values.map((v, i) => ({ ts: end - (values.length - 1 - i) * step, v }));
  };
  const hasTrend = !!u && [...u.trend.cpu_pct, ...u.trend.mem_used_pct].some((v) => v != null);
  const stale = !!u?.stale;

  return (
    <>
      {!u && s.state === "ok" && (
        <Notice kind="info">
          {old ? `${s.name} runs agent ${s.agent_version}; ${s.agent_latest} adds` : "Update the agent for"} live CPU, memory and
          disk use, per-app CPU and the last hour's trend. <UpdateHint s={s} cmd={cmd} />
        </Notice>
      )}
      {stale && u?.at && (
        <Notice kind="warn">These figures are from {when(u.at)}, the last time {s.name} could be pulled.</Notice>
      )}

      {u && (
        <div class="stats">
          <Gauge label="CPU" value={u.cpu_pct} at={limit("host_cpu", st)} stale={stale}
            note={[s.cpus ? `${s.cpus} CPUs` : null, u.load1 != null ? `load ${u.load1.toFixed(2)}` : null].filter(Boolean).join(" · ")} />
          <Gauge label="Memory" value={u.mem_used_pct} at={limit("host_memory", st)} stale={stale}
            note={memUsed != null && u.mem_total_bytes ? `${size(memUsed)} of ${size(u.mem_total_bytes)}` : undefined} />
          <Gauge label={u.disk ? `Disk ${u.disk.mount}` : "Disk"} value={u.disk?.used_pct} at={limit("disk_space", st)} stale={stale}
            note={u.disk ? `${size(u.disk.free_bytes)} free${u.disks.length > 1 ? ` · fullest of ${u.disks.length}` : ""}` : "no local disks"} />
          <Gauge label="Swap" value={u.swap_used_pct} at={limit("host_swap", st)} stale={stale}
            note={u.swap_used_pct == null ? "no swap" : "of swap space in use"} />
        </div>
      )}

      {hasTrend && u && (
        <Card title="Last hour" actions={<span class="muted small">one point a minute · dashed: the alert rule</span>}>
          <div class="charts two">
            <Chart title="CPU" points={series(u.trend.cpu_pct)} format={pct} max={100} threshold={limit("host_cpu", st)} />
            <Chart title="Memory" points={series(u.trend.mem_used_pct)} format={pct} max={100} threshold={limit("host_memory", st)} />
          </div>
        </Card>
      )}

      <div class="overview-cols">
        <div class="overview-main">
        <Card
          flush
          title="Busiest apps"
          actions={
            <button type="button" class="link" onClick={onApps}>
              All {apps.length} apps →
            </button>
          }
        >
          {busiest.length === 0 ? (
            <p class="muted card-pad">{s.inventory_at ? "No app uses anything measurable yet." : "Not pulled yet."}</p>
          ) : (
            <table class="table">
              <thead>
                <tr>
                  <th>App</th>
                  <th class="num">CPU</th>
                  <th class="num">Memory</th>
                </tr>
              </thead>
              <tbody>
                {busiest.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <span class="row-title">{a.name}</span>
                      {!isUp(a.state) && <span class="warn-text small"> · {a.state}</span>}
                      {a.project && <div class="muted small">{a.project}</div>}
                    </td>
                    <td class="num">{a.cpu_pct != null ? pct(a.cpu_pct) : <span class="muted">–</span>}</td>
                    <td class="num">{size(a.memory_bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        <Card
          flush
          title={open.length ? `Open incidents (${open.length})` : "Recent incidents"}
          actions={
            s.incidents.length > 0 ? (
              <button type="button" class="link" onClick={onIncidents}>
                All →
              </button>
            ) : undefined
          }
        >
          {recent.length === 0 ? (
            <p class="muted card-pad">None so far.</p>
          ) : (
            <ul class="mini-list">
              {recent.map((inc) => (
                <li key={inc.id}>
                  <a href={href.incident(inc.id)}>
                    <SeverityBadge severity={inc.severity} />
                    <span class="mini-title">
                      <span class="inc-id">#{inc.id}</span>
                      {shortTitle(inc)}
                    </span>
                    <span class="mini-meta">
                      <StatusBadge inc={inc} />
                      <Ago ts={inc.opened_at} now={now} />
                    </span>
                  </a>
                </li>
              ))}
            </ul>
          )}
        </Card>

        </div>
        <div class="overview-side">
        <Card flush title="Disks" actions={u?.disks.length ? <span class="muted small">local file systems</span> : undefined}>
          {!u ? (
            <p class="muted card-pad">Comes with the updated agent.</p>
          ) : u.disks.length === 0 ? (
            <p class="muted card-pad">No local disks found.</p>
          ) : (
            <table class="table">
              <thead>
                <tr>
                  <th>Mount</th>
                  <th>Used</th>
                  <th class="num">Free</th>
                </tr>
              </thead>
              <tbody>
                {u.disks.map((d) => (
                  <tr key={d.mount}>
                    <td>
                      <span class="row-title mono-text">{d.mount}</span>
                      <div class="muted small">
                        {d.device} · {d.fstype}
                      </div>
                    </td>
                    <td class="meter-cell">
                      <Meter value={d.used_pct} at={limit("disk_space", st)} stale={stale}
                        note={d.inodes_used_pct != null && d.inodes_used_pct >= 50 ? `inodes ${pct(d.inodes_used_pct)}` : undefined} />
                    </td>
                    <td class="num">{size(d.free_bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        <Card title="System">
          <Facts
            items={[
              ["Host name", s.hostname],
              ["Operating system", s.os],
              ["Kernel", [s.kernel, s.arch].filter(Boolean).join(" · ")],
              ["CPUs", s.cpus],
              ["Memory", s.memory_bytes != null ? size(s.memory_bytes) : null],
              ["Up for", s.booted_at ? <span title={`since ${new Date(s.booted_at * 1000).toLocaleString()}`}>{duration(now - s.booted_at)}</span> : null],
              [
                "Agent",
                s.agent_version ? (
                  <>
                    holmes-node {s.agent_version}
                    {old && <span class="warn-text small"> · {s.agent_latest} available</span>}
                  </>
                ) : null,
              ],
              ["Last pull", <Ago ts={s.last_ok_at} now={now} />],
            ]}
          />
        </Card>
        </div>
      </div>
    </>
  );
}
