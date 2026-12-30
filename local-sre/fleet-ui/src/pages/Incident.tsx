import type { ComponentChildren } from "preact";
import { useState } from "preact/hooks";
import { api, type FixInput, type IncidentDetail, type Run } from "../api";
import { Ago, Card, Facts, Menu, MenuItem, Notice, PageHeader, SeverityBadge, Spinner, StatusBadge, Tabs, sentence, shortTitle } from "../components/bits";
import { Evidence } from "../components/Evidence";
import { ChatThread } from "../components/Chat";
import { toast } from "../components/Toast";
import { AiBlocked, FixOptions, ResolveBox, fixState } from "../components/Fixes";
import { ruleLabel } from "../components/Rules";
import { Markdown } from "../components/Markdown";
import { sections, withoutConfidence } from "../report";
import { CONTROL_PLANE_RULES, clock, duration, fullTime, href, money, useTick, useTitle, usePoll, when } from "../util";

function RunFacts({ run }: { run: Run }) {
  const facts = [
    run.trigger === "auto" ? "automatic" : `asked for by ${run.requested_by ?? "an engineer"}`,
    run.model?.split("/").pop(),
    run.finished_at ? clock(run.finished_at) : null,
    run.started_at && run.finished_at ? `took ${duration(run.finished_at - run.started_at)}` : null,
    run.cost ? money(run.cost) : null,
    `${run.tool_calls.length} tool call${run.tool_calls.length === 1 ? "" : "s"}`,
  ].filter(Boolean);
  return <span class="muted small">{facts.join(" · ")}</span>;
}

/** The answer first: what happened, why, and what it means, each under its own small heading. */
function Answer({ src, confidence }: { src: string; confidence: string | null }) {
  const all = sections(src);
  const summary = all.find((x) => x.name === "summary");
  if (!summary) return <Markdown src={src} class="report-body" />; // a report in another shape: as it is
  return (
    <div class="answer">
      <Markdown src={summary.body} class="answer-lead" />
      {all.filter((x) => x !== summary).map((x, i) => {
        const cause = x.name === "root cause";
        return (
          <section key={i} class="answer-part">
            <h3>
              {cause ? "Why" : x.title}
              {cause && confidence && <span class={`badge tag conf conf-${confidence}`}>{confidence} confidence</span>}
            </h3>
            <Markdown src={cause ? withoutConfidence(x.body) : x.body} />
          </section>
        );
      })}
    </div>
  );
}

/** Something to open when you want it: closed, it is one line. */
function More({ title, children }: { title: string; children: ComponentChildren }) {
  return (
    <details class="more">
      <summary>{title}</summary>
      <div class="more-body">{children}</div>
    </details>
  );
}

function AiSection({ inc, act, busy, onAsk, reload }: {
  inc: IncidentDetail;
  act: (a: "investigate") => void;
  busy: boolean;
  onAsk: () => void;
  reload: () => Promise<void>;
}) {
  const now = useTick(1000);
  const parts = inc.report?.parts;
  const latest = inc.investigations[0];
  const report = inc.report;
  const running = latest?.status === "running" ? latest : null;
  // "wanted" = automatic, once the evidence is in; never for a resolved incident
  const queued = inc.investigation === "queued" || (inc.investigation === "wanted" && inc.status !== "resolved");
  const failed = latest?.status === "failed" ? latest : null;
  const idle = !running && !queued;
  const manual = inc.category === "manual";
  const rest = parts?.after ? sections(parts.after) : [];

  return (
    <>
      {(running || queued) && (
        <div class="working" role="status">
          <Spinner />
          <div>
            {running ? (
              <b>The AI is investigating ({duration(now - (running.started_at ?? now))})</b>
            ) : (
              <b>{inc.investigation === "wanted" ? "The AI starts by itself once the evidence is in" : "The AI starts as soon as it is free"}</b>
            )}
            <div class="muted small">
              {running ? (running.progress ? <>Now: <span class="mono">{running.progress}</span></> : "Reading the evidence…")
                : inc.investigation === "wanted" && inc.ai.state === "ready" && inc.ai.paused ? `Waiting: ${inc.ai.paused}`
                : inc.investigation === "wanted" ? "One to five minutes after the incident opened." : "This page updates by itself."}
            </div>
          </div>
        </div>
      )}
      {queued && <AiBlocked ai={inc.ai} />}
      {failed && idle && (
        <Notice kind="bad">
          The last investigation failed: {failed.error}
          {report ? " The report below is from an earlier one." : ""}
        </Notice>
      )}

      <Card
        title="What happened"
        actions={idle ? (
          <button type="button" class={`btn ${report ? "small-btn" : "primary"}`} disabled={busy} onClick={() => act("investigate")}>
            {report ? "Investigate again" : failed ? "Try again" : "Investigate with AI"}
          </button>
        ) : null}
      >
        {report ? (
          <div class="report">
            <Answer src={parts ? parts.before : report.report ?? ""} confidence={report.confidence} />
            <div class="report-by"><RunFacts run={report} /></div>
          </div>
        ) : (
          <>
            <p class="answer-lead">{inc.message ? sentence(inc.message, inc) : (manual ? "Opened by hand from a conversation." : shortTitle(inc))}</p>
            {idle && !failed && (
              <p class="muted small">
                {inc.category === "connectivity"
                  ? "The AI doesn't look at this by itself: while a server can't be reached it could only say so."
                  : inc.category === "monitoring"
                    ? "The AI doesn't look at this by itself: the agent's watcher on this server has stopped, so nothing there is recorded until it runs again. The Activity tab says how to start it."
                  : inc.severity === "high" || inc.severity === "critical" || manual
                    ? "The AI has not looked at this yet."
                    : "The AI looks at high and critical incidents by itself. For this one, ask it if you want its view."}
              </p>
            )}
          </>
        )}
      </Card>

      <FixOptions inc={inc} reload={reload} now={now} />

      {(rest.length > 0 || (report && report.tool_calls.length > 0) || inc.investigations.length > 1) && (
        <Card flush class="mores">
          {rest.map((x, i) =>
            x.title ? <More key={i} title={x.title}><Markdown src={x.body} /></More>
              : <div key={i} class="card-pad"><Markdown src={x.body} /></div>)}
          {report && report.tool_calls.length > 0 && (
            <More title={`What the AI checked (${report.tool_calls.length})`}>
              <ol class="calls-list">
                {report.tool_calls.map((c, i) => (
                  <li key={i} class={c.status !== "success" ? "call-failed" : ""}>
                    <code>{c.call || c.tool}</code>
                    {c.status !== "success" && <span class="muted"> ({c.status})</span>}
                  </li>
                ))}
              </ol>
            </More>
          )}
          {inc.investigations.length > 1 && (
            <More title={`Earlier investigations (${inc.investigations.length - 1})`}>
              <ul class="calls-list">
                {inc.investigations.slice(1).map((r) => (
                  <li key={r.id}>
                    {clock(r.requested_at)} · {r.trigger === "auto" ? "automatic" : `by ${r.requested_by ?? "an engineer"}`} · {r.status}
                    {r.summary ? `: ${r.summary}` : r.error ? `: ${r.error}` : ""}
                  </li>
                ))}
              </ul>
            </More>
          )}
        </Card>
      )}
      {report && (
        <p class="muted small page-foot">
          Text in logs can mislead the AI, so check a command before you run it. Something unclear?{" "}
          <button type="button" class="link" onClick={onAsk}>Ask the AI about this incident</button>
        </p>
      )}
    </>
  );
}

function Chat({ inc, reload }: { inc: IncidentDetail; reload: () => Promise<void> }) {
  return (
    <Card>
      <ChatThread
        autoFocus
        messages={inc.chat}
        ai={inc.ai}
        empty={
          <p class="muted">
            Ask about this incident: the AI knows its signals, evidence and report, and can check the servers again
            (read-only).
          </p>
        }
        placeholder="e.g. Is it still happening? What changed before it started?"
        onSend={(text) => api.ask(inc.id, text)}
        onSent={reload}
      />
    </Card>
  );
}

function TimelineEntry({ e }: { e: { ts: number; kind: string; text: string } }) {
  const [open, setOpen] = useState(false);
  const long = e.text.length > 160;
  return (
    <li class={`tl tl-${e.kind}`}>
      <span class="tl-dot" aria-hidden="true" />
      <div class="tl-body">
        <div class="tl-top">
          <span class="tl-kind">{e.kind}</span>
          <time title={fullTime(e.ts)}>{when(e.ts)}</time>
        </div>
        <div class={`tl-text ${long && !open ? "clamp" : ""}`}>{e.text}</div>
        {long && (
          <button type="button" class="link small" onClick={() => setOpen(!open)}>
            {open ? "Show less" : "Show all"}
          </button>
        )}
      </div>
    </li>
  );
}

type Tab = "report" | "evidence" | "activity" | "ask";
const TABS: Tab[] = ["report", "evidence", "activity", "ask"];
const DONE: Record<string, string> = {
  acknowledge: "Acknowledged: the others see someone is on it",
  resolve: "Resolved. It opens again if the problem comes back",
  noise: "Marked as noise: these alerts open no more incidents",
  unmute: "Undone: its alerts open incidents again",
  delete: "Incident deleted",
};

export function IncidentPage({ id, tab: given }: { id: number; tab?: string }) {
  const now = useTick();
  const { data: inc, error, reload } = usePoll(
    () => api.incident(id),
    (d) =>
      d && (d.investigation === "running" || d.investigation === "queued" ||
        (d.investigation === "wanted" && d.status !== "resolved") ||
        d.chat.some((m) => m.status === "waiting" || m.status === "answering") ||
        d.plans.some((p) => ["queued", "planning", "approved", "applying"].includes(p.status)))
        ? 2500
        : 10000,
    [id],
  );
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [confirmNoise, setConfirmNoise] = useState(false);
  const [askFix, setAskFix] = useState(false);
  const tab: Tab = TABS.includes(given as Tab) ? (given as Tab) : "report";
  const setTab = (t: Tab) => (location.hash = href.incident(id, t === "report" ? undefined : t));
  useTitle(inc ? `#${id} ${shortTitle(inc)}` : `#${id}`);

  const act = async (action: "acknowledge" | "resolve" | "investigate" | "delete" | "noise" | "unmute", fix?: FixInput) => {
    setBusy(true);
    setActionError(null);
    try {
      await api.action(id, action, fix ? { fix } : {});
      setAskFix(false);
      if (DONE[action]) toast(DONE[action]);
      if (action === "delete") {
        location.hash = href.incidents();
        return;
      }
      setConfirmNoise(false);
      await reload();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  if (!inc) {
    return (
      <div class="page">
        <PageHeader crumbs={[["Incidents", href.incidents()], [`#${id}`]]} title={`Incident #${id}`} />
        {error ? <Notice kind="bad">{error}</Notice> : <p class="muted"><Spinner /> Loading…</p>}
      </div>
    );
  }

  const apps = inc.subjects.filter((s) => s.kind === "app");
  const resolved = inc.status === "resolved";
  const noise = inc.resolved_by === "noise";
  // what marking it as noise would mute: each alert in it, once (never "server unreachable" or "watcher stopped")
  const alerts = [...new Map(inc.signals.filter((s) => !CONTROL_PLANE_RULES.includes(s.rule)).map((s) => [
    `${s.rule}:${s.subject.kind}:${s.subject.id}`,
    ruleLabel(s.rule) + (s.subject.kind === "host" ? "" : ` (${s.subject.name})`),
  ])).values()];
  const hits = inc.mutes.reduce((n, m) => n + m.hits, 0);
  const files = inc.signals.reduce((n, s) => n + s.files.length, 0);
  const questions = inc.chat.filter((m) => m.role === "engineer").length;
  const firsts = inc.signals.filter((s) => !s.repeat);
  const repeats = inc.signals.length - firsts.length;
  const resolvedHow = noise ? "marked as noise" : inc.resolved_by === "auto" ? "automatically" : "by an engineer";
  // resolving asks what fixed it, unless a fix is already recorded or there are no options to name
  const lastFix = inc.fixes[inc.fixes.length - 1];
  const fixKnown = inc.fixes.some((f) => f.status === "watching" || f.status === "held");
  const hasOptions = (inc.report?.parts?.options.length ?? 0) > 0;
  const resolve = () => (hasOptions && !fixKnown ? setAskFix(true) : act("resolve"));

  return (
    <div class="page">
      <PageHeader
        crumbs={[["Incidents", href.incidents()], [`#${inc.id}`]]}
        title={shortTitle(inc)}
        badges={
          <>
            <SeverityBadge severity={inc.severity} />
            <StatusBadge inc={inc} />
          </>
        }
        sub={
          <>
            <span>#{inc.id}</span>
            <span>
              {apps.length > 0 && <>{apps.slice(0, 3).map((a, i) => (
                <span key={a.id}>{i > 0 && ", "}<a href={href.app(inc.server, a.id)}>{a.name}</a></span>
              ))}{apps.length > 3 && ` +${apps.length - 3}`} on </>}
              <a href={href.server(inc.server)}>{inc.server}</a>
            </span>
            <span>
              opened <Ago ts={inc.opened_at} now={now} />
            </span>
            {!resolved && inc.firing.length > 0 && <span class="crit-text">still happening</span>}
          </>
        }
        actions={
          <>
            {!resolved && inc.status !== "acknowledged" && (
              <button type="button" class="btn" disabled={busy} onClick={() => act("acknowledge")} title="Someone is on it">
                Acknowledge
              </button>
            )}
            {!resolved && (
              <button type="button" class={`btn ${fixKnown ? "primary" : ""}`} disabled={busy} onClick={resolve} title="Fixed. It reopens if the problem comes back">
                Resolve
              </button>
            )}
            <Menu>
              {!noise && alerts.length > 0 && (
                <MenuItem onClick={() => setConfirmNoise(true)} hint="it never matters: stop these alerts opening incidents">
                  Mark as noise
                </MenuItem>
              )}
              {noise && (
                <MenuItem onClick={() => act("unmute")} hint="its alerts open incidents again">
                  Undo noise
                </MenuItem>
              )}
              <MenuItem danger onClick={() => setConfirmDelete(true)} hint="with its evidence and report">
                Delete incident
              </MenuItem>
            </Menu>
          </>
        }
      />
      {error && <Notice kind="warn">Not updating: {error}</Notice>}
      {confirmDelete && (
        <div class="confirm-box danger">
          <p>
            <b>Delete #{inc.id} for good?</b> Its evidence, report and chat go with it
            {inc.conversation ? " (the conversation it was opened from is kept)" : ""}.
            {noise ? " Its alerts open incidents again." : ""}
          </p>
          <div class="actions">
            <button type="button" class="btn danger-solid" disabled={busy} onClick={() => act("delete")}>
              Delete #{inc.id}
            </button>
            <button type="button" class="btn" onClick={() => setConfirmDelete(false)}>
              Cancel
            </button>
          </div>
        </div>
      )}
      {askFix && !resolved && (
        <ResolveBox inc={inc} busy={busy} onResolve={(fix) => act("resolve", fix)} onCancel={() => setAskFix(false)} />
      )}
      {confirmNoise && (
        <div class="confirm-box">
          <p>
            <b>Mark #{inc.id} as noise?</b> These alerts on {inc.server} will no longer open incidents:{" "}
            {alerts.join(", ")}. They are still recorded here, and you can undo it.
          </p>
          <p class="muted small">
            If it fires too easily rather than never mattering, <a href={href.server(inc.server)}>change the rule on {inc.server}</a> instead.
          </p>
          <div class="actions">
            <button type="button" class="btn primary" disabled={busy} onClick={() => act("noise")}>
              Mark as noise
            </button>
            <button type="button" class="btn" onClick={() => setConfirmNoise(false)}>
              Cancel
            </button>
          </div>
        </div>
      )}
      {noise && (
        <Notice kind="info">
          Marked as noise{inc.mutes[0] ? ` by ${inc.mutes[0].created_by}` : ""}. These alerts on {inc.server} open no
          incidents: {alerts.join(", ")}{hits ? `. ${hits} since then, recorded here` : ""}.{" "}
          <button type="button" class="link" disabled={busy} onClick={() => act("unmute")}>
            Undo
          </button>
        </Notice>
      )}
      {actionError && <Notice kind="bad">{actionError}</Notice>}

      <div class="with-rail">
        <div class="rail-main">
          <Tabs<Tab>
            value={tab}
            onChange={setTab}
            tabs={[
              { id: "report", label: "Report" },
              { id: "evidence", label: "Evidence", count: files || null },
              { id: "activity", label: "Activity" },
              { id: "ask", label: "Ask the AI", count: questions || null },
            ]}
          />
          {tab === "report" && <AiSection inc={inc} act={act} busy={busy} onAsk={() => setTab("ask")} reload={reload} />}
          {tab === "evidence" && (
            <Card title={`Captured on ${inc.server} when it happened`}>
              <Evidence key={inc.id} incident={inc.id} signals={inc.signals} />
            </Card>
          )}
          {tab === "activity" && (
            <>
              <Card title="Timeline">
                <ol class="timeline">
                  {inc.timeline.map((e, i) => (
                    <TimelineEntry key={i} e={e} />
                  ))}
                </ol>
              </Card>
              <Card title={`Alerts (${inc.signals.length})`} flush>
                <table class="table">
                  <thead>
                    <tr>
                      <th>Alert</th>
                      <th>Message</th>
                      <th>On</th>
                      <th>When</th>
                    </tr>
                  </thead>
                  <tbody>
                    {firsts.map((s) => (
                      <tr key={s.id}>
                        <td>
                          <b>{ruleLabel(s.rule)}</b>
                          <div class="muted small">{s.status}</div>
                        </td>
                        <td>{s.message}</td>
                        <td>{s.subject.kind === "host" ? "the server" : s.subject.name}</td>
                        <td class="nowrap">{when(s.ts)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {repeats > 0 && <p class="muted small card-foot">and {repeats} repeat(s) of these</p>}
              </Card>
            </>
          )}
          {tab === "ask" && <Chat inc={inc} reload={reload} />}
        </div>
        <aside class="rail-side">
          {apps.length > 0 && (
            <Card title="Look for yourself">
              <ul class="go-list">
                {apps.slice(0, 4).map((a) => (
                  <li key={a.id}>
                    <b>{a.name}</b>
                    <span>
                      <a href={href.app(inc.server, a.id, "logs")}>Live logs</a>
                      <a href={href.app(inc.server, a.id)}>Setup</a>
                      <a href={href.app(inc.server, a.id, "alerts")}>Alert rules</a>
                    </span>
                  </li>
                ))}
              </ul>
            </Card>
          )}
          {apps.length === 0 && inc.category !== "connectivity" && inc.category !== "manual" && (
            <Card title="Look for yourself">
              <ul class="go-list">
                <li>
                  <b>{inc.server}</b>
                  <span>
                    <a href={href.server(inc.server, "system", { view: "processes" })}>Processes</a>
                    <a href={href.server(inc.server, "system", { view: "disks" })}>Disks</a>
                    <a href={href.server(inc.server, "system", { view: "journal" })}>Journal</a>
                  </span>
                </li>
              </ul>
            </Card>
          )}
          <Card title="Details">
            <Facts
              items={[
                ["Opened", <span title={fullTime(inc.opened_at)}>{clock(inc.opened_at)}</span>],
                [resolved ? "Closed" : "Last alert",
                  resolved ? (
                    <span title={fullTime(inc.resolved_at)}>
                      {clock(inc.resolved_at)} <span class="muted">· {resolvedHow}</span>
                    </span>
                  ) : (
                    <Ago ts={inc.last_signal_at} now={now} />
                  )],
                [resolved ? "Lasted" : "Open for", duration((resolved ? inc.resolved_at ?? now : now) - inc.opened_at)],
                ["Alerts", inc.signal_count ? <a href={href.incident(inc.id, "activity")}>{inc.signal_count}</a> : null],
                ["Came back", inc.reopen_count ? `${inc.reopen_count}×` : null],
                ["Acknowledged", inc.acknowledged_at ? clock(inc.acknowledged_at) : null],
                ["Fix", lastFix ? <span>{lastFix.option ? `Option ${lastFix.option}` : lastFix.title} <span class="muted">· {fixState(lastFix, now, inc.fix_watch_seconds).short}</span></span> : null],
                ["Opened from", inc.conversation ? <a href={href.conversation(inc.conversation.id)}>{inc.conversation.title}</a> : null],
              ]}
            />
          </Card>
        </aside>
      </div>
    </div>
  );
}
