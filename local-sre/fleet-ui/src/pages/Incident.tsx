import { useEffect, useRef, useState } from "preact/hooks";
import { api, type AiStatus, type FixInput, type IncidentDetail, type Run } from "../api";
import { Ago, Card, Facts, Menu, MenuItem, Notice, PageHeader, SeverityBadge, Spinner, StatusBadge, Tabs, shortTitle } from "../components/bits";
import { Evidence } from "../components/Evidence";
import { FixOptions, ResolveBox, fixState } from "../components/Fixes";
import { ruleLabel } from "../components/Rules";
import { Markdown } from "../components/Markdown";
import { CONTROL_PLANE_RULES, duration, fullTime, href, money, ruleName, useTick, usePoll, when } from "../util";

/** Why queued work isn't moving, if the AI can't run (the banner at the top says how to fix it). */
function AiBlocked({ ai }: { ai: AiStatus }) {
  if (ai.state === "ready") return null;
  const why = ai.state === "not_running" ? "the investigator is not running" : "AI is not set up";
  return <Notice kind="warn">This waits: {why} (see the note at the top).</Notice>;
}

function RunFacts({ run }: { run: Run }) {
  const facts = [
    run.trigger === "auto" ? "automatic" : `asked for by ${run.requested_by ?? "an engineer"}`,
    run.model,
    run.finished_at ? when(run.finished_at) : null,
    run.started_at && run.finished_at ? `took ${duration(run.finished_at - run.started_at)}` : null,
    run.cost ? money(run.cost) : null,
    `${run.tool_calls.length} tool call${run.tool_calls.length === 1 ? "" : "s"}`,
  ].filter(Boolean);
  return <div class="muted small">{facts.join(" · ")}</div>;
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
  const button = (
    <button type="button" class="btn" disabled={busy || !!running || inc.investigation === "queued"} onClick={() => act("investigate")}>
      {report ? "Investigate again" : "Investigate"}
    </button>
  );

  return (
    <Card title="AI report" actions={!running && !queued ? button : null}>
      {running && (
        <div class="progress">
          <Spinner /> Investigating for {duration(now - (running.started_at ?? now))}
          {running.progress && (
            <div class="muted small mono">
              now: {running.progress}
            </div>
          )}
        </div>
      )}
      {!running && queued && (
        <div class="progress">
          <Spinner />{" "}
          {inc.investigation === "wanted"
            ? "Will start automatically once the evidence is in (one to five minutes after it opened)."
            : "Queued: it starts as soon as the AI is free."}
          {inc.investigation === "wanted" && inc.ai.state === "ready" && inc.ai.paused && (
            <div class="muted small">Waiting: {inc.ai.paused}</div>
          )}
        </div>
      )}
      {queued && <AiBlocked ai={inc.ai} />}
      {failed && !running && (
        <Notice kind="bad">
          The last investigation failed: {failed.error}
          {report ? " The report below is from an earlier one." : ""}
        </Notice>
      )}
      {!report && !running && !queued && !failed && (
        <p class="muted">
          {inc.category === "connectivity"
            ? "Not investigated automatically: when a server can't be reached the AI could only say so. Investigate once it answers again, or now."
            : inc.category === "monitoring"
              ? "Not investigated automatically: the agent's watcher on this server has stopped, so start it again (see the timeline for how). Nothing on this server is recorded until then."
            : inc.severity === "high" || inc.severity === "critical"
              ? "Not investigated yet."
              : `Not investigated automatically (only high and critical incidents are). Investigate it if you want the AI's view.`}
        </p>
      )}
      {report && (
        <div class="report">
          <div class="report-head">
            {report.confidence && <span class={`badge conf conf-${report.confidence}`}>Confidence: {report.confidence}</span>}
            <RunFacts run={report} />
          </div>
          <Markdown src={parts ? parts.before : report.report ?? ""} class="report-body" />
          <FixOptions inc={inc} reload={reload} now={now} />
          {parts?.after && <Markdown src={parts.after} class="report-body" />}
          <p class="footnote">
            The AI read your servers' logs, and text in logs can mislead it. Check a command before you run it. Want
            another way, or a question about this report?{" "}
            <button type="button" class="link" onClick={onAsk}>Ask the AI</button>
          </p>
          {report.tool_calls.length > 0 && (
            <details class="calls">
              <summary>What the AI checked ({report.tool_calls.length})</summary>
              <ol>
                {report.tool_calls.map((c, i) => (
                  <li key={i} class={c.status !== "success" ? "call-failed" : ""}>
                    <code>{c.call || c.tool}</code>
                    {c.status !== "success" && <span class="muted"> ({c.status})</span>}
                  </li>
                ))}
              </ol>
            </details>
          )}
        </div>
      )}
      {!report && inc.fixes.length > 0 && <FixOptions inc={inc} reload={reload} now={now} />}
      {inc.investigations.length > 1 && (
        <details class="calls">
          <summary>Earlier investigations ({inc.investigations.length - 1})</summary>
          <ul>
            {inc.investigations.slice(1).map((r) => (
              <li key={r.id}>
                {when(r.requested_at)} · {r.trigger === "auto" ? "automatic" : `by ${r.requested_by ?? "an engineer"}`} ·{" "}
                {r.status}
                {r.summary ? `: ${r.summary}` : r.error ? `: ${r.error}` : ""}
              </li>
            ))}
          </ul>
        </details>
      )}
    </Card>
  );
}

function Chat({ inc, reload }: { inc: IncidentDetail; reload: () => Promise<void> }) {
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const pending = inc.chat.find((m) => m.status === "waiting" || m.status === "answering");
  const count = inc.chat.length;
  useEffect(() => {
    // the newest message in view, inside the chat box only: opening an incident must not jump the page
    if (box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [count]);

  const send = async (e: Event) => {
    e.preventDefault();
    if (!text.trim() || sending) return;
    setSending(true);
    setError(null);
    try {
      await api.ask(inc.id, text);
      setText("");
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSending(false);
    }
  };

  return (
    <Card title="Ask the AI">
      {inc.chat.length === 0 && (
        <p class="muted">
          Ask about this incident: the AI knows its signals, evidence and report, and can check the servers again
          (read-only).
        </p>
      )}
      <div class="chat" ref={box}>
        {inc.chat.map((m) => (
          <div key={m.id} class={`msg msg-${m.role}`}>
            <div class="msg-who muted small">
              {m.role === "ai" ? "AI" : m.author} · {when(m.ts)}
              {m.cost ? ` · ${money(m.cost)}` : ""}
            </div>
            {m.role === "ai" ? <Markdown src={m.text} /> : <div class="msg-text">{m.text}</div>}
            {m.status === "answering" && (
              <div class="muted small">
                <Spinner /> Working on it{m.progress ? <span class="mono">: {m.progress}</span> : "…"}
              </div>
            )}
            {m.status === "waiting" && (
              <div class="muted small">
                <Spinner /> Waiting for the AI…
              </div>
            )}
            {m.status === "failed" && <div class="err small">No answer: {m.error}</div>}
          </div>
        ))}
      </div>
      {pending && <AiBlocked ai={inc.ai} />}
      <form class="composer" onSubmit={send}>
        <textarea
          rows={2}
          placeholder={pending ? "Wait for the answer…" : "e.g. Is it still happening? What changed before it started?"}
          value={text}
          disabled={!!pending}
          maxLength={4000}
          onInput={(e) => setText((e.target as HTMLTextAreaElement).value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) send(e);
          }}
        />
        <button type="submit" class="btn primary" disabled={!!pending || sending || !text.trim()}>
          Ask
        </button>
      </form>
      {error && <div class="err small">{error}</div>}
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

export function IncidentPage({ id }: { id: number }) {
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
  const [tab, setTab] = useState<Tab>("report");

  const act = async (action: "acknowledge" | "resolve" | "investigate" | "delete" | "noise" | "unmute", fix?: FixInput) => {
    setBusy(true);
    setActionError(null);
    try {
      await api.action(id, action, fix ? { fix } : {});
      setAskFix(false);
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
  const resolve = () => ((inc.report?.parts?.options.length ?? 0) > 0 && !fixKnown ? setAskFix(true) : act("resolve"));

  return (
    <div class="page">
      <PageHeader
        crumbs={[["Incidents", href.incidents()], [`#${inc.id}`]]}
        title={
          <>
            <span class="title-id">#{inc.id}</span> {shortTitle(inc)}
          </>
        }
        badges={
          <>
            <SeverityBadge severity={inc.severity} />
            <StatusBadge inc={inc} />
            {inc.firing.length > 0 && <span class="badge firing">Firing: {inc.firing.map(ruleName).join(", ")}</span>}
          </>
        }
        sub={
          <>
            <a href={href.server(inc.server)}>{inc.server}</a>
            {apps.length > 0 && <span>{apps.map((a) => a.name).join(", ")}</span>}
            <span>
              opened <Ago ts={inc.opened_at} now={now} />
            </span>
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
              <button type="button" class="btn primary" disabled={busy} onClick={resolve} title="Fixed. It reopens if the problem comes back">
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
            <b>Delete #{inc.id} for good?</b> Its evidence, report and conversation go with it.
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
              { id: "report", label: "AI report", alert: inc.investigation === "failed" },
              { id: "evidence", label: "Evidence", count: files },
              { id: "activity", label: "Activity", count: inc.timeline.length },
              { id: "ask", label: "Ask the AI", count: questions || null },
            ]}
          />
          {tab === "report" && <AiSection inc={inc} act={act} busy={busy} onAsk={() => setTab("ask")} reload={reload} />}
          {tab === "evidence" && (
            <Card title="Evidence" actions={<span class="muted small">captured on {inc.server} when each signal fired</span>}>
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
              <Card title={`Signals (${inc.signals.length})`} flush>
                <table class="table">
                  <thead>
                    <tr>
                      <th>Signal</th>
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
          <Card title="Details">
            <Facts
              items={[
                ["Status", <StatusBadge inc={inc} />],
                ["Severity", <SeverityBadge severity={inc.severity} />],
                ["Server", <a href={href.server(inc.server)}>{inc.server}</a>],
                ["Apps", apps.length ? apps.map((a) => a.name).join(", ") : null],
                ["Kind", inc.categories.join(", ")],
                ["Opened", <span title={fullTime(inc.opened_at)}>{when(inc.opened_at)}</span>],
                [resolved ? "Resolved" : "Last signal",
                  resolved ? (
                    <span title={fullTime(inc.resolved_at)}>
                      {when(inc.resolved_at)} <span class="muted">· {resolvedHow}</span>
                    </span>
                  ) : (
                    <Ago ts={inc.last_signal_at} now={now} />
                  )],
                ["Duration", duration((resolved ? inc.resolved_at ?? now : now) - inc.opened_at)],
                ["Signals", `${inc.signal_count}`],
                ["Reopened", inc.reopen_count ? `${inc.reopen_count}×` : null],
                ["Acknowledged", inc.acknowledged_at ? when(inc.acknowledged_at) : null],
                ["Fix", lastFix ? <span>{lastFix.option ? `Option ${lastFix.option}` : lastFix.title} <span class="muted">· {fixState(lastFix, now, inc.fix_watch_seconds).short}</span></span> : null],
              ]}
            />
          </Card>
        </aside>
      </div>
    </div>
  );
}
