import { useEffect, useRef, useState } from "preact/hooks";
import { api, type AiStatus, type IncidentDetail, type Run } from "../api";
import { Ago, Notice, SeverityBadge, Spinner, StatusBadge } from "../components/bits";
import { Evidence } from "../components/Evidence";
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

function AiSection({ inc, act, busy }: { inc: IncidentDetail; act: (a: "investigate") => void; busy: boolean }) {
  const now = useTick(1000);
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
    <section class="card">
      <div class="card-head">
        <h2>AI investigation</h2>
        {!running && !queued && button}
      </div>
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
            <RunFacts run={report} />
            {report.confidence && <span class={`badge conf conf-${report.confidence}`}>confidence: {report.confidence}</span>}
          </div>
          <Markdown src={report.report ?? ""} class="report-body" />
          <Notice kind="info">
            The AI read your servers' logs, and text in logs can mislead it. Check a recommended command before you run it.
          </Notice>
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
    </section>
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
    <section class="card">
      <div class="card-head">
        <h2>Ask the AI</h2>
      </div>
      {inc.chat.length === 0 && (
        <p class="muted small">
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
    </section>
  );
}

export function IncidentPage({ id }: { id: number }) {
  const now = useTick();
  const { data: inc, error, reload } = usePoll(
    () => api.incident(id),
    (d) =>
      d && (d.investigation === "running" || d.investigation === "queued" ||
        (d.investigation === "wanted" && d.status !== "resolved") ||
        d.chat.some((m) => m.status === "waiting" || m.status === "answering"))
        ? 2500
        : 10000,
    [id],
  );
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [confirmNoise, setConfirmNoise] = useState(false);

  const act = async (action: "acknowledge" | "resolve" | "investigate" | "delete" | "noise" | "unmute") => {
    setBusy(true);
    setActionError(null);
    try {
      await api.action(id, action);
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
        <a class="back" href={href.incidents()}>
          ← Incidents
        </a>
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
  return (
    <div class="page">
      <a class="back" href={href.incidents()}>
        ← Incidents
      </a>
      {error && <Notice kind="warn">Not updating: {error}</Notice>}
      <header class="inc-header">
        <div class="inc-badges">
          <SeverityBadge severity={inc.severity} />
          <StatusBadge inc={inc} />
          {inc.categories.map((c) => (
            <span key={c} class="badge plain">
              {c}
            </span>
          ))}
        </div>
        <h1>
          <span class="inc-id">#{inc.id}</span> {inc.title}
        </h1>
        <div class="facts">
          <span>
            Server <a href={href.server(inc.server)}>{inc.server}</a>
          </span>
          {apps.length > 0 && <span>Apps {apps.map((a) => a.name).join(", ")}</span>}
          <span title={fullTime(inc.opened_at)}>
            Opened {when(inc.opened_at)} (<Ago ts={inc.opened_at} now={now} />)
          </span>
          {resolved ? (
            <span>
              {noise ? "Marked as noise" : `Resolved${inc.resolved_by === "auto" ? " automatically" : ""}`}{" "}
              <Ago ts={inc.resolved_at} now={now} />
            </span>
          ) : (
            <span>
              Last signal <Ago ts={inc.last_signal_at} now={now} />
            </span>
          )}
          {inc.firing.length > 0 && <span class="firing">Still firing: {inc.firing.map(ruleName).join(", ")}</span>}
          {inc.reopen_count > 0 && <span>Reopened {inc.reopen_count}×</span>}
        </div>
        <div class="actions">
          {!resolved && inc.status !== "acknowledged" && (
            <button type="button" class="btn" disabled={busy} onClick={() => act("acknowledge")} title="Someone is on it">
              Acknowledge
            </button>
          )}
          {!resolved && (
            <button type="button" class="btn" disabled={busy} onClick={() => act("resolve")} title="Fixed. It reopens if the problem comes back">
              Resolve
            </button>
          )}
          {!noise && alerts.length > 0 && !confirmNoise && (
            <button type="button" class="btn ghost" disabled={busy} onClick={() => setConfirmNoise(true)}
              title="Nothing to fix: stop these alerts from opening incidents">
              Mark as noise
            </button>
          )}
          {!confirmDelete ? (
            <button type="button" class="btn ghost danger" disabled={busy} onClick={() => setConfirmDelete(true)}>
              Delete
            </button>
          ) : (
            <span class="confirm">
              Delete #{inc.id} with its evidence and report, for good?{noise ? " Its alerts open incidents again." : ""}
              <button type="button" class="btn danger" disabled={busy} onClick={() => act("delete")}>
                Delete
              </button>
              <button type="button" class="btn ghost" onClick={() => setConfirmDelete(false)}>
                Cancel
              </button>
            </span>
          )}
        </div>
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
              <button type="button" class="btn ghost" onClick={() => setConfirmNoise(false)}>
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
      </header>

      <div class="cols">
        <div class="col-main">
          <AiSection inc={inc} act={act} busy={busy} />
          <Chat inc={inc} reload={reload} />
          <section class="card">
            <div class="card-head">
              <h2>Evidence</h2>
            </div>
            <Evidence key={inc.id} incident={inc.id} signals={inc.signals} />
          </section>
        </div>
        <aside class="col-side">
          <section class="card">
            <div class="card-head">
              <h2>Timeline</h2>
            </div>
            <ol class="timeline">
              {inc.timeline.map((e, i) => (
                <li key={i} class={`tl tl-${e.kind}`}>
                  <time title={fullTime(e.ts)}>{when(e.ts)}</time>
                  <span class="tl-kind">{e.kind}</span>
                  <span class="tl-text">{e.text}</span>
                </li>
              ))}
            </ol>
          </section>
          <section class="card">
            <div class="card-head">
              <h2>Signals ({inc.signals.length})</h2>
            </div>
            <ul class="signals">
              {inc.signals.filter((s) => !s.repeat).map((s) => (
                <li key={s.id}>
                  <div>
                    <b>{ruleName(s.rule)}</b> <span class="muted">({s.status})</span>
                  </div>
                  <div class="small">{s.message}</div>
                  <div class="muted small">
                    {when(s.ts)} · {s.subject.kind === "host" ? "host" : `${s.subject.kind} ${s.subject.name}`}
                  </div>
                </li>
              ))}
            </ul>
            {inc.signals.some((s) => s.repeat) && (
              <p class="muted small">and {inc.signals.filter((s) => s.repeat).length} repeat(s)</p>
            )}
          </section>
        </aside>
      </div>
    </div>
  );
}
