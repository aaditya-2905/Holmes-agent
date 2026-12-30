import { useEffect, useState } from "preact/hooks";
import { api, type AiStatus, type Fix, type FixInput, type FixOption, type IncidentDetail, type Plan } from "../api";
import { Markdown } from "./Markdown";
import { Notice, Spinner } from "./bits";
import { fullTime, when } from "../util";
import { toast } from "./Toast";

/** How a fix is doing, in a few words. */
export function fixState(fix: Fix, now: number, watch: number): { tone: "info" | "ok" | "bad" | "muted"; text: string; short: string } {
  if (fix.status === "watching") {
    const left = Math.max(1, Math.ceil((fix.applied_at + watch - now) / 60));
    return { tone: "info", text: `Watching whether it holds · ${left} min left`, short: "watching" };
  }
  if (fix.status === "held") return { tone: "ok", text: "Held", short: "held" };
  if (fix.status === "came_back") return { tone: "bad", text: "Did not hold", short: "did not hold" };
  return { tone: "muted", text: "Not judged", short: "not judged" };
}

/** Why queued work isn't moving, if the AI can't run (the banner at the top says how to fix it). */
export function AiBlocked({ ai }: { ai: AiStatus }) {
  if (ai.state === "ready") return null;
  const why = ai.state === "not_running" ? "the AI is not running" : "the AI is not set up";
  return <Notice kind="warn">This waits: {why} (see the note at the top).</Notice>;
}

const minutes = (seconds: number) => `${Math.round(seconds / 60)} min`;

const fixName = (f: Fix) =>
  (f.option ? `Option ${f.option}: ${f.title}` : f.title) + (f.how === "ai" ? " (by the AI)" : "");

function CopyCommands({ commands }: { commands: string[] }) {
  const [copied, setCopied] = useState(false);
  if (!commands.length) return null;
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(commands.join("\n\n"));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      /* no clipboard on plain http: the commands are selectable */
    }
  };
  return (
    <button type="button" class="btn" onClick={copy}>
      {copied ? "Copied" : commands.length === 1 ? "Copy command" : `Copy ${commands.length} commands`}
    </button>
  );
}

/** "I did this": the note is optional, so it is one more click, not a form to fill. */
function DidThis({ onSave, busy, primary }: { onSave: (note: string) => void; busy: boolean; primary: boolean }) {
  const [open, setOpen] = useState(false);
  const [note, setNote] = useState("");
  if (!open) {
    return (
      <button type="button" class={`btn ${primary ? "primary" : ""}`} onClick={() => setOpen(true)}>
        I did it myself
      </button>
    );
  }
  return (
    <div class="fix-confirm">
      <textarea
        rows={2}
        maxLength={2000}
        placeholder="Anything you did differently, or noticed? (optional; the AI reads it next time)"
        value={note}
        onInput={(e) => setNote((e.target as HTMLTextAreaElement).value)}
      />
      <div class="actions">
        <button type="button" class="btn primary" disabled={busy} onClick={() => onSave(note)}>
          Mark as done
        </button>
        <button type="button" class="btn" onClick={() => setOpen(false)}>
          Cancel
        </button>
      </div>
    </div>
  );
}

const PLAN_BUSY: Plan["status"][] = ["queued", "planning", "approved", "applying"];

/** What the AI will do for this option, waiting for approval; then how it went. */
function PlanBox({ plan, inc, now, busy, decide }: {
  plan: Plan;
  inc: IncidentDetail;
  now: number;
  busy: boolean;
  decide: (decision: "approve" | "cancel") => void;
}) {
  const waitingFor = inc.approvers.length ? inc.approvers.join(" or ") : "an approver";
  if (plan.status === "queued" || plan.status === "planning") {
    return (
      <div class="plan">
        <div class="plan-line">
          <Spinner /> The AI is checking {inc.server} and preparing the steps…
          <button type="button" class="link small" disabled={busy} onClick={() => decide("cancel")}>
            Cancel
          </button>
        </div>
        {plan.progress && <div class="muted small mono">now: {plan.progress}</div>}
        <AiBlocked ai={inc.ai} />
      </div>
    );
  }
  const steps = plan.steps.length > 0 && (
    <ol class="plan-steps">
      {plan.steps.map((s, i) => (
        <li key={i} class={s.error ? "tone-bad" : s.result ? "tone-ok" : ""}>
          <b>{s.summary}</b>
          {s.result && <div class="small">✓ {s.result}</div>}
          {s.error && <div class="small">✗ {s.error}</div>}
          {!s.result && !s.error && s.why && <div class="small muted">{s.why}</div>}
        </li>
      ))}
    </ol>
  );
  if (plan.status === "ready") {
    const left = plan.expires_at ? Math.max(1, Math.round((plan.expires_at - now) / 60)) : null;
    return (
      <div class="plan ready">
        <div class="plan-title">Once approved, the AI will:</div>
        {steps}
        {plan.explanation && <Markdown src={plan.explanation} class="plan-note" />}
        <div class="actions">
          {inc.can_approve ? (
            <button type="button" class="btn primary" disabled={busy} onClick={() => decide("approve")}>
              Approve and run
            </button>
          ) : (
            <span class="muted small">Waiting for {waitingFor} to approve.</span>
          )}
          <button type="button" class="btn" disabled={busy} onClick={() => decide("cancel")}>
            Cancel
          </button>
          {left !== null && <span class="muted small">Approve within {left} min; after that, ask the AI again.</span>}
        </div>
      </div>
    );
  }
  if (plan.status === "expired") {
    return (
      <div class="plan">
        <div class="plan-line muted">
          These steps were prepared over an hour ago and not approved; {inc.server} may have changed since, so
          they won't run. Ask the AI again for fresh ones.
        </div>
      </div>
    );
  }
  if (plan.status === "cannot") {
    return (
      <div class="plan">
        <div class="plan-title">The AI can't do this one itself: do it yourself.</div>
        {plan.explanation && <Markdown src={plan.explanation} class="plan-note" />}
      </div>
    );
  }
  if (plan.status === "approved" || plan.status === "applying") {
    return (
      <div class="plan">
        <div class="plan-line">
          <Spinner /> Approved by {plan.decided_by}.{" "}
          {plan.status === "approved" ? "Starting…" : `Running${plan.progress ? `: ${plan.progress}` : "…"}`}
          {plan.status === "approved" && (
            <button type="button" class="link small" disabled={busy} onClick={() => decide("cancel")}>
              Cancel
            </button>
          )}
        </div>
        {steps}
      </div>
    );
  }
  if (plan.status === "done") {
    return (
      <div class="plan">
        <div class="plan-title tone-ok">The AI did it (approved by {plan.decided_by} {when(plan.decided_at)}).</div>
        {steps}
      </div>
    );
  }
  if (plan.status === "failed") {
    return (
      <div class="plan">
        <div class="plan-title tone-bad">
          {plan.ready_at === null ? "The AI couldn't prepare the steps" : "It didn't work"}: {plan.error}
        </div>
        {steps}
      </div>
    );
  }
  return null; // cancelled
}

function OptionCard({ option, picked, startOpen, fix, plan, inc, now, watch, busy, onDone, onPlan, decide }: {
  option: FixOption;
  picked: boolean;
  startOpen: boolean;
  fix: Fix | undefined;
  plan: Plan | undefined;
  inc: IncidentDetail;
  now: number;
  watch: number;
  busy: boolean;
  onDone: (input: FixInput) => Promise<boolean>;
  onPlan: (option: string) => void;
  decide: (plan: number, decision: "approve" | "cancel") => void;
}) {
  const state = fix ? fixState(fix, now, watch) : null;
  // one fix at a time per incident: while the AI works on any option, no other can be asked for
  const aiBusy = inc.plans.some((p) => PLAN_BUSY.includes(p.status) || (p.status === "ready" && p.option !== option.id));
  const shownPlan = plan && plan.status !== "cancelled" ? plan : undefined;
  const canAsk = !fix && !aiBusy && inc.status !== "resolved" && inc.approvers.length > 0 &&
    (!shownPlan || ["failed", "cannot", "expired"].includes(shownPlan.status));
  const offerAi = canAsk && shownPlan?.status !== "cannot";
  const active = !!fix || !!shownPlan;
  const [open, setOpen] = useState(startOpen || active);
  useEffect(() => {
    if (active) setOpen(true); // something is going on in it: never hidden
  }, [active]);
  const tags = (
    <span class="fix-tags">
      {picked && <span class="badge tag pick">Recommended</span>}
      {option.risk && <span class={`badge tag risk-${option.risk}`}>{option.risk} risk</span>}
    </span>
  );
  return (
    <section class={`fix-card ${picked ? "picked" : ""} ${open ? "" : "closed"}`} aria-label={`Option ${option.id}`}>
      <h3 class="fix-h">
        <button type="button" class="fix-head" aria-expanded={open} onClick={() => setOpen(!open)}>
          <span class="fix-letter" aria-hidden="true">{option.id}</span>
          <span class="fix-title">{option.title}</span>
          {tags}
          <span class={`caret ${open ? "open" : ""}`} aria-hidden="true" />
        </button>
      </h3>
      {open && <>
      <Markdown src={option.body} class="fix-body" />
      {shownPlan && (
        <PlanBox plan={shownPlan} inc={inc} now={now} busy={busy} decide={(d) => decide(shownPlan.id, d)} />
      )}
      <footer class="fix-foot">
        {state && (
          <span class={`fix-state tone-${state.tone}`}>
            {fix!.status === "watching" && <Spinner />}
            {fix!.how === "ai" ? `The AI did this (approved by ${fix!.by})` : `${fix!.by} did this`} {when(fix!.applied_at)} · {state.text}
          </span>
        )}
        <span class="fix-buttons">
          <CopyCommands commands={option.commands} />
          {!fix && shownPlan?.status !== "ready" && !(shownPlan && PLAN_BUSY.includes(shownPlan.status)) && (
            <DidThis busy={busy} primary={picked && !offerAi} onSave={(note) => void onDone({ option: option.id, note })} />
          )}
          {offerAi && (
            <button type="button" class={`btn ${picked ? "primary" : ""}`} disabled={busy} onClick={() => onPlan(option.id)}
              title="The AI prepares the steps and shows them; nothing runs until it is approved">
              {shownPlan ? "Ask the AI again" : "Let the AI do it"}
            </button>
          )}
        </span>
      </footer>
      </>}
    </section>
  );
}

function OtherWay({ busy, onDone }: { busy: boolean; onDone: (input: FixInput) => Promise<boolean> }) {
  const [open, setOpen] = useState(false);
  const [title, setTitle] = useState("");
  const [note, setNote] = useState("");
  if (!open) {
    return (
      <button type="button" class="link small" onClick={() => setOpen(true)}>
        Fixed it another way? Say what you did
      </button>
    );
  }
  return (
    <form
      class="fix-confirm"
      onSubmit={async (e) => {
        e.preventDefault();
        if (title.trim() && !busy && (await onDone({ title, note }))) {
          setOpen(false);
          setTitle("");
          setNote("");
        }
      }}
    >
      <input
        type="text"
        maxLength={200}
        placeholder="What you did, e.g. raised the memory limit of the worker to 1 GB"
        value={title}
        onInput={(e) => setTitle((e.target as HTMLInputElement).value)}
      />
      <textarea
        rows={2}
        maxLength={2000}
        placeholder="Details (optional)"
        value={note}
        onInput={(e) => setNote((e.target as HTMLTextAreaElement).value)}
      />
      <div class="actions">
        <button type="submit" class="btn primary" disabled={busy || !title.trim()}>
          Mark as done
        </button>
        <button type="button" class="btn" onClick={() => setOpen(false)}>
          Cancel
        </button>
      </div>
    </form>
  );
}

/** Everything done about the incident, newest first, with how it went. */
export function Tried({ fixes, now, watch }: { fixes: Fix[]; now: number; watch: number }) {
  if (!fixes.length) return null;
  return (
    <ul class="tried">
      {[...fixes].reverse().map((f) => {
        const state = fixState(f, now, watch);
        return (
          <li key={f.id} class={`tone-${state.tone}`}>
            <span class="tried-dot" aria-hidden="true" />
            <div>
              <div>
                <b>{fixName(f)}</b> <span class="muted">· {f.by}, <span title={fullTime(f.applied_at)}>{when(f.applied_at)}</span></span>
              </div>
              <div class="small">
                {state.text}
                {f.detail && f.status !== "watching" ? `: ${f.detail}` : ""}
              </div>
              {f.note && <div class="small muted">“{f.note}”</div>}
            </div>
          </li>
        );
      })}
    </ul>
  );
}

/** The report's "How to fix it": two options to choose from, and what was tried. */
export function FixOptions({ inc, reload, now }: { inc: IncidentDetail; reload: () => Promise<void>; now: number }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const parts = inc.report?.parts;
  const options = parts?.options ?? [];
  const watch = inc.fix_watch_seconds;
  // the fixes done from this report, by option: the newest one shows on its card
  const byOption = new Map<string, Fix>();
  for (const f of inc.fixes) if (f.option && f.investigation_id === inc.report?.id) byOption.set(f.option, f);
  const planFor = new Map<string, Plan>();
  for (const p of inc.plans) if (p.investigation_id === inc.report?.id) planFor.set(p.option, p);
  // a plan asked for from an earlier report that is still going: it blocks new ones, so it must be visible
  const earlier = inc.plans.filter(
    (p) => p.investigation_id !== inc.report?.id && (PLAN_BUSY.includes(p.status) || p.status === "ready"),
  );

  const run = async (call: () => Promise<unknown>): Promise<boolean> => {
    if (busy) return false;
    setBusy(true);
    setError(null);
    try {
      await call();
      await reload();
      return true;
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return false;
    } finally {
      setBusy(false);
    }
  };
  const save = async (input: FixInput) => {
    const ok = await run(() => api.fix(inc.id, input.option ? { ...input, report: inc.report?.id } : input));
    if (ok) toast(`Noted. It is watched for ${minutes(watch)} to see if it holds`);
    return ok;
  };
  // the recommended one first and open; the other one a click away. The letters stay: the report refers to them.
  const ordered = [...options].sort((a, b) => Number(b.id === parts?.pick) - Number(a.id === parts?.pick));
  const ask = (option: string) => run(() => api.plan(inc.id, option, inc.report?.id));
  const decide = (plan: number, decision: "approve" | "cancel") => run(() => api.decide(plan, decision));

  if (!options.length && !inc.fixes.length && !earlier.length) return null;
  return (
    <section class="card fixes">
      {options.length > 0 && (
        <>
          <div class="fixes-head">
            <h2>How to fix it</h2>
            <span class="muted small">
              {inc.approvers.length
                ? `Do it yourself, or let the AI do it: it shows its steps first, and nothing runs until ${inc.can_approve ? "you approve" : `${inc.approvers.join(" or ")} approves`}.`
                : "Do it yourself, then say so here."}{" "}
              Either way it is watched for {minutes(watch)} to see if it holds.
            </span>
          </div>
          {inc.approvers.length === 0 && inc.status !== "resolved" && (
            <div class="muted small">
              To let the AI do a fix, someone must be allowed to approve it first. On the control plane:{" "}
              <code>user approver NAME</code>
            </div>
          )}
          {parts?.intro && <Markdown src={parts.intro} class="fix-intro" />}
          {parts?.recommended && <Markdown src={parts.recommended} class="fix-pick" />}
          {ordered.map((o) => (
            <OptionCard
              key={o.id}
              option={o}
              picked={parts?.pick === o.id}
              startOpen={!parts?.pick || parts.pick === o.id}
              fix={byOption.get(o.id)}
              plan={planFor.get(o.id)}
              inc={inc}
              now={now}
              watch={watch}
              busy={busy}
              onDone={save}
              onPlan={ask}
              decide={decide}
            />
          ))}
        </>
      )}
      {earlier.map((p) => (
        <section key={p.id} class="fix-card" aria-label={`Option ${p.option} from the earlier report`}>
          <header class="fix-head">
            <span class="fix-letter" aria-hidden="true">{p.option}</span>
            <h3 class="fix-title">{p.title}</h3>
            <span class="fix-tags">
              <span class="badge tag">from the earlier report</span>
            </span>
          </header>
          <PlanBox plan={p} inc={inc} now={now} busy={busy} decide={(d) => decide(p.id, d)} />
        </section>
      ))}
      {error && <div class="err small">{error}</div>}
      {inc.fixes.length > 0 && (
        <div class="tried-box">
          <h3>What was tried</h3>
          <Tried fixes={inc.fixes} now={now} watch={watch} />
        </div>
      )}
      <div class="fix-other">
        <OtherWay busy={busy} onDone={save} />
      </div>
    </section>
  );
}

/** Asked when resolving: what fixed it, so the AI knows next time. One click either way. */
export function ResolveBox({ inc, busy, onResolve, onCancel }: {
  inc: IncidentDetail;
  busy: boolean;
  onResolve: (fix?: FixInput) => void;
  onCancel: () => void;
}) {
  const [other, setOther] = useState(false);
  const [title, setTitle] = useState("");
  const options = inc.report?.parts?.options ?? [];
  return (
    <div class="confirm-box">
      <p>
        <b>What fixed it?</b> <span class="muted">The AI reads it the next time this happens. If the problem comes back, the fix is marked as not holding.</span>
      </p>
      <div class="actions wrap">
        {options.map((o) => (
          <button key={o.id} type="button" class="btn" disabled={busy} onClick={() => onResolve({ option: o.id, report: inc.report?.id })}>
            Option {o.id}: {o.title}
          </button>
        ))}
        <button type="button" class="btn" disabled={busy} onClick={() => setOther(!other)}>
          Something else
        </button>
      </div>
      {other && (
        <form
          class="fix-confirm"
          onSubmit={(e) => {
            e.preventDefault();
            if (title.trim()) onResolve({ title });
          }}
        >
          <input
            type="text"
            maxLength={200}
            placeholder="What you did"
            value={title}
            onInput={(e) => setTitle((e.target as HTMLInputElement).value)}
          />
          <div class="actions">
            <button type="submit" class="btn primary" disabled={busy || !title.trim()}>
              Resolve
            </button>
          </div>
        </form>
      )}
      <div class="actions">
        <button type="button" class="btn primary" disabled={busy} onClick={() => onResolve()}>
          Just resolve
        </button>
        <button type="button" class="btn" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </div>
  );
}
