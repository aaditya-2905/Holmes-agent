import { useState } from "preact/hooks";
import { api, type Fix, type FixInput, type FixOption, type IncidentDetail } from "../api";
import { Markdown } from "./Markdown";
import { Spinner } from "./bits";
import { fullTime, when } from "../util";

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

const minutes = (seconds: number) => `${Math.round(seconds / 60)} min`;

const fixName = (f: Fix) => (f.option ? `Option ${f.option}: ${f.title}` : f.title);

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
function DidThis({ onSave, busy }: { onSave: (note: string) => void; busy: boolean }) {
  const [open, setOpen] = useState(false);
  const [note, setNote] = useState("");
  if (!open) {
    return (
      <button type="button" class="btn primary" onClick={() => setOpen(true)}>
        I did this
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

function OptionCard({ option, picked, fix, now, watch, busy, onDone }: {
  option: FixOption;
  picked: boolean;
  fix: Fix | undefined;
  now: number;
  watch: number;
  busy: boolean;
  onDone: (input: FixInput) => void;
}) {
  const state = fix ? fixState(fix, now, watch) : null;
  return (
    <section class={`fix-card ${picked ? "picked" : ""}`} aria-label={`Option ${option.id}`}>
      <header class="fix-head">
        <span class="fix-letter" aria-hidden="true">{option.id}</span>
        <h3 class="fix-title">{option.title}</h3>
        <span class="fix-tags">
          {picked && <span class="badge tag pick">AI's pick</span>}
          {option.risk && <span class={`badge tag risk-${option.risk}`}>{option.risk} risk</span>}
        </span>
      </header>
      <Markdown src={option.body} class="fix-body" />
      <footer class="fix-foot">
        {state && (
          <span class={`fix-state tone-${state.tone}`}>
            {fix!.status === "watching" && <Spinner />}
            {fix!.by} did this {when(fix!.applied_at)} · {state.text}
          </span>
        )}
        <span class="fix-buttons">
          <CopyCommands commands={option.commands} />
          {!fix && <DidThis busy={busy} onSave={(note) => onDone({ option: option.id, note })} />}
        </span>
      </footer>
    </section>
  );
}

function OtherWay({ busy, onDone }: { busy: boolean; onDone: (input: FixInput) => void }) {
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
      onSubmit={(e) => {
        e.preventDefault();
        if (title.trim()) onDone({ title, note });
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

  const save = async (input: FixInput) => {
    setBusy(true);
    setError(null);
    try {
      await api.fix(inc.id, input);
      await reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  if (!options.length && !inc.fixes.length) return null;
  return (
    <div class="fixes">
      {options.length > 0 && (
        <>
          <div class="fixes-head">
            <h2>How to fix it</h2>
            <span class="muted small">Two ways: you choose, and do it yourself. Say which one you did, and it is watched for {minutes(watch)} to see if it holds.</span>
          </div>
          {parts?.recommended && <Markdown src={parts.recommended} class="fix-pick" />}
          {options.map((o) => (
            <OptionCard key={o.id} option={o} picked={parts?.pick === o.id} fix={byOption.get(o.id)} now={now} watch={watch} busy={busy} onDone={save} />
          ))}
        </>
      )}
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
    </div>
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
          <button key={o.id} type="button" class="btn" disabled={busy} onClick={() => onResolve({ option: o.id })}>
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
