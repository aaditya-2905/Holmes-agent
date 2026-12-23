import type { ComponentChildren } from "preact";
import { useState } from "preact/hooks";
import type { IncidentSummary, Severity } from "../api";
import { ago, fullTime, href, statusLabel } from "../util";

const SEVERITY_ICON: Record<Severity, string> = { critical: "▲", high: "▲", medium: "●", low: "○" };

/** Severity: color plus icon plus word, never color alone. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span class={`badge sev sev-${severity}`}>
      <span aria-hidden="true">{SEVERITY_ICON[severity]}</span> {severity}
    </span>
  );
}

export function StatusBadge({ inc }: { inc: Pick<IncidentSummary, "status" | "investigation" | "resolved_by"> }) {
  return <span class={`badge st st-${inc.status}`}>{statusLabel(inc)}</span>;
}

export function Ago({ ts, now }: { ts: number | null | undefined; now?: number }) {
  return <time title={fullTime(ts)}>{ago(ts, now)}</time>;
}

export function Spinner() {
  return <span class="spinner" aria-hidden="true" />;
}

export function Notice({ kind = "info", children }: { kind?: "info" | "warn" | "bad" | "ok"; children: ComponentChildren }) {
  return <div class={`notice notice-${kind}`} role={kind === "bad" ? "alert" : undefined}>{children}</div>;
}

/** A command to run on the control plane, with a copy button. */
export function Command({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      /* no clipboard (plain http on a non-local name): the text is selectable */
    }
  };
  return (
    <span class="cmd">
      <code>{text}</code>
      <button type="button" class="link" onClick={copy} title="Copy">
        {copied ? "copied" : "copy"}
      </button>
    </span>
  );
}

export function IncidentRow({ inc, now, showServer = true }: { inc: IncidentSummary; now: number; showServer?: boolean }) {
  const apps = inc.subjects.filter((s) => s.kind === "app").map((s) => s.name);
  return (
    <a class={`inc-row sev-edge-${inc.severity} ${inc.status === "resolved" ? "is-resolved" : ""}`} href={href.incident(inc.id)}>
      <div class="inc-main">
        <div class="inc-title">
          <span class="inc-id">#{inc.id}</span> {inc.title}
        </div>
        {inc.summary && <div class="inc-summary">AI: {inc.summary}</div>}
        <div class="inc-meta">
          {showServer && <span>{inc.server}</span>}
          {apps.length > 0 && <span>{apps.slice(0, 3).join(", ")}{apps.length > 3 ? ` +${apps.length - 3}` : ""}</span>}
          <span>
            opened <Ago ts={inc.opened_at} now={now} />
          </span>
          {inc.status === "resolved" && inc.resolved_at ? (
            <span>
              resolved <Ago ts={inc.resolved_at} now={now} />
            </span>
          ) : (
            <span>
              last signal <Ago ts={inc.last_signal_at} now={now} />
            </span>
          )}
          <span>{inc.signal_count} signal{inc.signal_count === 1 ? "" : "s"}</span>
          {inc.reopen_count > 0 && <span>reopened {inc.reopen_count}×</span>}
        </div>
      </div>
      <div class="inc-side">
        <SeverityBadge severity={inc.severity} />
        <StatusBadge inc={inc} />
      </div>
    </a>
  );
}
