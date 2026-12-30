import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import type { IncidentSummary, Severity } from "../api";
import { ago, fullTime, href, statusLabel } from "../util";

const SEVERITY_ICON: Record<Severity, string> = { critical: "▲", high: "▲", medium: "●", low: "○" };

/** Severity: color plus icon plus word, never color alone. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span class={`badge sev sev-${severity}`}>
      <span aria-hidden="true" class="sev-icon">{SEVERITY_ICON[severity]}</span>
      {severity}
    </span>
  );
}

export function StatusBadge({ inc }: { inc: Pick<IncidentSummary, "status" | "investigation" | "resolved_by"> }) {
  const waiting = inc.status === "open" && ["wanted", "queued"].includes(inc.investigation);
  const failed = inc.status === "open" && inc.investigation === "failed";
  return <span class={`st st-${failed ? "failed" : waiting ? "waiting" : inc.status}`}>{statusLabel(inc)}</span>;
}

export type Tone = "ok" | "warn" | "bad" | "idle" | "info";

/** A small status dot, always next to a word. */
export function Dot({ tone }: { tone: Tone }) {
  return <span class={`dot tone-${tone}`} aria-hidden="true" />;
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
      <button type="button" class="cmd-copy" onClick={copy} title="Copy">
        {copied ? "Copied" : "Copy"}
      </button>
    </span>
  );
}

/** The top of every page: where you are, what it is, its state, and what you can do. */
export function PageHeader({ crumbs, title, badges, sub, actions }: {
  crumbs?: [string, string?][];
  title: ComponentChildren;
  badges?: ComponentChildren;
  sub?: ComponentChildren;
  actions?: ComponentChildren;
}) {
  const up = (crumbs ?? []).filter(([, link]) => link); // the page itself is the title: no need to say it twice
  return (
    <header class="page-head">
      {up.length > 0 && (
        <nav class="crumbs" aria-label="Breadcrumb">
          {up.map(([label, link], i) => (
            <span key={i}>
              {i > 0 && <span class="crumb-sep">/</span>}
              {link ? <a href={link}>{label}</a> : <span>{label}</span>}
            </span>
          ))}
        </nav>
      )}
      <div class="page-head-row">
        <div class="page-head-text">
          <div class="page-title">
            <h1>{title}</h1>
            {badges && <div class="page-badges">{badges}</div>}
          </div>
          {sub && <div class="page-sub">{sub}</div>}
        </div>
        {actions && <div class="page-actions">{actions}</div>}
      </div>
    </header>
  );
}

export interface TabDef<T extends string> {
  id: T;
  label: string;
  count?: number | null;
  alert?: boolean;
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: TabDef<T>[]; value: T; onChange: (t: T) => void }) {
  return (
    <div class="tabs" role="tablist">
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          aria-selected={value === t.id}
          class={`tab ${value === t.id ? "on" : ""}`}
          onClick={() => onChange(t.id)}
        >
          {t.label}
          {t.count != null && <span class="tab-count">{t.count}</span>}
          {t.alert && <span class="dot tone-warn" aria-label="needs attention" />}
        </button>
      ))}
    </div>
  );
}

/** A "More" button with a small menu of actions. */
export function Menu({ label = "More", children }: { label?: string; children: ComponentChildren }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: Event) => {
      if (box.current && !box.current.contains(e.target as Node)) setOpen(false);
    };
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("pointerdown", close);
    document.addEventListener("keydown", esc);
    return () => {
      document.removeEventListener("pointerdown", close);
      document.removeEventListener("keydown", esc);
    };
  }, [open]);
  return (
    <div class="menu" ref={box}>
      <button type="button" class="btn" aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen(!open)}>
        {label} <span class="chev" aria-hidden="true">▾</span>
      </button>
      {open && (
        <div class="menu-pop" role="menu" onClick={() => setOpen(false)}>
          {children}
        </div>
      )}
    </div>
  );
}

export function MenuItem({ onClick, danger, children, hint }: { onClick: () => void; danger?: boolean; children: ComponentChildren; hint?: string }) {
  return (
    <button type="button" role="menuitem" class={`menu-item ${danger ? "danger" : ""}`} onClick={onClick}>
      <span>{children}</span>
      {hint && <span class="menu-hint">{hint}</span>}
    </button>
  );
}

/** One figure in a row of figures. */
export function Stat({ label, value, note, tone }: { label: string; value: ComponentChildren; note?: ComponentChildren; tone?: Tone }) {
  return (
    <div class="stat">
      <div class="stat-label">
        {tone && <Dot tone={tone} />}
        {label}
      </div>
      <div class="stat-value">{value}</div>
      {note && <div class="stat-note">{note}</div>}
    </div>
  );
}

/** Label and value pairs, as in a details panel. */
export function Facts({ items }: { items: [string, ComponentChildren][] }) {
  return (
    <dl class="facts-list">
      {items.filter(([, v]) => v != null && v !== false && v !== "").map(([k, v]) => (
        <div class="fact" key={k}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Card({ title, actions, children, flush, class: cls }: {
  title?: ComponentChildren;
  actions?: ComponentChildren;
  children: ComponentChildren;
  flush?: boolean;
  class?: string;
}) {
  return (
    <section class={`card ${flush ? "flush" : ""} ${cls ?? ""}`}>
      {(title || actions) && (
        <div class="card-head">
          {title && <h2>{title}</h2>}
          {actions && <div class="card-actions">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

type Named = { subjects?: IncidentSummary["subjects"] };

/** A capital to start with, unless it starts with an app's own name (names are written as they are). */
export function sentence(text: string, { subjects = [] }: Named = {}): string {
  return subjects.some((x) => x.name && text.startsWith(x.name)) ? text : text.slice(0, 1).toUpperCase() + text.slice(1);
}

/** The incident's title without the server's name in front (it has its own column or field). */
export function shortTitle(inc: Pick<IncidentSummary, "title" | "server"> & Named): string {
  const prefix = `${inc.server}: `;
  return sentence(inc.title.startsWith(prefix) ? inc.title.slice(prefix.length) : inc.title, inc);
}

export function IncidentListHead({ showServer = true }: { showServer?: boolean }) {
  return (
    <div class={`inc-row inc-head ${showServer ? "" : "no-server"}`} aria-hidden="true">
      <span>Severity</span>
      <span>Incident</span>
      {showServer && <span>Server</span>}
      <span>Status</span>
      <span class="inc-when">Opened</span>
    </div>
  );
}

export function IncidentRow({ inc, now, showServer = true }: { inc: IncidentSummary; now: number; showServer?: boolean }) {
  const said = inc.summary ?? (inc.message ? sentence(inc.message, inc) : null);
  return (
    <a class={`inc-row ${showServer ? "" : "no-server"} ${inc.status === "resolved" ? "is-resolved" : ""}`} href={href.incident(inc.id)}>
      <span class="inc-sev">
        <SeverityBadge severity={inc.severity} />
      </span>
      <span class="inc-main">
        <span class="inc-title">
          {shortTitle(inc)}
          <span class="inc-id">#{inc.id}</span>
          {inc.reopen_count > 0 && <span class="inc-again">came back {inc.reopen_count}×</span>}
        </span>
        {said && (
          <span class="inc-summary" title={said}>
            {said}
          </span>
        )}
      </span>
      {showServer && <span class="inc-server">{inc.server}</span>}
      <span class="inc-status">
        <StatusBadge inc={inc} />
      </span>
      <span class="inc-when">
        <Ago ts={inc.opened_at} now={now} />
      </span>
    </a>
  );
}
