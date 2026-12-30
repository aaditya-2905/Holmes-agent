// One box to get anywhere: a server, an app on any of them, an incident. Ctrl K (or /) opens it.
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import { api, type AppRef, type IncidentSummary, type ServerSummary } from "../api";
import { href } from "../util";
import { Dot, Spinner, shortTitle, type Tone } from "./bits";
import { isUp } from "./Usage";

interface Hit {
  key: string;
  group: "Servers" | "Apps" | "Incidents" | "Ask the AI";
  title: string;
  note?: string;
  tone?: Tone;
  link: string;
}

/** "nginx logs" goes straight to nginx's logs. */
const APP_TABS: Record<string, string> = { logs: "logs", log: "logs", files: "files", alerts: "alerts" };
const SERVER_VIEWS = ["processes", "ports", "disks", "services", "timers", "journal", "files"];
const capital = (s: string) => s.slice(0, 1).toUpperCase() + s.slice(1);

/** Every word must be somewhere; a name that starts with the first word comes first. null: no match. */
function score(words: string[], name: string, rest: string): number | null {
  const n = name.toLowerCase();
  const all = `${n} ${rest.toLowerCase()}`;
  if (!words.every((w) => all.includes(w))) return null;
  if (!words.length || n === words[0]) return 0;
  return n.startsWith(words[0]) ? 1 : n.includes(words[0]) ? 2 : 3;
}

function best<T>(items: T[], words: string[], text: (x: T) => [string, string], max: number, penalty: (x: T) => number = () => 0): T[] {
  return items
    .map((x) => ({ x, s: score(words, ...text(x)) }))
    .filter((r): r is { x: T; s: number } => r.s !== null)
    .map((r) => ({ x: r.x, s: r.s + penalty(r.x) }))
    .sort((a, b) => a.s - b.s)
    .slice(0, max)
    .map((r) => r.x);
}

function find(text: string, servers: ServerSummary[], apps: AppRef[], incidents: IncidentSummary[], toneOf: (s: ServerSummary) => Tone): Hit[] {
  const words = text.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const last = words[words.length - 1];
  const tab = words.length > 1 ? APP_TABS[last] : undefined;
  const view = words.length > 1 ? SERVER_VIEWS.find((v) => v === last) : undefined;
  const without = (skip: boolean) => (skip ? words.slice(0, -1) : words);
  const server = (s: ServerSummary, v?: string): Hit => ({
    key: `s:${s.name}:${v ?? ""}`, group: "Servers", title: v ? `${s.name} · ${capital(v)}` : s.name,
    note: s.open_incidents ? `${s.open_incidents} open incident${s.open_incidents === 1 ? "" : "s"}` : s.os ?? undefined,
    tone: toneOf(s), link: v ? href.server(s.name, "system", { view: v }) : href.server(s.name),
  });
  const app = (a: AppRef, t?: string): Hit => ({
    key: `a:${a.server}:${a.id}:${t ?? ""}`, group: "Apps", title: t ? `${a.name} · ${capital(t)}` : a.name,
    note: `on ${a.server}${isUp(a.state) ? "" : ` · ${a.state}`}`, tone: isUp(a.state) ? "ok" : a.role === "app" ? "bad" : "idle",
    link: href.app(a.server, a.id, t),
  });
  const incident = (i: IncidentSummary): Hit => ({
    key: `i:${i.id}`, group: "Incidents", title: `#${i.id} ${shortTitle(i)}`,
    note: `${i.server} · ${i.status === "resolved" ? "resolved" : i.severity}`,
    tone: i.status === "resolved" ? "idle" : i.severity === "critical" || i.severity === "high" ? "bad" : "warn",
    link: href.incident(i.id),
  });
  if (!words.length) {
    return [...incidents.filter((i) => i.status !== "resolved").slice(0, 5).map(incident), ...servers.map((s) => server(s))];
  }
  const appText = (a: AppRef): [string, string] => [a.name, `${a.server} ${a.project ?? ""} ${a.image ?? ""}`];
  const system = (a: AppRef) => (a.role === "app" ? 0 : 4); // the OS's own services after the apps
  const named = tab ? best(apps, without(true), appText, 6, system).map((a) => app(a, tab)) : [];
  const viewed = view ? best(servers, without(true), (s) => [s.name, s.address], 4).map((s) => server(s, view)) : [];
  return [
    ...named,
    ...viewed,
    ...best(servers, words, (s) => [s.name, `${s.address} ${s.hostname ?? ""}`], 5).map((s) => server(s)),
    ...best(apps, words, appText, 8, system).map((a) => app(a)),
    ...best(incidents, words.map((w) => w.replace(/^#(?=\d)/, "")), (i) => [String(i.id), `${i.title} ${i.message ?? ""}`], 6,
      (i) => (i.status === "resolved" ? 1 : 0)).map(incident),
    { key: "ask", group: "Ask the AI", title: `“${text.trim()}”`, note: "about every server", link: href.ask({ q: text.trim() }) },
  ];
}

export function SearchDialog({ servers, toneOf, onClose }: {
  servers: ServerSummary[];
  toneOf: (s: ServerSummary) => Tone;
  onClose: () => void;
}) {
  const [text, setText] = useState("");
  const [at, setAt] = useState(0);
  const [apps, setApps] = useState<AppRef[] | null>(null);
  const [incidents, setIncidents] = useState<IncidentSummary[] | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    // at once, not after the next frame: the first keys typed after Ctrl K belong here
    const before = document.activeElement as HTMLElement | null;
    input.current?.focus();
    return () => before?.focus?.();
  }, []);
  useEffect(() => {
    let live = true;
    api.apps().then((d) => live && setApps(d.apps), () => live && setApps([]));
    api.incidents({ view: "all" }).then((d) => live && setIncidents(d.incidents), () => live && setIncidents([]));
    return () => {
      live = false;
    };
  }, []);
  const hits = useMemo(() => find(text, servers, apps ?? [], incidents ?? [], toneOf), [text, servers, apps, incidents]);
  const picked = Math.min(at, Math.max(0, hits.length - 1));
  useEffect(() => {
    list.current?.querySelector(".hit.on")?.scrollIntoView({ block: "nearest" });
  }, [picked, text]);
  const go = (h: Hit | undefined) => {
    if (!h) return;
    onClose();
    location.hash = h.link;
  };
  const onKey = (e: KeyboardEvent) => {
    if (e.key === "Escape") onClose();
    else if (e.key === "ArrowDown") setAt(Math.min(picked + 1, hits.length - 1));
    else if (e.key === "ArrowUp") setAt(Math.max(picked - 1, 0));
    else if (e.key === "Enter") go(hits[picked]);
    else if (e.key !== "Tab") return; // Tab stays in the box: there is nothing else to reach
    e.preventDefault();
  };
  return (
    <div class="search-back" onPointerDown={(e) => e.target === e.currentTarget && onClose()}>
      <div class="search-box" role="dialog" aria-modal="true" aria-label="Search">
        <input
          ref={input}
          type="text"
          role="combobox"
          aria-expanded="true"
          aria-controls="search-hits"
          aria-activedescendant={hits[picked] ? `hit-${picked}` : undefined}
          aria-label="Search servers, apps and incidents"
          placeholder="Find a server, an app, an incident… or “nginx logs”"
          autocomplete="off"
          spellcheck={false}
          value={text}
          onInput={(e) => {
            setText((e.target as HTMLInputElement).value);
            setAt(0);
          }}
          onKeyDown={onKey}
        />
        <div class="search-hits" id="search-hits" role="listbox" ref={list}>
          {hits.map((h, i) => (
            <div key={h.key}>
              {h.group !== hits[i - 1]?.group && <div class="hit-group" aria-hidden="true">{h.group}</div>}
              <a id={`hit-${i}`} role="option" aria-selected={i === picked} tabIndex={-1} href={h.link}
                class={`hit ${i === picked ? "on" : ""}`} onClick={onClose} onPointerMove={() => i !== picked && setAt(i)}>
                {h.tone && <Dot tone={h.tone} />}
                <span class="hit-title">{h.title}</span>
                {h.note && <span class="hit-note">{h.note}</span>}
              </a>
            </div>
          ))}
          {(apps === null || incidents === null) && (
            <div class="hit-loading muted small">
              <Spinner /> Loading apps and incidents…
            </div>
          )}
        </div>
        <div class="search-foot muted small" aria-hidden="true">
          <span><kbd>↑</kbd> <kbd>↓</kbd> choose</span>
          <span><kbd>Enter</kbd> open</span>
          <span><kbd>Esc</kbd> close</span>
        </div>
      </div>
    </div>
  );
}
