import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import type { IncidentSummary } from "./api";

// ------------------------------------------------------------------ format

export function ago(ts: number | null | undefined, now = Date.now() / 1000): string {
  if (!ts) return "never";
  const s = Math.max(0, Math.round(now - ts));
  if (s < 60) return "just now";
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 172800) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}

export function duration(seconds: number | null | undefined): string {
  if (seconds == null) return "?";
  const s = Math.max(0, Math.round(seconds));
  if (s < 90) return `${s}s`;
  if (s < 600) return `${Math.floor(s / 60)} min ${s % 60}s`;
  if (s < 5400) return `${Math.floor(s / 60)} min`;
  if (s < 172800) return `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;
  return `${Math.round(s / 86400)} days`;
}

export function when(ts: number | null | undefined): string {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  const today = new Date();
  const time = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  if (d.toDateString() === today.toDateString()) return time;
  return `${d.toLocaleDateString([], { month: "short", day: "numeric" })} ${time}`;
}

/** Like when(), to the minute: for facts, where the second doesn't matter. */
export function clock(ts: number | null | undefined): string {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  const time = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  if (d.toDateString() === new Date().toDateString()) return `today ${time}`;
  return `${d.toLocaleDateString([], { month: "short", day: "numeric" })}, ${time}`;
}

export function fullTime(ts: number | null | undefined): string {
  return ts ? new Date(ts * 1000).toLocaleString() : "";
}

export function size(bytes: number | null | undefined): string {
  if (bytes == null) return "-";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let n = bytes;
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n >= 100 || i === 0 ? Math.round(n) : n.toFixed(1)} ${units[i]}`;
}

export function money(usd: number): string {
  return usd >= 0.01 ? `$${usd.toFixed(2)}` : usd > 0 ? "< $0.01" : "$0";
}

export const ruleName = (rule: string) => rule.replace(/_/g, " ");
/** Alerts the control plane raises itself: never noise, never investigated automatically. */
export const CONTROL_PLANE_RULES = ["server_unreachable", "watcher_stopped"];

// --------------------------------------------------------------- wording

/** Where an incident stands, in a few words. */
export function statusLabel(inc: Pick<IncidentSummary, "status" | "investigation" | "resolved_by">): string {
  switch (inc.status) {
    case "open":
      if (inc.investigation === "wanted" || inc.investigation === "queued") return "Waiting for the AI";
      if (inc.investigation === "failed") return "AI couldn't finish";
      return "New";
    case "investigating":
      return "AI is investigating";
    case "investigated":
      return "Report ready";
    case "acknowledged":
      return "Acknowledged";
    case "resolved":
      return inc.resolved_by === "auto" ? "Cleared by itself" : inc.resolved_by === "noise" ? "Noise" : "Resolved";
  }
}

export const SERVER_STATE: Record<string, string> = {
  ok: "Connected",
  new: "Not pulled yet",
  unreachable: "Unreachable",
  auth: "Key refused",
  host_key: "Host key changed",
  agent: "Agent problem",
  protocol: "Agent problem",
};

// ------------------------------------------------------------------ route

export interface Route {
  page: "incidents" | "incident" | "servers" | "server" | "app" | "ask" | "conversation";
  id?: string;
  /** a server's tab (overview, apps, system, incidents, settings), an app's, or an incident's */
  tab?: string;
  /** on an app's page: its id */
  app?: string;
  query: URLSearchParams;
}

function parse(): Route {
  const hash = location.hash.replace(/^#/, "") || "/";
  const [path, qs] = hash.split("?");
  const query = new URLSearchParams(qs ?? "");
  const parts = path.split("/").filter(Boolean).map(decodeURIComponent);
  if (parts[0] === "incidents" && parts[1]) return { page: "incident", id: parts[1], tab: parts[2], query };
  if (parts[0] === "servers" && parts[1] && parts[2] === "apps" && parts[3])
    return { page: "app", id: parts[1], app: parts[3], tab: parts[4], query };
  if (parts[0] === "servers" && parts[1]) return { page: "server", id: parts[1], tab: parts[2], query };
  if (parts[0] === "servers") return { page: "servers", query };
  if (parts[0] === "ask" && parts[1]) return { page: "conversation", id: parts[1], query };
  if (parts[0] === "ask") return { page: "ask", query };
  return { page: "incidents", query };
}

export function useRoute(): Route {
  const [route, setRoute] = useState(parse);
  useEffect(() => {
    let page = location.hash.split("?")[0];
    const on = () => {
      setRoute(parse());
      // a new page starts at the top; a change of filter on the same one (?view=, ?path=) keeps its place
      const now = location.hash.split("?")[0];
      if (now !== page) window.scrollTo(0, 0);
      page = now;
    };
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return route;
}

export const href = {
  incidents: (q?: Record<string, string>) => {
    const qs = new URLSearchParams(Object.entries(q ?? {}).filter(([, v]) => v)).toString();
    return "#/" + (qs ? `?${qs}` : "");
  },
  incident: (id: number, tab?: string) => `#/incidents/${id}` + (tab ? `/${tab}` : ""),
  servers: () => "#/servers",
  server: (name: string, tab?: string, q?: Record<string, string | null | undefined>) => {
    const qs = new URLSearchParams(Object.entries(q ?? {}).filter(([, v]) => v) as [string, string][]).toString();
    return `#/servers/${encodeURIComponent(name)}` + (tab ? `/${tab}` : "") + (qs ? `?${qs}` : "");
  },
  app: (server: string, app: string, tab?: string, q?: Record<string, string | null | undefined>) => {
    const qs = new URLSearchParams(Object.entries(q ?? {}).filter(([, v]) => v) as [string, string][]).toString();
    return `#/servers/${encodeURIComponent(server)}/apps/${encodeURIComponent(app)}` + (tab ? `/${tab}` : "") +
      (qs ? `?${qs}` : "");
  },
  /** Ask the AI; with a server (and an app) the new question is about it, and q starts it */
  ask: (q?: { server?: string | null; app?: string | null; q?: string }) => {
    const qs = new URLSearchParams(Object.entries(q ?? {}).filter(([, v]) => v) as [string, string][]).toString();
    return "#/ask" + (qs ? `?${qs}` : "");
  },
  conversation: (id: number) => `#/ask/${id}`,
};

// -------------------------------------------------------------------- data

export interface Loaded<T> {
  data: T | null;
  error: string | null;
  reload: () => Promise<void>;
}

/** The browser tab's name: tabs of different incidents and servers can be told apart. */
export function useTitle(title: string | null | undefined): void {
  useEffect(() => {
    document.title = title ? `${title} · Holmes Fleet` : "Holmes Fleet";
  }, [title]);
}

/** Load now, then again every `every` ms while the tab is visible. With `keep`, what was loaded stays up while new
 * deps load (a filter), instead of an empty page. `every` may depend on the data: after a
 * reload() (e.g. right after an action) the next load is scheduled from the new data, so polling speeds up at once. */
export function usePoll<T>(load: () => Promise<T>, every: number | ((d: T | null) => number), deps: unknown[], keep = false): Loaded<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const loop = useRef({ gen: 0, timer: 0, busy: false, again: false, alive: false, latest: null as T | null,
    waiting: [] as (() => void)[] });
  const fetchRef = useRef<() => Promise<void>>(async () => {});

  const schedule = () => {
    const l = loop.current;
    window.clearTimeout(l.timer);
    if (!l.alive) return;
    const ms = typeof every === "function" ? every(l.latest) : every;
    l.timer = window.setTimeout(() => void fetchRef.current(), ms);
  };

  fetchRef.current = async () => {
    const l = loop.current;
    if (l.busy) {
      // asked while a load is in flight (e.g. after an action): load once more when it ends, and only then
      // resolve, so the caller sees data from after its action
      l.again = true;
      return new Promise<void>((resolve) => l.waiting.push(resolve));
    }
    l.busy = true;
    const mine = l.gen;
    const waiters = l.waiting.splice(0);
    try {
      if (!document.hidden) {
        const d = await load();
        if (mine === l.gen) {
          l.latest = d;
          setData(d);
          setError(null);
        }
      }
    } catch (e) {
      if (mine === l.gen) setError(e instanceof Error ? e.message : String(e));
    } finally {
      l.busy = false;
      waiters.forEach((w) => w());
      if (mine === l.gen && l.again) {
        l.again = false;
        void fetchRef.current();
      } else if (mine === l.gen) schedule();
    }
  };

  useEffect(() => {
    const l = loop.current;
    l.gen++;
    l.alive = true;
    l.busy = false;
    l.again = false;
    l.waiting.splice(0).forEach((w) => w());
    l.latest = null;
    if (!keep) setData(null);
    setError(null);
    void fetchRef.current();
    const onVisible = () => {
      if (!document.hidden) void fetchRef.current();
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      l.alive = false;
      l.gen++;
      l.waiting.splice(0).forEach((w) => w());
      window.clearTimeout(l.timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  const reload = useCallback(() => fetchRef.current(), []);
  return { data, error, reload };
}

/** Re-render every `ms` so "5 min ago" stays true. */
export function useTick(ms = 30000): number {
  const [now, setNow] = useState(Date.now() / 1000);
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now() / 1000), ms);
    return () => window.clearInterval(t);
  }, [ms]);
  return now;
}
