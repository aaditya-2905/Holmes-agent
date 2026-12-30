import { useCallback, useEffect, useState } from "preact/hooks";
import { api, whenLoggedOut, type Overview, type ServerSummary } from "./api";
import { Command, Dot, Notice, Spinner } from "./components/bits";
import { SearchDialog } from "./components/Search";
import { Toasts } from "./components/Toast";
import { AskPage, ConversationPage } from "./pages/Ask";
import { IncidentPage } from "./pages/Incident";
import { IncidentsPage } from "./pages/Incidents";
import { AppPage } from "./pages/AppPage";
import { ServerPage, ServersPage, serverTone } from "./pages/Servers";
import { ago, href, money, usePoll, useRoute } from "./util";

const model = (name: string | null | undefined) => (name ?? "").split("/").pop();

function Login({ onDone }: { onDone: (user: string) => void }) {
  const [user, setUser] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: Event) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const me = await api.login(user, password);
      onDone(me.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setPassword("");
    } finally {
      setBusy(false);
    }
  };
  return (
    <main class="login">
      <form class="login-card" onSubmit={submit}>
        <div class="login-brand">
          <span class="brand-mark">
            <Logo />
          </span>
          <div>
            <div class="login-title">Holmes Fleet</div>
            <div class="muted small">Sign in to the control plane</div>
          </div>
        </div>
        <label class="field-stack">
          <span>User</span>
          <input autoFocus autoComplete="username" value={user} onInput={(e) => setUser((e.target as HTMLInputElement).value)} />
        </label>
        <label class="field-stack">
          <span>Password</span>
          <input
            type="password"
            autoComplete="current-password"
            value={password}
            onInput={(e) => setPassword((e.target as HTMLInputElement).value)}
          />
        </label>
        {error && <div class="err small" role="alert">{error}</div>}
        <button type="submit" class="btn primary block" disabled={busy || !user || !password}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
        <p class="muted small login-foot">
          No user yet? On the control plane: <code>./fleet user add NAME</code>
        </p>
      </form>
    </main>
  );
}

function Logo() {
  return (
    <svg class="logo" viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="10.5" cy="10.5" r="6.5" fill="none" stroke="currentColor" stroke-width="2.2" />
      <path d="M15.5 15.5 21 21" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" />
    </svg>
  );
}

/** One line while everything works; what is wrong, by name, when it doesn't (the notice on the page says how to fix it). */
function SystemStatus({ o }: { o: Overview | null }) {
  if (!o) return null;
  const { ai, puller } = o;
  const collecting = o.servers.total === 0 || puller.running;
  const wrong = [
    ...(collecting ? [] : ["Not collecting data"]),
    ...(ai.state === "not_running" ? ["AI not running"] : ai.state === "not_set_up" ? ["AI not set up"] : []),
  ];
  const aiNow = ai.busy ? `AI on #${ai.busy}` : ai.paused ? "AI paused" : "AI ready";
  const title = [
    puller.last_round ? `Servers last read ${ago(puller.last_round)}` : null,
    ai.state === "ready" ? `${model(ai.model)}: ${ai.investigations_24h} investigation(s) in the last 24 h, ${money(ai.cost_24h)}` : ai.problem,
  ].filter(Boolean).join("\n");
  return (
    <div class="side-status" title={title}>
      {wrong.length === 0 ? (
        <div class="side-status-row">
          <Dot tone={ai.paused ? "warn" : "ok"} />
          <span>Collecting · {aiNow}</span>
        </div>
      ) : (
        wrong.map((w) => (
          <div class="side-status-row" key={w}>
            <Dot tone="bad" />
            <span>{w}</span>
          </div>
        ))
      )}
    </div>
  );
}

/** What stops Holmes Fleet itself from working, in one notice, each with the command that fixes it. */
function Banners({ o }: { o: Overview }) {
  const stopped = o.servers.total > 0 && !o.puller.running;
  const aiStopped = o.ai.state === "not_running";
  const one = stopped && aiStopped && o.puller.start_hint === o.ai.start_hint;
  return (
    <>
      {(stopped || aiStopped) && (
        <Notice kind={stopped ? "bad" : "warn"}>
          <div class="banner">
            {stopped && (
              <div class="banner-line">
                <span>
                  <b>Nothing new is coming in from the servers.</b> Data collection stopped
                  {o.puller.last_round ? ` ${ago(o.puller.last_round)}` : ""}{one ? ", and so did the AI" : ""}. Start it:
                </span>
                <Command text={o.puller.start_hint} />
              </div>
            )}
            {aiStopped && !one && (
              <div class="banner-line">
                <span><b>The AI is not running.</b> Questions and investigations wait. Start it:</span>
                <Command text={o.ai.start_hint} />
              </div>
            )}
          </div>
        </Notice>
      )}
      {o.ai.state === "not_set_up" && (
        <Notice kind="warn">
          <b>The AI is off{o.ai.problem ? ` (${o.ai.problem})` : ""}.</b> To turn it on: {o.ai.setup_hint}
        </Notice>
      )}
      {o.ai.state === "ready" && o.ai.paused && <Notice kind="info">Automatic investigations wait: {o.ai.paused}</Notice>}
    </>
  );
}

export function App() {
  const [user, setUser] = useState<string | null>(null);
  const [checked, setChecked] = useState(false);
  const route = useRoute();

  useEffect(() => {
    whenLoggedOut(() => setUser(null));
    api.me().then(
      (me) => setUser(me.user),
      () => setUser(null),
    ).finally(() => setChecked(true));
  }, []);

  if (!checked) {
    return (
      <main class="login">
        <Spinner />
      </main>
    );
  }
  if (!user) return <Login onDone={setUser} />;
  return <Shell user={user} route={route} onLogout={() => setUser(null)} />;
}

function Shell({ user, route, onLogout }: { user: string; route: ReturnType<typeof useRoute>; onLogout: () => void }) {
  const { data: o, error } = usePoll(() => api.overview(), 15000, []);
  const { data: servers } = usePoll(() => api.servers(), 20000, []);
  const serverNames = servers?.servers.map((s) => s.name) ?? [];
  const logout = async () => {
    try {
      await api.logout();
    } finally {
      onLogout();
    }
  };
  const onIncidents = route.page === "incidents" || route.page === "incident";
  const onServer = route.page === "server" || route.page === "app";
  const onAsk = route.page === "ask" || route.page === "conversation";
  const hot = o ? o.incidents.critical + o.incidents.high > 0 : false;
  const [searching, setSearching] = useState(false);
  const closeSearch = useCallback(() => setSearching(false), []);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const typing = e.target instanceof HTMLElement && e.target.matches("input, textarea, select, [contenteditable]");
      const wanted = (e.key.toLowerCase() === "k" && (e.ctrlKey || e.metaKey)) || (e.key === "/" && !typing);
      if (!wanted || e.altKey) return;
      e.preventDefault();
      setSearching(true);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  return (
    <div class="shell">
      <aside class="sidebar">
        <a class="brand" href={href.incidents()}>
          <span class="brand-mark">
            <Logo />
          </span>
          <span class="brand-name">Holmes Fleet</span>
        </a>
        <button type="button" class="side-search" onClick={() => setSearching(true)} aria-label="Search" title="Find a server, an app or an incident">
          <IconSearch />
          <span class="nav-label">Search</span>
          <kbd aria-hidden="true">Ctrl K</kbd>
        </button>
        <nav class="side-nav" aria-label="Main">
          <a class={onIncidents ? "on" : ""} href={href.incidents()} aria-current={onIncidents ? "page" : undefined}>
            <IconAlert />
            <span class="nav-label">Incidents</span>
            {o && o.incidents.open > 0 && <span class={`nav-count ${hot ? "hot" : ""}`} title="open incidents">{o.incidents.open}</span>}
          </a>
          <a class={onAsk ? "on" : ""} href={href.ask()} aria-current={onAsk ? "page" : undefined}>
            <IconAsk />
            <span class="nav-label">Ask the AI</span>
          </a>
          <a class={route.page === "servers" ? "on" : onServer ? "within" : ""} href={href.servers()} aria-current={route.page === "servers" ? "page" : undefined}>
            <IconServer />
            <span class="nav-label">Servers</span>
            {o && o.servers.problems > 0 && (
              <span class="nav-count hot" title="servers that can't be reached">{o.servers.problems}</span>
            )}
          </a>
          {servers && servers.servers.length > 0 && (
            <SideServers servers={servers.servers} current={route.page === "server" || route.page === "app" ? route.id : undefined} />
          )}
        </nav>
        <div class="side-foot">
          <SystemStatus o={o} />
          <div class="side-user">
            <span class="avatar" aria-hidden="true">{user.slice(0, 1).toUpperCase()}</span>
            <span class="side-user-name" title={user}>{user}</span>
            <button type="button" class="link" onClick={logout}>
              Sign out
            </button>
          </div>
        </div>
      </aside>
      <main class="main">
        <div class="content">
          {error && <Notice kind="bad">{error}</Notice>}
          {o && <Banners o={o} />}
          {route.page === "incidents" && <IncidentsPage query={route.query} overview={o} servers={serverNames} />}
          {route.page === "incident" && <IncidentPage key={route.id} id={Number(route.id)} tab={route.tab} />}
          {route.page === "servers" && <ServersPage cmd={o?.cmd ?? "./fleet"} startHint={o?.puller.start_hint ?? "./fleet start"} />}
          {route.page === "ask" && <AskPage query={route.query} servers={serverNames} />}
          {route.page === "conversation" && <ConversationPage key={route.id} id={Number(route.id)} servers={serverNames} />}
          {route.page === "server" && (
            <ServerPage key={route.id} name={route.id!} tab={route.tab} query={route.query} cmd={o?.cmd ?? "./fleet"}
              startHint={o?.puller.start_hint ?? "./fleet start"} />
          )}
          {route.page === "app" && <AppPage key={`${route.id}/${route.app}`} server={route.id!} appId={route.app!} tab={route.tab} query={route.query} />}
        </div>
      </main>
      {searching && <SearchDialog servers={servers?.servers ?? []} toneOf={serverTone} onClose={closeSearch} />}
      <Toasts />
    </div>
  );
}

/** Every server, one click away: its state and its open incidents. */
function SideServers({ servers, current }: { servers: ServerSummary[]; current?: string }) {
  return (
    <div class="side-servers" role="group" aria-label="Each server">
      {servers.map((s) => (
        <a key={s.name} href={href.server(s.name)} class={s.name === current ? "on" : ""}
          aria-current={s.name === current ? "page" : undefined} title={s.address}>
          <Dot tone={serverTone(s)} />
          <span class="nav-label">{s.name}</span>
          {s.open_incidents > 0 && <span class="nav-count" title="open incidents">{s.open_incidents}</span>}
        </a>
      ))}
    </div>
  );
}

function IconSearch() {
  return (
    <svg class="nav-icon" viewBox="0 0 20 20" aria-hidden="true">
      <circle cx="8.8" cy="8.8" r="5.2" fill="none" stroke="currentColor" stroke-width="1.6" />
      <path d="m12.8 12.8 3.9 3.9" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
    </svg>
  );
}

function IconAlert() {
  return (
    <svg class="nav-icon" viewBox="0 0 20 20" aria-hidden="true">
      <path d="M10 3 2.5 16h15L10 3Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" />
      <path d="M10 8v3.5M10 13.6v.1" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
    </svg>
  );
}

function IconServer() {
  return (
    <svg class="nav-icon" viewBox="0 0 20 20" aria-hidden="true">
      <rect x="3" y="3.5" width="14" height="5.5" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.6" />
      <rect x="3" y="11" width="14" height="5.5" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.6" />
      <path d="M6 6.25h.1M6 13.75h.1" stroke="currentColor" stroke-width="2" stroke-linecap="round" />
    </svg>
  );
}

function IconAsk() {
  return (
    <svg class="nav-icon" viewBox="0 0 20 20" aria-hidden="true">
      <path d="M4 4.5h12a1.5 1.5 0 0 1 1.5 1.5v7a1.5 1.5 0 0 1-1.5 1.5H9l-3.5 3v-3H4A1.5 1.5 0 0 1 2.5 13V6A1.5 1.5 0 0 1 4 4.5Z"
        fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" />
      <path d="M7 9.5h.1M10 9.5h.1M13 9.5h.1" stroke="currentColor" stroke-width="2" stroke-linecap="round" />
    </svg>
  );
}
