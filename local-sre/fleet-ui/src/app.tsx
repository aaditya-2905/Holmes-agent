import { useEffect, useState } from "preact/hooks";
import { api, whenLoggedOut, type Overview } from "./api";
import { Command, Notice, Spinner } from "./components/bits";
import { IncidentPage } from "./pages/Incident";
import { IncidentsPage } from "./pages/Incidents";
import { ServerPage, ServersPage } from "./pages/Servers";
import { ago, href, money, usePoll, useRoute } from "./util";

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
      <form class="card login-card" onSubmit={submit}>
        <div class="brand big">
          <Logo /> Holmes Fleet
        </div>
        <label>
          User
          <input autoFocus autoComplete="username" value={user} onInput={(e) => setUser((e.target as HTMLInputElement).value)} />
        </label>
        <label>
          Password
          <input
            type="password"
            autoComplete="current-password"
            value={password}
            onInput={(e) => setPassword((e.target as HTMLInputElement).value)}
          />
        </label>
        {error && <div class="err small" role="alert">{error}</div>}
        <button type="submit" class="btn primary" disabled={busy || !user || !password}>
          {busy ? "Logging in…" : "Log in"}
        </button>
        <p class="muted small">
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

function AiPill({ o }: { o: Overview }) {
  const ai = o.ai;
  if (ai.state === "not_running") return <span class="pill bad" title={`Start it: ${ai.start_hint}`}>AI not running</span>;
  if (ai.state === "not_set_up") return <span class="pill warn" title={ai.problem ?? ""}>AI not set up</span>;
  const busy = ai.busy ? ` · on #${ai.busy}` : "";
  return (
    <span class="pill ok" title={`${ai.investigations_24h} investigation(s) in the last 24 h, ${money(ai.cost_24h)}`}>
      AI ready{busy}
    </span>
  );
}

function Banners({ o }: { o: Overview }) {
  return (
    <>
      {o.servers.total > 0 && !o.puller.running && (
        <Notice kind="bad">
          The puller is not running, so nothing new comes in from the servers
          {o.puller.last_round ? ` (last round ${ago(o.puller.last_round)})` : ""}. Start it on the control plane:{" "}
          <Command text={o.puller.start_hint} />
        </Notice>
      )}
      {o.ai.state === "not_set_up" && (
        <Notice kind="warn">
          AI investigations are off{o.ai.problem ? ` (${o.ai.problem})` : ""}. To turn them on: {o.ai.setup_hint}
        </Notice>
      )}
      {o.ai.state === "not_running" && (
        <Notice kind="warn">
          The AI investigator is not running. Start it on the control plane: <Command text={o.ai.start_hint} />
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
  const { data: servers } = usePoll(() => api.servers(), 60000, []);
  const serverNames = servers?.servers.map((s) => s.name) ?? [];
  const logout = async () => {
    try {
      await api.logout();
    } finally {
      onLogout();
    }
  };
  const onIncidents = route.page === "incidents" || route.page === "incident";
  return (
    <>
      <header class="topbar">
        <a class="brand" href={href.incidents()}>
          <Logo /> <span class="brand-name">Holmes Fleet</span>
        </a>
        <nav>
          <a class={onIncidents ? "on" : ""} href={href.incidents()}>
            Incidents
            {o && o.incidents.open > 0 && (
              <span class={`count ${o.incidents.critical + o.incidents.high > 0 ? "hot" : ""}`}>{o.incidents.open}</span>
            )}
          </a>
          <a class={!onIncidents ? "on" : ""} href={href.servers()}>
            Servers
            {o && o.servers.problems > 0 && <span class="count hot">{o.servers.problems}</span>}
          </a>
        </nav>
        <div class="topbar-right">
          {o && <AiPill o={o} />}
          <span class="muted user">{user}</span>
          <button type="button" class="link" onClick={logout}>
            Log out
          </button>
        </div>
      </header>
      <main class="main">
        {error && <Notice kind="bad">{error}</Notice>}
        {o && <Banners o={o} />}
        {route.page === "incidents" && <IncidentsPage query={route.query} overview={o} servers={serverNames} />}
        {route.page === "incident" && <IncidentPage key={route.id} id={Number(route.id)} />}
        {route.page === "servers" && <ServersPage cmd={o?.cmd ?? "./fleet"} startHint={o?.puller.start_hint ?? "./fleet start"} />}
        {route.page === "server" && <ServerPage key={route.id} name={route.id!} startHint={o?.puller.start_hint ?? "./fleet start"} />}
      </main>
    </>
  );
}
