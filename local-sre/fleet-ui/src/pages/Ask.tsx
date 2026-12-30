import { useEffect, useState } from "preact/hooks";
import { api, type App, type ConversationDetail, type ConversationSummary } from "../api";
import { Ago, Card, Menu, MenuItem, Notice, PageHeader, SeverityBadge, Spinner, StatusBadge } from "../components/bits";
import { ChatThread, pendingQuestion } from "../components/Chat";
import { toast } from "../components/Toast";
import { href, usePoll, useTick, useTitle } from "../util";

const SEVERITIES = ["low", "medium", "high", "critical"] as const;

/** What a conversation is about, in a few words. */
function Scope({ c, links = false }: { c: Pick<ConversationSummary, "server" | "app" | "app_name">; links?: boolean }) {
  if (!c.server) return <span>Every server</span>;
  const server = links ? <a href={href.server(c.server)}>{c.server}</a> : <span>{c.server}</span>;
  if (!c.app) return server;
  return (
    <span>
      <b>{c.app_name ?? c.app}</b> on {server}
    </span>
  );
}

function examples(server: string, app: App | null): string[] {
  if (app) {
    return [
      `How is ${app.name} doing?`,
      `Show me ${app.name}'s recent errors and what they mean.`,
      `How is ${app.name} set up: image, limits, ports, mounts?`,
    ];
  }
  if (server) {
    return [`What uses the most memory on ${server}?`, `Why is ${server} slow?`, `What fills the disk on ${server}?`];
  }
  return ["Is anything wrong right now?", "Which server has the least free disk?", "Which apps restarted today?"];
}

function NewQuestion({ servers, initialServer, initialApp, initialText }: { servers: string[]; initialServer: string; initialApp: string; initialText: string }) {
  const [server, setServer] = useState(initialServer);
  const [app, setApp] = useState(initialApp);
  const [apps, setApps] = useState<App[] | null>(null);
  const [text, setText] = useState(initialText);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (initialText) setText(initialText);
  }, [initialText]);
  useEffect(() => {
    setServer(initialServer);
    setApp(initialApp);
  }, [initialServer, initialApp]);
  useEffect(() => {
    setApps(null);
    if (!server) return;
    let live = true;
    api.server(server).then(
      (s) => {
        if (!live) return;
        setApps(s.app_list);
        setApp((a) => (s.app_list.some((x) => x.id === a) ? a : "")); // an app that's gone: ask about the server
      },
      () => live && setApps([]),
    );
    return () => {
      live = false;
    };
  }, [server]);

  const picked = apps?.find((a) => a.id === app) ?? null;
  const own = (apps ?? []).filter((a) => a.role === "app");
  const system = (apps ?? []).filter((a) => a.role !== "app");
  const send = async (e: Event) => {
    e.preventDefault();
    if (!text.trim() || busy) return;
    setBusy(true);
    setError(null);
    try {
      const { conversation } = await api.startConversation(text, server, server ? app : null);
      location.hash = href.conversation(conversation);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };

  return (
    <Card>
      <form class="ask-form" onSubmit={send}>
        <div class="ask-scope">
          <label class="field-stack">
            <span>About</span>
            <select
              value={server}
              onChange={(e) => {
                setServer((e.target as HTMLSelectElement).value);
                setApp("");
              }}
            >
              <option value="">Every server</option>
              {servers.map((n) => (
                <option key={n} value={n}>{n}</option>
              ))}
            </select>
          </label>
          {server && (
            <label class="field-stack">
              <span>App</span>
              <select value={app} disabled={apps === null} onChange={(e) => setApp((e.target as HTMLSelectElement).value)}>
                <option value="">{apps === null ? "Loading…" : "The whole server"}</option>
                {own.length > 0 && (
                  <optgroup label="Apps">
                    {own.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
                  </optgroup>
                )}
                {system.length > 0 && (
                  <optgroup label="OS services">
                    {system.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
                  </optgroup>
                )}
              </select>
            </label>
          )}
        </div>
        <textarea
          rows={3}
          autoFocus
          aria-label="Your question"
          placeholder={examples(server, picked)[0]}
          value={text}
          maxLength={4000}
          onInput={(e) => setText((e.target as HTMLTextAreaElement).value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) send(e);
          }}
        />
        <div class="ask-foot">
          <div class="ask-examples" aria-label="Examples">
            {examples(server, picked).map((x) => (
              <button type="button" key={x} class="chip" onClick={() => setText(x)}>{x}</button>
            ))}
          </div>
          <button type="submit" class="btn primary" disabled={busy || !text.trim()}>
            {busy ? "Asking…" : "Ask"}
          </button>
        </div>
        {error && <div class="err small" role="alert">{error}</div>}
      </form>
    </Card>
  );
}

export function AskPage({ query, servers }: { query: URLSearchParams; servers: string[] }) {
  const now = useTick();
  const { data, error } = usePoll(
    () => api.conversations(),
    (d) => (d?.conversations.some((c) => c.pending) ? 3000 : 15000),
    [],
  );
  const list = data?.conversations ?? [];
  useTitle("Ask the AI");
  return (
    <div class="page">
      <PageHeader
        title="Ask the AI"
        sub="About any server or app, instead of logging in to it. The AI only reads: nothing on the servers changes."
      />
      <NewQuestion servers={servers} initialServer={query.get("server") ?? ""} initialApp={query.get("app") ?? ""} initialText={query.get("q") ?? ""} />
      {error && <Notice kind="warn">Not updating: {error}</Notice>}
      <Card title="Earlier conversations" flush>
        {!data && !error && <p class="muted card-pad"><Spinner /> Loading…</p>}
        {data && list.length === 0 && (
          <p class="muted card-pad">No conversations yet. They are kept until someone deletes them.</p>
        )}
        {list.length > 0 && (
          <table class="table">
            <thead>
              <tr>
                <th>Question</th>
                <th>About</th>
                <th>Asked by</th>
                <th class="num">Last</th>
              </tr>
            </thead>
            <tbody>
              {list.map((c) => (
                <tr key={c.id} class="clickable" tabIndex={0} onClick={() => (location.hash = href.conversation(c.id))}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") location.hash = href.conversation(c.id);
                  }}>
                  <td>
                    <a href={href.conversation(c.id)} onClick={(e) => e.stopPropagation()}>{c.title}</a>
                    <div class="muted small">
                      {c.pending && <><Spinner /> waiting for an answer · </>}
                      {c.questions} question{c.questions === 1 ? "" : "s"}
                      {c.incident_id ? ` · incident #${c.incident_id}` : ""}
                    </div>
                  </td>
                  <td><Scope c={c} /></td>
                  <td>{c.created_by}</td>
                  <td class="num nowrap"><Ago ts={c.last_at} now={now} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}

function OpenIncident({ c, servers, onCancel }: { c: ConversationDetail; servers: string[]; onCancel: () => void }) {
  const [title, setTitle] = useState(c.title.replace(/\?$/, ""));
  const [severity, setSeverity] = useState("medium");
  const [server, setServer] = useState(c.server ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async (e: Event) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const { incident } = await api.openIncident(c.id, title, severity, c.server ? null : server);
      location.hash = href.incident(incident);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };
  return (
    <form class="confirm-box" onSubmit={submit}>
      <p>
        <b>Open an incident from this conversation?</b> The AI investigates it at once, with what was found here, and
        writes a report with two ways to fix it. You can then do the fix yourself or have it approved and done.
      </p>
      {c.open_here.length > 0 && (
        <div class="open-here">
          <span class="muted small">Already open about <Scope c={c} />:</span>
          <ul>
            {c.open_here.map((i) => (
              <li key={i.id}>
                <a href={href.incident(i.id)}>#{i.id} {i.title}</a> <SeverityBadge severity={i.severity} />
              </li>
            ))}
          </ul>
          <span class="muted small">If it's the same problem, ask the AI on that incident instead.</span>
        </div>
      )}
      <div class="open-incident-fields">
        <label class="field-stack grow">
          <span>Title</span>
          <input value={title} maxLength={200} onInput={(e) => setTitle((e.target as HTMLInputElement).value)} />
        </label>
        <label class="field-stack">
          <span>Severity</span>
          <select value={severity} onChange={(e) => setSeverity((e.target as HTMLSelectElement).value)}>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        {!c.server && (
          <label class="field-stack">
            <span>Server</span>
            <select value={server} onChange={(e) => setServer((e.target as HTMLSelectElement).value)}>
              <option value="">Choose…</option>
              {servers.map((n) => <option key={n} value={n}>{n}</option>)}
            </select>
          </label>
        )}
      </div>
      {error && <div class="err small" role="alert">{error}</div>}
      <div class="actions">
        <button type="submit" class="btn primary" disabled={busy || !title.trim() || (!c.server && !server)}>
          {busy ? "Opening…" : "Open incident"}
        </button>
        <button type="button" class="btn" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

export function ConversationPage({ id, servers }: { id: number; servers: string[] }) {
  const now = useTick();
  const { data: c, error, reload } = usePoll(
    () => api.conversation(id),
    (d) => (d && pendingQuestion(d.messages) ? 2500 : 15000),
    [id],
  );
  const [opening, setOpening] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  useTitle(c?.title ?? "Conversation");
  if (!c) {
    return (
      <div class="page">
        <PageHeader crumbs={[["Ask the AI", href.ask()], [`#${id}`]]} title="Conversation" />
        {error ? <Notice kind="bad">{error}</Notice> : <p class="muted"><Spinner /> Loading…</p>}
      </div>
    );
  }
  const incidentOpen = c.incident && c.incident.status !== "resolved";
  const remove = async () => {
    setBusy(true);
    setActionError(null);
    try {
      await api.deleteConversation(c.id);
      toast("Conversation deleted");
      location.hash = href.ask();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };
  return (
    <div class="page">
      <PageHeader
        crumbs={[["Ask the AI", href.ask()], [`#${c.id}`]]}
        title={c.title}
        sub={
          <>
            <Scope c={c} links />
            <span>
              {c.created_by}, <Ago ts={c.created_at} now={now} />
            </span>
          </>
        }
        actions={
          <>
            {!incidentOpen && (
              <button type="button" class="btn" onClick={() => setOpening(true)} title="The AI investigates it fully and offers two ways to fix it">
                Open an incident
              </button>
            )}
            <Menu>
              <MenuItem onClick={() => (location.hash = href.ask({ server: c.server, app: c.app }))} hint="about the same server or app">
                New question
              </MenuItem>
              <MenuItem danger onClick={() => setDeleting(true)} hint={c.incident ? "the incident is kept" : "with its messages"}>
                Delete conversation
              </MenuItem>
            </Menu>
          </>
        }
      />
      {error && <Notice kind="warn">Not updating: {error}</Notice>}
      {actionError && <Notice kind="bad">{actionError}</Notice>}
      {deleting && (
        <div class="confirm-box danger">
          <p>
            <b>Delete this conversation for good?</b> Its messages go with it.
            {c.incident ? ` Incident #${c.incident.id} is kept.` : ""}
          </p>
          <div class="actions">
            <button type="button" class="btn danger-solid" disabled={busy} onClick={remove}>
              Delete
            </button>
            <button type="button" class="btn" onClick={() => setDeleting(false)}>
              Cancel
            </button>
          </div>
        </div>
      )}
      {opening && !incidentOpen && <OpenIncident c={c} servers={servers} onCancel={() => setOpening(false)} />}
      {c.incident && (
        <Notice kind="info">
          Incident <a href={href.incident(c.incident.id)}>#{c.incident.id} {c.incident.title}</a> was opened from this
          conversation. <SeverityBadge severity={c.incident.severity} /> <StatusBadge inc={c.incident} />
        </Notice>
      )}
      <Card>
        <ChatThread
          messages={c.messages}
          ai={c.ai}
          autoFocus
          placeholder="Ask a follow-up question"
          onSend={(text) => api.askInConversation(c.id, text)}
          onSent={reload}
        />
      </Card>
    </div>
  );
}
