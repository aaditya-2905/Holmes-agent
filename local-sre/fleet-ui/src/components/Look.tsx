// "See it yourself": looking at a server through the puller and the agent (holmes_fleet/looks.py).
import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { api, type Look } from "../api";
import { when } from "../util";
import { Command, Notice, Spinner } from "./bits";

export interface LookState {
  look: Look | null; // the last answer (kept while a new one loads, so the page doesn't flash)
  error: string | null;
  loading: boolean;
  reload: () => void;
}

/** Ask the server for something (a tool's output, an app's logs); null args: ask nothing yet. With ``every``, again
 * every so many ms while the page is visible, counted from the last answer. */
export function useLook(server: string, tool: string, args: Record<string, unknown> | null, every?: number): LookState {
  const [look, setLook] = useState<Look | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [nonce, setNonce] = useState(0);
  const gen = useRef(0);
  const key = args === null ? null : JSON.stringify([server, tool, args]);
  const last = useRef<string | null>(null);

  useEffect(() => {
    if (key === null) {
      setLook(null);
      setError(null);
      return;
    }
    const mine = ++gen.current;
    if (last.current !== key) {
      // something else is asked for: what was shown no longer answers it
      setLook(null);
      setError(null);
      last.current = key;
    }
    let timer = 0;
    setLoading(true);
    api
      .look(server, tool, args ?? {})
      .then(
        (found) => {
          if (mine !== gen.current) return;
          setLook(found);
          setError(found.status === "failed" ? found.error ?? "failed" : null);
        },
        (e) => mine === gen.current && setError(e instanceof Error ? e.message : String(e)),
      )
      .finally(() => {
        if (mine !== gen.current) return;
        setLoading(false);
        if (every) {
          const again = () => {
            if (document.hidden) timer = window.setTimeout(again, 1000);
            else setNonce((n) => n + 1);
          };
          timer = window.setTimeout(again, every);
        }
      });
    return () => {
      window.clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, nonce, every]);

  return { look, error, loading, reload: () => setNonce((n) => n + 1) };
}

/** When it was read, and a way to read it again. */
export function LookBar({ state, children, label = "Refresh" }: { state: LookState; children?: ComponentChildren; label?: string }) {
  const at = state.look?.done_at;
  return (
    <div class="look-bar">
      <div class="look-bar-tools">{children}</div>
      <div class="look-bar-end">
        <span class="muted small" aria-live="polite">
          {state.loading ? (
            <>
              <Spinner /> Reading…
            </>
          ) : at ? (
            `Read ${when(at)}`
          ) : null}
        </span>
        <button type="button" class="btn small-btn" onClick={state.reload} disabled={state.loading}>
          {label}
        </button>
      </div>
    </div>
  );
}

/** Why a look failed, with what fixes it when that is known. */
export function LookFailed({ error, server }: { error: string; server: string }) {
  const update = error.match(/needs holmes-node (\S+) or newer.*?: (\S+ install .*)$/);
  if (update) {
    return (
      <Notice kind="info">
        This needs agent {update[1]} or newer on {server}. Update it, on the control plane, with your own login to the
        server: <Command text={update[2]} />
      </Notice>
    );
  }
  if (/gateway on this server is older/.test(error)) {
    return (
      <Notice kind="info">
        The Docker gateway on {server} is older than its agent, so it can't do this yet. Run <code>./fleet install</code>{" "}
        for {server} again: it updates both (it asks for sudo on the server once).
      </Notice>
    );
  }
  if (/permission denied/i.test(error)) {
    return <Notice kind="warn">{error}</Notice>;
  }
  return <Notice kind="bad">{error}</Notice>;
}

/** The first answer is on its way. */
export function LookLoading({ state, what }: { state: LookState; what: string }) {
  if (state.look || state.error || !state.loading) return null;
  return (
    <p class="muted look-loading">
      <Spinner /> Reading {what}…
    </p>
  );
}

/** A tool's text, as the agent sent it (secrets already masked). */
export function Output({ text, empty = "Nothing." }: { text: string | undefined | null; empty?: string }) {
  const body = (text ?? "").replace(/\n$/, "");
  return body ? <pre class="pre">{body}</pre> : <p class="muted">{empty}</p>;
}
