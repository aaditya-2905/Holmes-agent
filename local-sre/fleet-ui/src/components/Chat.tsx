import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import type { AiStatus, ChatMessage } from "../api";
import { money, when } from "../util";
import { Spinner } from "./bits";
import { AiBlocked } from "./Fixes";
import { Markdown } from "./Markdown";

/** What the AI looked at for an answer: its tool calls, so the engineer can see what it rests on. */
function Checked({ calls }: { calls: NonNullable<ChatMessage["tool_calls"]> }) {
  if (!calls.length) return null;
  return (
    <details class="msg-checks">
      <summary>What I checked ({calls.length})</summary>
      <ul>
        {calls.map((c, i) => (
          <li key={i} class={c.status === "success" ? "" : "call-failed"}>
            <code>{c.call}</code>
            {c.status !== "success" && <span class="muted small"> (failed)</span>}
          </li>
        ))}
      </ul>
    </details>
  );
}

export const pendingQuestion = (messages: ChatMessage[]) =>
  messages.find((m) => m.status === "waiting" || m.status === "answering");

/** What a screen reader hears as the chat moves on: one short line, not the whole thread again. */
function liveStatus(messages: ChatMessage[]): string {
  const last = messages[messages.length - 1];
  if (!last) return "";
  if (last.status === "waiting") return "Question sent. Waiting for the AI.";
  if (last.status === "answering") return "The AI is working on it.";
  if (last.status === "failed") return "No answer: " + (last.error ?? "it failed");
  return last.role === "ai" ? "The AI answered." : "";
}

/** A chat with the AI: the messages, then a box to ask. One question at a time.
 *  onSend asks; onSent then refreshes the page (a failed refresh is left to the next poll). */
export function ChatThread({ messages, ai, empty, placeholder, onSend, onSent, autoFocus }: {
  messages: ChatMessage[];
  ai: AiStatus;
  empty?: ComponentChildren;
  placeholder: string;
  onSend: (text: string) => Promise<unknown>;
  onSent?: () => Promise<unknown> | void;
  autoFocus?: boolean;
}) {
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLTextAreaElement>(null);
  const pending = pendingQuestion(messages);
  const count = messages.length;
  useEffect(() => {
    // the newest message in view, inside the chat box only: opening the page must not jump it
    if (box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [count]);
  useEffect(() => {
    // ready for the next question once the box is usable again, unless the engineer is busy elsewhere on the page
    const active = document.activeElement;
    if (autoFocus && !pending && input.current && (!active || active === document.body)) input.current.focus();
  }, [autoFocus, !!pending]);

  const send = async (e: Event) => {
    e.preventDefault();
    if (!text.trim() || sending || pending) return;
    setSending(true);
    setError(null);
    try {
      await onSend(text);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setSending(false);
      return;
    }
    setText(""); // asked: the question is in the thread now, so sending it again would only be refused
    try {
      await onSent?.();
    } catch {
      // the page polls: it catches up on its own
    }
    setSending(false);
  };

  return (
    <>
      {messages.length === 0 && empty}
      {messages.length > 0 && (
        <div class="chat" ref={box}>
          {messages.map((m) => (
            <div key={m.id} class={`msg msg-${m.role}`}>
              <div class="msg-who muted small">
                {m.role === "ai" ? "AI" : m.author} · {when(m.ts)}
                {m.cost ? ` · ${money(m.cost)}` : ""}
              </div>
              {m.role === "ai" ? <Markdown src={m.text} /> : <div class="msg-text">{m.text}</div>}
              {m.role === "ai" && m.tool_calls && <Checked calls={m.tool_calls} />}
              {m.status === "answering" && (
                <div class="muted small">
                  <Spinner /> Working on it{m.progress ? <span class="mono">: {m.progress}</span> : "…"}
                </div>
              )}
              {m.status === "waiting" && (
                <div class="muted small">
                  <Spinner /> Waiting for the AI…
                </div>
              )}
              {m.status === "failed" && <div class="err small">No answer: {m.error}</div>}
            </div>
          ))}
        </div>
      )}
      <div class="sr-only" role="status" aria-live="polite">{liveStatus(messages)}</div>
      {pending && <AiBlocked ai={ai} />}
      <form class="composer" onSubmit={send}>
        <textarea
          ref={input}
          rows={2}
          autoFocus={autoFocus}
          aria-label="Your question"
          placeholder={pending ? "Wait for the answer…" : placeholder}
          value={text}
          disabled={!!pending}
          maxLength={4000}
          onInput={(e) => setText((e.target as HTMLTextAreaElement).value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) send(e);
          }}
        />
        <button type="submit" class="btn primary" disabled={!!pending || sending || !text.trim()}>
          Ask
        </button>
      </form>
      {error && <div class="err small" role="alert">{error}</div>}
    </>
  );
}
