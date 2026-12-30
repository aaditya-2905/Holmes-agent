// Lines of text to read and search: logs, the journal, a config file, a command's output.
import type { ComponentChildren } from "preact";
import { useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";

export const ERROR = /\b(error|err|fatal|panic|exception|traceback|critical|crit|emerg|alert|failed|failure|oom|out of memory|killed|segfault|refused|denied|timeout|timed out)\b/i;
export const WARN = /\b(warn|warning|deprecated|retry|retrying|slow)\b/i;

function matcher(filter: string): { test: (l: string) => boolean; re: RegExp | null } {
  if (!filter) return { test: () => true, re: null };
  try {
    const re = new RegExp(filter, "gi");
    return { test: (l) => { re.lastIndex = 0; return re.test(l); }, re };
  } catch {
    const f = filter.toLowerCase();
    const re = new RegExp(f.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
    return { test: (l) => l.toLowerCase().includes(f), re };
  }
}

/** The line with what the filter found marked. */
function Marked({ text, re }: { text: string; re: RegExp | null }) {
  if (!re || !text) return <>{text}</>;
  const parts: (string | preact.JSX.Element)[] = [];
  let last = 0;
  re.lastIndex = 0;
  for (let m = re.exec(text); m && parts.length < 200; m = re.exec(text)) {
    if (m[0] === "") {
      re.lastIndex++;
      continue;
    }
    parts.push(text.slice(last, m.index), <mark key={m.index}>{m[0]}</mark>);
    last = m.index + m[0].length;
  }
  parts.push(text.slice(last));
  return <>{parts}</>;
}

export function TextLines({ text, lines: given, levels = true, tail = false, placeholder, tools, empty = "Nothing to show.",
  numbers = true, wrapDefault = true, tall = false, initialFilter = "" }: {
  text?: string;
  /** numbered lines, when the numbers are the file's own (a page of a file) */
  lines?: [number, string][];
  levels?: boolean; // mark error and warning lines, offer "errors only"
  tail?: boolean; // logs: start at the end, and stay there as lines come in (unless scrolled up)
  placeholder?: string;
  tools?: ComponentChildren;
  empty?: string;
  numbers?: boolean;
  wrapDefault?: boolean;
  tall?: boolean;
  initialFilter?: string;
}) {
  const [filter, setFilter] = useState(initialFilter);
  const [errorsOnly, setErrorsOnly] = useState(false);
  const [wrap, setWrap] = useState(wrapDefault);
  const all = useMemo<[number, string][]>(
    () => given ?? (text ?? "").replace(/\n$/, "").split("\n").filter((l, _i, a) => a.length > 1 || l !== "").map((l, i) => [i + 1, l]),
    [text, given],
  );
  const level = (l: string) => (!levels ? "" : ERROR.test(l) ? "err" : WARN.test(l) ? "warn" : "");
  const m = useMemo(() => matcher(filter), [filter]);
  const shown = useMemo(
    () => all.filter(([, l]) => m.test(l) && (!errorsOnly || level(l) === "err")),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [all, m, errorsOnly, levels],
  );
  const errors = useMemo(() => (levels ? all.filter(([, l]) => ERROR.test(l)).length : 0), [all, levels]);

  const box = useRef<HTMLDivElement>(null);
  const atEnd = useRef(true);
  useLayoutEffect(() => {
    const el = box.current;
    if (el && tail && atEnd.current) el.scrollTop = el.scrollHeight;
  }, [shown, tail]);
  const onScroll = () => {
    const el = box.current;
    if (el) atEnd.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
  };

  return (
    <div class="textlines">
      <div class="log-tools">
        <input
          type="search"
          placeholder={placeholder ?? "Filter lines (text or regular expression)"}
          value={filter}
          onInput={(e) => setFilter((e.target as HTMLInputElement).value)}
          aria-label="Filter lines"
        />
        {levels && (
          <label class="check">
            <input type="checkbox" checked={errorsOnly} onChange={(e) => setErrorsOnly((e.target as HTMLInputElement).checked)} />
            Errors only ({errors})
          </label>
        )}
        <label class="check">
          <input type="checkbox" checked={wrap} onChange={(e) => setWrap((e.target as HTMLInputElement).checked)} />
          Wrap
        </label>
        {tools}
        <span class="muted small log-count">
          {shown.length === all.length ? `${all.length} lines` : `${shown.length} of ${all.length} lines`}
        </span>
      </div>
      <div ref={box} class={`log ${wrap ? "" : "nowrap-lines"} ${tall ? "tall" : ""}`} onScroll={onScroll} role="log">
        {shown.length === 0 ? (
          <div class="log-empty muted">{all.length ? "No line matches." : empty}</div>
        ) : (
          shown.map(([n, l]) => (
            <div key={n} class={`log-line ${level(l)}`}>
              {numbers && <span class="ln">{n}</span>}
              <span class="lt">
                <Marked text={l} re={m.re} />
              </span>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
