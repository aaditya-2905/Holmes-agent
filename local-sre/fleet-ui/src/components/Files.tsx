// Browse files on a server (its config folders) or inside a container, and read one, masked, with line numbers.
import { useEffect, useState } from "preact/hooks";
import { size } from "../util";
import { Card, Notice } from "./bits";
import { LookBar, LookFailed, LookLoading, Output, useLook } from "./Look";
import { TextLines } from "./TextLines";

export type FileScope = { kind: "host" } | { kind: "container"; app: string; name: string };

interface Entry {
  name: string;
  kind: "dir" | "file" | "link" | "other";
  mode: string | null;
  owner: string | null;
  size: number | null;
  mtime: string | null;
  link: string | null;
}

export const joinPath = (dir: string, name: string) => (name.startsWith("/") ? name : dir === "/" ? `/${name}` : `${dir}/${name}`);
export const parentPath = (path: string) => path.replace(/\/[^/]+\/?$/, "") || "/";

/** Where config usually lives on a server; the agent's policy allows these (and refuses credentials in them). */
export const HOST_PLACES: [string, string, string][] = [
  ["/etc", "System and service configuration", "nginx, ssh, cron, systemd overrides…"],
  ["/etc/systemd/system", "systemd units added on this server", "services, timers, drop-ins"],
  ["/opt", "Software installed by hand", "apps, their configs"],
  ["/srv", "Data and sites served", "compose projects, web roots"],
  ["/var/www", "Web roots", ""],
  ["/usr/local", "Local software", "scripts, tools"],
  ["/home", "Users' folders", "compose projects often live here"],
  ["/var/log", "Logs", "read them as files"],
  ["/var/lib", "Program state", "listed only; data files aren't shown"],
];

function Crumbs({ path, onPath }: { path: string; onPath: (p: string) => void }) {
  const parts = path.split("/").filter(Boolean);
  return (
    <nav class="path-crumbs" aria-label="Folder">
      <button type="button" class="link" onClick={() => onPath("/")}>
        /
      </button>
      {parts.map((p, i) => {
        const to = "/" + parts.slice(0, i + 1).join("/");
        const lastOne = i === parts.length - 1;
        return (
          <span key={to}>
            {i > 0 && <span class="crumb-sep">/</span>}
            {lastOne ? <b>{p}</b> : <button type="button" class="link" onClick={() => onPath(to)}>{p}</button>}
          </span>
        );
      })}
    </nav>
  );
}

function GoTo({ onGo, placeholder }: { onGo: (path: string) => void; placeholder: string }) {
  const [value, setValue] = useState("");
  return (
    <form
      class="goto"
      onSubmit={(e) => {
        e.preventDefault();
        const v = value.trim();
        if (v.startsWith("/")) {
          onGo(v.length > 1 ? v.replace(/\/+$/, "") : v);
          setValue("");
        }
      }}
    >
      <input value={value} onInput={(e) => setValue((e.target as HTMLInputElement).value)} placeholder={placeholder}
        spellcheck={false} aria-label="Go to a path" />
      <button type="submit" class="btn small-btn" disabled={!value.trim().startsWith("/")}>
        Open
      </button>
    </form>
  );
}

const LIST_FIRST = 150;
const KIND_ICON: Record<string, string> = { dir: "▸", file: "", link: "↪", other: "·" };

function Listing({ server, scope, path, onPath, onFile }: {
  server: string;
  scope: FileScope;
  path: string;
  onPath: (p: string) => void;
  onFile: (p: string) => void;
}) {
  const tool = scope.kind === "host" ? "list_dir" : "container_files";
  const args = scope.kind === "host" ? { path } : { app: scope.app, path };
  const state = useLook(server, tool, args);
  const [text, setText] = useState("");
  const [all, setAll] = useState(false);
  useEffect(() => {
    setText("");
    setAll(false);
  }, [path]);
  const rows: Entry[] = state.look?.result?.parsed?.rows ?? [];
  const q = text.trim().toLowerCase();
  const shown = q ? rows.filter((r) => r.name.toLowerCase().includes(q)) : rows;
  const output = state.look?.result?.output ?? "";
  const notFolder = /is not a folder|is a file/.test(state.error ?? output);
  const open = (r: Entry) => {
    const to = joinPath(path, r.name);
    if (r.kind === "dir") onPath(to);
    else if (r.kind === "link" && r.link) onPath(joinPath(path, r.link));
    else onFile(to);
  };
  return (
    <>
      <LookBar state={state}>
        <input type="search" class="search" placeholder="Filter this folder" value={text}
          onInput={(e) => setText((e.target as HTMLInputElement).value)} aria-label="Filter this folder" />
      </LookBar>
      <LookLoading state={state} what={path} />
      {notFolder ? (
        <Notice kind="info">
          {path} is a file.{" "}
          <button type="button" class="link" onClick={() => onFile(path)}>
            Open it
          </button>
        </Notice>
      ) : state.error ? (
        <LookFailed error={state.error} server={server} />
      ) : null}
      {state.look?.result && !state.error && !notFolder && (
        rows.length === 0 && !state.look.result.parsed ? (
          <Output text={output} />
        ) : (
          <div class="table-wrap">
            <table class="table files">
              <thead>
                <tr>
                  <th>Name</th>
                  <th class="num">Size</th>
                  <th>Modified</th>
                  <th>Owner</th>
                  <th>Mode</th>
                </tr>
              </thead>
              <tbody>
                {path !== "/" && (
                  <tr class="clickable" onClick={() => onPath(parentPath(path))}>
                    <td colSpan={5}>
                      <button type="button" class="link file-name" onClick={(e) => { e.stopPropagation(); onPath(parentPath(path)); }}>
                        <span class="file-icon" aria-hidden="true">↰</span> ..
                      </button>
                    </td>
                  </tr>
                )}
                {(all || q ? shown : shown.slice(0, LIST_FIRST)).map((r) => (
                  <tr key={r.name} class="clickable" onClick={() => open(r)}>
                    <td>
                      <button type="button" class={`link file-name kind-${r.kind}`} onClick={(e) => { e.stopPropagation(); open(r); }}>
                        <span class="file-icon" aria-hidden="true">{KIND_ICON[r.kind] ?? ""}</span>
                        {r.name}
                        {r.kind === "dir" ? "/" : ""}
                      </button>
                      {r.link && <span class="muted small"> → {r.link}</span>}
                    </td>
                    <td class="num nowrap">{r.size != null && r.kind === "file" ? size(r.size) : <span class="muted">–</span>}</td>
                    <td class="nowrap muted">{r.mtime ?? "–"}</td>
                    <td class="muted nowrap">{r.owner ?? "–"}</td>
                    <td class="mono-text muted nowrap">{r.mode ?? "–"}</td>
                  </tr>
                ))}
                {shown.length === 0 && (
                  <tr>
                    <td colSpan={5} class="muted">
                      {rows.length ? "Nothing here matches." : "This folder is empty, or the agent's user can't see into it."}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
            {!all && !q && shown.length > LIST_FIRST && (
              <button type="button" class="link small list-more" onClick={() => setAll(true)}>
                Show all {shown.length} entries ({shown.length - LIST_FIRST} more)
              </button>
            )}
          </div>
        )
      )}
      {state.look?.result?.parsed?.cut && (
        <p class="muted small">Only part of this folder could be listed (the container has many files under it). Open a folder further down.</p>
      )}
    </>
  );
}

function FileView({ server, scope, path, onPath }: { server: string; scope: FileScope; path: string; onPath: (p: string) => void }) {
  const [from, setFrom] = useState(1);
  useEffect(() => setFrom(1), [path]);
  const tool = scope.kind === "host" ? "read_file" : "container_file";
  const base = scope.kind === "host" ? { path } : { app: scope.app, path };
  const state = useLook(server, tool, { ...base, from_line: from, lines: 2000 });
  const parsed = state.look?.result?.parsed as
    | { head: string; note: string; lines: [number, string][]; shown: boolean; more_from: number | null; total: number | null }
    | null
    | undefined;
  const output = state.look?.result?.output;
  const link = output?.match(/is a link to (\S+)/);
  return (
    <>
      <div class="file-head">
        <button type="button" class="btn small-btn" onClick={() => onPath(parentPath(path))}>
          ← {parentPath(path)}
        </button>
        <span class="mono-text file-path">{path}</span>
      </div>
      <LookBar state={state} />
      <LookLoading state={state} what={path} />
      {state.error && (
        /is a folder/.test(state.error) ? (
          <Notice kind="info">
            {path} is a folder.{" "}
            <button type="button" class="link" onClick={() => onPath(path)}>
              List it
            </button>
          </Notice>
        ) : (
          <LookFailed error={state.error} server={server} />
        )
      )}
      {link && (
        <Notice kind="info">
          {path} is a link to <code>{link[1]}</code>.{" "}
          <button type="button" class="link" onClick={() => onPath(joinPath(parentPath(path), link[1]))}>
            Go there
          </button>
        </Notice>
      )}
      {parsed && (
        <>
          <p class="muted small file-meta">
            {parsed.head.replace(/^\S+(\s+in\s+\S+)?\s+/, "")}
            {parsed.shown && ` · ${parsed.note}`}
          </p>
          {parsed.shown ? (
            <TextLines lines={parsed.lines} levels={false} wrapDefault={false} tall
              placeholder="Find in this file (text or regular expression)" empty="The file is empty." />
          ) : (
            <Notice kind="info">{parsed.note[0].toUpperCase() + parsed.note.slice(1)}.</Notice>
          )}
          {(from > 1 || parsed.more_from) && (
            <div class="actions">
              {from > 1 && (
                <button type="button" class="btn small-btn" onClick={() => setFrom(Math.max(1, from - 2000))}>
                  ← Lines {Math.max(1, from - 2000)}–{from - 1}
                </button>
              )}
              {parsed.more_from && (
                <button type="button" class="btn small-btn" onClick={() => setFrom(parsed.more_from!)}>
                  Lines {parsed.more_from}–{Math.min(parsed.more_from + 1999, parsed.total ?? parsed.more_from + 1999)} →
                </button>
              )}
            </div>
          )}
        </>
      )}
      {!parsed && output && !link && <Output text={output} />}
      <p class="muted small">
        Secrets are masked by the server before anything leaves it ([REDACTED]); keys, passwords files and .env files are
        never shown.
      </p>
    </>
  );
}

function FindFiles({ server, folder, onFile }: { server: string; folder: string; onFile: (p: string) => void }) {
  const [pattern, setPattern] = useState("");
  const [asked, setAsked] = useState<string | null>(null);
  useEffect(() => setAsked(null), [folder]);
  const state = useLook(server, "find_files", asked ? { path: folder, pattern: asked, depth: 6 } : null);
  const paths: string[] = state.look?.result?.parsed?.paths ?? [];
  const notes: string[] = state.look?.result?.parsed?.notes ?? [];
  return (
    <div class="find-files">
      <form
        class="goto"
        onSubmit={(e) => {
          e.preventDefault();
          if (pattern.trim()) setAsked(pattern.trim());
        }}
      >
        <input value={pattern} onInput={(e) => setPattern((e.target as HTMLInputElement).value)}
          placeholder={`Find files in ${folder}: nginx.conf, *.yaml, docker-compose*`} spellcheck={false}
          aria-label="Find files by name" />
        <button type="submit" class="btn small-btn" disabled={!pattern.trim() || state.loading}>
          Find
        </button>
      </form>
      {asked && <LookLoading state={state} what={`${folder} for ${asked}`} />}
      {asked && state.error && <LookFailed error={state.error} server={server} />}
      {asked && state.look?.result && (
        <ul class="found">
          {paths.map((p) => (
            <li key={p}>
              <button type="button" class="link mono-text" onClick={() => onFile(p)}>
                {p}
              </button>
            </li>
          ))}
          {notes.map((n) => (
            <li key={n} class="muted small">
              {n}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** A folder, or a file, under a server or inside a container. ``path`` and ``file`` live in the address (Back works). */
export function FileBrowser({ server, scope, path, file, places, onNavigate }: {
  server: string;
  scope: FileScope;
  path: string;
  file: string | null;
  places: [string, string, string][];
  onNavigate: (to: { path: string; file?: string | null }) => void;
}) {
  const onPath = (p: string) => onNavigate({ path: p, file: null });
  const onFile = (p: string) => onNavigate({ path: parentPath(p), file: p });
  const atRoot = scope.kind === "host" && path === "/" && !file;
  return (
    <Card
      flush
      title={
        file ? null : (
          <Crumbs path={path} onPath={onPath} />
        )
      }
      actions={<GoTo onGo={onPath} placeholder={scope.kind === "host" ? "/etc/nginx/nginx.conf" : "/etc/nginx"} />}
    >
      <div class="card-pad files-body">
        {places.length > 0 && !file && (
          <div class="places" role="list">
            {places.map(([p, label]) => (
              <button key={p} type="button" role="listitem" class={`chip ${path === p ? "on" : ""}`} title={label}
                onClick={() => onPath(p)}>
                {p}
              </button>
            ))}
          </div>
        )}
        {atRoot ? (
          <div class="place-grid">
            {HOST_PLACES.map(([p, label, hint]) => (
              <button key={p} type="button" class="place" onClick={() => onPath(p)}>
                <span class="mono-text place-path">{p}</span>
                <span class="place-label">{label}</span>
                {hint && <span class="muted small">{hint}</span>}
              </button>
            ))}
          </div>
        ) : file ? (
          <FileView server={server} scope={scope} path={file} onPath={onPath} />
        ) : (
          <>
            <Listing server={server} scope={scope} path={path} onPath={onPath} onFile={onFile} />
            {scope.kind === "host" && <FindFiles server={server} folder={path} onFile={onFile} />}
          </>
        )}
      </div>
    </Card>
  );
}
