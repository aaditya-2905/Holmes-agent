# Holmes Fleet: design and build phases

**Goal:** one control plane watches many Linux servers and the apps on them. When something goes wrong (memory > 80%, CPU > 90%, a crash, a burst of errors), the evidence is captured at that moment. The AI investigates, and the result appears as an organized incident in the UI, with two ways to fix it. The engineer fixes it, or lets the AI do it once an approver approves, and the control plane watches whether the fix holds.

Features, responsibilities and status of each: [FLEET_FEATURES.md](FLEET_FEATURES.md). Setup and daily use: [FLEET_GUIDE.md](FLEET_GUIDE.md).

## Decisions

| Topic | Decision |
|---|---|
| Where the AI runs | Only on the control plane, which holds the only LLM key |
| Scale | About 10 servers to start; no HA |
| Control plane host | The user's machine today, possibly a VM later. It must be portable: everything lives in one data folder |
| Connection | **The control plane connects to the servers and pulls data.** There is no hub, no inbound port on the control plane, and servers can be anywhere |
| Servers | Mixed: cloud and on-premises, any systemd-based Linux distribution |
| Privileges | **Nothing runs as root.** Apps run as their own users (systemd `User=`, rootless Podman, user services), and so does the node agent |
| App runtimes | Docker, Podman (including rootless), systemd system and user services |
| Logs | Discovered automatically for each app, with overrides from the UI |
| UI login | Username and password |
| Kubernetes | Later |
| Ask the AI | The engineer asks about any server or app instead of logging in. Conversations are kept until someone deletes them. The AI may read config files, masked (credential files are always refused). Network checks run from a server to that server only: no outbound calls. Still no shell, and changes only through approved steps |

## Architecture

```
 CONTROL PLANE (your machine → VM)                  SERVER (any network)
 ┌────────────────────────────────┐   SSH, started   ┌────────────────────────────────────┐
 │ Puller: one SSH session per    │ ───────────────► │ sshd (already exists everywhere)   │
 │   server, pinned host key      │  by the control  │  └► user "holmes" (or an app user) │
 │ Store: SQLite + evidence files │  plane           │     authorized_keys:               │
 │ Incident engine (dedupe,       │                  │       restrict,command="holmes-node│
 │   correlate, lifecycle)        │                  │       serve"   → no shell, no      │
 │ Investigator (Holmes, LLM key) │  JSON-RPC on     │       forwarding, only the agent's │
 │ UI on 127.0.0.1 + passwords    │  stdin/stdout    │       RPC                          │
 └────────────────────────────────┘                  │ holmes-node watch (user service):  │
                                                     │   discovery, sampling, rules,      │
                                                     │   evidence → local spool           │
                                                     └────────────────────────────────────┘
```

### Why SSH is the transport

- **No new open port.** SSH is already open and hardened on every server, cloud or on-premises.
- **Strong identity in both directions.**
  - The control plane pins each server's host key at enrollment.
  - Each server accepts only the control plane's key, or any key signed by the control plane's SSH CA, using the `cert-authority` option in the `holmes` user's `authorized_keys`. No change to `sshd_config` and no root needed.
- **A forced command is the only thing the key can do.**
  - `restrict,command="holmes-node serve"` gives no shell, no port forwarding, no PTY and no agent forwarding.
  - A stolen control-plane key therefore reaches only the agent's read-only RPC.
- **It works with a control plane behind NAT,** because only outbound connections are made from it.
- **Transports are pluggable.** An mTLS TCP listener can be added later for places where SSH is not allowed.

### What runs on a server

- **`holmes-node watch`** is a long-running non-root service: a systemd **user** service with linger enabled, or a system unit with `User=holmes`. It does the following and needs no network:
  - discovers apps and log sources every few minutes;
  - samples host and per-app metrics every 10 s, keeping 1 h in memory;
  - evaluates rules (duration, hysteresis, cooldown);
  - on a trigger, writes a signal plus an evidence bundle to a local spool (`~/.local/state/holmes-node/`), capped at 7 days or 500 MB.
- **`holmes-node serve`** is started per SSH session and speaks JSON-RPC over stdio. It reads the spool and answers queries. It changes only its own config, within the local path policy, and runs `action.run` (a restart) only for an app in root's `/etc/holmes-node/actions.json`.
- **`holmes-docker-gateway`** (only where Docker runs, set up by `./fleet install` with sudo) runs as its own user `holmes-gw` on a Unix socket only the agent's user can open. It passes only read-only Docker API calls (list, inspect, logs without follow, and how given containers stopped in the past hour), with environment variables removed, plus `POST /containers/ID/restart` for the containers in `actions.json`, at most once per 5 min each. The agent's user is never in the `docker` group, which is root-equivalent.

**Security rule:** the server enforces its own policy, and the control plane is not trusted.
- Only named, read-only tools run, with the same allow-list and argument rules as the Holmes bash toolset.
- Log paths are checked against a local allow/deny policy. `/etc/shadow`, `~/.ssh`, `*.key` and `*.pem` are always refused.
- Secrets are redacted before anything leaves the server.

### Non-root discovery: what the agent can see

| Source | Readable without root | Used for |
|---|---|---|
| `/sys/fs/cgroup/**` | yes | every app (system services, user services, Docker, Podman), with CPU, memory, OOM kills and pressure for each |
| `/proc/<pid>/{comm,cmdline,status}` | yes | process names, arguments (log paths in flags), owning user |
| `/proc/<pid>/fd` | only for the agent's own user | open log files (best source when available) |
| `systemctl show` (system units) | yes | state, restart count, exit status, `StandardOutput=file:`, `LogsDirectory=` |
| System journal | with the `systemd-journal` (or `adm`) group | unit logs, kernel and OOM messages |
| Docker or Podman API socket | when the agent's user can open it (`docker` group, or the agent runs as the rootless Podman user) | container names, images, exit codes, restarts, mounts, logs |
| `/var/log/<app>/` | depends on file permissions (`adm` group usually) | conventional log locations |

The agent reports which of these it can use in a `capabilities` section, with a hint for each missing one (for example "add holmes to group systemd-journal"). The UI shows these hints, so users know exactly what to grant.

**App identity is stable across restarts and redeploys:**
- `systemd:system:<unit>`
- `systemd:user:<uid>:<unit>`
- `docker:<container name>`
- `podman:<uid>:<container name>`

A Podman container started by a systemd unit is merged into that unit's app.

### The investigator

- **Separate process, same data.** The puller and the command line use only the Python standard library. The investigator (`python -m holmes_fleet.investigator`) is the only part that imports Holmes and holds the LLM key. In the container setup it is its own service, reading `fleet.env`. They share the SQLite store; an engineer's request is a row in `investigations`, so `./fleet investigate N` works without Holmes.
- **What starts one:**
  - high and critical incidents, automatically, once each, after a short settle time: at least 1 minute, and until the "after" logs are in, at most 5 minutes;
  - any incident, when an engineer runs `investigate N`, which goes first and ignores the limits.
  - "Server unreachable" and "nothing is being watched" incidents are not automatic: the AI could only say the server can't be reached or its watcher stopped.
- **Limits** (`FLEET_AI_*` in `fleet.env`):
  - at most 6 automatic investigations an hour, and none once $10 has been spent in the last 24 h; the others wait while their incident is open;
  - per investigation, 30 LLM calls and 10 minutes;
  - a stopped investigator records the investigation as interrupted.
- **Tools** (a Holmes toolset; no shell, no bash toolset):

  | Tool | What it does |
  |---|---|
  | `fleet_read_evidence` | Reads the incident's captured files from the store (metrics shown as a time table). |
  | `fleet_servers` | Lists the servers. |
  | `fleet_apps` | The live inventory. |
  | `fleet_app_logs` | `logs.tail`, by app id. |
  | `fleet_run_tool` | Runs holmes-node's allow-listed `tool.run`. |
  | `fleet_signal_history`, `fleet_incident_history` | Earlier occurrences. |

  Every server call goes through holmes-node, which applies its own allow-list and path policy.
- **Report:** Markdown with fixed sections: Summary, Root cause (with confidence), Impact, How to fix it (option A and B), Timeline, Evidence, Open questions. It is stored with the model, cost, tokens and the list of tool calls. The summary goes into the incident's timeline.
- **Prompt injection:** logs are untrusted text. The prompt says so, the tools can only read, and the report tells the engineer to review recommended commands before running them.

- **Chat.** In the UI an engineer can ask about an incident. A question is a row in `chat`; the investigator answers it on its own thread (a question isn't stuck behind a long investigation), with the same tools, starting from the incident, its latest report and the earlier messages. One question at a time per incident. Questions are never held back by the limits, but their cost counts toward the daily budget.

### The UI

- **Part of the control plane, nothing on the servers.** `holmes-fleet ui` is a small web server using only the Python standard library. It serves the page (Preact, built from `local-sre/fleet-ui`) and a JSON API over the same store as the command line. It never connects to a server and never sees the LLM key: "Investigate" and chat questions are rows the investigator picks up, and rule changes and new servers are rows the puller carries out (it holds the SSH key). In the container setup it is the third service.
- **Reachable from this machine only.** The port is published on the host's `127.0.0.1`. From elsewhere, use an SSH tunnel. Only loopback host names are answered (against DNS rebinding); more can be allowed with `FLEET_UI_HOSTS`, for example behind your own HTTPS reverse proxy.
- **Logins.** Users are added on the control plane (`./fleet user add NAME`); there is no sign-up page. Passwords are PBKDF2-SHA256 hashes. A session is a random token in an `HttpOnly`, `SameSite=Strict` cookie, of which only the SHA-256 is stored. Sessions end after 12 h unused or 7 days, and on a password change or removal. Failed logins are throttled: 5 per user and 20 per address in 15 minutes.
- **Requests from other sites are refused.** Changes are POSTs that need an `X-Requested-With` header and a matching `Origin`. The page has a strict Content-Security-Policy (no inline scripts), and the AI's Markdown is sanitized before it is shown.
- **Who did what.** Acknowledge, resolve, investigate and mark as noise are recorded in the incident's timeline with the user's name; rule and log-source changes are listed on the server's page with who asked for them, and every `config.set` is also in the server's own `audit.log`.
- **Pages:**
  - **Incidents:** open, resolved or all; severity, server, app and text filters (kept in the address, so links and Back work).
  - **Incident:** the AI report or what the AI is doing now, chat, evidence (metrics as charts with the trigger time and the rule's threshold, logs with errors highlighted and a filter), timeline, signals; acknowledge, resolve, investigate again, delete.
  - **Servers:** state, apps, open incidents, what each agent can't see and how to grant it; add a server (its host key fingerprint is shown to compare before it is trusted); remove one (its incidents are kept).
  - **Server:** alert rules for the whole server; per app: rules for that app only, stop watching it, its log sources (turn one off, add a file or pattern); muted alerts; the changes made from here.

### Changing a server from the UI (3b)

- **The puller does it, the server decides.** The UI writes a change to the store; the puller carries it out within a second: `config.get`, apply the change, `config.set`, then reads the config and inventory back so the page shows the result. The agent checks the file again against its own policy (log paths must look like logs, under allowed folders, never credentials), and a server can refuse every change with `"remote_changes": false`.
- **A change is a small patch, not the whole file** ("host memory: fires above 85"), so two engineers changing different rules don't overwrite each other, and hand edits on the server are kept. The control plane checks it before queueing (with the agent's own validation, plus: an alert must clear at or below where it fires), so a mistake is shown at once.
- **Adding a server** is two steps: the puller reads the server's host key and the page shows its fingerprint to compare (`ssh-keygen -lf …` on the server); only after "It's the same" is the key pinned, checked again against the server, and the first pull made. If the agent isn't installed yet, the page shows the exact `install.sh` command with the control plane's key.
- **Mark as noise** (control plane only): the incident is resolved and its alerts are muted. They are still pulled and filed with that incident, with a count, but they open and reopen nothing. Undo on the incident or on the server's page. "Server unreachable" and "nothing is being watched" are never noise. To make an alert fire less instead, change its rule.
- Banners say when the puller or the investigator isn't running or the AI isn't set up, with the command that fixes it. The page follows the system's light or dark setting and works on a phone.

### Fixes: what was tried, and letting the AI do it (3h, 3i)

- **Two options in every report.** The investigator's prompt asks for "How to fix it" with option A (usually stop the impact now) and option B (usually remove the cause), each with steps, commands, risk, undo and check, plus its pick. `investigations.split_report` cuts the report into the text before the options, the options and the pick. Only real headings count as options, not sentences such as "Option B is safer", and headings inside code blocks are skipped. The UI shows the options as cards.
- **What was tried** (`holmes_fleet/fixes.py`, schema 7). The engineer records "I did option A", "fixed it another way" or what fixed it on resolve, always against the latest report (an older one gets 409). `fixes.check` judges each fix:
  - signals in the first 120 s are the fix itself (a restart) and are ignored;
  - quiet for 30 min after that, with nothing still firing, means it **held**;
  - the problem coming back within a day means it **did not hold**. That covers a signal in the same incident, or in a new incident on the same server with the same subject and category. It still counts after the fix was first judged to hold;
  - a signal that happened before the fix but was pulled late doesn't count (60 s allowed for clock differences). Neither does an alert still firing after a resolve by hand, which means the fix did not hold.

  The result goes on the timeline. Each investigation is told what was tried on this incident and on similar ones (same server and app, 30 days) and how it went.
- **Letting the AI do it** (`holmes_fleet/plans.py`, schema 8). A plan is a row with this lifecycle: queued → planning → ready or cannot → approved → applying → done or failed, or cancelled at any point before applying.
  - **Preparing.** The investigator checks the server with the read-only tools and proposes steps through a tool that validates each one against the steps before it. There are at most 5 steps of two kinds:
    - `setting`: a patch to holmes-fleet's settings on that server, validated as the UI's rule changes are;
    - `restart`: an app the server allows, read from its `actions.json` with the settings.

    The AI writes a note (what changes, the risk, what is left for the engineer). Cancelling stops the AI, and the cost of preparing counts toward the daily budget.
  - **Approving.** Only approvers (`./fleet user approver NAME`) can approve, within an hour of the plan being ready. The steps are checked again then, all together, against the server's current settings.
  - **Running.** The puller's Applier runs the plan as a change of kind `plan`. Settings go through `config.set`, and restarts through the agent's `action.run`. The agent checks root's allow file, the 5-minute cooldown and, for a user service, that it is the agent's own. It then restarts through the Docker gateway, or through `systemctl` with a polkit rule for the listed services only. Each restart has 75 s, within the control plane's 120 s call timeout.
  - **When things go wrong.** An approval the puller couldn't act on within an hour is not run. A restart that was started but has no result (the control plane stopped) is reported as unknown, never repeated. Any error ends the plan as failed, never stuck applying.
  - After a plan is done, its fix is watched like one the engineer did.

### What the AI can look at on a server (3k)

- **Configuration, by the server's own policy.** `read_file`, `find_files`, `list_dir` and `dir_sizes` use `policy.CONFIG_ROOTS` (the log folders plus `/etc` and systemd's unit folders) and `CONFIG_DENY` (the credential patterns plus host keys, TLS private keys, Let's Encrypt accounts, VPN and Wi-Fi secrets, kubeconfigs, keytabs). `read_file` also refuses data dumps (`DATA_DENY`), reads at most 2 MB, never a non-regular file, and numbers lines before masking, so the numbers stay true. The OS has the last word: the agent's user reads only what it may.
- **Masking a whole file first.** `redact.redact_config` masks the file before a page or a search picks lines from it, so a page from the middle of a key shows none of it; a key block becomes one `[REDACTED]` line per line, so numbers stay true. On top of the usual rules it masks secret directives written with a space (`requirepass`, `auth_pass`, `rootpw`, `secret`, netrc `password`, haproxy `stats auth`, `Basic …`). Files named like password or key stores (`htpasswd`, `sasl_passwd`, `*.keyring`, `*.keys`, `token`) are refused.
- **Network checks stay on the server.** `localnet.py` connects only to loopback or to an address one of the server's interfaces has (`ip -j addr`), and only to a port that `ss -tln` shows a process listening on, so the kernel hands the connection to that process; a forwarding rule (a Kubernetes node port, a mesh) has no listening socket and is left out. Each check runs under a 10 s limit, after which its socket is shut. IP addresses only: resolving a name could ask a DNS server elsewhere, so there is no DNS check. `http_check` sends a fixed GET (no query string, a Host header if asked), never follows a redirect and hides cookies; `cert_check` reads the certificate without trusting it and has `openssl` print it. A container's own address isn't known (the gateway removes it), so a container is checked on its published port.
- **Old agents.** The investigator knows which agent version added each tool (`NODE_TOOL_SINCE`) and, for an older agent, tells the AI to use the other tools and to tell the engineer to update that server, instead of returning a bare refusal.

### Seeing it yourself: looks (3l, 3k+)

- **The UI asks; the puller looks.** The UI never connects to a server. A page posts a *look* (`POST /api/servers/NAME/look` with a tool and its arguments), which becomes a row in `looks` (schema 10), and long-polls the answer (`GET /api/looks/ID?wait=1`, up to 20 s at a time). The `looks` thread of `fleet run` (`holmes_fleet/looks.py`) claims them: at most one at a time per server, up to 6 servers at once. It keeps one SSH session per server, closed after 90 s idle, and reconnects once if a kept session dropped. It has its own sessions, so a plan's restart (up to 2 min) doesn't hold the pages up.
- **The same tools as the AI, nothing more.** A look is one of the agent's allow-listed read-only tools (`nodetools.NODE_TOOLS`, shared with the investigator) or `logs` (`logs.tail`). The arguments are checked by shape before the row is written, and the agent checks them again under its own policy, so the UI can't read what the AI can't. A tool the server's agent is too old for is refused at once, with the version needed and the `./fleet install` command.
- **Limits.** 40 looks waiting at most, 8 per user. A look that was running when the puller restarted fails with "ask again". Results are dropped after 15 min and the rows after a day: a look is a view, not a record.
- **Parsed on the control plane.** The text the agent returns is parsed into rows (processes, ports, timers, disks, folder listings, folder sizes, file pages, a container's setup, Docker's disk use), and the raw text is kept next to them, so a format the parser doesn't know still shows.
- **In the UI.** Each server has a **System** tab (processes, ports with their connections and local checks, disks with what takes the space and Docker's disk use, services, timers, the journal, files) and each app a page of its own (overview with the container's setup or the service's status, live logs, files, alert rules and log sources, incidents). Pages and views are in the address, so Back and links work.
- **Through the Docker gateway (3k+, agent 0.5.0).** The gateway has two more read-only routes, both its own: `GET /containers/ID/files?path=P` reads the container's archive itself and returns one folder level (at most 2,000 entries, 128 MB scanned) or one file of at most 2 MB, under the agent's own deny list plus `/proc`, `/sys`, `/dev` and `/run/secrets`; `GET /system/df` returns sizes only (images, containers, volumes, build cache). A container's inspect now carries `Config.EnvNames`: the gateway drops the values and passes the names. The agent's tools are `container_files`, `container_file` and `docker_disk`; an agent whose gateway is older says to run `./fleet install` again, which updates both (it needs sudo on the server once, because root installs the gateway).

### Ask the AI about anything (3j)

- **A conversation is a scope plus chat messages.** `holmes_fleet/conversations.py` keeps the scope (the whole fleet, a server, or an app on it, checked against the store and the server's inventory), the title (the first question) and who started it. The messages are rows in `chat`, like an incident's chat: since schema 9 a message has an `incident_id` or a `conversation_id`. The table was rebuilt for that (SQLite can't drop a NOT NULL), keeping ids and their sequence, under `BEGIN IMMEDIATE` so containers starting together don't race.
- **The investigator answers it** on the chat thread with `ASK_PROMPT`: the engineer's partner, who looks before answering, says what it checked, and says when a real problem needs an incident. It starts from `conversation_context`: the scope, the servers, the app's inventory line, the scope's alerts of the last 24 h and its open incidents. The tools are the incident tools without `fleet_read_evidence` (a conversation has no evidence of its own). Each answer keeps its tool calls, which the UI shows as "What I checked" (incident chat too).
- **Open an incident from it.** A normal incident of category `manual` on the conversation's server, about its app or the host, with the engineer's title and severity, investigated at once. The investigation is given the last messages of the conversation. Signals never join it (the engine leaves `manual` incidents out when it places one), so it doesn't swallow later alerts about the same app or host, and it never auto-resolves (nothing in it fires): people resolve it. Mark as noise has nothing to mute. Opening a second incident on a scope that already has one is allowed, but the form lists the open ones first. Deleting the incident keeps the conversation; deleting the conversation keeps the incident.
- **Limits** are those of chat: one question at a time per conversation, never held back, cost counted toward the daily budget.
- **What the AI cost is a ledger.** Every investigation, plan and answer adds its cost to `spend` (time, kind, cost), and the daily budget sums that, so deleting an incident or a conversation doesn't give its money back, and an answer that finishes after a delete still counts. The 8 → 9 upgrade copies the costs recorded so far into it, once, inside the chat rebuild.

## Phases

| Phase | Scope | Status |
|---|---|---|
| **1a** | `holmes_node` package (stdlib only, Python ≥ 3.7): host info, app discovery from cgroups + systemd + Docker/Podman APIs, dynamic log-source discovery, capability report, local path policy, `holmes-node inventory` CLI | **done**: `python3 -m holmes_node inventory [APP]`, tests in `tests/holmes_node/` |
| **1b** | Sampler + rules engine (host memory/CPU/PSI/disk, per-app memory/CPU/OOM, unit failed, container died/restarting, error-rate in logs) → signals + evidence spool | **done**: `python3 -m holmes_node` (overview), `watch`, `signals` |
| **1c** | `holmes-node serve` JSON-RPC over stdio: `hello`, `inventory`, `signals.since(cursor)`, `evidence.list`/`evidence.get`, `logs.tail`, `tools.list`/`tool.run` (15 allow-listed read-only tools), `config.get`/`config.set` (policy-checked; servers can lock it with `"remote_changes": false`); every call written to `audit.log` | **done**: tested over a real sshd with the locked-down key |
| **1d** | Install script (non-root: user service + linger, or system unit with `User=`), `authorized_keys` line generator | **done**: `sh holmes_node/install.sh --key …`, `holmes-node authorize` |
| **2a** | Control plane: server registry and enrollment (host key pinning), SSH puller using the OpenSSH client, SQLite store, evidence storage | **done**: `python3 -m holmes_fleet` (`add`, `run`, `pull`, `signals`, `show`, `trust`, `remove`, `key`) |
| **2b** | Incident engine: fingerprinting, dedupe, correlation window, lifecycle (open → investigating → investigated → acknowledged → resolved, reopen), "server unreachable" incidents; control plane as a container (`./fleet`) | **done**: `./fleet incidents`, `incident N`, `ack`, `resolve`, `delete`, `backup`, `restore` |
| **2c** | Investigator: Holmes with a remote toolset that runs tools on the target server via `tool.run`; structured report; budget limits | **done**: second container (`investigator`), `./fleet investigate N`, report in `./fleet incident N` |
| **3a** | UI: logins, Incidents (list, filters, detail with report/evidence/timeline), Servers (apps, log sources, capabilities), actions, chat about an incident | **done**: `./fleet user add NAME`, http://127.0.0.1:8090 (third container, `ui`) |
| **3b** | From the UI: edit rules and log sources per app (through holmes-node's policy-checked `config.set`), mark as noise, add a server | **done**: carried out by the puller (`holmes_fleet/changes.py`), schema 5 |
| **3c** | Ready for real servers: `./fleet install NAME you@HOST` (install or upgrade with the operator's own login, host key read over it), "nothing is being watched" incidents, Python 3.7+, health checks and capped container logs, go-live checklist (now in [FLEET_GUIDE.md](FLEET_GUIDE.md)) | **done**: `local-sre/fleet-install.sh` |
| **3d** | Containers without root: the read-only Docker gateway (`holmes_node/docker_gateway.py`, set up by `./fleet install`), containers named after what runs in them when the runtime can't be read; an empty AI answer is asked for once more, and the error says why | **done** |
| **3e** | A calmer, organised UI: a sidebar with the system's state, the same page header everywhere, figures at the top of Incidents and of each server, the incident and the server split into tabs with a details panel, rarer actions in a More menu; the read-only Docker gateway counts as an OS service, not an app | **done** |
| **3f** | Server data, organised: the agent (0.2.0) sends its latest usage and the last hour's trend with `hello` (no protocol change); Servers shows live CPU / memory / fullest disk; each server opens on an Overview (figures, last hour, disks, busiest apps, incidents, system); apps grouped by Compose project with search and "needs a look"; agents older than the control plane's are flagged | **done**: needs `./fleet install` once per server for the new agent |
| **3g** | Fixes from real use: adding a server, or adding it again under another name, no longer turns its agent's earlier signals into new incidents (only alerts still firing open one; schema 6); a container restart after a clean exit (code 0, read from the runtime's die events through the gateway) is not alerted, but still counts towards a restart loop. Agent 0.2.1 | **done**: needs `./fleet install` once per server |
| **3h** | Two ways to fix it: every report offers option A and B (steps, commands, risk, undo, check, the AI's pick), shown as cards; the engineer says which one they did, or what else, also when resolving; the control plane watches whether it holds and tells later investigations what was tried and how it went (schema 7, `holmes_fleet/fixes.py`) | **done** |
| **3i** | Let the AI do it: from an option, the AI prepares steps (holmes-fleet alert settings, or restarting an app the server allows); an approver approves them; the puller runs them through the agent (`action.run`, agent 0.3.0) and the fix is watched. Restarts only where root allowed them (`./fleet install … --allow-restarts`, `/etc/holmes-node/actions.json`, checked by the agent and by the Docker gateway; polkit for services), once per app per 5 min. Approvers: `./fleet user approver NAME`. Schema 8 (`holmes_fleet/plans.py`, `holmes_node/actions.py`) | **done**: needs `./fleet install` once per server |
| **3i.1** | Review of 3e–3i. Plans: never stuck "applying"; an approved plan can be cancelled until it runs, and one approved over an hour before the puller could act is not run; a restart cut short by the puller dying is reported, not repeated; setting steps checked together; a cancel stops the AI and keeps its cost. Fixes: a recurrence in a new incident, or an alert the server still fires after a resolve by hand, means it did not hold; a signal from before the fix pulled late does not. Reports: sentences such as "Option B is safer" are not options; text before the options is kept. A reinstalled agent's new signals are news; a backlog alert the agent no longer fires opens nothing. Agent 0.3.1: user services reach the user manager (status and restarts) | **done**: `./fleet install` for agent 0.3.1 |
| **3j** | Ask the AI about anything: conversations about the fleet, a server or an app, without an incident; "What I checked" under each answer; open an incident from a conversation (category `manual`, investigated at once, resolved by people only). Schema 9 (`holmes_fleet/conversations.py`, `local-sre/fleet-ui/src/pages/Ask.tsx`) | **done** |
| **3k** | More for the AI to look at (agent 0.4.0): `read_file`, `find_files`, `service_config` (config under /etc and the app folders, masked, credentials and data dumps refused); `port_check`, `http_check`, `cert_check`, `connections` by port, `routes` (own addresses only); `timers`, `package`; the investigator tells an old agent apart from a refusal (`holmes_node/localnet.py`) | **done**: needs `./fleet install` once per server |
| **3k+** | Through the Docker gateway (agent 0.5.0): environment variable names (never values), files inside a container, Docker disk use; for the AI and the UI | **done**: needs `./fleet install` once per server, with sudo (it updates the gateway) |
| **3l** | See it yourself, and a reorganised UI: each server's System tab (processes, ports, disks, services, timers, journal, files), a page per app (setup, live logs with search, files, alerts, incidents), every server in the sidebar, Settings in one tab; pages in the address. The UI asks the puller ("looks", schema 10, `holmes_fleet/looks.py`), which asks the agent | **done**: works with agent 0.4.0; files inside containers and Docker disk use need 0.5.0 |
| **3m** | A UX pass: search for any server, app or incident (`GET /api/apps`, Ctrl K); the incident page puts the answer first (`src/report.ts` reads the report by its headings) with the recommended fix open and links to the app's logs; rows say what happened (`message`, the newest alert that fired) instead of a count; duplicate figures removed, shorter page headers, one status line and one notice for the control plane itself; incident tabs in the address; confirmations after actions | Done |
| **4** | Notifications (Slack/email), mTLS transport, Kubernetes clusters | |
