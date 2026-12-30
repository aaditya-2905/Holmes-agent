# Holmes Fleet: features and responsibilities

Every feature with its status, and what each part does and never does. How to set it up and use it: [FLEET_GUIDE.md](FLEET_GUIDE.md). The design and the build phases: [FLEET_PLAN.md](FLEET_PLAN.md).

> Status key: ✅ built and tested · 🚧 in progress · 📋 planned · 💤 later

## What it is

One **control plane** watches about 10 Linux servers (cloud or on-premises) and the apps running on them. When something goes wrong (memory above 80%, CPU above 90%, a container crashes, a service fails, errors suddenly spike), the server captures evidence at that moment. The control plane then:

1. pulls that evidence;
2. has the AI investigate it;
3. shows the result as an **organized incident** in the UI, with two ways to fix it.

The engineer chooses a fix and does it, or lets the AI do it once an approver approves. Then the control plane watches whether the fix holds. Nothing runs as root, the AI changes nothing unless someone approves it, and servers need no new open ports.

## The parts and what each one is responsible for

```
 CONTROL PLANE (your machine today, a VM later)        EACH SERVER
 ┌──────────────────────────────────────────┐          ┌───────────────────────────────┐
 │ Puller        Incident engine            │   SSH    │ holmes-node watch  (always on)│
 │ Store         Investigator (AI)          │ ───────► │ holmes-node serve  (per pull) │
 │ UI + logins   Notifications (later)      │  pulls   │                               │
 └──────────────────────────────────────────┘          └───────────────────────────────┘
```

| Part | Runs on | Responsible for | Never does |
|---|---|---|---|
| **Node agent: watcher** (`holmes-node watch`) | Every server, as a non-root user service | Finding apps and their logs; sampling metrics every 10 s; applying the rules; capturing evidence when a rule fires; keeping it locally until pulled; masking secrets before writing anything | Talking to an LLM; opening network ports; changing anything on the server |
| **Node agent: server side of the connection** (`holmes-node serve`) | Every server, started by each SSH pull | Answering the control plane: inventory, new signals, evidence, log tails, allow-listed read-only commands; enforcing the server's own path policy and command allow-list; carrying out an approved restart only if root allowed that app | Giving a shell; reading credential files; running anything not on its allow-list, even if the control plane asks |
| **Docker gateway** (`holmes-docker-gateway`) | Servers with Docker, as its own user `holmes-gw` | Letting the agent list containers and read their state, logs and exit codes without the `docker` group; restarting only the containers in root's allow file, once per 5 min | Starting, stopping, `exec`, images, or passing environment variables on |
| **Puller** | Control plane | Connecting to each server over SSH (pinned host key); fetching new signals and evidence; checking that servers are reachable; carrying out changes asked for in the UI and the steps an approver approved | Accepting inbound connections; running steps nobody approved |
| **Store** | Control plane | Keeping servers, apps, incidents, reports and evidence in one portable folder (SQLite + files), until someone deletes them | Storing unmasked secrets |
| **Incident engine** | Control plane | Turning signals into incidents: one problem = one incident; grouping related signals; tracking status; reopening recurring problems; raising "server unreachable" | Creating a new incident for every repeat of the same problem |
| **Investigator (AI)** | Control plane | Investigating high and critical incidents automatically, and others when an engineer asks, using the evidence plus live read-only tools on the affected servers; writing a structured report with two fix options; answering questions; preparing the steps for a fix when asked; staying within the spending limits | Running a command; changing anything itself; reading credentials |
| **UI** | Control plane, bound to `127.0.0.1` | Showing the fleet, the apps, the incidents and the reports; acknowledging and resolving; chatting about an incident; recording which fix was done; approving the AI's steps (approvers only); marking noise; asking for rule and log-source changes and new servers, which the puller carries out | Being reachable from the network (use an SSH tunnel); connecting to the servers; holding the LLM key |
| **You (operator)** | | Adding servers; granting optional read groups; allowing restarts per server; reviewing incidents; choosing fixes and doing them, or approving the AI's steps; tuning rules | |

## Features

### 1. Server and app discovery (node agent)

| Feature | Status |
|---|---|
| Finds apps without configuration: systemd services, other users' services, Docker, Podman (rootful and rootless) | ✅ |
| Shows a Podman container started by a systemd unit as one app | ✅ |
| Includes failed services and exited or crashed containers, with exit codes and OOM kills | ✅ |
| Per-app memory, memory limit, CPU, OOM-kill count and memory pressure | ✅ |
| App IDs that survive restarts and redeploys (`docker:<name>`, `systemd:system:<unit>`, …) | ✅ |
| Labels OS services as "system", so only your apps show by default | ✅ |
| Capability report: what the agent can and can't see, and what to grant | ✅ |
| Read-only Docker gateway: containers' names, state, logs and how they stopped (exit codes of the last hour) without the docker group (which is root); environment variables never pass | ✅ |
| Without access to the runtime, containers are named after what runs in them ("redis-server (1a0006948fd9)") | ✅ |
| Host facts: OS, kernel, CPUs, memory, uptime | ✅ |

### 2. Dynamic log discovery (node agent)

| Feature | Status |
|---|---|
| Journal stream per service and per container (journald driver) | ✅ |
| Files from the unit (`StandardOutput=file:`, `LogsDirectory=`) | ✅ |
| Files the app has open (when the agent runs as the same user) | ✅ |
| Log paths in the command line (`--log-file=…`, `-Dlog.path=…`) | ✅ |
| Host folders mounted into containers for logs | ✅ |
| Usual locations (`/var/log/<app>`, `/opt/<app>/logs`, `<working dir>/logs`) | ✅ |
| Container runtime log API | ✅ |
| Folders watched as patterns, so new and rotated files are picked up | ✅ |
| Add or turn off log sources per app from the UI (checked by the server's own policy) | ✅ |

### 3. Detection rules (node agent)

| Signal | Default rule | Severity | Status |
|---|---|---|---|
| Host memory | used > 80% for 2 min (clears below 75% for 5 min) | high | ✅ |
| Host CPU | > 90% for 3 min (clears below 80% for 5 min) | medium | ✅ |
| Memory / I/O pressure | stall time above threshold for a sustained period | high / medium | ✅ |
| Swap | > 80% for 5 min | medium | ✅ |
| Disk space / inodes | > 90% for 1 min, for each filesystem | high | ✅ |
| App near its memory limit | > 90% of its limit for 1 min | high | ✅ |
| App CPU | > 80% of host CPU for 5 min | medium | ✅ |
| OOM kill | immediately (host or app) | critical | ✅ |
| Container died | non-zero exit or OOM | high | ✅ |
| Service failed | unit enters `failed` | high | ✅ |
| App restarted | restart count goes up, unless every exit behind it was clean (a container that exited with code 0, no OOM, and was started again: e.g. a queue worker on a timer); services: every restart | medium | ✅ |
| Restart loop | 3 restarts in 10 min, clean exits included | critical | ✅ |
| Error burst | ≥ 10 error lines/min **and** ≥ 5× the app's usual rate | high | ✅ |
| Thresholds changeable globally and per app; ignore an app | | | ✅ |
| Duration, hysteresis and cooldown on every rule, to prevent flapping | | | ✅ |

### 4. Evidence capture (node agent)

| Feature | Status |
|---|---|
| Captured at the moment a rule fires, before restarts erase it | ✅ |
| The **30 minutes before** the event (host and app metrics) | ✅ |
| The **2 minutes after** the event (logs added later) | ✅ |
| App logs, host warnings and kernel messages (OOM details), top processes, app state | ✅ |
| Secrets masked before writing (passwords, tokens, keys, credentials in URLs, private keys) | ✅ |
| Kept on the server for up to 7 days / 500 MB if the control plane is away | ✅ |

### 5. Connection and security (node agent + control plane)

| Feature | Status |
|---|---|
| Control plane pulls over SSH; no new ports, no hub, works across networks | ✅ |
| The SSH client runs with no user config, only the control plane key, no agent, no forwarding, no passwords | ✅ |
| Plain reasons when a server can't be pulled: unreachable, key refused, host key changed, agent problem, and since when | ✅ |
| Nothing a server sends is trusted: every field checked and capped; evidence file names and sizes checked | ✅ |
| Signals deleted on a server before they were pulled are counted and shown | ✅ |
| SSH key locked to the agent only (`restrict,command=…`): no shell, no forwarding; optional `from=` address limit | ✅ |
| Optional SSH certificate authority (`cert-authority`), no root needed on the server | ✅ server side · 📋 signing |
| Server host keys pinned when a server is added (checked against the fingerprint you give or confirm); `trust` re-pins after a reinstall | ✅ |
| Each server enforces its own read-only command allow-list and file path policy | ✅ |
| The only change the control plane can make on a server: restart an app root listed in `/etc/holmes-node/actions.json` (checked by the agent, and for containers by the Docker gateway too), after an approver approved it | ✅ |
| The control plane names apps, log sources, evidence and tools by id; it never sends a path to read or a command to run | ✅ |
| Every request from the control plane recorded on the server (`audit.log`) | ✅ |
| Config changes from the control plane are validated; a server can refuse them (`"remote_changes": false`) | ✅ |
| Non-root install, upgrade and uninstall in one script: user service with linger, or a system unit with `User=` | ✅ |
| One command from the control plane installs or upgrades the agent with the operator's own login (`./fleet install NAME you@HOST`): creates the agent's user and read-only log groups with sudo, runs the installer as that user, and pins the host key read over the operator's verified login | ✅ |
| Runs on Python 3.7 or newer (Amazon Linux 2, Debian 10, Ubuntu 20.04, RHEL 8 with `python39`, and newer) | ✅ |

### 6. Incidents (control plane)

| Feature | Status |
|---|---|
| One problem = one incident (repeats are counted, not duplicated) | ✅ |
| Related signals grouped (memory pressure → OOM kill → app crash = one incident) | ✅ |
| Statuses: open → investigating → investigated → acknowledged → resolved; reopened if it recurs | ✅ |
| Auto-resolve when the signal clears and stays clear (10 min; 60 min after a one-off event such as an OOM kill) | ✅ |
| "Server unreachable" incident when a server stops answering for 2 min (critical if its host key changed) | ✅ |
| "Nothing is being watched" incident when a server answers but its watcher stopped or never started, closed when it runs again | ✅ |
| Severity, category, server and app on every incident | ✅ |
| Timeline per incident; acknowledge, resolve, delete (with its evidence) | ✅ |
| A server added (or added again under another name) doesn't replay its agent's history: what happened before is kept as signals but opens nothing, except alerts still firing | ✅ |
| Control plane runs as containers (`./fleet start`) with health checks and capped logs; backup and restore to move it | ✅ |

### 7. AI investigation (control plane)

| Feature | Status |
|---|---|
| Automatic investigation of high and critical incidents, once their evidence is in; any other incident on request ("Investigate" in the UI, or `./fleet investigate N`) | ✅ |
| Uses the captured evidence plus live read-only tools on the affected servers (apps, logs, memory, disk, processes, journal, kernel, container state) | ✅ |
| Can look across servers in one investigation (for example app server + database server) | ✅ |
| Looks for earlier occurrences: the server's signal history and past incidents with their AI summaries | ✅ |
| Structured report: summary, root cause with confidence, impact, how to fix it, timeline, evidence, open questions | ✅ |
| **Two ways to fix it** in every report: usually A stops the impact now and B removes the cause; each with steps and exact commands, risk, how to undo it and how to check it worked, plus the AI's pick. You choose, and you do it | ✅ |
| **What was tried**: say which option you did ("I did this", optionally with a note), that you fixed it another way, or what fixed it when you resolve. The control plane watches whether it holds (30 min, and the problem coming back within a day still counts against it) and writes it on the timeline | ✅ |
| **Let the AI do it**: the AI checks the server and turns the chosen option into steps, shown with its note (what it changes, the risk, what is left for you). Nothing runs until an approver (`./fleet user approver NAME`) approves; the steps are checked again then, all together, and again by the agent. Steps are only: holmes-fleet alert settings, and restarting an app the server allows (`./fleet install … --allow-restarts`, root's file, off by default; one restart per app per 5 min). At most 5 steps. The rest is left to the engineer, said plainly | ✅ (agent 0.3.0+; user services 0.3.1+) |
| Safe when things go wrong: steps not approved within an hour expire; an approval the puller couldn't act on within an hour isn't run; an approved plan can be cancelled until it runs; a restart cut short by the control plane stopping is reported, never repeated; options are only taken from the latest report | ✅ |
| The AI is told what was tried on this incident and on similar ones (same server and app, 30 days) and whether it held, so it does not offer a fix that failed as if it were new; a restart is never offered as the way to remove the cause | ✅ |
| Spending limits: one automatic investigation per incident, at most 6 an hour, a daily budget ($10, chat included); 30 LLM calls and 10 minutes per investigation or answer; engineers can always re-run | ✅ |
| The LLM key is only in the investigator container; the puller and the UI never see it | ✅ |
| Chat about an incident, starting from its signals, evidence, report and the earlier messages; the AI can check the servers again (read-only) | ✅ |

### 8. Ask the AI: a partner for the engineer (control plane + node agent)

The engineer finds out what they need about any server or app without logging in to it.

| Feature | Status |
|---|---|
| Ask about the whole fleet, a server, or one app, with no incident needed; from the Ask page, the server page or any app | ✅ |
| The AI looks before it answers, with the same read-only tools as an investigation, across servers when needed; "What I checked" lists its tool calls under each answer | ✅ |
| Conversations with follow-up questions, kept with who asked until someone deletes them; cost counts toward the daily budget (even after a delete), never held back | ✅ |
| Open an incident from a conversation: investigated at once from what was found, two ways to fix it, approval flow; resolved by people only | ✅ |
| Read config files, masked, with line numbers: under /etc and the app folders; find a file by name; a systemd unit with its drop-ins. Never credentials, private keys, .env files, kubeconfigs, VPN secrets or data dumps | ✅ 3k (agent 0.4.0) |
| More for the AI: systemd timers, installed package versions, listening ports with their process | ✅ 3k |
| Network checks on the server itself: is a port open, what a web page answers (status, timings, headers, start of the body), the certificate a port presents and its expiry, connections to a port by the other end, routes. Own addresses only, names never resolved, redirects never followed | ✅ 3k |
| A clear message when a server's agent is too old for a tool, so the AI uses the others and says to update it | ✅ 3k |
| Through the Docker gateway (needs sudo on each server once to update it): environment variable names (never values), files inside a container, Docker disk use | ✅ 3k+ (agent 0.5.0) |
| See it yourself, without the AI: a container's details, its config files, a live log viewer with search, a server's processes, ports, disks, services and timers | ✅ 3l |

### 9. UI (control plane)

| Feature | Status |
|---|---|
| Username/password login (`./fleet user add NAME`); UI only on `127.0.0.1`, reached by SSH tunnel; throttled logins, HttpOnly SameSite cookies, CSRF and DNS-rebinding checks | ✅ |
| **Fleet**: servers, health, live CPU / memory / fullest disk (against the alert rules), last contact, which agents to update | ✅ |
| **Server overview**: CPU, memory, disk and swap now; the last hour of CPU and memory; every local disk; busiest apps; open incidents; system facts | ✅ (agent 0.2.0+) |
| **Apps**: per server, grouped by Compose project, other containers, services and OS services; state, CPU, memory (against its limit), restarts, open incidents; search and "needs a look"; log sources and rules per app | ✅ · 📋 across servers |
| **Incidents**: list with filters (open/resolved/all, severity, server, app) and search | ✅ · 📋 category and time filters |
| **Incident detail**: AI report with the two fix options as cards, evidence (charts around the trigger, logs with errors highlighted), activity timeline, chat | ✅ |
| **Ask the AI**: new question with its scope, the conversations, each conversation with "What I checked" and "Open an incident" | ✅ |
| Fixes from the incident: "I did this", "fixed it another way", what fixed it when resolving; let the AI do it, with the steps, a countdown to approve, approve and cancel | ✅ |
| Acknowledge, resolve, investigate / re-investigate, delete; who did it goes in the timeline | ✅ |
| Mark as noise: the incident is resolved and its alerts stop opening incidents (still recorded, counted; undo any time) | ✅ |
| Edit rules for a server and per app, stop watching an app, edit log sources; who changed what is listed | ✅ |
| Add a server (compare its host key fingerprint first) and remove one | ✅ |
| Each server's **System** tab: processes (live, sort, filter), ports (who is connected, local checks), disks (what takes the space, Docker's disk use), services, timers, the journal (unit, level, search, live), files (browse, read, find) | ✅ 3l |
| A page per app: its setup (image, command, limits, ports, mounts, health, environment variable names) or the service's status; live logs with search and errors only; its files, or its unit file and the config files it names; its alerts, log sources and incidents | ✅ 3l |
| Every server in the sidebar with its state and open incidents; pages, tabs and views in the address (Back and links work) | ✅ 3l |
| Search (Ctrl K): any server, app or incident; "nginx logs" and "web-01 disks" go straight there | ✅ 3m |
| The incident page answers first: what happened, why, impact, then the recommended fix; the rest is one click away, with links to the app's live logs and setup | ✅ 3m |
| Each incident row says what happened and where it stands; each fact in one place; a short confirmation after every action | ✅ 3m |
| Each server's **Settings** tab: alert rules, muted alerts, changes made from the UI, the agent's version, what it can't see and how to grant it, which apps the AI may restart | ✅ |
| Works with the keyboard; follows the system's light or dark setting; works on a phone | ✅ |
| Overview: open incidents, incidents per day, noisiest apps, time to resolve | 💤 |

### 10. Later

| Feature | Status |
|---|---|
| Slack / email / webhook notifications for high-severity incidents | 💤 |
| mTLS transport for places where SSH isn't allowed | 💤 |
| Kubernetes clusters | 💤 |
| SSO login | 💤 |
| Post-incident report export | 💤 |

## What it never does

- **Change anything on a server you didn't allow.** It never kills, deletes or edits files. Fixes are offered to you as two options, and you run them, or let the AI run them once an approver approves. The AI can then change holmes-fleet's own alert settings, and restart only the apps root allowed on that server (none unless you ran `./fleet install … --allow-restarts`). It never writes a command that runs.
- **Run as root**, or ask for root beyond the one-time install of a user and groups.
- **Read credentials:** `/etc/shadow`, SSH keys, `.env` files, private keys and cloud credentials are refused by the server itself.
- **Send unmasked secrets** to the control plane or the LLM.
- **Expose a network port** on the servers or the control plane.

## Decisions

| Question | Decision |
|---|---|
| Detection defaults (including error burst: ≥ 10 errors/min and ≥ 5× the usual rate) | Keep the defaults above |
| Retention on the control plane | **Incidents, reports and evidence are kept until someone deletes them.** Nothing expires automatically; delete is in the UI and the CLI. The servers' local spool is still capped (7 days / 500 MB), because it is only a buffer until the control plane pulls |
| AI investigation | **Automatic only for high and critical incidents.** Medium and low incidents are recorded with their evidence, and an engineer can start an investigation on any incident with one click |
| Where the UI runs | **Only on the control plane.** Servers run only the agent, with no UI and no web server |
| Fixes | **The engineer decides.** Every report offers two ways; the engineer does one, or asks the AI to. The AI's steps run only after a named approver approves them (`./fleet user approver NAME`) |
| LLM | Any LiteLLM model; free models (Gemini) are enough |
| Ask the AI (2026-12-30) | Conversations are kept until someone deletes them. The AI may read config files (masked, credential files always refused). Network checks run from a server to that server only: no outbound calls |
