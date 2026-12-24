# Holmes Agent: local SRE assistant

A web UI plus an AI troubleshooting agent that investigates **the machine it runs on**:
processes, CPU/memory/IO pressure, disks, systemd services, the system journal, the network
path (interfaces, DNS, gateway, traceroute, TLS, HTTP) and Docker containers. Ask it "why is
my machine slow?" or "why can't I reach this host?" and it runs read-only checks, then explains
what it found. Any command outside its allow list needs your approval in the UI.

> **Built on [HolmesGPT](https://github.com/HolmesGPT/holmesgpt).** The agent engine, the
> agentic loop, the LLM integration, the Kubernetes and bash toolsets, and the API server all
> come from HolmesGPT, a [CNCF](https://www.cncf.io/) sandbox project originally created by
> [Robusta.Dev](https://robusta.dev) with major contributions from
> [Microsoft](https://microsoft.com/). This repository packages it as a local, single-machine
> SRE assistant. See [Credits and license](#credits-and-license).

## What this fork changes

This repository is HolmesGPT at upstream commit
[`49804bde`](https://github.com/HolmesGPT/holmesgpt/commit/49804bde) (2026-10-26) plus the
changes below. Every other file, including the rest of `holmes/`, `server.py`, `helm/`,
`docs/` and `tests/`, is the upstream code, unmodified.

| Change | Path | What it does |
|---|---|---|
| Added | `local-sre/toolsets/local_machine.yaml` | Four new toolsets for the host: `local/system`, `local/services`, `local/network`, `local/docker` (24 tools) |
| Added | `local-sre/config.yaml` | Enables the local toolsets plus Kubernetes, connectivity and bash, with a read-only bash allow/deny list |
| Added | `local-sre/ui/` | Chat web UI (Preact + Vite) with streamed tool calls, an approval flow, a toolsets panel and local history, served by unprivileged nginx |
| Added | `local-sre/agent.Dockerfile` | Agent image with kubectl, the docker CLI and host-diagnostics tools (`dig`, `mtr`, `iproute2`, `systemctl`, `journalctl`, `sysstat`) |
| Added | `local-sre/setup.sh`, `local-sre/run.sh` | One-time setup (group IDs, kubeconfig) and a way to run the agent without Docker |
| Added | `.env.example` | API key, model, reasoning effort, ports, host group IDs |
| Changed | `holmes/plugins/toolsets/bash/command_arg_rules.py`, `validation.py` | Argument checks for `journalctl` (no `--vacuum-*`, `--rotate`, `--flush`), `ip` (read verbs only, no `-batch`), `dig` (no `-f`/`-k`) and `kubectl config view` (no `--raw`/`--flatten`), so the bash allow-list can't be used to change the host, read local files or print kubeconfig credentials |
| Added | `tests/plugins/toolsets/bash/test_local_sre_bash_rules.py`, `tests/plugins/toolsets/test_local_sre_toolsets.py` | Tests for those checks, for which commands both local configs auto-approve, for the toolset scripts' parameter handling and for the production compose file's security settings |
| Changed | `docker-compose.yaml` | Replaced upstream's single prebuilt-image service with a hardened `agent` + `ui` stack that can see the host |
| Added / changed | `holmes/utils/secret_guard.py`, `holmes/core/tools.py`, `holmes/plugins/toolsets/bash/common/bash.py`, `server.py` | Opt-in `HOLMES_PROTECT_SECRETS`: tools run without the agent's credentials in their environment, the server is non-dumpable, and its keys and kubeconfig token are redacted from tool output. Enabled by both compose files and `run.sh` |
| Added | `docker-compose.prod.yaml`, `local-sre/config.prod.yaml`, `local-sre/server-setup.sh`, `local-sre/k8s/`, `local-sre/PRODUCTION.md` | Production / internal-server stack: read-only Docker socket proxy, API key and UI logins, audit log, resource limits, read-only Kubernetes identity |
| Added | `holmes_node/`, `tests/holmes_node/` | **Fleet node agent.** Runs on each server as a non-root user with only the Python standard library. Finds every app (systemd, Docker, Podman) and where it logs, watches them, captures evidence, and answers the control plane over SSH with read-only, allow-listed requests. Enforces a local path policy that refuses credential files. Non-root installer included. See [Fleet SRE](#fleet-sre) |
| Added | `holmes_fleet/`, `tests/holmes_fleet/` | **Fleet control plane.** Adds servers with pinned host keys, pulls their signals and evidence over SSH, groups them into incidents (dedupe, correlation, reopen, auto-resolve, server unreachable), and keeps everything in one portable store (SQLite + files). The investigator runs Holmes on high and critical incidents (and any an engineer asks for), with read-only tools on the servers, stores a structured report, and answers questions about an incident. A small web server (standard library only) serves the UI and its API, with username/password logins. Rule and log-source changes and new servers asked for in the UI are carried out by the puller; incidents can be marked as noise |
| Added | `local-sre/fleet-ui/` | **Fleet UI** (Preact): incidents with filters and search, incident detail (AI report, chat, evidence with charts and highlighted logs, timeline), servers and their apps, what each agent can't see and how to grant it; alert rules per server and per app, log sources, mark as noise, add and remove servers |
| Added | `fleet`, `docker-compose.fleet.yaml`, `local-sre/fleet.Dockerfile`, `fleet.env.example` | The control plane as three containers (puller, investigator, UI): `./fleet start`, then `./fleet <command>` or the UI |
| Added | `local-sre/FLEET_PLAN.md`, `local-sre/FLEET_FEATURES.md` | Design, build phases, features and responsibilities for the fleet setup |
| Replaced | `README.md` | This file. Upstream's README is [on GitHub](https://github.com/HolmesGPT/holmesgpt#readme) |

### The local toolsets

| Toolset | Tools |
|---|---|
| `local/system` | system overview, top processes, process details, CPU/memory/IO pressure, disk usage |
| `local/services` | failed services, service status, service logs, journal errors, kernel events (OOM kills, disk/hardware errors), boot history, scheduled jobs (timers, cron) |
| `local/network` | network overview, ping, traceroute, DNS lookup, listening ports, connections, HTTP check, TLS check, interface stats |
| `local/docker` | containers, container details, container logs |

## Requirements

- **Linux with systemd** (for example Ubuntu 22.04+). The agent reads the host's journal,
  D-Bus, processes and network directly, so it does not work under Docker Desktop on macOS
  or Windows.
- Docker Engine with Compose v2 (`docker compose version`), and your user in the `docker` group.
- An LLM API key: Gemini, OpenRouter, Anthropic or OpenAI.

## Setup

```bash
git clone https://github.com/aaditya-2905/Holmes-agent.git
cd Holmes-agent
./local-sre/setup.sh          # creates .env, fills this machine's group IDs, copies ~/.kube/config if present
nano .env                     # set GEMINI_API_KEY (or another key) and MODEL
docker compose up -d --build  # first build takes a few minutes
```

Then open **http://127.0.0.1:8088** (or the `UI_PORT` you set in `.env`). The agent API
listens on `127.0.0.1:5050`. Both bind to localhost only.

If the port is already taken (`bind() ... Address in use` in `docker compose logs ui`),
change `UI_PORT` in `.env` and run `docker compose up -d`.

## Running on servers (production / internal)

For servers that run real workloads, use the production stack instead. It reaches Docker through
a read-only proxy instead of the root-equivalent socket, requires a login for the UI and an API
key for the agent, logs who asked what, and caps the agent's CPU and memory:

```bash
./local-sre/server-setup.sh       # keys, group IDs, your UI login; switches `docker compose` to the prod stack
nano .env                         # LLM key and MODEL
docker compose up -d --build
ssh -L 8088:127.0.0.1:8088 you@server   # from your laptop, then open http://127.0.0.1:8088
```

[`local-sre/PRODUCTION.md`](local-sre/PRODUCTION.md) covers users, Kubernetes access, self-hosted
models, building images once for many servers, and exactly what the agent can and can't do.

## Fleet SRE

The next step turns this from an assistant you ask into an SRE that watches your servers and opens
incidents on its own. One **control plane** (the AI, the incidents and the UI) watches about 10
Linux servers, cloud or on-premises:

- **On each server**, a small non-root agent (`holmes_node`) finds the apps and their logs. It
  samples memory, CPU, disk and pressure, and watches for crashes, OOM kills, failed services and
  error bursts. When a rule fires, it captures the evidence right away.
- **The control plane** pulls that evidence over SSH: no new open ports and no hub, and the SSH key
  can only run the agent. The AI investigates, and the result appears in the UI as an organized
  incident with a report.
- **Each server enforces its own read-only policy**, so a compromised control plane still can't
  change a server or read its credentials.

What works today: the server agent, and a control plane that pulls from the servers, turns what
they detect into incidents, has the AI investigate them, and shows it all in a web UI where you can
also ask the AI about an incident, tune the alert rules, mark noise and add servers. One command
installs the agent on a server and adds it. Notifications (Slack, email) are planned for later.

### Quick start

**1. Start the control plane** (on your machine; needs only Docker). For the AI investigations, put
the model and your API key in `fleet.env` first (you can also add it later and start again):

```bash
cp fleet.env.example fleet.env   # set MODEL and e.g. ANTHROPIC_API_KEY
./fleet start                    # the first build takes a few minutes
./fleet user add alice           # a login for the UI (asks for a password)
```

Then open **http://127.0.0.1:8090**. The UI listens on this machine's loopback address only. From
another machine, tunnel to it: `ssh -L 8090:127.0.0.1:8090 you@control-plane`, then open the same
address there. Another port: `FLEET_UI_PORT=9000 ./fleet start`.

**2. Install the agent on each server and add it**: one command from the control plane, with your
own SSH login to the server (your keys, your `~/.ssh/config`) and sudo there:

```bash
./fleet install web-01 you@10.0.0.5          # another SSH port: you@10.0.0.5:2222
```

It creates the user `holmes` if it is missing (no password; shell `/bin/sh`) and adds it to the
read-only log groups `systemd-journal` and `adm`. It lets that user run services at boot, copies
`holmes_node` over and runs its installer **as `holmes`, never as root**. The installer starts the
watcher and adds the control plane's key, locked so it can only run `holmes-node serve`: no shell, no
port forwarding. Then the server is added: its host key fingerprint is read over your own login (which
your SSH has already verified), so there is nothing to compare by hand. Options: `--user NAME` for
another agent user, `--from 203.0.113.7` to accept the control plane's key only from its address,
`--address holmes@NAME` when the control plane reaches the server by another name than you do (a Host
alias, a jump host). See `./fleet install --help`.

**Docker on the server**: the `docker` group is as powerful as root, so the agent's user is never in it.
Where Docker runs, `./fleet install` sets up the **read-only Docker gateway** instead: a small service,
`holmes-docker-gateway`, that runs as its own user and lets the agent only list containers and read
their state and logs, and restart the containers you allowed with `--allow-restarts` (none
otherwise). Starting, stopping, `exec`, images and everything else are refused, and
environment variables (which often hold passwords) never leave it. If the agent's user was in the
`docker` group, the installer takes it out. Skip the gateway with `--no-docker-gateway`: the agent then
still watches each container's memory and CPU, and names it after what runs in it ("redis-server
(1a0006948fd9)"). Remove the gateway with `sudo systemctl disable --now holmes-docker-gateway.socket
holmes-docker-gateway.service`, then delete `/etc/systemd/system/holmes-docker-gateway.*`,
`/usr/local/lib/holmes-docker-gateway` and the user `holmes-gw`.

**Upgrade** the agent the same way: pull the new code here, then run the same `./fleet install` for
each server; its settings, data and pinned key are kept. Remove it on the server with
`sh ~/.local/share/holmes-node/lib/holmes_node/install.sh --uninstall` as `holmes`.

Without sudo on the server, or to do it by hand: as the user that runs the agent,

```bash
./fleet key                                   # shows: sh holmes_node/install.sh --key "ssh-ed25519 ..."
scp -r holmes_node holmes@10.0.0.5:
ssh holmes@10.0.0.5 'sh holmes_node/install.sh --key "ssh-ed25519 AAAA... holmes-control-plane"'
./fleet add web-01 holmes@10.0.0.5            # or in the UI under Servers
```

`add` (and **Servers → Add a server** in the UI) shows the server's host key fingerprint: compare it
with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server before it is pinned.

Servers need Linux with systemd, `sshd`, and Python 3.7 or newer (`python3`; on RHEL/Rocky/Alma 8
also `python39`). If the agent's watcher ever stops, or never started (for example the user can't run
services at boot), the control plane opens a **"nothing is being watched"** incident for that server
and closes it when the watcher runs again, so a silent server never looks like a healthy one.

### Going live: checklist

1. **Control plane host**: a machine or small VM that stays on (2 CPUs, 2 GB RAM, disk for the
   evidence, which is kept until deleted), with outgoing SSH to every server and HTTPS to your LLM
   provider. Nothing connects to it.
2. `cp fleet.env.example fleet.env`: set `MODEL` and the API key; adjust the spending limits
   (`FLEET_AI_*`) if you want. Then `./fleet start` and `./fleet user add NAME` for each engineer.
3. `./fleet install NAME you@HOST` for each server. Add `--from <control plane address>` where
   the control plane has a fixed address.
4. Check `./fleet`: every server `ok`, watcher `running`, no "nothing is being watched" incidents.
   On each server's page in the UI, **What the agent can't see** lists anything still missing, with
   what to do about it.
5. **Backups**: everything is in one Docker volume. Back it up daily, e.g. with cron:
   `0 3 * * * cd /path/to/Holmes-agent && ./fleet backup /backups/fleet-$(date +\%a).tar.gz`
   (keeps a week; the file contains the control plane's SSH key, so keep it private). To move the
   control plane: `./fleet backup`, copy the file, `./fleet restore FILE` on the new host.
6. **Watch the control plane too**, so a full disk or memory trouble there opens an incident like on
   any other server: `./fleet install control you@localhost --address holmes@host.docker.internal`
   (the containers reach their host by that name).

### Every day

In the UI: **Incidents** lists what is open, most severe first, with the AI's one-line summary. Open
one for the AI report, its evidence (metrics as charts around the moment the rule fired, logs with
the errors highlighted), the timeline, and buttons to acknowledge, resolve, investigate (again) or
delete it. **Ask the AI** below the report answers questions about that incident; it can check the
servers again, read-only. **Servers** shows each server's state, its apps with their log sources,
and what its agent can't see with the exact permission to grant.

Tuning, all in the UI: an incident that never matters can be **marked as noise**: its alerts are still
recorded but open no incidents (undo any time). On a server's page, **Alert rules** changes when an
alert fires for the whole server ("memory above 85% for 3 minutes"); select an app to change a rule
for that app only, stop watching it, turn off one of its log sources or add a log file the agent
didn't find. The control plane sends each change to the server, which checks it again against its
own policy; a server can refuse all changes with `"remote_changes": false` in its config file.

The same from the command line:

```bash
./fleet                  # every server at a glance, open incidents
./fleet incidents --all  # also the resolved ones
./fleet incident 3       # one incident: the AI report, what happened when, its evidence files
./fleet investigate 3    # have the AI investigate it now (or again)
./fleet ack 3            # someone is on it
./fleet resolve 3        # fixed (it reopens if the problem comes back)
./fleet logs             # what the control plane is doing (./fleet logs ui: only the UI)
./fleet user list        # UI logins (user add / password / remove NAME)
./fleet help             # every command
```

One problem is one incident: repeats are counted, and related signals on a server (memory high →
OOM kill → crash) are grouped. Incidents close on their own once everything has cleared and stayed
quiet, and reopen if the problem returns within a day. A server that stops answering becomes a
"server can't be reached" incident. Nothing is deleted until you delete it (`./fleet delete 3`).

**The AI investigation.** High and critical incidents are investigated automatically, once each, a few
minutes after they open (when the logs from after the event are in). Any other incident is
investigated when you ask: `./fleet investigate N`. The AI starts from the captured evidence,
then checks the servers live with the same read-only tools the agent allows (app list, logs, memory,
disk, processes, journal, kernel messages...), and looks for earlier occurrences. The report has a
summary, the root cause with a confidence, the impact, two ways to fix it (usually A stops the
impact now and B removes the cause, each with its commands, risk, undo and check), a timeline, the
evidence and open questions. You choose and do it yourself; then say which one you did ("I did
this"), and the control plane watches whether it holds. The next investigation of this problem is
told what was tried and how it went, so a fix that didn't hold isn't offered again as new. Only the
investigator container holds the API key. Read its commands before you run them: it wrote them after
reading your servers' logs.

**Letting the AI do it.** On an option, **Let the AI do it**: the AI checks the server and prepares
the steps, which you see with its note (what it changes, the risk, what is left for you). Nothing runs
until an approver clicks **Approve and run**; then the agent runs exactly those steps, and the fix is
watched like one you did. There are only two kinds of step: changing holmes-fleet's own alert settings
on the server, and restarting an app the server allows. Anything else (editing a file, raising a
limit in a compose file) the AI leaves to you and says so. Approvers: `./fleet user approver NAME`
(`--off` to undo; `./fleet user list` shows them). Restarts are off on every server until you allow
them there, with sudo, in a file the agent's user can't change (`/etc/holmes-node/actions.json`):
`./fleet install NAME you@HOST --allow-restarts containers` (or names: `lawflow-queue-1,nginx.service`;
`--no-restarts` takes it back). Containers are restarted through the Docker gateway, which checks that
file itself; services through `systemctl`, which a polkit rule allows the agent's user for the listed
ones only (polkit 0.106+). One restart of an app per 5 minutes, whatever is asked.
Limits, in `fleet.env`: at most 6 automatic investigations an hour and $10 a day (the others wait
while their incident is open), 30 LLM calls and 10 minutes per investigation or answer. What you
ask in the UI is never held back, but its cost counts toward the $10.

**Moving the control plane** to another machine: `./fleet backup` there, then on the new machine
`./fleet restore holmes-fleet-backup-....tar.gz` and `./fleet start`. The backup contains the
control plane's SSH key, so keep it private.

**Why the agent is not a container:** to see every app it needs the host's processes, cgroups and
journal. In a container that means host PID namespace and the Docker socket, which is root on the
server. As a plain non-root install it sees what it needs and nothing else.

Without Docker, the same commands work as `python3 -m holmes_fleet ...` (data in
`~/.local/share/holmes-fleet`), the investigator runs as `python3 -m holmes_fleet.investigator`
(with Holmes installed, and `MODEL` plus the API key in its environment), the UI as
`python3 -m holmes_fleet ui` (after `npm ci && npm run build` in `local-sre/fleet-ui`), and on a server `python3 -m holmes_node` shows what the agent sees:
its apps (`inventory`), what it detected (`signals`), and whether it is watching.

- [`local-sre/FLEET_FEATURES.md`](local-sre/FLEET_FEATURES.md): every planned feature, which
  part is responsible for what, and the status of each.
- [`local-sre/FLEET_PLAN.md`](local-sre/FLEET_PLAN.md): the design and the build phases.

## Everyday use

```bash
docker compose up -d          # start (also after editing .env)
docker compose down           # stop
docker compose logs -f agent  # watch what the agent is doing
docker compose up -d --build  # after changing code in holmes/ or local-sre/ui/
docker compose restart agent  # after changing local-sre/config.yaml or local-sre/toolsets/
```

## Model and speed

Set these in `.env`:

```
GEMINI_API_KEY=...
MODEL=gemini/gemini-3.5-flash
REASONING_EFFORT=low          # low = fastest; medium/high think more per step
```

With these settings a full "why is my machine slow" investigation takes about 35 seconds.
Any LiteLLM model id works, for example `openrouter/<provider>/<model>` with
`OPENROUTER_API_KEY`, or `anthropic/claude-sonnet-4-5-20250929` with `ANTHROPIC_API_KEY`.
You don't need to rebuild after changing the model. Free OpenRouter models are capped at
50 requests a day, and each investigation uses 3–6.

## Security model

The agent container runs as `nobody` with a read-only root filesystem and every capability
dropped except `NET_RAW` (for ping and mtr). It sees the host through host networking, the
host PID namespace, a read-only mount of `/`, the journal, and the D-Bus socket, where the
host's polkit refuses service start/stop/restart.

**The Docker socket is root-equivalent.** The built-in tools only read through it, but any
bash command you approve in the UI runs with that access, so read approvals carefully.

[`local-sre/README.md`](local-sre/README.md) covers the layout, exactly how the agent sees the
host, UI performance details and known limits.

## Credits and license

Almost all of the code in this repository is
[HolmesGPT](https://github.com/HolmesGPT/holmesgpt), written by the HolmesGPT maintainers and
contributors (see [`MAINTAINERS.md`](MAINTAINERS.md)). HolmesGPT is a Cloud Native Computing
Foundation sandbox project, originally created by Robusta.Dev, with major contributions from
Microsoft. Thank you to everyone who built it.

- HolmesGPT docs: https://holmesgpt.dev/ (also in this repo under `docs/`)
- HolmesGPT source: https://github.com/HolmesGPT/holmesgpt

HolmesGPT is licensed under the Apache License 2.0, and so is this fork. See
[`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). The changes listed in
[What this fork changes](#what-this-fork-changes) are ours; any bugs in them are ours too,
so please report them here rather than upstream.
