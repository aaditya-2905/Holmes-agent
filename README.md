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
| Added | `holmes_node/`, `tests/holmes_node/` | **Fleet node agent (in development).** Runs on each server as a non-root user with only the Python standard library. Finds every app (systemd, Docker, Podman) and where it logs, watches them, captures evidence, and answers the control plane over SSH with read-only, allow-listed requests. Enforces a local path policy that refuses credential files. Non-root installer included. See [Fleet SRE](#fleet-sre-in-development) |
| Added | `holmes_fleet/`, `tests/holmes_fleet/` | **Fleet control plane (in development).** Adds servers with pinned host keys, pulls their signals and evidence over SSH, and keeps everything in one portable folder (SQLite + files) |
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

## Fleet SRE (in development)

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

What works today: the whole server side (discovery, detection, evidence capture, the SSH
endpoint, the installer) and the first part of the control plane (adding servers and pulling). Try it on any Linux machine, without root and without configuration:

```bash
python3 -m holmes_node                # what's going on: watcher, open alerts, last 24 hours
python3 -m holmes_node inventory      # apps, their logs, and the exact commands to grant missing access
python3 -m holmes_node inventory api  # one app in detail
python3 -m holmes_node watch          # start watching (Ctrl+C to stop)
python3 -m holmes_node signals        # everything it has detected
```

Every command prints for people; add `--json` for machines.

To install it on a server, copy the `holmes_node` folder there and run the installer as the user
that should run it (never root; a dedicated `holmes` user with shell `/bin/sh` is best):

```bash
scp -r holmes_node holmes@web-01:
ssh holmes@web-01 sh holmes_node/install.sh --key "ssh-ed25519 AAAA... control-plane"
```

The installer starts the watcher as a service and adds the control plane's key, locked so that it can only
run `holmes-node serve`: no shell, no port forwarding. If the user can't run services at boot, it
prints the one `sudo` command an admin needs to run. Upgrade by running it again; remove with
`--uninstall`.

On the control plane (your machine for now), add the server and keep pulling:

```bash
python3 -m holmes_fleet add web-01 holmes@10.0.0.5   # shows the host key fingerprint to confirm, then pins it
python3 -m holmes_fleet key                          # the key to pass to install.sh --key
python3 -m holmes_fleet run                          # pull every 30 s (Ctrl+C to stop)
python3 -m holmes_fleet                              # every server at a glance, open alerts
python3 -m holmes_fleet signals                      # everything detected; show <id> for one, with its evidence
```

Everything the control plane keeps is in one folder (`~/.local/share/holmes-fleet`, or
`$HOLMES_FLEET_HOME`): copy it to move the control plane.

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
