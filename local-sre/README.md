# The local assistant (one machine)

> To watch several servers from one place, with incidents, AI reports and fixes, use
> **Holmes Fleet**: see the [README](../README.md) and the [operator guide](FLEET_GUIDE.md).
> This page is about the chat assistant for a single machine.

A web UI plus an AI agent, both in Docker, that investigates **this machine** when you ask it
(for one server, see [PRODUCTION.md](PRODUCTION.md)):
processes, CPU/memory/IO pressure, disks, systemd services, the system journal, the network
path (interfaces, DNS, gateway, traceroute, TLS, HTTP) and Docker containers. It uses
read-only tools, and anything outside the allow list needs your approval in the UI.

## Quick start

Everything is in the repo-root `docker-compose.yaml`, configured by the repo-root `.env`.
From the repo root:

```bash
cp .env.example .env            # first time only: set OPENROUTER_API_KEY (or another key) and MODEL
docker compose up -d --build    # later: just `docker compose up -d`
```

Open **http://127.0.0.1:8088** (agent API on 5050). Both bind to `127.0.0.1` only. If 8088 is
taken, set `UI_PORT` in `.env` and run `docker compose up -d`.

`local-sre/setup.sh` is optional. On another machine it fills `DOCKER_GID` and `JOURNAL_GID`
in `.env`, and it copies `~/.kube/config` to `local-sre/.kube/config` so the Kubernetes tools
can read it. Re-run it after your kubeconfig changes.

### Changing the model

Edit `MODEL` (and the matching API key) in `.env`, then `docker compose up -d`. You don't need
to rebuild. Any LiteLLM model id works, for example `openrouter/anthropic/claude-sonnet-4.5`,
`anthropic/claude-sonnet-4-5-20250929` with `ANTHROPIC_API_KEY`, or `gpt-4.1` with `OPENAI_API_KEY`.
OpenRouter's `thinkingmachines/inkling*:free` models refuse requests from anything that isn't one
of their listed apps (HTTP 403), so use the paid `thinkingmachines/inkling` if you want Inkling.

## Layout

| Path | What it is |
|---|---|
| `../docker-compose.yaml` | `agent` and `ui` services, the only compose file |
| `../.env.example` → `../.env` | API key, model, ports, host group IDs (`.env` is gitignored) |
| `setup.sh` | Optional. Fills group IDs in `.env` and copies `~/.kube/config` to `.kube/config` |
| `agent.Dockerfile` | Debian image with Holmes, kubectl, docker CLI, iproute2, dig, mtr, systemctl/journalctl |
| `config.yaml` | Enabled toolsets and the bash allow/deny list |
| `toolsets/local_machine.yaml` | `local/system`, `local/services`, `local/network`, `local/docker` tools |
| `ui/` | Preact + Vite app, served by unprivileged nginx, which also proxies `/api` to the agent |
| `run.sh` | Runs the agent natively instead (no Docker), using `config.yaml` |
| `../docker-compose.prod.yaml` | Production / internal-server stack. See [PRODUCTION.md](PRODUCTION.md) |
| `config.prod.yaml` | Agent config for the production stack (same allow list, no `internet` toolset) |
| `server-setup.sh` | Production setup: keys, UI users, group IDs, read-only kubeconfig |
| `k8s/holmes-readonly-rbac.yaml` | Read-only Kubernetes identity (no Secrets) for the production stack |
| `UPSTREAM.md` | Every file this repository adds to or changes in HolmesGPT |

**Holmes Fleet** files, for reference:

| Path | What it is |
|---|---|
| `FLEET_GUIDE.md` | Operator guide: setup, adding servers, going live, daily use, AI fixes, troubleshooting |
| `FLEET_FEATURES.md` | Features, what each part does and never does, and status |
| `FLEET_PLAN.md` | Design and build phases |
| `../holmes_fleet/` | Control plane: servers, SSH puller, incidents, fixes and plans, store, AI investigator and chat, UI server and logins (`../fleet` runs it in containers; AI settings in `../fleet.env`) |
| `fleet-ui/` | Fleet UI (Preact + Vite). Built into the fleet image; `npm run dev` for live reload against a running `holmes-fleet ui` |
| `fleet.Dockerfile` | Image for the control plane: puller, investigator and UI (used by `../docker-compose.fleet.yaml`) |
| `fleet-install.sh` | `./fleet install`: installs or upgrades the agent on a server and adds it |
| `../holmes_node/` | Server agent: non-root discovery, detection, evidence capture, the Docker gateway, allowed restarts and the SSH endpoint for the control plane (`python3 -m holmes_node`) |

Edits to `config.yaml` or `toolsets/` take effect on `docker compose restart agent` from the repo root (they are mounted).
UI or agent code changes need `docker compose up -d --build`.

## How the agent sees the host

| Need | How |
|---|---|
| Real interfaces, routes, sockets | `network_mode: host` |
| Host processes | `pid: host` |
| Disk usage, OS identity | host `/` mounted read-only at `/host` |
| Service status | host D-Bus socket. Writes are refused by the host's polkit |
| Full system journal | `/var/log/journal` read-only and the `systemd-journal` group |
| Containers | `/var/run/docker.sock` and the `docker` group |
| ping / mtr | `NET_RAW` capability only |

The agent runs as `nobody` (the host D-Bus only accepts users that exist on the host; very
large domain UIDs are also rejected by Docker), with all other capabilities dropped and a
read-only root filesystem. It runs with `apparmor=unconfined` because Docker's default profile
blocks D-Bus. **The docker socket is root-equivalent**: the tools only read through it,
but any bash command you approve in the UI runs with that access, so read approvals carefully.

## Performance

- About 22 KB gzipped on the critical path (16.8 KB JS + 4.7 KB CSS). The Markdown renderer and
  sanitizer (24 KB) load when the browser is idle.
- Assets are pre-gzipped at build time and cached as immutable. `index.html` is revalidated.
- Responses stream over SSE with nginx buffering off, so each tool call appears as it happens.
- Tool output is only added to the page when you expand it. Past turns use
  `content-visibility: auto`. History lives in IndexedDB (async, no 5 MB localStorage limit).

## Known limits

- User-session systemd units (`systemctl --user`) aren't visible from the container. Run
  `./run.sh` natively if you need them.
- Socket owner process names (`ss -p`) only show for processes the agent's user owns.
- Kubernetes tools use the copied `.kube/config`. Re-run `./setup.sh` after it changes.
- Holmes forwards request headers to tools and refuses script tools if any header contains a
  shell metacharacter. nginx forwards only `Content-Type`, and the agent blocks the common headers
  for direct API calls.
