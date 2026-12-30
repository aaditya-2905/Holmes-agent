# What this repository adds to HolmesGPT

This repository is [HolmesGPT](https://github.com/HolmesGPT/holmesgpt) at upstream commit
[`49804bde`](https://github.com/HolmesGPT/holmesgpt/commit/49804bde) (2026-10-26), plus the
changes below. Every other file is the upstream code, unchanged, including the rest of `holmes/`,
`helm/`, `docs/` and `tests/`. The same list is in [`NOTICE`](../NOTICE).

## Holmes Fleet

These parts are new and do not change upstream code. The investigator imports HolmesGPT as a
library.

| Path | What it is |
|---|---|
| `holmes_node/`, `tests/holmes_node/` | **The server agent.** It runs as a non-root user and uses only the Python standard library (3.7+). It finds every app (systemd, Docker, Podman) and its logs, samples metrics, applies the alert rules and captures evidence. It answers the control plane over SSH with read-only, allow-listed requests, under its own file policy that refuses credential files: masked config reading, and network checks that connect only to the server's own addresses (`localnet.py`). It also holds the read-only Docker gateway (`docker_gateway.py`), the restarts root allowed (`actions.py`) and its non-root installer (`install.sh`) |
| `holmes_fleet/`, `tests/holmes_fleet/` | **The control plane.** The SSH puller with pinned host keys and the incident engine (grouping, reopening, auto-resolve, unreachable servers). The investigator: HolmesGPT with a toolset that runs read-only tools on the servers, two fix options per report, chat, and conversations about any server or app (`conversations.py`), with the node tools it may call (`nodetools.py`). The UI's looks at a server, run by the puller (`looks.py`). Recording what was tried and whether it held (`fixes.py`), the AI's steps with approval (`plans.py`) and running them (`changes.py`). The UI server and logins (`web.py`, `users.py`), with one portable store (SQLite + evidence files) |
| `local-sre/fleet-ui/` | **The fleet UI** (Preact + Vite + TypeScript): incidents, incident detail (report, fix options, evidence charts and logs, timeline, chat), Ask the AI, servers (overview, apps, a System tab with processes, ports, disks, services, timers, journal and files, settings), a page per app (setup, live logs, files, alerts), alert rules and log sources, approvals |
| `fleet`, `docker-compose.fleet.yaml`, `local-sre/fleet.Dockerfile`, `fleet.env.example` | The control plane as three containers (puller, investigator, UI): `./fleet start`, then `./fleet <command>` or the UI |
| `local-sre/fleet-install.sh` | `./fleet install NAME you@HOST`: installs or upgrades the agent with the operator's own SSH login, sets up the Docker gateway and the allowed restarts, and adds the server |
| `local-sre/FLEET_GUIDE.md`, `FLEET_FEATURES.md`, `FLEET_PLAN.md` | Operator guide, features and responsibilities, design and build phases |

## The local assistant

| Change | Path | What it does |
|---|---|---|
| Added | `local-sre/toolsets/local_machine.yaml` | Four toolsets for the host: `local/system`, `local/services`, `local/network`, `local/docker` (24 tools) |
| Added | `local-sre/config.yaml` | Turns on the local toolsets plus Kubernetes, connectivity and bash, with a read-only bash allow/deny list |
| Added | `local-sre/ui/` | Chat web UI (Preact + Vite) with streamed tool calls, an approval flow, a toolsets panel and local history, served by unprivileged nginx |
| Added | `local-sre/agent.Dockerfile` | Agent image with kubectl, the docker CLI and host-diagnostics tools (`dig`, `mtr`, `iproute2`, `systemctl`, `journalctl`, `sysstat`) |
| Added | `local-sre/setup.sh`, `local-sre/run.sh` | One-time setup (group IDs, kubeconfig), and a way to run the agent without Docker |
| Added | `.env.example` | API key, model, reasoning effort, ports, host group IDs |
| Changed | `docker-compose.yaml` | Replaces upstream's single prebuilt-image service with a hardened `agent` + `ui` stack that can see the host |
| Added | `docker-compose.prod.yaml`, `local-sre/config.prod.yaml`, `local-sre/server-setup.sh`, `local-sre/k8s/`, `local-sre/PRODUCTION.md` | Single-server production stack: read-only Docker socket proxy, API key and UI logins, audit log, resource limits, read-only Kubernetes identity |

## Changes to upstream code

| Change | Path | What it does |
|---|---|---|
| Changed | `holmes/plugins/toolsets/bash/command_arg_rules.py`, `validation.py` | Argument checks for `journalctl` (no `--vacuum-*`, `--rotate`, `--flush`), `ip` (read verbs only, no `-batch`), `dig` (no `-f`/`-k`) and `kubectl config view` (no `--raw`/`--flatten`). This stops the bash allow-list from being used to change the host, read local files or print kubeconfig credentials |
| Added / changed | `holmes/utils/secret_guard.py`, `holmes/core/tools.py`, `holmes/plugins/toolsets/bash/common/bash.py`, `server.py` | Opt-in `HOLMES_PROTECT_SECRETS`. With it, tools run without the agent's credentials in their environment, the server can't be dumped, and its keys and kubeconfig token are redacted from tool output |
| Changed | `.github/workflows/docker-dev-images.yaml` | Outside the upstream repository, builds the images without pushing them (pushing needs upstream's registry) |
| Added | `tests/plugins/toolsets/bash/test_local_sre_bash_rules.py`, `tests/plugins/toolsets/test_local_sre_toolsets.py`, `tests/utils/test_secret_guard.py` | Tests for those checks, for the commands each local config approves automatically, for the toolset scripts and for the production compose file's security settings |
| Replaced | `README.md` | About Holmes Fleet. Upstream's README is [on GitHub](https://github.com/HolmesGPT/holmesgpt#readme) |
