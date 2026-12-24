# Running the Holmes SRE agent on production and internal servers

`docker-compose.prod.yaml` runs the agent on a server so your SRE team can ask it about that
server: why it's slow, why a service or container keeps dying, what filled the disk, whether
the nightly job ran, why a host can't be reached. It's the same agent and tools as the
workstation stack (`docker-compose.yaml`), with the access and blast radius tightened for
machines that run real workloads.

One agent runs **per server** and investigates the server it runs on. There's no central
agent that reaches into other machines.

> To watch many servers from one place instead, with incidents opened on their own, AI reports
> and fixes, use **Holmes Fleet**: see the [README](../README.md) and the
> [operator guide](FLEET_GUIDE.md). It installs a small non-root agent on each server and needs
> no Docker there.

## What's different from the workstation stack

| | Workstation (`docker-compose.yaml`) | Server (`docker-compose.prod.yaml`) |
|---|---|---|
| Docker access | Raw `/var/run/docker.sock` (root-equivalent) | Read-only proxy: list, inspect, logs, stats, top. No exec, run, stop, file copy or any write |
| Agent API (`127.0.0.1:5050`) | Open to anyone on the host | Requires `HOLMES_API_KEY`; only the UI's nginx has it |
| UI (`127.0.0.1:8088`) | Open to anyone on the host | Login required (one account per person) |
| Who asked what | Not recorded | One JSON audit line per API call with the UI user, in `docker compose logs ui` |
| Resources | Unlimited | 1 CPU, 2 GB, 512 PIDs, low CPU weight, killed first on OOM (all configurable) |
| Logs | Text, unrotated | JSON, rotated at 20 MB × 5 |
| Pending approvals after restart | Lost | Kept (`HOLMES_APPROVAL_SIGNING_KEY`) |
| `internet` toolset (fetch any URL) | On | Off |
| Agent's own keys (LLM key, API key, signing key, kubeconfig token) | Kept out of tools' environment and redacted from tool output | Same |
| Journal directory missing on host | Docker creates `/var/log/journal` (journald then persists logs) | An empty directory is mounted instead; journald settings untouched |
| Kubernetes | Your copied kubeconfig | A read-only service account that can't read Secrets (optional) |

Both stacks bind to `127.0.0.1` only. You reach the UI through an SSH tunnel.

## Requirements

- Linux with systemd (Ubuntu 22.04+, Debian 12, RHEL 9 and similar).
- Docker Engine with Compose 2.24 or newer, and your user in the `docker` group.
- Outbound HTTPS to your LLM provider (or a self-hosted model, see below).

## Install on a server

```bash
git clone https://github.com/aaditya-2905/Holmes-agent.git
cd Holmes-agent
./local-sre/server-setup.sh      # checks, keys, group IDs, your UI login (password shown once)
nano .env                        # set the LLM key and MODEL, e.g. GEMINI_API_KEY and MODEL=gemini/gemini-3.5-flash
docker compose up -d --build     # first build takes a few minutes
```

`server-setup.sh` sets `COMPOSE_FILE=docker-compose.prod.yaml` in `.env`, so plain
`docker compose ...` commands in the repo root use the production stack.

Then from your laptop:

```bash
ssh -L 8088:127.0.0.1:8088 you@server
# browse to http://127.0.0.1:8088 and log in
```

## Day-to-day operations

```bash
./local-sre/server-setup.sh add-user alice      # new teammate (or reset a password); prints it once
./local-sre/server-setup.sh remove-user alice
./local-sre/server-setup.sh list-users
docker compose restart ui                       # apply user changes

docker compose logs -f agent                    # questions, tool calls, LLM usage (JSON)
docker compose logs ui | grep ui_user           # audit trail: who called the API and when
docker compose ps                               # health of docker-proxy, agent, ui

git pull && docker compose up -d --build        # upgrade
docker compose restart agent                    # after editing local-sre/config.prod.yaml or toolsets/
./local-sre/server-setup.sh rotate-keys && docker compose up -d
```

Set `AGENT_MEM_LIMIT` and `AGENT_CPUS` in `.env` to change the agent's resource limits.

## Build once, deploy many

Building on every server needs internet access to PyPI, Debian and npm mirrors. To build in
CI or on one machine and only pull on servers, set the image names in `.env`:

```bash
AGENT_IMAGE=registry.example.com/holmes-sre-agent:1.0.0
UI_IMAGE=registry.example.com/holmes-sre-ui:1.0.0
```

```bash
docker compose build && docker compose push      # build host
docker compose pull && docker compose up -d --no-build   # each server
```

Use a version tag, not `latest`, so every server runs the same build.

## Kubernetes (optional)

If the server has access to a cluster, give the agent a read-only identity rather than an admin
kubeconfig. Run this as someone with cluster-admin rights:

```bash
./local-sre/server-setup.sh kubeconfig-from-cluster            # current context
./local-sre/server-setup.sh kubeconfig-from-cluster prod-eu    # or a named context
docker compose restart agent
```

This applies [`k8s/holmes-readonly-rbac.yaml`](k8s/holmes-readonly-rbac.yaml) (get/list/watch,
**no Secrets**). It checks that the new identity can list pods and can't read Secrets, then
installs the kubeconfig so only root and the agent can read it. It uses `sudo` for that one
step. Revoke it with `kubectl delete -f local-sre/k8s/holmes-readonly-rbac.yaml`.

`server-setup.sh kubeconfig [FILE [CONTEXT]]` installs one context of an existing kubeconfig
instead, with certificate files inlined. Contexts that log in through a credential plugin
(`aws eks get-token`, `gke-gcloud-auth-plugin`, `kubelogin`) can't run inside the agent; use
`kubeconfig-from-cluster` for those clusters.

## Where your data goes

Everything a tool returns goes to the LLM provider as part of the conversation: process
lists, journal and container logs, kernel messages, network details, Kubernetes objects. Pick
the provider to match the data:

- **Hosted provider.** Use an account whose terms exclude training on your data (enterprise or
  API terms). Logs can contain customer data and tokens, so treat this like sending logs to any
  SaaS.
- **Self-hosted model.** Any OpenAI-compatible server (vLLM, LiteLLM proxy, Ollama's OpenAI API)
  inside your network:

  ```bash
  MODEL=openai/<model-name-your-server-exposes>
  OPENAI_API_BASE=http://llm.internal:8000/v1
  OPENAI_API_KEY=<token, or any placeholder>
  ```

  Tool calling quality varies a lot between open models. Test with real questions first.

Nothing else leaves the server. Robusta SaaS features and telemetry are off, and chat history
stays in each user's browser.

**Corporate proxy or private CA.** Add `HTTPS_PROXY`, `NO_PROXY=127.0.0.1,localhost` and, for a
private CA, `CERTIFICATE=<base64 of the CA PEM>` to `.env`.

## What the agent can and can't do on the server

It **can** read process lists, `/proc`, world-readable files under `/`, the full system journal,
service status over D-Bus, network state, container metadata and logs, and whatever the
kubeconfig allows. It can ping, trace and send DNS and HTTP checks from the server.

It **can't**:

- start, stop or restart services (the host's polkit refuses for `nobody`);
- change Docker (the proxy refuses every write);
- write to the host filesystem (mounted read-only; the agent runs as `nobody` with one
  capability, `NET_RAW`);
- read files that aren't world-readable (`/etc/shadow`, `~/.ssh`, `0750` home directories);
- read Kubernetes Secrets with the read-only identity.

Bash commands on the allow list in [`config.prod.yaml`](config.prod.yaml) run automatically.
Anything else waits for a person to approve it in the UI. Approved commands run with the
limits above, so an approval can't escalate.

**The agent's own credentials** (`HOLMES_PROTECT_SECRETS=true`, set by the compose file). Tools
run as the same user as the agent, so without this an auto-approved `grep` or `tail` could read
the LLM key from the environment or the token from the kubeconfig and send it to the LLM
provider. With it:

- tools start with an environment that has no `*_KEY`, `*TOKEN*`, `*SECRET*` or `*PASSWORD*`
  variables;
- the agent process is non-dumpable, so `/proc/<agent>/environ` is unreadable to its tools;
- the exact values of those variables and of the kubeconfig's tokens and keys are replaced
  with `[REDACTED]` in every tool result.

If a tool genuinely needs one of those variables (for example AWS keys for an EKS kubeconfig
that runs `aws eks get-token`), list it in `.env`:
`HOLMES_PROTECT_SECRETS_PASSTHROUGH=AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY`. Listed variables
reach the tools, and their values are still redacted from tool output.

`local_scheduled_jobs` also masks passwords, tokens and `user:pass` pairs in crontab lines.

## Known limits and residual risks

- **Prompt injection through logs.** Logs and container output are attacker-influenced text that
  the model reads. The allow list holds only read-only commands, but `dig`, `ping` and the HTTP
  check can reach any host. An injected instruction could, in principle, get a value it saw
  encoded into a DNS lookup. If that matters for a server, remove `dig`, `nslookup`, `host` and
  `ping -c` from the allow list so they need approval.
- **Other services' secrets.** An approved `docker inspect` shows a container's environment
  variables, which often hold secrets. It is never auto-approved. Read approvals before clicking.
  Logs and world-readable config files on the host are sent to the model as they are.
- **Re-encoded kubeconfig reads.** Redaction matches the exact token. An instruction that makes
  the model split or transform the kubeconfig (e.g. `cut -c1-20`, then `cut -c21-40`) could get
  pieces of it past redaction. That's why the kubeconfig should be the read-only identity from
  `kubeconfig-from-cluster`: its token can't read Secrets or change anything.
- **Per-user crontabs** (`/var/spool/cron`) and **user-session systemd units** aren't visible
  from the container.
- **No kubeconfig.** kubectl falls back to `localhost:8080`. If something else listens there,
  the Kubernetes tools report odd errors. Ignore them, or install a kubeconfig.
- **The UI login is HTTP basic auth** behind an SSH tunnel. Don't expose port 8088 beyond
  localhost without putting TLS in front of it.
