# Holmes Fleet

**An AI SRE for your Linux servers.** It watches every server and every app on it. When something
goes wrong, it captures the evidence at that moment and opens an incident. An AI investigates the
incident and writes a report. The report gives two ways to fix the problem: you can do the fix
yourself, or let the AI do it once you approve.

Everything is self-hosted. One control plane, on your PC or a small VM, watches about ten servers,
in the cloud or on-premises. **Nothing runs as root, the servers need no new open ports, and the AI
can't change anything you haven't approved.**

```
  memory at 92% on web-01 ──► evidence captured ──► incident opened ──► AI report ──► fix, watched
        (the server)            (the server)          (control plane)     (2 options)    (you, or the AI
                                                                                          with approval)
```

---

## What it does

**1. Detects problems as they happen.** A small agent on each server finds the apps by itself:
systemd services, Docker and Podman containers, user services, and where each one logs. It samples
the host and every app every 10 seconds and alerts on:

| | Default rule |
|---|---|
| Host memory | above 80% for 2 min |
| Host CPU | above 90% for 3 min |
| Disk space or inodes | above 90% |
| App near its memory limit | above 90% of the limit |
| OOM kill | immediately |
| Container died, service failed | a non-zero exit, an OOM, or a unit that has `failed` |
| Restarts, restart loops | an app restarted (not a container's clean restart); 3 restarts in 10 min |
| Error burst | 10+ error lines a minute **and** 5× the app's usual rate |
| Memory and I/O pressure, swap | sustained stalls; swap above 80% |

You can change any rule for the whole server or for one app, or stop watching an app.

**2. Captures the evidence before it's gone.** When a rule fires, the server saves the 30 minutes
before the event and the 2 minutes after it:

- host and app metrics;
- the app's logs, host warnings and kernel messages;
- the top processes.

It saves this right away, before a restart wipes it, and masks passwords, tokens and keys first.

**3. Keeps incidents organized.** One problem is one incident, and repeats are counted rather than
duplicated. Related signals are grouped into one incident: memory pressure, then an OOM kill, then
a crash. An incident closes once everything has stayed quiet, and reopens if the problem returns
within a day. A server that stops answering, or whose agent stopped watching, gets an incident too,
so a silent server never looks healthy. Nothing is deleted until you delete it.

**4. Investigates with AI.** High and critical incidents are investigated automatically, and any
other incident is investigated when you ask. The AI starts from the evidence. It checks the server
live with read-only tools (logs, memory, disks, processes, journal, containers, config files, its own
ports) and looks for
earlier occurrences. Then it writes a report:

- a summary;
- the root cause, with how confident it is;
- the impact;
- **two ways to fix it**: usually **A** stops the impact now and **B** removes the cause. Each
  option has its commands, risk, how to undo it and how to check it worked;
- a timeline, the evidence and open questions.

You can also ask the AI questions about the incident in a chat.

**5. Helps you fix it, and remembers what worked.** Choose an option:

- **Do it yourself.** Then say which option you did.
- **Let the AI do it.** The AI prepares the exact steps and shows them to you. Nothing runs until an
  approver clicks **Approve and run**.

Either way, the control plane then watches whether the fix held. The next investigation of the same
problem is told what was tried and how it went, so a fix that failed isn't offered again as new.

**6. Answers your questions about any server or app.** No incident, and no SSH login, needed. Ask about the
whole fleet, a server or one app: "why does api restart?", "what fills the disk on web-01?", "how is api set
up?", "what does nginx proxy /api to?", "does api answer on its health page?". The AI looks with read-only tools
before it answers: logs, container setup, config files (secrets masked), and the server's own ports, web pages and
certificates. It lists what it checked. When it finds a real problem, open an incident from the conversation and
the AI investigates it fully.

## How it works

```
 CONTROL PLANE  (your PC or a VM; 3 containers)          EACH SERVER  (non-root agent)
┌────────────────────────────────────────────┐          ┌──────────────────────────────────┐
│ Puller        pulls each server over SSH,  │   SSH    │ holmes-node watch   always on:   │
│               pinned host keys             │ ───────► │   finds apps and logs, samples,  │
│ Incidents     group, track, resolve        │  pulls   │   applies rules, saves evidence  │
│ Investigator  the AI; the only LLM key     │          │ holmes-node serve   per pull:    │
│ UI            127.0.0.1:8090, logins       │          │   answers read-only requests,    │
│ Store         one SQLite + evidence volume │          │   enforces the server's policy   │
└────────────────────────────────────────────┘          └──────────────────────────────────┘
```

- **Pull, not push.** The control plane connects out to each server over SSH. Nothing connects in,
  there's no hub, and the servers can be on any network.
- **The key can only reach the agent.** On each server, the control plane's SSH key is locked to
  one command (`restrict,command="holmes-node serve"`): no shell, no forwarding.
- **Each server trusts no one.** The agent applies its own read-only allow-list and its own file
  policy. A compromised control plane still can't read `/etc/shadow`, SSH keys or `.env` files, or
  run anything off that list. Its network checks only connect to the server's own addresses, so it
  can't be used to reach other hosts.
- **The agent is a plain non-root install, not a container.** To see every app, a container would
  need the host's processes and the Docker socket, which is root on the server.
- **Docker without root.** The `docker` group is root-equivalent, so the agent's user is never in
  it. A small read-only gateway lets the agent list containers and read their state and logs.
  Environment variables never leave it.

## Safety by design

| Promise | How it's kept |
|---|---|
| Nothing runs as root | The agent, the Docker gateway and the control plane all run as plain users. Sudo is used once, at install time, to create the agent's user and groups |
| No new open ports | The servers use the SSH they already have, and the control plane only connects out. The UI listens on `127.0.0.1` only; reach it through an SSH tunnel |
| The AI can't change what you didn't approve | It only reads. An approved fix can do two things: change holmes-fleet's own alert settings, or restart an app that root listed on that server (`/etc/holmes-node/actions.json`). Restarts are off until you allow them, and limited to one per app every 5 minutes |
| Only approvers approve | `./fleet user approver NAME`. Steps are checked when prepared, again when approved, and again on the server |
| Secrets stay put | Masked on the server before anything is written or sent. Only the investigator container holds the LLM key; the UI and the puller never see it |
| Every request is recorded | Each server writes every request from the control plane to its own `audit.log`. The UI records who acknowledged, resolved, approved or changed what |
| Costs stay bounded | At most 6 automatic investigations an hour and $10 a day by default; 30 LLM calls and 10 minutes per investigation |

## Quick start

You need Docker with Compose on the control plane. Each server needs Linux with systemd, `sshd`
and Python 3.7+, and you need your own SSH login with sudo on it.

**1. Start the control plane.**

```bash
git clone https://github.com/aaditya-2905/Holmes-agent.git && cd Holmes-agent
cp fleet.env.example fleet.env     # set MODEL and its API key (free models work, e.g. Gemini)
./fleet start                      # builds and starts the three containers
./fleet user add alice             # a UI login (asks for a password)
./fleet user approver alice        # alice may approve the AI's fixes
```

Open **http://127.0.0.1:8090**. From another machine, open a tunnel first:
`ssh -L 8090:127.0.0.1:8090 you@control-plane`.

**2. Add a server.** One command, run with your own SSH login:

```bash
./fleet install web-01 you@10.0.0.5
```

It creates a non-root `holmes` user with read-only log access, installs the agent as that user and
sets up the Docker gateway where Docker runs. It also pins the server's host key and pulls once.
Run the same command again to upgrade the agent.

To let the AI restart apps on that server, once you approve a fix:

```bash
./fleet install web-01 you@10.0.0.5 --allow-restarts containers        # or names: api,nginx.service
```

**3. Check it.** `./fleet` shows every server at a glance. Each one should be `ok` with its watcher
`running`. On a server's **Agent** tab in the UI, **What the agent can't see** lists anything that
is still missing, and how to grant it.

The [operator guide](local-sre/FLEET_GUIDE.md) covers going live, backups, upgrades, installing
without sudo, and troubleshooting.

## Day to day

**In the UI:**

- **Incidents** lists what's open, most severe first, each with the AI's one-line summary.
- Open an incident to see the AI report with its two fixes, the evidence (charts and logs from
  around the moment), the activity timeline, and a chat with the AI. From there you can acknowledge, resolve, investigate again, mark
  it as noise or delete it.
- **Servers** shows each server's live CPU, memory and disks, and its apps grouped by Compose
  project, with their alert rules and log sources.
- **Ask the AI** answers questions about any server or app, in conversations that are kept.

**From the command line:**

```bash
./fleet                   # every server at a glance, open incidents
./fleet incidents --all   # also the resolved ones
./fleet incident 3        # one incident: report, timeline, evidence
./fleet investigate 3     # have the AI investigate it now (or again)
./fleet ack 3             # someone is on it
./fleet resolve 3         # fixed; it reopens if the problem comes back
./fleet logs              # what the control plane is doing
./fleet backup            # everything in one file, to keep or move
./fleet help              # every command
```

## Configuration

AI settings live in `fleet.env`, which only the investigator container reads. The file is kept out
of git.

| Setting | Default | |
|---|---|---|
| `MODEL` | | Any [LiteLLM](https://docs.litellm.ai/docs/providers) model id: `gemini/gemini-3.5-flash`, `anthropic/claude-sonnet-4-5-20250929`, `openai/gpt-4.1`, `openrouter/...` |
| `GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, ... | | The key for that provider |
| `API_BASE` | | A self-hosted or proxy endpoint |
| `FLEET_AI_AUTO_PER_HOUR` | 6 | Automatic investigations an hour |
| `FLEET_AI_DAILY_BUDGET_USD` | 10 | Automatic investigations wait once the last 24 h have cost this much |
| `FLEET_AI_MAX_STEPS` | 30 | LLM calls per investigation or answer |
| `FLEET_AI_TIMEOUT_MINUTES` | 10 | Time per investigation or answer |

`FLEET_UI_PORT=9000 ./fleet start` serves the UI on another port. Alert rules, log sources and
muted alerts are changed in the UI, per server or per app.

## Documentation

| Document | What's in it |
|---|---|
| [Operator guide](local-sre/FLEET_GUIDE.md) | Setup, adding servers, going live, everyday use, AI fixes and approvals, backups, upgrades, troubleshooting |
| [Features and responsibilities](local-sre/FLEET_FEATURES.md) | Every feature with its status, what each part does and never does |
| [Design and build phases](local-sre/FLEET_PLAN.md) | Architecture, security model, how the AI and the UI work, the history of each phase |
| [Local assistant](local-sre/README.md) | The single-machine chat assistant that is also in this repo |
| [Single-server production stack](local-sre/PRODUCTION.md) | That assistant hardened for one server |
| [What this repository adds to HolmesGPT](local-sre/UPSTREAM.md) | Every file added or changed |

## Status

Holmes Fleet runs on real servers today (server agent 0.5.0). The UI shows each server's processes,
ports, disks, services, journal and files, and each app's setup, live logs and files, without asking the AI
and without an SSH login. Slack and email notifications, an mTLS transport where SSH isn't allowed,
Kubernetes clusters and SSO logins are planned.

## Also in this repository: the local assistant

Before the fleet, this repository began as a chat assistant for **one** machine. You ask it "why is
my machine slow?" or "why can't I reach this host?", and it runs read-only checks on that machine
and explains what it found. It is still here: `./local-sre/setup.sh`, put your key in `.env`, then
`docker compose up -d --build` and open http://127.0.0.1:8088. See [`local-sre/README.md`](local-sre/README.md), and
[`local-sre/PRODUCTION.md`](local-sre/PRODUCTION.md) for running it on one server.

## Built on HolmesGPT

The AI investigation engine comes from [HolmesGPT](https://github.com/HolmesGPT/holmesgpt): the
agentic loop, the LLM integration through LiteLLM, and the toolset framework. HolmesGPT is a
[CNCF](https://www.cncf.io/) sandbox project, originally created by
[Robusta.Dev](https://robusta.dev), with major contributions from
[Microsoft](https://microsoft.com/). Thank you to its maintainers and contributors (see
[`MAINTAINERS.md`](MAINTAINERS.md)).

Holmes Fleet is our own work, built on top of it: the server agent (`holmes_node/`), the control
plane (`holmes_fleet/`), the fleet UI (`local-sre/fleet-ui/`) and the local assistant
(`local-sre/`). Every file we added or changed is listed in
[`local-sre/UPSTREAM.md`](local-sre/UPSTREAM.md); the rest is HolmesGPT at upstream commit
[`49804bde`](https://github.com/HolmesGPT/holmesgpt/commit/49804bde), unchanged. Please report bugs in
our parts here, not upstream. HolmesGPT's own README and docs are
[on GitHub](https://github.com/HolmesGPT/holmesgpt#readme) and at https://holmesgpt.dev/ (also under
`docs/` here).

Licensed under the Apache License 2.0, like HolmesGPT: see [`LICENSE`](LICENSE) and
[`NOTICE`](NOTICE).
