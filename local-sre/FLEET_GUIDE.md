# Holmes Fleet: operator guide

This guide covers setting up Holmes Fleet, adding servers, going live, and running it day to day.
For an overview, see the [README](../README.md). Every command runs from the repository root, on
the control plane.

- [1. What you need](#1-what-you-need)
- [2. Set up the control plane](#2-set-up-the-control-plane)
- [3. Add servers](#3-add-servers)
- [4. Going live: checklist](#4-going-live-checklist)
- [5. Every day](#5-every-day)
- [6. Ask the AI about anything](#6-ask-the-ai-about-anything)
- [7. The AI investigation](#7-the-ai-investigation)
- [8. Fixing a problem](#8-fixing-a-problem)
- [9. Letting the AI do it](#9-letting-the-ai-do-it)
- [10. Tuning alerts](#10-tuning-alerts)
- [11. Backups, upgrades and moving](#11-backups-upgrades-and-moving)
- [12. Troubleshooting](#12-troubleshooting)
- [13. Without Docker](#13-without-docker)

## 1. What you need

**The control plane** can be your PC or a small VM: 2 CPUs and 2 GB of RAM, plus disk for the
evidence, which is kept until you delete it. It needs:

- Docker Engine with Compose v2;
- outgoing SSH to every server;
- outgoing HTTPS to your LLM provider.

Nothing connects to the control plane, so it can sit behind NAT. Everything it keeps is in one
Docker volume, so it can move to another machine later (see [section 11](#11-backups-upgrades-and-moving)).

**Each server** needs:

- Linux with systemd and `sshd`;
- Python 3.7 or newer (`python3`). On RHEL, Rocky or Alma 8, install `python39`;
- for `./fleet install`: your own SSH login, with sudo.

**An LLM.** Any [LiteLLM](https://docs.litellm.ai/docs/providers) model works. Free models such as
Gemini's are enough for investigations.

## 2. Set up the control plane

```bash
cp fleet.env.example fleet.env     # then edit it: MODEL and the provider's API key
./fleet start                      # build (the first time takes a few minutes) and start
./fleet user add alice             # a UI login for each engineer; asks for a password
./fleet user approver alice        # may approve the AI's fixes (--off to undo)
```

Only the investigator container reads `fleet.env`. Git ignores the file, so keep it private, for
example with `chmod 600 fleet.env`. You can add the key later and run `./fleet start` again. Until
then, everything except the AI works.

`./fleet start` runs three containers, which restart on their own after a reboot:

| Container | What it does |
|---|---|
| `fleet` | Pulls each server over SSH, keeps the incidents, and carries out changes and approved fixes |
| `investigator` | The AI: investigations and chat. The only container with the LLM key |
| `ui` | The web UI, on the control plane's `127.0.0.1:8090` only |

**Opening the UI.** On the control plane, open http://127.0.0.1:8090. From another machine, open a
tunnel first, then the same address:

```bash
ssh -L 8090:127.0.0.1:8090 you@control-plane
```

Another port: `FLEET_UI_PORT=9000 ./fleet start`. To serve the UI behind your own HTTPS reverse
proxy, list its host name in `FLEET_UI_HOSTS`.

**Logins.** `./fleet user list` lists the logins and shows who can approve. The other commands are
`./fleet user password NAME` and `./fleet user remove NAME`. There's no sign-up page. Sessions
end after 12 hours unused, after 7 days, or when the password changes.

## 3. Add servers

```bash
./fleet install web-01 you@10.0.0.5          # another SSH port: you@10.0.0.5:2222
```

This uses your own SSH keys and `~/.ssh/config`, never the control plane's. On the server, it:

1. creates the user `holmes` if it's missing (no password, shell `/bin/sh`). It adds the user to
   the read-only log groups `systemd-journal` and `adm`, and lets it run services at boot (linger);
2. copies `holmes_node` over and runs its installer **as `holmes`, never as root**. The installer
   starts the watcher and adds the control plane's SSH key, locked to `holmes-node serve` (no shell,
   no forwarding);
3. where Docker runs, sets up the **read-only Docker gateway** (see below);
4. reads the server's host key fingerprint over your login, which your SSH has already verified, so
   there's nothing to compare by hand. Then it adds the server and pulls once.

Run the same command again to **upgrade** the agent. Its settings, data and pinned key are kept.

| Option | What it does |
|---|---|
| `--user NAME` | Another user for the agent (default `holmes`) |
| `--address holmes@NAME` | Use this when the control plane reaches the server by another address than you do: a Host alias, or a jump host |
| `--from 203.0.113.7` | Accept the control plane's key only from this address |
| `--no-groups` | Don't add the agent's user to `systemd-journal` and `adm` |
| `--no-docker-gateway` | Don't set up the Docker gateway |
| `--allow-restarts WHAT` | Which apps the AI may restart once you approve a fix (see [section 9](#9-letting-the-ai-do-it)) |
| `--no-restarts` | Nothing may be restarted any more |

`./fleet install --help` shows them all.

**Docker without root.** Membership of the `docker` group is as powerful as root, so the agent's
user is never in it. If the user was in it, the installer takes it out. Instead, the gateway
(`holmes-docker-gateway`) runs as its own user, `holmes-gw`. It lets the agent:

- list containers;
- read their state, logs and exit codes;
- restart only the containers you allowed.

Everything else is refused, and environment variables (which often hold passwords) never leave it.
Without the gateway, the agent still watches each container's memory and CPU, and names it after
what runs in it, for example "redis-server (1a0006948fd9)".

**Without sudo, or by hand.** Run these as the user that will run the agent:

```bash
./fleet key                                   # prints: sh holmes_node/install.sh --key "ssh-ed25519 ..."
scp -r holmes_node holmes@10.0.0.5:
ssh holmes@10.0.0.5 'sh holmes_node/install.sh --key "ssh-ed25519 AAAA... holmes-control-plane"'
./fleet add web-01 holmes@10.0.0.5            # or in the UI: Servers → Add a server
```

`add` shows the server's host key fingerprint. Before you confirm, compare it with
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server.

**Watch the control plane too**, so a full disk there opens an incident like on any other server:

```bash
./fleet install control you@localhost --address holmes@host.docker.internal
```

## 4. Going live: checklist

1. `fleet.env` has `MODEL` and the key. Adjust the limits (`FLEET_AI_*`) if you want.
   `./fleet start`.
2. `./fleet user add NAME` for each engineer, and `./fleet user approver NAME` for whoever may
   approve the AI's fixes.
3. `./fleet install NAME you@HOST` for each server. Add `--from <control plane address>` if the
   control plane has a fixed address. Add `--allow-restarts` only where you want the AI to be able
   to restart apps.
4. `./fleet`: every server should be `ok` with its watcher `running`, and there should be no
   "nothing is being watched" incidents. On each server's **Agent** tab in the UI, **What the agent
   can't see** lists anything still missing, with the exact command to grant it.
5. Set up daily backups, for example with cron. This keeps one file per weekday:
   ```
   0 3 * * * cd /path/to/Holmes-agent && ./fleet backup /backups/fleet-$(date +\%a).tar.gz
   ```
   The backup contains the control plane's SSH key, so keep it private.
6. Watch the control plane itself (see the end of [section 3](#3-add-servers)).

## 5. Every day

**Search** (Ctrl K, or `/`) goes straight to any server, app or incident. Add a word to go further:
`nginx logs` opens nginx's logs, `web-01 disks` opens that server's disks.

**Incidents** lists what's open, most severe first. Each row says what happened (the AI's one-line
summary, or what the server reported) and where it stands: *New*, *Waiting for the AI*, *AI is
investigating*, *Report ready*, *AI couldn't finish* or *Acknowledged*. You can filter by status,
severity, server and app. Open an incident to see:

- **Report**: what happened, why and its impact, then how to fix it, with the recommended option
  first (sections 7 to 9). The AI's timeline, evidence and checks are below, one click away;
- **Evidence**: metrics as charts around the moment the rule fired, with the threshold, and logs
  with the errors highlighted;
- **Activity**: the timeline, with what happened when and who did what;
- **Ask the AI**: questions about this incident. The AI can check the servers again, read-only.

You can also **Acknowledge** an incident (someone is on it), **Resolve** it, **Investigate** it
again, mark it as noise, or delete it with its evidence. **Look for yourself**, beside the report, goes
to the app's live logs, setup and alert rules, or to the server's processes, disks and journal.

**Servers** shows each server's state and live CPU, memory and fullest disk; every server is also
in the sidebar, with its open incidents. Each server's page has:

- **Overview**: open incidents first, then figures, the last hour, the busiest apps, disks and system facts;
- **Apps**: grouped by Compose project, with a filter and "needs a look". Select an app to open its
  page, or **Logs** to go straight to its logs;
- **System**: what you would otherwise SSH in for (see **See it yourself** below);
- **Incidents**: this server's incidents;
- **Settings**: the server's alert rules, muted alerts, the changes made from the UI, and the agent:
  its version, what it can't see and how to grant it, and which apps the AI may restart.

Each **app's page** has its overview (CPU, memory, restarts, and the container's setup or the
service's status), **Logs**, **Files** (a container's own files, or a service's unit file and the
config files it names), **Settings** (its own alert rules and log sources) and **Incidents**.

**See it yourself.** Without asking the AI, and without logging in to the server:

| Where | What |
|---|---|
| System → Processes | the busiest processes by CPU or memory; select one for its whole command line; **Live** reads again every 5 s |
| System → Ports | what listens, on which addresses, and which process; select a port for who is connected and to check it from the server itself (open? what does it answer over HTTP or HTTPS? its certificate) |
| System → Disks | every file system; **What takes the space**, folder by folder; Docker's disk use (largest images, volumes and containers, what nothing uses) |
| System → Services, Timers | services and their state (select one for its page), failed units, scheduled jobs and when they last and next run |
| System → Journal | the system journal or kernel messages, by service, level and time, searched on the server; **Live** |
| System → Files | configuration under `/etc` and the app folders: browse, read with line numbers and search, find a file by name |
| An app → Overview | a container's image, command, working folder, user, health checks, restart policy, limits, ports, mounts (open them) and environment variable *names* |
| An app → Logs | its logs as they come (**Live**, every 5 s): filter by text or regular expression, errors only, wrap |
| An app → Files | the files inside its container (agent 0.5.0), or its unit file and the config files it names |

Everything is read by the agent, under the same rules as for the AI (the table in section 6):
secrets are masked, credential files are refused, and nothing can be changed. A view that needs a
newer agent says so, with the command to update it.

**How incidents behave:**

- One problem is one incident, and repeats are counted.
- Related signals on a server are grouped (memory high, then an OOM kill, then a crash).
- An incident closes on its own once everything has cleared and stayed quiet for 10 minutes, or
  60 minutes after a one-off event such as an OOM kill.
- An incident reopens if the problem returns within a day.
- A server that stops answering for 2 minutes becomes a "server can't be reached" incident.
- A server whose watcher stopped becomes a "nothing is being watched" incident. Both close on their
  own once the server or its watcher is back.
- Nothing is deleted until you delete it.

**The same from the command line:**

```bash
./fleet                  # every server at a glance, open incidents
./fleet incidents --all  # also the resolved ones
./fleet incident 3       # one incident: report, timeline, evidence files
./fleet investigate 3    # have the AI investigate it now (or again)
./fleet ack 3            # someone is on it
./fleet resolve 3        # fixed; it reopens if the problem comes back
./fleet delete 3         # delete it with its evidence
./fleet signals          # everything the servers detected
./fleet logs             # what the control plane is doing (./fleet logs ui: only the UI)
./fleet help             # every command
```

## 6. Ask the AI about anything

You don't need an incident, or an SSH login, to find something out. Open **Ask the AI** in the sidebar, choose
what the question is about, and ask:

- **Every server**: "Is anything wrong right now?", "Which server has the least free disk?"
- **A server**: "What uses the most memory on web-01?", "Why is web-01 slow?"
- **An app**: "Why does api restart?", "Show me api's recent errors and what they mean", "How is api set up: image,
  limits, ports, mounts?"

The server page has an **Ask the AI** button, and so does each app's page. The
question starts already scoped.

The AI looks before it answers, with the same read-only tools as an investigation: the app list, logs, memory,
disks, processes, the journal, container state, configuration files, the server's ports and connections, and the
alert history. It can look at other servers when the question needs them (see **What the AI can see on a server**
below). Under each answer, **What I checked** lists every tool call it made. Ask follow-up questions
in the same conversation; the AI remembers it. It answers one question at a time.

**Open an incident** when the AI finds a real problem. The incident is on the conversation's server, about its
app (or the server), with the title and severity you give it. The AI investigates it at once, starting from what
the conversation found, and writes the usual report with two ways to fix it (sections 7 to 9). An incident opened
this way never closes on its own, because nothing fired for it: resolve it when it's fixed. Alerts don't join it;
they open incidents of their own as usual. Before you open one, the form lists the incidents already open about the
same server or app: if one of them is the same problem, ask the AI on that incident instead.

Conversations are kept, with who asked, until someone deletes one (**More → Delete conversation**; an incident
opened from it is kept). What they cost counts toward the daily budget, even after a delete, but questions are never
held back.

**What the AI can see on a server.** Everything goes through the agent, which decides for itself (agent 0.4.0 or
newer; older agents have the first two only):

| | What | Never |
|---|---|---|
| Apps and the host | apps and their state, logs, a container's setup (image, limits, mounts, ports, health, environment variable names), memory, disks, processes, the journal, kernel messages, failed units, timers, installed package versions, Docker's disk use | a container's environment variable values |
| Inside containers (agent 0.5.0) | the container's own files, by the same rules as configuration below: a folder listing, or a file with line numbers, secrets masked | `/proc`, `/sys`, `/dev`, `/run/secrets`, and the files refused below |
| Configuration | files under `/etc`, `/opt`, `/srv`, `/home`, `/var/lib`, `/var/www`, `/usr/local`, `/tmp`, `/var/log`: nginx, systemd units with their drop-ins, compose files, an app's config. Shown with line numbers, secrets masked (`password=`, tokens, keys, `user:pass@` in URLs) | `/etc/shadow`, sudoers, SSH keys, TLS private keys, `.env` files, kubeconfigs, VPN and Wi-Fi secrets, data dumps (`.sql`, `.csv`, `.db`) |
| Network, from the server itself | listening ports and their processes, connections to a port and from where, routes, whether a port is open, what a web page on the server answers (status, timings, headers), the TLS certificate a port presents and when it expires | another host or the internet: checks connect only to the server's own addresses, and only to a port a process on the server listens on; names aren't resolved, redirects aren't followed, and a check stops after 10 s |

The agent never runs as root, so it can only read files its user can read. If the AI says a file is not readable,
and you want it to read it, make it readable by the agent's group, for example
`sudo chgrp holmes /opt/shop/config.yml && sudo chmod g+r /opt/shop/config.yml`. Files inside a container are read
through the Docker gateway (agent 0.5.0); with an older agent, read one mounted from the server (the container's
mounts list them) at its path on the server.

## 7. The AI investigation

**When it runs.** High and critical incidents are investigated automatically, once each. This
happens a few minutes after the incident opens, once the logs from after the event are in. Any
other incident is investigated when you click **Investigate** or run `./fleet investigate N`. "Server
can't be reached" and "nothing is being watched" incidents aren't investigated automatically: the AI
could only repeat what they say.

**What it does.** It starts from the captured evidence. Then it checks the servers live, with the
read-only tools the agent allows: apps, logs, memory, disks, processes, the journal, kernel
messages, container state, configuration files and the server's own ports (section 6 lists them). It can look at several servers in one investigation (an app server
and its database, say), and it looks for earlier occurrences.

**The report:**

- a summary;
- the root cause, with how confident it is;
- the impact;
- **two ways to fix it**. Usually A stops the impact now and B removes the cause. Each option has
  its steps and commands, the risk, how to undo it and how to check it worked, and the AI says
  which one it would pick;
- a timeline, the evidence and open questions.

**Limits**, set in `fleet.env`:

| Setting | Default |
|---|---|
| `FLEET_AI_AUTO_PER_HOUR` | 6 automatic investigations an hour; the others wait while their incident is open |
| `FLEET_AI_DAILY_BUDGET_USD` | $10 in the last 24 h, after which automatic investigations wait (`0`: no budget) |
| `FLEET_AI_MAX_STEPS` | 30 LLM calls per investigation or answer |
| `FLEET_AI_TIMEOUT_MINUTES` | 10 minutes per investigation or answer |

What you ask for (Investigate, chat questions) is never held back, but its cost counts toward the
budget.

**Read the commands before you run them.** The AI wrote them after reading your servers' logs, and
logs are text anyone could have written.

## 8. Fixing a problem

You choose a fix and do it yourself. Then tell Holmes Fleet what you did:

- **I did it myself**, on option A or B, optionally with a note;
- **Fixed it another way**, with what you did;
- or say what fixed it when you **Resolve**.

The control plane then watches whether the fix holds. Anything in the first 2 minutes is ignored,
because that's the fix itself, such as a restart. After that:

- the fix **held** if the problem stays away for 30 minutes;
- the fix **didn't hold** if the problem comes back, even as a new incident, within a day.

The result goes on the incident's timeline. The next investigation of the same problem, on that
server and app within 30 days, is told what was tried and how it went. A fix that failed isn't
offered again as if it were new, and a restart is never offered as the way to remove the cause.

## 9. Letting the AI do it

On an option, click **Let the AI do it**. The AI checks the server and prepares the steps. You see
each step with the AI's note: what it changes, the risk, and what is left for you to do.

- **Nothing runs until an approver clicks Approve and run.** Approve within an hour; after that,
  ask the AI again, because the server may have changed.
- The steps are checked when they're prepared, again when they're approved, and again by the agent
  on the server.
- You can **Cancel** before the steps run, including after approving them.
- After the steps run, the fix is watched like one you did yourself (section 8).

**Only two kinds of step** exist, and a plan has at most five:

1. changing holmes-fleet's own alert settings on that server;
2. restarting an app that the server allows.

Anything else, such as editing a file or raising a limit in a compose file, the AI leaves to you
and says so.

**Allowing restarts.** Restarts are off on every server until you allow them. You allow them with
sudo, in a file the agent's user can't change (`/etc/holmes-node/actions.json`):

```bash
./fleet install web-01 you@10.0.0.5 --allow-restarts containers                 # every container
./fleet install web-01 you@10.0.0.5 --allow-restarts api-1,worker-1,nginx.service   # only these
./fleet install web-01 you@10.0.0.5 --no-restarts                               # none any more
```

A new list replaces the old one. Without either option, the current list is kept. Containers are
restarted through the Docker gateway, which checks the file itself. Services are restarted with
`systemctl`, and a polkit rule (polkit 0.106+) allows the agent's user to restart only the listed
ones. Each app can be restarted at most once every 5 minutes, whatever is asked. The server's
**Agent** tab shows what the AI may restart.

## 10. Tuning alerts

All of these are done in the UI:

- **Mark as noise**: for an incident that never matters. It's resolved, and its alerts no longer
  open incidents; they're still recorded and counted. Undo it on the incident, or under the
  server's muted alerts.
- **Alert rules**: on a server's page, change when an alert fires for the whole server (for example
  "memory above 85% for 3 minutes"). Select an app to change a rule for that app only, or to stop
  watching it.
- **Log sources**: turn off one of an app's log sources, or add a log file or pattern the agent
  didn't find.

The puller sends each change to the server within seconds. The server checks it again against its
own policy, and the server's page lists who changed what. To refuse every change from the control
plane on a server, set `"remote_changes": false` in `~/.config/holmes-node/config.json` there.

## 11. Backups, upgrades and moving

```bash
./fleet backup                         # everything, as holmes-fleet-backup-DATE.tar.gz
./fleet backup /backups/fleet.tar.gz   # or to a file of your choice
```

**Moving the control plane:**

1. Run `./fleet backup` on the old machine.
2. Copy the file to the new machine.
3. There, run `./fleet restore holmes-fleet-backup-....tar.gz`, then `./fleet start`.

The servers need no change, because the SSH key moves with the backup.

**Upgrading:**

- the control plane: `git pull`, then `./fleet start`. Data is migrated automatically;
- the agents: `./fleet install NAME you@HOST` once per server. The UI flags agents older than the
  control plane expects. It asks for sudo on the server when the Docker gateway changes too, as it
  does from agent 0.5.0 (files inside containers, environment variable names, Docker's disk use).

**Removing:**

- a server from the fleet: `./fleet remove NAME`, or in the UI. Its incidents are kept;
- the agent, on the server, as `holmes`:
  `sh ~/.local/share/holmes-node/lib/holmes_node/install.sh --uninstall`. Add `--purge` to also
  delete its data;
- the Docker gateway:
  `sudo systemctl disable --now holmes-docker-gateway.socket holmes-docker-gateway.service`. Then
  delete `/etc/systemd/system/holmes-docker-gateway.*`, `/usr/local/lib/holmes-docker-gateway` and
  the user `holmes-gw`.

## 12. Troubleshooting

`./fleet` and the UI give the reason a server can't be pulled, and since when.

| What you see | What to do |
|---|---|
| **can't be reached** | Check that the server is up and that the control plane can reach its SSH port |
| **key refused** | The agent was removed, or the user's `authorized_keys` changed. Run `./fleet install NAME you@HOST` again |
| **host key changed** | If you reinstalled the server, run `./fleet trust NAME` to pin the new key. If not, find out why before you trust it |
| **nothing is being watched** | The watcher stopped. On the server, as `holmes`: `systemctl --user status holmes-node` and `journalctl --user -u holmes-node`. If it never started, the user may not be allowed to run services at boot: `sudo loginctl enable-linger holmes` |
| A banner says the AI isn't set up | Put `MODEL` and the key in `fleet.env`, then run `./fleet start` |
| A notice says nothing new is coming in from the servers, or the AI is not running | `./fleet start`, then `./fleet logs fleet` or `./fleet logs investigator` |
| **AI failed** on an incident | The reason is shown. Free models sometimes return nothing, so click **Investigate** again or try another model. `./fleet logs investigator` has the details |
| Automatic investigations wait | The hourly limit or the daily budget was reached. They start once there's room, or start one yourself |
| There's no **Let the AI do it** button | Nobody can approve yet (the page says so: `./fleet user approver NAME`), the incident is resolved, or a fix is already recorded for this report |
| A restart step is refused | That app isn't in the server's allowed list (the **Agent** tab shows the list), or it was restarted less than 5 minutes ago. For services, the server needs polkit 0.106+ |
| An agent is flagged as old | `./fleet install NAME you@HOST` |
| The AI or a page says something "needs holmes-node 0.4.0" (or 0.5.0) | That server's agent is older: `./fleet install NAME you@HOST` |
| "The Docker gateway on this server is older than its agent" | Run `./fleet install NAME you@HOST` again: it updates the gateway too, and asks for sudo on the server once |
| The AI says a file isn't readable | The agent's user can't read it. Make it readable by the agent's group (section 6), or leave it private |
| Containers show as "redis-server (1a0006948fd9)" | The Docker gateway isn't set up: run `./fleet install` again, without `--no-docker-gateway` |
| `./fleet start` fails because port 8090 is taken | `FLEET_UI_PORT=9000 ./fleet start` |

On a server, `python3 -m holmes_node` shows what the agent sees, `inventory` lists its apps and
`signals` shows what it detected. Every request from the control plane is in
`~/.local/state/holmes-node/audit.log`.

## 13. Without Docker

The same commands work as `python3 -m holmes_fleet ...`, with data in `~/.local/share/holmes-fleet`:

- the puller: `python3 -m holmes_fleet run`;
- the investigator: `python3 -m holmes_fleet.investigator`. It needs HolmesGPT installed, and
  `MODEL` plus the API key in its environment;
- the UI: `python3 -m holmes_fleet ui`, after `npm ci && npm run build` in `local-sre/fleet-ui`. For
  live reload while working on the UI, run `npm run dev` there against a running UI server.
