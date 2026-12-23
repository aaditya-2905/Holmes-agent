"""Build the server's inventory: host facts, what the agent can see, and every app."""

from __future__ import annotations

import glob
import grp
import os
import platform
import pwd
import re
import socket
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple

from holmes_node import __version__
from holmes_node.cgroups import CgroupReader, CgroupWorkload
from holmes_node.containers import (
    GATEWAY_SOCKETS,
    ROOT_SOCKETS,
    ApiError,
    ContainerApi,
    ContainerInfo,
    candidate_sockets,
)
from holmes_node.logs import LogDiscoverer
from holmes_node.models import App, Capability, Inventory, ProcessInfo, Resources
from holmes_node.procfs import ProcReader, user_name
from holmes_node.systemd import Systemd, logs_directories, unit_file_outputs

# OS plumbing: discovered and reported, but shown as role "system" so the UI
# can hide it by default. Users can override the role per app.
SYSTEM_UNIT_PREFIXES = (
    "systemd-", "dbus", "NetworkManager", "polkit", "udisks2", "accounts-daemon",
    "avahi-daemon", "cups", "ModemManager", "snapd", "wpa_supplicant", "rsyslog",
    "cron", "crond", "atd", "ssh", "sshd", "getty@", "serial-getty@", "gdm", "lightdm",
    "upower", "thermald", "fwupd", "rtkit-daemon", "power-profiles-daemon",
    "switcheroo-control", "kerneloops", "unattended-upgrades", "containerd", "docker",
    "podman", "multipathd", "irqbalance", "chronyd", "chrony", "ntpd", "auditd",
    "firewalld", "ufw", "tuned", "packagekit", "colord", "bluetooth", "lvm2",
    "iscsid", "open-vm-tools", "vgauth", "qemu-guest-agent", "google-", "amazon-ssm",
    "snap.", "tailscaled", "wireguard", "networkd-dispatcher", "rngd", "smartd",
    "gnome-", "user@", "user-runtime-dir@", "anacron", "acpid", "preload", "apport",
    "whoopsie", "kmod", "plymouth", "cloud-", "waagent", "walinuxagent", "kdump",
    "bolt", "nvidia-persistenced", "ubuntu-advantage", "ua-", "update-notifier",
    "holmes-docker-gateway",
)
USER_UNIT_SYSTEM_PREFIXES = (
    "dbus", "pipewire", "wireplumber", "filter-chain", "gnome-", "org.gnome.",
    "evolution-", "at-spi", "dconf", "gvfs", "xdg-", "tracker", "gcr-", "snap.",
    "speech-dispatcher", "pulseaudio", "obex", "goa-", "localsearch", "app-gnome",
    "org.freedesktop.", "ibus", "update-notifier", "holmes-node",
)


def _role(unit: str, user_unit: bool) -> str:
    prefixes = USER_UNIT_SYSTEM_PREFIXES if user_unit else SYSTEM_UNIT_PREFIXES
    return "system" if unit.startswith(prefixes) else "app"


# Processes that only start or wait for the real program in a container: skipped when naming it.
_WRAPPERS = {
    "sh", "bash", "dash", "ash", "zsh", "busybox", "runuser", "su", "sudo", "gosu", "su-exec", "setpriv",
    "tini", "dumb-init", "docker-init", "catatonit", "s6-svscan", "s6-supervise", "runsvdir", "runsv",
    "chpst", "env", "nohup", "timeout", "sleep", "entrypoint.sh", "docker-entrypoint.sh", "start.sh",
}
_SHELL_WORDS = {"while", "until", "for", "do", "done", "if", "then", "else", "fi", "true", "exec", "set", "-e", "-c"}
_INTERPRETER = re.compile(r"^(php|python|pypy|node|ruby|perl|java|bun|deno|dotnet|Rscript)[0-9.]*$")


def container_label(processes: Sequence[ProcessInfo]) -> str:
    """What runs in a container, from its process command lines, for when its name can't be read.

    "redis-server", "mysqld", "php artisan queue:work": the first process that isn't a shell, an init or
    a user switcher, plus up to two arguments for interpreters (which all look alike otherwise).
    """
    for p in processes:
        words = p.cmdline.split() or [p.comm]
        if os.path.basename(words[0]) in ("sh", "bash", "dash", "ash") and "-c" in words[1:3]:
            # sh -c "while true; do php artisan schedule:run; sleep 60; done": the command inside
            words = [w.strip(";") for w in words[words.index("-c") + 1:]]
            words = [w for w in words if w and w not in _SHELL_WORDS]
            if not words:
                continue
        exe = os.path.basename(words[0]).rstrip(":")
        if not exe or exe in _WRAPPERS:
            continue
        if _INTERPRETER.match(exe):
            args = [w for w in words[1:] if not w.startswith("-")][:2]
            return " ".join([exe] + [os.path.basename(a) if "/" in a else a for a in args])[:60]
        return exe[:60]
    return ""


def _home(uid: Optional[int]) -> Optional[str]:
    if uid is None:
        return None
    try:
        return pwd.getpwuid(uid).pw_dir
    except KeyError:
        return None


def _int(value: Optional[str]) -> Optional[int]:
    try:
        return int(value) if value not in (None, "") else None
    except ValueError:
        return None


def _read_first_line(path: str) -> str:
    try:
        with open(path, "r") as f:
            return f.readline().strip()
    except OSError:
        return ""


def host_facts(proc_root: str = "/proc") -> Dict[str, object]:
    os_release: Dict[str, str] = {}
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            with open(path) as f:
                for line in f:
                    k, sep, v = line.strip().partition("=")
                    if sep:
                        os_release[k] = v.strip('"')
            break
        except OSError:
            continue
    mem_total = None
    try:
        with open(os.path.join(proc_root, "meminfo")) as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    mem_total = int(line.split()[1]) * 1024
                    break
    except OSError:
        pass
    uptime = _read_first_line(os.path.join(proc_root, "uptime")).split()
    return {
        "hostname": socket.gethostname(),
        "machine_id": _read_first_line("/etc/machine-id"),
        "boot_id": _read_first_line(os.path.join(proc_root, "sys/kernel/random/boot_id")),
        "os": os_release.get("PRETTY_NAME", platform.system()),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "cpus": os.cpu_count(),
        "memory_bytes": mem_total,
        "uptime_seconds": float(uptime[0]) if uptime else None,
        "agent_user": user_name(os.getuid()),
        "agent_groups": sorted({g.gr_name for g in grp.getgrall() if g.gr_gid in os.getgroups()}),
    }


def system_journal_readable(dirs: Sequence[str] = ("/var/log/journal", "/run/log/journal")) -> bool:
    for d in dirs:
        for path in glob.glob(os.path.join(d, "*", "system*.journal")):
            if os.access(path, os.R_OK):
                return True
    return False


class Discovery:
    def __init__(
        self,
        cgroups: Optional[CgroupReader] = None,
        proc: Optional[ProcReader] = None,
        systemd: Optional[Systemd] = None,
        sockets: Optional[List[str]] = None,
        journal_readable: Optional[bool] = None,
        own_uid: Optional[int] = None,
        max_processes: int = 5,
        gateways: Optional[Sequence[str]] = None,
        root_sockets: Optional[Sequence[str]] = None,
    ) -> None:
        self.cgroups = cgroups or CgroupReader()
        self.proc = proc or ProcReader()
        self.systemd = systemd or Systemd()
        self.sockets = sockets
        self.gateways = gateways
        self.root_sockets = root_sockets
        self.journal_readable = system_journal_readable() if journal_readable is None else journal_readable
        self.own_uid = os.getuid() if own_uid is None else own_uid
        self.max_processes = max_processes
        self.logs = LogDiscoverer(self.proc, self.journal_readable, self.own_uid)

    # -- containers ------------------------------------------------------

    def _containers(self) -> Tuple[Dict[str, ContainerInfo], List[Capability]]:
        found: Dict[str, ContainerInfo] = {}
        caps: List[Capability] = []
        sockets = self.sockets if self.sockets is not None else candidate_sockets()
        gateways = self.gateways if self.gateways is not None else GATEWAY_SOCKETS
        behind_gateway = {os.path.realpath(p) for p in (self.root_sockets or ROOT_SOCKETS)}
        via_gateway = False
        for path in sockets:
            if via_gateway and os.path.realpath(path) in behind_gateway:
                continue  # the gateway reads this one for the agent
            gateway = path in gateways
            api = ContainerApi(path)
            try:
                runtime = api.probe()
                containers = api.containers()
            except ApiError as e:
                if gateway:
                    hint = ("the read-only Docker gateway isn't answering; on the server: "
                            "sudo systemctl status holmes-docker-gateway.socket holmes-docker-gateway.service")
                elif "Permission denied" in str(e):
                    hint = ("run ./fleet install again for this server from the control plane: it adds the read-only "
                            "Docker gateway (sudo there, once). Adding the agent's user to the socket's group works "
                            "too, but that group is as powerful as root")
                else:
                    hint = ""
                caps.append(Capability(f"container_api:{path}", False, str(e), hint))
                continue
            via_gateway = via_gateway or gateway
            detail = f"{runtime}, {len(containers)} container(s)" + (" through the read-only gateway" if gateway else "")
            caps.append(Capability(f"container_api:{path}", True, detail))
            for c in containers:
                found.setdefault(c.id, c)
        return found, caps

    # -- assembly --------------------------------------------------------

    def _processes(self, pids: Sequence[int], main_pid: Optional[int]) -> List[ProcessInfo]:
        ordered = ([main_pid] if main_pid else []) + [p for p in pids if p != main_pid]
        out = []
        for pid in ordered:
            info = self.proc.process(pid)
            if info:
                out.append(info)
            if len(out) >= self.max_processes:
                break
        return out

    def _unit_app(
        self,
        unit: str,
        props: Dict[str, str],
        workload: Optional[CgroupWorkload],
        uid: Optional[int],
        user_unit: bool = False,
    ) -> App:
        pids = self.cgroups.pids(workload.path) if workload else []
        main_pid = _int(props.get("MainPID")) or None
        procs = self._processes(pids, main_pid)
        owner = props.get("User") or (procs[0].user if procs else "") or user_name(uid)
        app_id = f"systemd:user:{uid}:{unit}" if user_unit else f"systemd:system:{unit}"
        home = _home(uid) if user_unit else None
        app = App(
            id=app_id,
            name=unit[: -len(".service")] if unit.endswith(".service") else unit,
            kind="service",
            runtime="systemd-user" if user_unit else "systemd",
            role=_role(unit, user_unit),
            owner=owner or None,
            state=props.get("SubState") or props.get("ActiveState") or ("running" if workload else "unknown"),
            description=props.get("Description", ""),
            cgroup=workload.path if workload else None,
            unit=unit,
            restart_count=_int(props.get("NRestarts")),
            exit_code=_int(props.get("ExecMainStatus")),
            started_at=props.get("ExecMainStartTimestamp") or None,
            resources=self.cgroups.resources(workload.path) if workload else Resources(),
            processes=procs,
        )
        if props.get("ActiveState") == "failed":
            app.state = "failed"
        if workload and workload.container_ids:
            app.container_id = workload.container_ids[0]
            app.labels["podman_containers"] = ",".join(c[:12] for c in workload.container_ids)
        app.log_sources = self.logs.for_unit(
            unit,
            props,
            pids[:16],
            uid,
            user_unit,
            owner,
            unit_file_outputs(props),
            logs_directories(props, home),
            [p.comm for p in procs],
        )
        return app

    def _container_app(self, cid: str, info: Optional[ContainerInfo], workload: Optional[CgroupWorkload]) -> App:
        runtime = info.runtime if info else (workload.runtime if workload else "docker")
        uid = workload.uid if workload else None
        key = info.name if info else cid[:12]  # the app id stays the short id until the name can be read
        if runtime == "podman":
            app_id = f"podman:{uid if uid is not None else 'root'}:{key}"
        else:
            app_id = f"docker:{key}"
        pids = self.cgroups.pids(workload.path) if workload else []
        procs = self._processes(pids, None)
        name, description = key, ""
        if info is None:
            label = container_label(procs)
            name = f"{label} ({cid[:12]})" if label else cid[:12]
            description = "named after what runs in it: the agent can't read the container runtime"
        # Who it runs as: the owner of a rootless runtime, else the user the container is set to run as.
        # Not the host's name for the uid inside: uid 999 is redis in its container but dnsmasq on the host.
        if uid is not None:
            owner: Optional[str] = user_name(uid) or str(uid)
        elif info and info.user:
            owner = info.user
        else:
            owner = "root" if procs and procs[0].user == "root" else None
        state = info.state if info else "running"
        labels = dict(info.labels) if info else {}
        if info and info.oom_killed:
            labels["oom_killed"] = "true"
        app = App(
            id=app_id,
            name=name,
            kind="container",
            runtime=runtime,
            owner=owner,
            state=state,
            description=description,
            cgroup=workload.path if workload else None,
            container_id=cid,
            image=info.image if info else None,
            restart_count=info.restart_count if info else None,
            exit_code=info.exit_code if info else None,
            started_at=info.started_at if info else None,
            resources=self.cgroups.resources(workload.path) if workload else Resources(),
            processes=procs,
            labels=labels,
        )
        app.log_sources = self.logs.for_container(
            runtime,
            info.socket if info else None,
            cid,
            key,
            info.log_driver if info else None,
            info.mounts if info else [],
            pids,
            info.image if info else "",
            uid,
        )
        return app

    def inventory(self) -> Inventory:
        caps: List[Capability] = []
        cgroup_ok = self.cgroups.available()
        caps.append(
            Capability(
                "cgroup_v2",
                cgroup_ok,
                self.cgroups.root,
                "" if cgroup_ok else "cgroup v2 not mounted: per-app resources and discovery are unavailable",
            )
        )
        systemd_ok = self.systemd.available()
        caps.append(Capability("systemd", systemd_ok, "", "" if systemd_ok else "systemctl not found"))
        caps.append(
            Capability(
                "system_journal",
                self.journal_readable,
                "",
                "" if self.journal_readable else "add the agent user to group systemd-journal (or adm) to read unit and kernel logs",
            )
        )

        workloads = self.cgroups.workloads() if cgroup_ok else []
        containers, container_caps = self._containers()
        caps.extend(container_caps)

        system_units = {w.name: w for w in workloads if w.kind == "unit" and w.runtime == "systemd"}
        own_user_units = {
            w.name: w for w in workloads if w.kind == "unit" and w.runtime == "systemd-user" and w.uid == self.own_uid
        }
        other_user_units = [
            w for w in workloads if w.kind == "unit" and w.runtime == "systemd-user" and w.uid != self.own_uid
        ]

        failed_system = self.systemd.failed_units() if systemd_ok else []
        failed_user = self.systemd.failed_units(user=True) if systemd_ok else []
        system_props = self.systemd.show(list(system_units) + failed_system) if systemd_ok else {}
        user_props = self.systemd.show(list(own_user_units) + failed_user, user=True) if systemd_ok else {}

        apps: List[App] = []
        unit_container_ids = set()
        for unit in sorted(set(system_units) | set(failed_system)):
            w = system_units.get(unit)
            props = system_props.get(unit, {})
            if w is None and props.get("ActiveState") != "failed":
                continue
            first = self.cgroups.pids(w.path, 1) if w else []
            uid = self.proc.uid(first[0]) if first else None
            app = self._unit_app(unit, props, w, uid)
            if w:
                unit_container_ids.update(w.container_ids)
            apps.append(app)
        for unit in sorted(set(own_user_units) | set(failed_user)):
            w = own_user_units.get(unit)
            props = user_props.get(unit, {})
            if w is None and props.get("ActiveState") != "failed":
                continue
            app = self._unit_app(unit, props, w, self.own_uid, user_unit=True)
            if w:
                unit_container_ids.update(w.container_ids)
            apps.append(app)
        others_apps: List[App] = []
        for w in other_user_units:
            # systemctl cannot query another user's manager without root;
            # the cgroup still gives state, resources and processes.
            app = self._unit_app(w.name, {}, w, w.uid, user_unit=True)
            unit_container_ids.update(w.container_ids)
            apps.append(app)
            if app.role == "app":
                others_apps.append(app)

        container_workloads = {w.name: w for w in workloads if w.kind == "container"}
        podman_units = {
            c.id
            for c in containers.values()
            if c.labels.get("PODMAN_SYSTEMD_UNIT") and any(a.unit == c.labels["PODMAN_SYSTEMD_UNIT"] for a in apps)
        }
        for cid in sorted(set(container_workloads) | set(containers)):
            if cid in unit_container_ids or cid in podman_units:
                continue
            apps.append(self._container_app(cid, containers.get(cid), container_workloads.get(cid)))

        unseen_podman = [w for w in container_workloads.values() if w.runtime == "podman" and w.name not in containers]
        if unseen_podman:
            owners = sorted({user_name(w.uid) if w.uid is not None else "root" for w in unseen_podman})
            caps.append(
                Capability(
                    "podman_api",
                    False,
                    f"{len(unseen_podman)} Podman container(s) seen in cgroups without an API (owners: {', '.join(owners)})",
                    "for names, exit codes and logs: as each owner run 'systemctl --user enable --now podman.socket' "
                    "and run the agent as that user, or give the agent access to the socket",
                )
            )
        if others_apps:
            # Only apps matter: other users' desktop and session services (pipewire, GNOME, ...) are fine
            # with what cgroups show, so they are not something the agent is missing.
            names = ", ".join(sorted({f"{a.name} ({a.owner})" for a in others_apps})[:5])
            caps.append(
                Capability(
                    "other_users_services",
                    False,
                    f"{len(others_apps)} service(s) other users run seen through cgroups only (memory, CPU, "
                    f"processes; not restarts or exit codes): {names}",
                    "to see these fully, install an agent as that user too (./fleet install with --user), or run "
                    "them as system services",
                )
            )
        elif other_user_units:
            caps.append(Capability("other_users_services", True,
                                   f"{len(other_user_units)} desktop or session service(s) of other users, "
                                   "seen through cgroups (that is all they need)"))
        unreadable = sum(1 for a in apps if a.role == "app" for s in a.log_sources if not s.readable)
        caps.append(
            Capability(
                "app_logs",
                unreadable == 0,
                f"{unreadable} app log source(s) found but not readable",
                "" if unreadable == 0 else "add the agent user to the group owning those logs (often adm), or use setfacl -m u:<agent>:rX",
            )
        )

        apps.sort(key=lambda a: (a.role != "app", a.runtime, a.name))
        return Inventory(
            host=host_facts(self.proc.root),
            capabilities=caps,
            apps=apps,
            collected_at=datetime.now(timezone.utc).isoformat(),
            agent_version=__version__,
        )
