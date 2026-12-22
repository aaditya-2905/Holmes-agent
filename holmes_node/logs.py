"""Find where each app writes its logs, without configuration.

Sources, strongest first:
  open_fd            files the app's processes have open (agent's own user only)
  unit_stdout        StandardOutput=/StandardError= file:/append: in the unit
  logs_directory     LogsDirectory= of the unit
  container_runtime  the container runtime's log API
  journal            the unit's journal stream, or containers using journald
  container_mount    host directories mounted into a container that hold logs
  argv               log paths in the command line (--log-file=..., -Dlog.path=...)
  conventional_dir   /var/log/<name>, <WorkingDirectory>/logs, /opt/<name>/logs

Every path passes the local policy (holmes_node.policy) before it is kept.
"""

from __future__ import annotations

import fnmatch
import glob
import os
import re
from typing import Callable, Iterable, List, Optional, Sequence

from holmes_node.models import LogSource
from holmes_node.policy import is_glob_allowed, is_path_allowed
from holmes_node.procfs import ProcReader

LOG_FILE_SUFFIXES = (".log", ".out", ".err")
_LOG_DIR_HINT = re.compile(r"(^|/)(logs?|log_dir|logdir)(/|$)", re.IGNORECASE)
_PATH_TOKEN = re.compile(r"(/[^\s'\",;:=]+)")
_NOT_LOGS = (
    ".so", ".jar", ".db", ".sqlite", ".sock", ".pid", ".lock", ".py", ".pyc",
    ".conf", ".cnf", ".ini", ".yaml", ".yml", ".json", ".xml", ".ibd", ".frm",
)
_GENERIC_NAMES = {
    "", "root", "nobody", "daemon", "www-data", "app", "user", "service", "server",
    "main", "run", "start", "sh", "bash", "python", "python3", "java", "node", "ruby",
    "perl", "php", "dotnet", "sleep", "init", "tini", "dumb-init", "s6-svscan",
}


def looks_like_log_file(path: str) -> bool:
    lowered = path.lower()
    if lowered.endswith(_NOT_LOGS):
        return False
    if lowered.endswith(LOG_FILE_SUFFIXES):
        return True
    return bool(_LOG_DIR_HINT.search(os.path.dirname(lowered)))


def name_candidates(*names: Optional[str]) -> List[str]:
    """Names an app's log directory is likely called, e.g. grafana-server → grafana-server, grafana."""
    out: List[str] = []
    for raw in names:
        if not raw:
            continue
        name = raw.split("/")[-1]
        for suffix in (".service", ".scope"):
            if name.endswith(suffix):
                name = name[: -len(suffix)]
        name = name.split("@", 1)[0].split(":", 1)[0]
        variants = [name]
        for suffix in ("-server", "-daemon", "-service", "-worker", "d"):
            if name.endswith(suffix) and len(name) > len(suffix) + 2:
                variants.append(name[: -len(suffix)])
        for v in variants:
            v = v.strip().lower()
            if v and v not in _GENERIC_NAMES and v not in out and re.match(r"^[a-z0-9._-]+$", v):
                out.append(v)
    return out


class LogDiscoverer:
    def __init__(
        self,
        proc: Optional[ProcReader] = None,
        system_journal_readable: bool = False,
        own_uid: Optional[int] = None,
        var_log: str = "/var/log",
        opt_dir: str = "/opt",
        path_allowed: Callable[[str], bool] = is_path_allowed,
        glob_allowed: Callable[[str], bool] = is_glob_allowed,
    ) -> None:
        self.proc = proc or ProcReader()
        self.system_journal_readable = system_journal_readable
        self.own_uid = os.getuid() if own_uid is None else own_uid
        self.var_log = var_log
        self.opt_dir = opt_dir
        self.path_allowed = path_allowed
        self.glob_allowed = glob_allowed

    # -- helpers ---------------------------------------------------------

    def _add_file(self, sources: List[LogSource], path: str, via: str, note: str = "") -> None:
        if not self.path_allowed(path) or not os.path.isfile(path):
            return
        sources.append(LogSource("file", os.path.realpath(path), via, os.access(path, os.R_OK), note))

    def _add_dir(self, sources: List[LogSource], directory: str, via: str) -> None:
        """Add a log directory as a glob, so files created later are picked up."""
        if not os.path.isdir(directory):
            return
        directory = os.path.realpath(directory)
        try:
            names = os.listdir(directory)
        except OSError:
            # Exists but unreadable: keep it so the UI can show what to grant.
            pattern = os.path.join(directory, "*.log")
            if self.glob_allowed(pattern):
                sources.append(LogSource("glob", pattern, via, False, "directory not readable by the agent"))
            return
        suffixes = sorted({os.path.splitext(n)[1].lower() for n in names if n.lower().endswith(LOG_FILE_SUFFIXES)})
        for suffix in suffixes:
            pattern = os.path.join(directory, "*" + suffix)
            if not self.glob_allowed(pattern):
                continue
            matches = [m for m in glob.glob(pattern) if self.path_allowed(m)]
            readable = any(os.access(m, os.R_OK) for m in matches)
            sources.append(LogSource("glob", pattern, via, readable, f"{len(matches)} file(s)"))

    def _journal(self, sources: List[LogSource], match: str, uid: Optional[int], via: str = "journal") -> None:
        readable = self.system_journal_readable or (uid is not None and uid == self.own_uid)
        note = "" if readable else "agent user cannot read this journal (needs group systemd-journal or adm)"
        sources.append(LogSource("journal", match, via, readable, note))

    def _from_processes(self, sources: List[LogSource], pids: Sequence[int]) -> None:
        for pid in pids:
            for path in self.proc.open_files(pid) or []:
                if looks_like_log_file(path):
                    self._add_file(sources, path, "open_fd")
            for arg in self.proc.argv(pid)[1:]:
                for token in _PATH_TOKEN.findall(arg):
                    if looks_like_log_file(token):
                        if os.path.isdir(token):
                            self._add_dir(sources, token, "argv")
                        else:
                            self._add_file(sources, token, "argv")
                    elif os.path.isdir(token) and _LOG_DIR_HINT.search(token + "/"):
                        self._add_dir(sources, token, "argv")

    def _conventional(self, sources: List[LogSource], names: Iterable[str], workdir: Optional[str]) -> None:
        for name in names:
            self._add_dir(sources, os.path.join(self.var_log, name), "conventional_dir")
            self._add_file(sources, os.path.join(self.var_log, name + ".log"), "conventional_dir")
            self._add_dir(sources, os.path.join(self.opt_dir, name, "logs"), "conventional_dir")
            self._add_dir(sources, os.path.join(self.opt_dir, name, "log"), "conventional_dir")
        if workdir and workdir not in ("/", "") and os.path.isabs(workdir):
            for sub in ("logs", "log"):
                self._add_dir(sources, os.path.join(workdir, sub), "conventional_dir")

    # -- public ----------------------------------------------------------

    def for_unit(
        self,
        unit: str,
        props: dict,
        pids: Sequence[int],
        uid: Optional[int],
        user_unit: bool,
        owner: str,
        stdout_files: Sequence[str],
        logs_dirs: Sequence[str],
        comms: Sequence[str],
    ) -> List[LogSource]:
        sources: List[LogSource] = []
        if user_unit:
            self._journal(sources, f"_SYSTEMD_USER_UNIT={unit} _UID={uid}", uid)
        else:
            self._journal(sources, f"_SYSTEMD_UNIT={unit}", uid)
        for path in stdout_files:
            self._add_file(sources, path, "unit_stdout")
        for directory in logs_dirs:
            self._add_dir(sources, directory, "logs_directory")
        self._from_processes(sources, pids)
        self._conventional(
            sources,
            name_candidates(unit, owner, *comms),
            props.get("WorkingDirectory") or None,
        )
        return dedupe(sources)

    def for_container(
        self,
        runtime: str,
        socket: Optional[str],
        container_id: str,
        name: str,
        log_driver: Optional[str],
        mounts: Sequence[dict],
        pids: Sequence[int],
        image: str = "",
        uid: Optional[int] = None,
    ) -> List[LogSource]:
        sources: List[LogSource] = []
        if socket:
            sources.append(
                LogSource("container", f"{runtime}:{socket}:{container_id}", "container_runtime", True)
            )
        if log_driver == "journald" and not socket:
            # With a runtime API, its log endpoint already serves journald-driver
            # logs; adding the journal too would count every line twice.
            self._journal(sources, f"CONTAINER_ID_FULL={container_id}", uid)
        for mount in mounts:
            src = mount.get("source", "")
            dst = mount.get("destination", "")
            if mount.get("type") not in ("bind", "volume") or not src:
                continue
            if _LOG_DIR_HINT.search(dst + "/") or _LOG_DIR_HINT.search(src + "/"):
                if os.path.isdir(src):
                    self._add_dir(sources, src, "container_mount")
                elif looks_like_log_file(src):
                    self._add_file(sources, src, "container_mount")
        # Container processes see their own mount namespace, so /proc fds and
        # argv paths are not host paths; only mounts and the runtime API apply.
        image_name = image.split("@", 1)[0].rsplit("/", 1)[-1].split(":", 1)[0]
        self._conventional(sources, name_candidates(name, image_name), None)
        return dedupe(sources)


def dedupe(sources: List[LogSource]) -> List[LogSource]:
    """Drop exact duplicates and files already covered by a glob; keep the first (strongest) via."""
    globs = [s.ref for s in sources if s.kind == "glob"]
    seen = set()
    out: List[LogSource] = []
    for s in sources:
        key = (s.kind, s.ref)
        if key in seen:
            continue
        if s.kind == "file" and any(fnmatch.fnmatchcase(s.ref, g) for g in globs):
            continue
        seen.add(key)
        out.append(s)
    return out
