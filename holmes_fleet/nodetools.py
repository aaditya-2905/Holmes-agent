"""The read-only tools holmes-node runs (tool.run), as the control plane knows them.

The investigator offers them to the AI, and the UI's "look" requests (looks.py) use the same names. The agent
checks every request again against its own allow-list and path policy: this list only describes them, and says
which agent version added each, so an old agent is told apart from a refusal. Standard library only.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

NODE_TOOLS = {
    "uptime": "uptime and load averages",
    "memory": "memory and swap use in MB (free -m)",
    "disk": "space used on each filesystem (df -hT)",
    "disk_inodes": "inodes used on each filesystem (df -i)",
    "processes": "top processes with command lines; args: sort (cpu|memory), limit (1-200)",
    "ports": "listening TCP and UDP ports, with the process where visible (ss -tulnp)",
    "connections": "socket counts by state (ss -s); args: port, to see the TCP connections to or from that port by "
                   "state and by the other end (who is connected to the database?)",
    "network": "network interfaces and addresses (ip -br addr)",
    "routes": "the routing table (ip route)",
    "port_check": "is a TCP port open on the server; args: port, address (default 127.0.0.1; only the server's own "
                  "addresses: checks never leave the server)",
    "http_check": "GET a page of a web service on the server: status, timings, headers, the start of the body; args: "
                  "port, path (default /, no query string), https, vhost (Host header), address (own addresses only); "
                  "redirects are shown, not followed",
    "cert_check": "the TLS certificate a port on the server presents: names, issuer, dates, days left; args: port, "
                  "vhost (the name to ask for), address",
    "timers": "systemd timers, when each last ran and runs next; args: user",
    "package": "installed version of a package; args: name (e.g. nginx, openssl*)",
    "service_status": "systemctl status of one unit with its last 20 log lines; args: unit, user (true for a "
                      "user service of the agent's user)",
    "failed_units": "units in the failed state; args: user",
    "journal": "journal entries, newest last; args: unit or user_unit, priority (emerg..debug), minutes "
               "(1-10080, default 30), lines (1-5000, default 200), grep",
    "kernel": "kernel messages (OOM killer, disk and network errors); args: minutes, lines",
    "container_inspect": "state, health, limits, mounts, ports, working folder and environment variable names "
                         "(never their values) of a container; args: app (the container's app id)",
    "container_files": "what is in a folder inside a container (names, sizes, times); args: app, path (default /)",
    "container_file": "a configuration or text file inside a container, line numbers, secrets masked (never "
                      "credentials, keys, .env files, /run/secrets or data dumps); args: app, path, from_line, lines, "
                      "find",
    "docker_disk": "disk used by container images, containers, volumes and build cache, and how much nothing uses "
                   "(what a prune would free)",
    "list_dir": "files in a folder (names, sizes, owners, times; never contents); args: path (also under /etc)",
    "dir_sizes": "size of each item in a folder, largest first; args: path",
    "read_file": "a configuration or text file with line numbers, secrets masked (never credentials, keys, .env files "
                 "or data dumps); args: path (under /etc, /opt, /srv, /home, /var/lib, /var/www, /usr/local, /tmp, "
                 "/var/log), from_line, lines (1-2000, default 400), find (only lines containing this text)",
    "find_files": "files whose name matches a pattern, in a folder and below; args: path, pattern (e.g. *.conf, "
                  "docker-compose*), depth (1-8, default 4)",
    "service_config": "a systemd unit's files as systemd reads them, drop-ins included (systemctl cat); args: unit, "
                      "user",
}
NODE_TOOL_ARGS = ("unit", "user", "user_unit", "priority", "minutes", "lines", "grep", "sort", "limit", "app", "path",
                  "from_line", "find", "pattern", "depth", "port", "address", "https", "vhost", "name")
NODE_TOOL_INTEGERS = ("minutes", "lines", "limit", "from_line", "depth", "port")
NODE_TOOL_BOOLEANS = ("user", "https")
# Tools added after the first agents, and the agent version that has them: an older agent is told apart from a refusal.
NODE_TOOL_SINCE: Dict[str, Tuple[int, ...]] = {
    **{name: (0, 4, 0) for name in ("routes", "port_check", "http_check", "cert_check", "timers", "package",
                                    "read_file", "find_files", "service_config")},
    **{name: (0, 5, 0) for name in ("container_files", "container_file", "docker_disk")},
}


def version(text: Optional[str]) -> Tuple[int, ...]:
    """0.3.1 -> (0, 3, 1); anything that isn't a number counts as 0."""
    parts = [int(p) if p.isdigit() else 0 for p in (text or "").split(".")[:3]]
    return tuple(parts + [0] * (3 - len(parts)))


def needs(tool: str, params: Dict[str, Any], agent: Optional[str]) -> Optional[str]:
    """The agent version a tool needs ("0.4.0"), when the server's agent is older; else None."""
    need = NODE_TOOL_SINCE.get(tool)
    if tool == "connections" and params.get("port") not in (None, ""):
        need = (0, 4, 0)  # before, it only counted sockets
    if need and agent and version(agent) < need:
        return ".".join(map(str, need))
    return None
