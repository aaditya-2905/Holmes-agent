"""Network checks that stay on this server: is a port open, does a local web service answer.

The checks only connect to this server's own addresses (loopback, or an address one of its interfaces has), and
only to a port that a process on this server listens on (``ss -tln``), so the kernel hands the connection to that
process. That leaves out forwarding rules that would send it elsewhere (a Kubernetes node port, a mesh): those have
no listening socket. Host names are not accepted, because resolving one may ask a DNS server elsewhere. Redirects
are shown, never followed. Each check has a hard time limit, and everything shown is masked.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from holmes_node.redact import redact_text

CONNECT_TIMEOUT = 3.0
HTTP_TIMEOUT = 5.0  # each wait for data
DEADLINE = 10.0  # the whole check, however slowly a server drips its answer
MAX_BODY = 64 * 1024
SHOWN_BODY = 2000
USER_AGENT = "holmes-node-check"
# Response headers worth seeing; cookies are never shown.
SHOWN_HEADERS = ("server", "content-type", "content-length", "location", "cache-control", "date", "retry-after",
                 "www-authenticate", "x-powered-by", "via", "connection", "transfer-encoding", "strict-transport-security")

Address = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class CheckError(ValueError):
    """The address isn't this server's, or a parameter is wrong."""


def own_addresses() -> Set[Address]:
    """Addresses this server's interfaces have (``ip -j addr``); loopback is always allowed besides."""
    try:
        proc = subprocess.run(["ip", "-j", "addr", "show"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=5, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
        interfaces = json.loads(proc.stdout.decode("utf-8", "replace") or "[]")
    except (OSError, subprocess.SubprocessError, ValueError):
        return set()  # no ip, or one too old for -j: loopback only
    out: Set[Address] = set()
    for interface in interfaces if isinstance(interfaces, list) else []:
        for info in (interface.get("addr_info") or []) if isinstance(interface, dict) else []:
            try:
                out.add(ipaddress.ip_address(str(info.get("local", "")).split("%")[0]))
            except ValueError:
                continue
    return out


def local_address(value: Any, own: Optional[Set[Address]] = None) -> str:
    """The address to connect to: loopback by default; otherwise only one of this server's own addresses."""
    if value in (None, "", "localhost"):
        return "127.0.0.1"
    if not isinstance(value, str) or len(value) > 64:
        raise CheckError("address must be an IP address of this server, such as 127.0.0.1")
    try:
        addr = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        raise CheckError(f"address must be an IP address, not a name ({value!r}): names are not resolved, so "
                         "nothing is asked of a DNS server") from None
    if addr.is_unspecified:  # 0.0.0.0 or :: as ss shows a port listening on every address
        return "::1" if addr.version == 6 else "127.0.0.1"
    if addr.is_loopback or addr in (own if own is not None else own_addresses()):
        return str(addr)
    raise CheckError(f"{addr} is not an address of this server: checks never leave it. Use 127.0.0.1, or one of "
                     "the addresses the network tool lists")


def _endpoint(text: str) -> Tuple[str, Optional[int]]:
    host, _, port = text.rpartition(":")
    host = host.strip("[]").split("%")[0]
    if host.lower().startswith("::ffff:") and "." in host:
        host = host[7:]
    return host, (int(port) if port.isdigit() else None)


def listening(ss_output: str, port: int) -> List[str]:
    """The addresses a TCP port listens on, from ``ss -tlnH`` (0.0.0.0, ::, * mean every address)."""
    out = []
    for line in ss_output.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "LISTEN":
            host, p = _endpoint(parts[3])
            if p == port and host not in out:
                out.append(host)
    return out


def _listens_on(hosts: List[str], address: str) -> bool:
    v6 = ":" in address
    for host in hosts:
        if host == address or host == "*" or host == "::":  # :: takes IPv4 too unless bindv6only
            return True
        if host == "0.0.0.0" and not v6:
            return True
    return False


def gate(address: str, port: int) -> Optional[Tuple[int, str]]:
    """None if a local process listens on address:port; otherwise the answer, without connecting."""
    try:
        proc = subprocess.run(["ss", "-tlnH"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=10, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    except (OSError, subprocess.SubprocessError) as e:
        return 127, f"[can't tell what listens on this server (ss: {e}), so nothing was checked]\n"
    hosts = listening(proc.stdout.decode("utf-8", "replace"), port)
    if not hosts:
        return 1, f"Nothing listens on TCP port {port} on this server (ss -tln), so {_hostport(address, port)} is closed.\n"
    if not _listens_on(hosts, address):
        return 1, (f"TCP port {port} listens only on {', '.join(hosts)}, not on {address}: connect to one of those "
                   "instead.\n")
    return None


def _with_deadline(work: Any, sockets: List[socket.socket], what: str) -> Tuple[int, str]:
    """Run a check in a thread; past DEADLINE its sockets are shut, which ends it, and the session goes on."""
    result: List[Tuple[int, str]] = []
    thread = threading.Thread(target=lambda: result.append(work()), daemon=True)
    thread.start()
    thread.join(DEADLINE)
    if thread.is_alive():
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        thread.join(2)
        return 2, f"{what}: stopped after {DEADLINE:.0f} s (it answers too slowly)\n"
    return result[0] if result else (1, f"{what}: failed\n")


def port_check(address: str, port: int) -> Tuple[int, str]:
    """(exit code, text): 0 open, 1 refused or unreachable, 2 timed out."""
    closed = gate(address, port)
    if closed:
        return closed
    started = time.monotonic()
    try:
        with socket.create_connection((address, port), timeout=CONNECT_TIMEOUT):
            took = (time.monotonic() - started) * 1000
        return 0, f"{_hostport(address, port)} is open: a connection was accepted in {took:.1f} ms\n"
    except socket.timeout:
        return 2, (f"{_hostport(address, port)}: no answer within {CONNECT_TIMEOUT:.0f} s (a firewall dropping it, or "
                   "a process too busy to accept)\n")
    except ConnectionRefusedError:
        return 1, f"{_hostport(address, port)} is closed: connection refused (nothing listens there)\n"
    except OSError as e:
        return 1, f"{_hostport(address, port)}: {e}\n"


def http_check(address: str, port: int, path: str, https: bool, vhost: Optional[str]) -> Tuple[int, str]:
    """GET one page of a local web service: status, timings, the main headers and the start of the body."""
    closed = gate(address, port)
    if closed:
        return closed
    sockets: List[socket.socket] = []
    return _with_deadline(lambda: _http(address, port, path, https, vhost, sockets), sockets,
                          f"GET {_hostport(address, port)}{path}")


def _http(address: str, port: int, path: str, https: bool, vhost: Optional[str],
          sockets: List[socket.socket]) -> Tuple[int, str]:
    host_header = vhost or "localhost"
    target = f"{'https' if https else 'http'}://{_hostport(address, port)}{path}"
    conn: http.client.HTTPConnection
    if https:  # a local check: the certificate isn't verified (it is for another name than the address)
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(address, port, timeout=HTTP_TIMEOUT, context=context)
    else:
        conn = http.client.HTTPConnection(address, port, timeout=HTTP_TIMEOUT)
    started = time.monotonic()
    lines: List[str] = [f"GET {target}  (Host: {host_header})"]
    try:
        conn.connect()
        if conn.sock is not None:
            sockets.append(conn.sock)
        connected = time.monotonic()
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host_header)
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Accept", "*/*")
        conn.putheader("Connection", "close")
        conn.endheaders()
        resp = conn.getresponse()
        first_byte = time.monotonic()
        body = resp.read(MAX_BODY + 1)
        done = time.monotonic()
    except socket.timeout:
        return 2, "\n".join(lines + [f"no answer within {HTTP_TIMEOUT:.0f} s"]) + "\n"
    except ConnectionRefusedError:
        return 1, "\n".join(lines + ["connection refused: nothing listens there"]) + "\n"
    except ssl.SSLError as e:
        return 1, "\n".join(lines + [f"TLS failed: {e}" + (" (is it plain HTTP? try https false)" if https else "")]) + "\n"
    except (OSError, http.client.HTTPException) as e:
        return 1, "\n".join(lines + [f"failed: {type(e).__name__}: {e}"]) + "\n"
    finally:
        conn.close()
    lines.append(f"HTTP {resp.status} {resp.reason}")
    lines.append(f"connect {(connected - started) * 1000:.1f} ms, first byte {(first_byte - started) * 1000:.1f} ms, "
                 f"total {(done - started) * 1000:.1f} ms, {len(body[:MAX_BODY])} bytes"
                 + (f" (more than {MAX_BODY} not read)" if len(body) > MAX_BODY else ""))
    for name, value in resp.getheaders():
        if name.lower() in SHOWN_HEADERS:
            lines.append(f"{name}: {value[:300]}")
    if resp.getheader("Set-Cookie") is not None:
        lines.append("[it sets a cookie: not shown]")
    if 300 <= resp.status < 400 and resp.getheader("Location"):
        lines.append("(a redirect: shown, not followed)")
    text = body[:MAX_BODY].decode("utf-8", "replace")
    if "\x00" in text:
        lines.append("\n[binary body, not shown]")
    elif text.strip():
        shown = text[:SHOWN_BODY]
        lines += ["", shown + (f"\n[... {len(text) - SHOWN_BODY} more characters ...]" if len(text) > SHOWN_BODY else "")]
    return (0 if resp.status < 500 else 1), redact_text("\n".join(lines) + "\n")


def cert_check(address: str, port: int, vhost: Optional[str]) -> Tuple[int, str]:
    """The certificate a local TLS port presents: subject, issuer, names, dates and days left (openssl x509)."""
    closed = gate(address, port)
    if closed:
        return closed
    sockets: List[socket.socket] = []
    return _with_deadline(lambda: _cert(address, port, vhost, sockets), sockets, f"TLS {_hostport(address, port)}")


def _cert(address: str, port: int, vhost: Optional[str], sockets: List[socket.socket]) -> Tuple[int, str]:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # read it, don't judge it: it is for a name, not this address
    try:
        with socket.create_connection((address, port), timeout=CONNECT_TIMEOUT) as raw:
            sockets.append(raw)
            with context.wrap_socket(raw, server_hostname=vhost) as tls:
                der = tls.getpeercert(binary_form=True)
                version = tls.version()
    except socket.timeout:
        return 2, f"{_hostport(address, port)}: no answer within {CONNECT_TIMEOUT:.0f} s\n"
    except ConnectionRefusedError:
        return 1, f"{_hostport(address, port)} is closed: connection refused\n"
    except (OSError, ssl.SSLError) as e:
        return 1, f"{_hostport(address, port)}: TLS failed: {e} (is it plain HTTP?)\n"
    if not der:
        return 1, f"{_hostport(address, port)} presented no certificate\n"
    pem = ssl.DER_cert_to_PEM_cert(der).encode()
    fields = ["-subject", "-issuer", "-startdate", "-enddate", "-serial"]
    out = ""
    for extra in (["-ext", "subjectAltName"], []):  # -ext needs OpenSSL 1.1.1
        try:
            proc = subprocess.run(["openssl", "x509", "-noout"] + fields + extra, input=pem, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=10, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
        except FileNotFoundError:
            return 127, "[openssl is not installed on this server, so the certificate can't be read]\n"
        except (OSError, subprocess.SubprocessError) as e:
            return 126, f"[could not run openssl: {e}]\n"
        if proc.returncode == 0:
            out = proc.stdout.decode("utf-8", "replace")
            break
    lines = [f"{_hostport(address, port)}  {version}" + (f"  (SNI {vhost})" if vhost else "")]
    lines += [line for line in out.splitlines() if line.strip()]
    for line in out.splitlines():
        if line.startswith("notAfter="):
            try:
                left = (ssl.cert_time_to_seconds(line.split("=", 1)[1].strip()) - time.time()) / 86400
            except ValueError:
                break
            lines.append(f"expires in {left:.0f} days" if left >= 0 else f"EXPIRED {-left:.0f} days ago")
    return 0, "\n".join(lines) + "\n"


def _hostport(address: str, port: int) -> str:
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def connections_on(ss_output: str, port: int, limit: int = 20) -> str:
    """TCP connections to or from a local port (``ss -tan`` output), counted by state and by the other end."""
    states: Dict[str, int] = {}
    peers: Dict[Tuple[str, str], int] = {}
    for line in ss_output.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        state, local, peer = parts[0], parts[3], parts[4]
        local_port, peer_port = _port(local), _port(peer)
        if local_port == port and state != "LISTEN":
            direction = "in"
        elif peer_port == port:
            direction = "out"
        else:
            continue
        states[state] = states.get(state, 0) + 1
        if state == "ESTAB":
            key = (direction, peer.rpartition(":")[0].strip("[]") if direction == "in" else peer)
            peers[key] = peers.get(key, 0) + 1
    if not states:
        return f"No TCP connections to or from port {port}.\n"
    total = sum(states.values())
    out = [f"{total} TCP connection(s) on port {port}: "
           + ", ".join(f"{n} {s}" for s, n in sorted(states.items(), key=lambda x: -x[1]))]
    if peers:
        out.append("")
        out.append("Established, by the other end (in: to this server's port; out: from here to that port):")
        for (direction, who), n in sorted(peers.items(), key=lambda x: -x[1])[:limit]:
            out.append(f"{n:>6}  {direction:<3}  {who}")
        if len(peers) > limit:
            out.append(f"        ... and {len(peers) - limit} more")
    return "\n".join(out) + "\n"


def _port(endpoint: str) -> Optional[int]:
    tail = endpoint.rpartition(":")[2]
    return int(tail) if tail.isdigit() else None
