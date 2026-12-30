"""The tools added in agent 0.4.0: reading configuration, and network checks that stay on the server."""

import http.server
import ipaddress
import os
import threading

import pytest

from holmes_node import localnet
from holmes_node.policy import is_config_allowed, is_config_readable
from holmes_node.tools import Context, ToolError, run_tool

CTX = Context()


def run(tool, **args):
    return run_tool(tool, args, CTX)


# ------------------------------------------------------------- the policy


def test_config_policy():
    for ok in ("/etc/nginx/nginx.conf", "/etc/systemd/system/api.service", "/opt/shop/docker-compose.yml",
               "/home/deploy/app/config.yaml", "/usr/lib/systemd/system/ssh.service", "/etc/ssh/sshd_config",
               "/etc/ssh/ssh_host_ed25519_key.pub"):
        assert is_config_readable(ok), ok
    for refused in ("/etc/shadow", "/etc/sudoers.d/admins", "/etc/ssh/ssh_host_ed25519_key", "/etc/ssl/private/x",
                    "/etc/letsencrypt/accounts/acme/private_key.json", "/etc/wireguard/wg0.conf",
                    "/etc/NetworkManager/system-connections/Office.nmconnection", "/etc/krb5.keytab",
                    "/opt/shop/.env", "/opt/shop/prod.env", "/home/deploy/.ssh/config", "/root/app.conf",
                    "/etc/ipsec.secrets", "/opt/shop/certs/tls.key", "/proc/1/environ", "/usr/bin/python3",
                    "relative/app.conf", "/etc/rancher/k3s/k3s.yaml"):
        assert not is_config_readable(refused), refused
    assert is_config_allowed("/opt/shop/backup.sql") and not is_config_readable("/opt/shop/backup.sql")  # data


# ------------------------------------------------------------ read_file


def test_read_file_numbers_masks_and_pages(tmp_path):
    conf = tmp_path / "app.conf"
    conf.write_text("".join(f"line {i}\n" for i in range(1, 11)) + "DB_PASSWORD=hunter2\nurl = postgres://app:s3cret@db/x\n")
    out = run("read_file", path=str(conf)).output
    assert out.splitlines()[0].startswith(f"{conf}  ") and "(lines 1-12 of 12)" in out
    assert "    11  DB_PASSWORD=[REDACTED]" in out and "hunter2" not in out and "s3cret" not in out
    page = run("read_file", path=str(conf), from_line=4, lines=2).output
    assert "(lines 4-5 of 12; more from from_line=6)" in page and "     4  line 4" in page and "line 6" not in page
    found = run("read_file", path=str(conf), find="LINE 1").output
    assert "2 line(s) containing 'LINE 1'" in found and "     1  line 1" in found and "    10  line 10" in found
    assert "the file has 12 lines" in run("read_file", path=str(conf), from_line=50).output


def test_read_file_refusals(tmp_path):
    (tmp_path / "bin.dat").write_bytes(b"\x7fELF\x00\x00")
    assert "[binary file: not shown]" in run("read_file", path=str(tmp_path / "bin.dat")).output
    locked = tmp_path / "locked.conf"
    locked.write_text("x")
    locked.chmod(0)
    try:
        if not os.access(str(locked), os.R_OK):  # the tests don't run as root, like the agent
            result = run("read_file", path=str(locked))
            assert result.exit_code == 13 and "permission denied" in result.output
    finally:
        locked.chmod(0o600)
    assert run("read_file", path=str(tmp_path / "missing.conf")).exit_code == 2
    (tmp_path / ".env").write_text("TOKEN=x")
    (tmp_path / "link.conf").symlink_to("/etc/shadow")
    for args in ({"path": str(tmp_path / ".env")}, {"path": str(tmp_path / "link.conf")}, {"path": "/etc/shadow"},
                 {"path": str(tmp_path / "dump.sql")}, {"path": "app.conf"},
                 {"path": str(locked), "lines": 0}, {"path": str(locked), "find": ""}, {"path": str(locked), "x": 1}):
        with pytest.raises(ToolError):
            run("read_file", **args)
    with pytest.raises(ToolError, match="is a folder"):
        run("read_file", path=str(tmp_path))


def test_find_files_and_list_dir(tmp_path):
    (tmp_path / "shop" / "nginx").mkdir(parents=True)
    (tmp_path / "shop" / "docker-compose.yml").write_text("services: {}\n")
    (tmp_path / "shop" / "nginx" / "shop.conf").write_text("server {}\n")
    (tmp_path / "shop" / ".ssh").mkdir()
    (tmp_path / "shop" / ".ssh" / "deploy.conf").write_text("x")
    out = run("find_files", path=str(tmp_path), pattern="*.conf").output
    assert str(tmp_path / "shop" / "nginx" / "shop.conf") in out and ".ssh" not in out
    assert "docker-compose.yml" in run("find_files", path=str(tmp_path), pattern="docker-compose*").output
    assert "No files named" in run("find_files", path=str(tmp_path), pattern="*.toml").output
    assert "No files named" in run("find_files", path=str(tmp_path), pattern="*.conf", depth=1).output
    for bad in ({"pattern": "a b"}, {"pattern": "-delete"}, {"pattern": "../x"}, {"pattern": "*.conf", "depth": 9}):
        with pytest.raises(ToolError):
            run("find_files", path=str(tmp_path), **bad)
    assert run("list_dir", path="/etc").exit_code == 0  # configuration folders can be listed now
    for refused in ("/etc/ssl/private", "/root", os.path.expanduser("~/.ssh")):
        with pytest.raises(ToolError):
            run("list_dir", path=refused)
    with pytest.raises(ToolError):
        run("service_config", unit="nginx; reboot")


# -------------------------------------------------------------- network


def test_only_own_addresses():
    own = {ipaddress.ip_address("192.168.1.5"), ipaddress.ip_address("fe80::1")}
    assert localnet.local_address(None, own) == "127.0.0.1"
    assert localnet.local_address("localhost", own) == "127.0.0.1"
    assert localnet.local_address("0.0.0.0", own) == "127.0.0.1"
    assert localnet.local_address("::", own) == "::1"
    assert localnet.local_address("127.0.0.53", own) == "127.0.0.53"
    assert localnet.local_address("192.168.1.5", own) == "192.168.1.5"
    for bad in ("192.168.1.6", "8.8.8.8", "example.com", "10.0.0.1/8", 5, "1" * 100):
        with pytest.raises(localnet.CheckError):
            localnet.local_address(bad, own)
    assert all(isinstance(a, (ipaddress.IPv4Address, ipaddress.IPv6Address)) for a in localnet.own_addresses())


class _Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            body = b'{"status": "ok", "api_key": "abc123secret", "host": "' + self.headers["Host"].encode() + b'"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "session=very-secret")
        elif self.path == "/boom":
            body = b"x" * 5000
            self.send_response(503)
        else:
            body = b""
            self.send_response(301)
            self.send_header("Location", "https://example.com/elsewhere")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def site():
    server = http.server.HTTPServer(("127.0.0.1", 0), _Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port
    server.shutdown()
    server.server_close()


def test_port_and_http_checks(site):
    open_ = run("port_check", port=site)
    assert open_.exit_code == 0 and "is open" in open_.output
    assert run("port_check", port=1).exit_code == 1
    ok = run("http_check", port=site, path="/health", vhost="shop.example.com")
    assert ok.exit_code == 0 and "HTTP 200 OK" in ok.output and '"host": "shop.example.com"' in ok.output
    assert "abc123secret" not in ok.output and "very-secret" not in ok.output and "sets a cookie" in ok.output
    moved = run("http_check", port=site).output
    assert "HTTP 301" in moved and "Location: https://example.com/elsewhere" in moved and "not followed" in moved
    boom = run("http_check", port=site, path="/boom")
    assert boom.exit_code == 1 and "HTTP 503" in boom.output and "3000 more characters" in boom.output
    assert "TLS failed" in run("http_check", port=site, https=True).output
    for bad in ({"path": "/x?id=1"}, {"path": "health"}, {"path": "/a/../b"}, {"vhost": "a b"}, {"address": "1.1.1.1"},
                {"port": 0}, {"port": "80"}, {"https": "yes"}):
        with pytest.raises(ToolError):
            run("http_check", **{"port": site, **bad})
    with pytest.raises(ToolError, match="port is required"):
        run("port_check")


SS = """State   Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
LISTEN  0      244          0.0.0.0:5432       0.0.0.0:*
ESTAB   0      0        10.0.0.5:5432      10.0.0.7:51234
ESTAB   0      0        10.0.0.5:5432      10.0.0.7:51235
ESTAB   0      0        10.0.0.5:5432      10.0.0.8:40000
TIME-WAIT 0    0        10.0.0.5:5432      10.0.0.9:40001
ESTAB   0      0        10.0.0.5:46000     10.0.0.20:5432
ESTAB   0      0     [::ffff:10.0.0.5]:22  [::ffff:10.0.0.1]:6000
"""


def test_connections_on_a_port():
    out = localnet.connections_on(SS, 5432)
    assert out.startswith("5 TCP connection(s) on port 5432: 4 ESTAB, 1 TIME-WAIT")
    assert "     2  in   10.0.0.7" in out and "     1  in   10.0.0.8" in out and "     1  out  10.0.0.20:5432" in out
    assert localnet.connections_on(SS, 22).startswith("1 TCP connection(s)")
    assert localnet.connections_on(SS, 9999) == "No TCP connections to or from port 9999.\n"
    assert run("connections", port=22).exit_code == 0
    assert "Total" in run("connections").output or run("connections").exit_code == 127


def test_timers_and_packages():
    assert run("timers").exit_code in (0, 1, 127)
    for bad in ("-a", "a b", "x;y", "", 5):
        with pytest.raises(ToolError):
            run("package", name=bad)
    found = run("package", name="python3*")
    if found.exit_code != 127:
        assert " un" not in found.output


@pytest.fixture
def tls_site(tmp_path):
    import shutil
    import ssl
    import subprocess
    if not shutil.which("openssl"):
        pytest.skip("openssl is not installed")
    key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
                    "-days", "30", "-subj", "/CN=shop.example.com"], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server = http.server.HTTPServer(("127.0.0.1", 0), _Site)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port
    server.shutdown()
    server.server_close()


def test_cert_and_https_checks(tls_site, site):
    out = run("cert_check", port=tls_site, vhost="shop.example.com").output
    assert "CN" in out and "shop.example.com" in out and ("expires in 30 days" in out or "expires in 29 days" in out)
    assert "TLS failed" in run("cert_check", port=site).output  # plain HTTP
    assert "HTTP 200" in run("http_check", port=tls_site, path="/health", https=True).output
    with pytest.raises(ToolError):
        run("cert_check", port=tls_site, address="203.0.113.9")


# ------------------------------------------------- from the security review


KEY = """tls:
  cert: /etc/shop/tls.crt
  key: |
    -----BEGIN PRIVATE KEY-----
    MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7
    a2V5IGJvZHkgbGluZSB0d28gb2YgdGhlIHByaXZhdGUga2V5Cg
    -----END PRIVATE KEY-----
port: 8443
"""


def test_a_key_is_never_shown_in_pieces(tmp_path):
    conf = tmp_path / "shop.yaml"
    conf.write_text(KEY)
    whole = run("read_file", path=str(conf)).output
    middle = run("read_file", path=str(conf), from_line=5, lines=2).output
    found = run("read_file", path=str(conf), find="MIIE").output
    for out in (whole, middle, found):
        body = "\n".join(out.splitlines()[2:])  # after the file line and the note, which repeats the search
        assert "MIIE" not in body and "a2V5" not in body
    assert "     8  port: 8443" in whole  # the numbers after the key stay true
    assert "     5  [REDACTED]" in middle and "0 line(s) containing" in found


def test_config_values_are_masked(tmp_path):  # (a folder named *secret* would be refused)
    conf = tmp_path / "mixed.conf"
    conf.write_text("requirepass r3dis\n#masterauth old\n  auth_pass kp1\nstats auth admin:hap\nrootpw {SSHA}x\n"
                    'psk="wifi"\nmachine h login u password netrc1\n'
                    'proxy_set_header Authorization "Basic dXNlcjpwYXNz";\nlisten 6379\n')
    out = run("read_file", path=str(conf)).output
    for secret in ("r3dis", "old", "kp1", "admin:hap", "SSHA", "wifi", "netrc1", "dXNlcjpwYXNz"):
        assert secret not in out, secret
    assert "     9  listen 6379" in out
    for name in ("htpasswd.users", "sasl_passwd", "ceph.client.admin.keyring", "chrony.keys", "userlist.txt", "token"):
        (tmp_path / name).write_text("x")
        with pytest.raises(ToolError):
            run("read_file", path=str(tmp_path / name))


def test_lines_are_split_like_an_editor(tmp_path):
    conf = tmp_path / "ff.conf"
    conf.write_bytes(b"one\x0ctwo\r\nthree\n")
    out = run("read_file", path=str(conf)).output
    assert "(lines 1-2 of 2)" in out and "     2  three" in out


def test_only_ports_something_listens_on():
    ss = ("LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"
          "LISTEN 0 511 [::]:443 [::]:*\nLISTEN 0 50 [::ffff:127.0.0.1]:9000 *:*\n")
    assert localnet.listening(ss, 53) == ["127.0.0.53"] and localnet.listening(ss, 9000) == ["127.0.0.1"]
    assert localnet._listens_on(localnet.listening(ss, 80), "192.168.1.5")
    assert localnet._listens_on(localnet.listening(ss, 443), "127.0.0.1")
    assert not localnet._listens_on(localnet.listening(ss, 53), "127.0.0.1")
    closed = run("port_check", port=1)
    assert closed.exit_code == 1 and "Nothing listens on TCP port 1" in closed.output


class _Drip(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        import time
        self.send_response(200)
        self.send_header("Content-Length", "1000")
        self.end_headers()
        for _ in range(100):
            self.wfile.write(b"x")
            self.wfile.flush()
            time.sleep(0.2)

    def log_message(self, *args):
        pass


def test_a_slow_server_cant_hold_the_session(monkeypatch):
    import time
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Drip)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(localnet, "DEADLINE", 1.0)
    try:
        started = time.monotonic()
        result = run("http_check", port=server.server_port)
        assert time.monotonic() - started < 5
        assert result.exit_code == 2 and "stopped after 1 s" in result.output
    finally:
        server.shutdown()
        server.server_close()
