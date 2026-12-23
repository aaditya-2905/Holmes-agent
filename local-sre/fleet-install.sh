#!/bin/sh
# Install (or upgrade) holmes-node on a server from this machine, then add the server. Run it as:
#
#   ./fleet install NAME LOGIN [options]
#
#   NAME            the server's name in the fleet, e.g. web-01
#   LOGIN           how YOU log in to it: you@10.0.0.5, you@10.0.0.5:2222, or a Host from your ~/.ssh/config.
#                   Your own SSH keys and config are used; nothing of the control plane's.
# Options:
#   --user NAME     the user that runs the agent there (default: holmes). If it isn't you, you need sudo
#                   there: the user is created if missing (shell /bin/sh, no password), added to the
#                   read-only log groups systemd-journal and adm, and allowed to run its service at boot
#   --address A     how the control plane reaches it: USER@HOST[:PORT] (default: that user at LOGIN's host
#                   and port; needed when LOGIN is a Host alias or goes through a jump host)
#   --from ADDRS    accept the control plane's key only from these addresses (e.g. 203.0.113.7)
#   --no-groups     don't add the agent's user to systemd-journal and adm
#   --no-docker-gateway   don't set up the read-only Docker gateway (see below)
#
# What it does:
#   1. copies holmes_node to the server and runs its install.sh as that user (never as root)
#      Where Docker runs, it also sets up the read-only Docker gateway (with sudo): a small service, as
#      its own user, that lets the agent list containers and read their state and logs, and nothing
#      else. The agent's user then needs no docker group (which is as powerful as root), and is taken
#      out of it if it was in it
#   2. reads the server's host key fingerprint over YOUR login, which you have already verified,
#      so there's nothing to compare by hand
#   3. adds the server to the fleet with that fingerprint, and pulls once
# Running it again upgrades the agent and keeps everything else.
set -eu
cd "$(dirname "$0")/.."

say() { printf '%s\n' "$*"; }
fail() { printf 'fleet install: %s\n' "$*" >&2; exit 1; }
usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; }

NAME=""; LOGIN=""; TARGET="holmes"; ADDRESS=""; FROM=""; GROUPS_TOO=1; DOCKER_GW=1
while [ $# -gt 0 ]; do
    case "$1" in
        --user) TARGET="${2:?--user needs a value}"; shift 2 ;;
        --address) ADDRESS="${2:?--address needs a value}"; shift 2 ;;
        --from) FROM="${2:?--from needs a value}"; shift 2 ;;
        --no-groups) GROUPS_TOO=""; shift ;;
        --no-docker-gateway) DOCKER_GW=""; shift ;;
        -h|--help) usage; exit 0 ;;
        -*) fail "unknown option $1 (see ./fleet install --help)" ;;
        *)
            if [ -z "$NAME" ]; then NAME="$1"
            elif [ -z "$LOGIN" ]; then LOGIN="$1"
            else fail "too many arguments (see ./fleet install --help)"; fi
            shift ;;
    esac
done
[ -n "$NAME" ] && [ -n "$LOGIN" ] || { usage >&2; exit 2; }

# Everything below goes into a command line on the server: accept only plain values.
printf '%s' "$NAME" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$' \
    || fail "server names are letters, digits, '.', '_' and '-' (e.g. web-01)"
printf '%s' "$TARGET" | grep -Eq '^[a-z_][a-z0-9_-]{0,31}$' || fail "--user: not a valid user name: $TARGET"
[ -z "$FROM" ] || printf '%s' "$FROM" | grep -Eq '^[0-9A-Fa-f.:/,*!?-]+$' \
    || fail "--from: addresses or patterns like 203.0.113.7,10.0.0.0/8"

# LOGIN: user@host, user@host:port, or an alias from ~/.ssh/config
DEST="$LOGIN"; PORT=""
case "$LOGIN" in
    *:*:*) ;;  # IPv6 or odd: give it to ssh as it is
    *:*)
        PORT="${LOGIN##*:}"; DEST="${LOGIN%:*}"
        printf '%s' "$PORT" | grep -Eq '^[0-9]{1,5}$' || fail "not a port: $PORT"
        ;;
esac
case "$DEST" in -*) fail "not a login: $LOGIN" ;; esac
HOST="${DEST#*@}"
if [ -z "$ADDRESS" ]; then
    case "$DEST" in
        *@*) ADDRESS="$TARGET@$HOST${PORT:+:$PORT}" ;;
        *) fail "$LOGIN looks like a Host from your SSH config: say how the control plane reaches it with
  --address $TARGET@<address or name it can resolve>[:port]" ;;
    esac
fi

KEY="$(./fleet key | head -n 1)"
printf '%s' "$KEY" | grep -Eq '^ssh-[a-z0-9-]+ [A-Za-z0-9+/=]+( [A-Za-z0-9@._+=-]+)?$' \
    || fail "could not read the control plane's public key (./fleet key printed: $KEY)"

# One login for everything (your password or passphrase is asked at most once). /tmp: the socket path is short.
CM="$(mktemp -d /tmp/holmes-fleet.XXXXXX)"
SSH_OPTS="-o ControlPath=$CM/s ${PORT:+-p $PORT}"
cleanup() {
    # shellcheck disable=SC2086
    ssh $SSH_OPTS -O exit "$DEST" >/dev/null 2>&1 || true
    rm -rf "$CM"
}
trap cleanup EXIT INT TERM
say "Logging in to $DEST ..."
# shellcheck disable=SC2086
ssh $SSH_OPTS -o ControlMaster=yes -o ControlPersist=300 -fN "$DEST" || fail "could not log in to $LOGIN"

# What runs on the server, as you (values are checked above; KEY has no quotes in it).
mkdir "$CM/pkg" "$CM/pkg/holmes_node"
cp holmes_node/*.py holmes_node/install.sh "$CM/pkg/holmes_node/"   # the agent only: no caches, no tests
{
    printf "TARGET='%s'; KEY='%s'; FROM='%s'; GROUPS_TOO='%s'; DOCKER_GW='%s'\n" \
        "$TARGET" "$KEY" "$FROM" "$GROUPS_TOO" "$DOCKER_GW"
    cat <<'EOS'
set -eu
D=$(cd "$(dirname "$0")" && pwd)
say() { printf "%s\n" "$*"; }
set -- --key "$KEY"
[ -z "$FROM" ] || set -- "$@" --from "$FROM"
docker_socket() {
    for s in /run/docker.sock /var/run/docker.sock /run/podman/podman.sock; do
        if [ -S "$s" ]; then echo "$s"; return; fi
    done
}
# The read-only Docker gateway (holmes_node/docker_gateway.py), as the system service holmes-docker-gateway
docker_gateway() {
    SOCK=$(docker_socket)
    [ -n "$SOCK" ] || return 0
    SG=$(stat -c %G "$(readlink -f "$SOCK")")
    if [ "$SG" = root ]; then
        say "Containers: $SOCK belongs to the group root, so no read-only gateway for it (memory and CPU of containers are still watched)."
        return 0
    fi
    PY=""
    for p in /usr/bin/python3 /usr/bin/python3.13 /usr/bin/python3.12 /usr/bin/python3.11 /usr/bin/python3.10 \
             /usr/bin/python3.9 /usr/bin/python3.8 /usr/local/bin/python3; do
        if [ -x "$p" ] && "$p" -c 'import sys; sys.exit(sys.version_info < (3, 7))' 2>/dev/null; then PY=$p; break; fi
    done
    [ -n "$PY" ] || { say "Containers: no Python 3.7+ in /usr/bin for the Docker gateway; skipped."; return 0; }
    NOLOGIN=/usr/sbin/nologin; [ -x "$NOLOGIN" ] || NOLOGIN=/sbin/nologin; [ -x "$NOLOGIN" ] || NOLOGIN=/bin/false
    if ! id holmes-gw >/dev/null 2>&1; then
        sudo useradd --system --no-create-home --home-dir /nonexistent --shell "$NOLOGIN" holmes-gw
    fi
    # Root-owned, outside the agent's home: the agent's user can't change what the gateway runs.
    sudo install -d -m 0755 -o root -g root /usr/local/lib/holmes-docker-gateway
    sudo install -m 0644 -o root -g root "$D/holmes_node/docker_gateway.py" /usr/local/lib/holmes-docker-gateway/
    AG=$(id -gn "$TARGET")
    sudo tee /etc/systemd/system/holmes-docker-gateway.socket >/dev/null <<UNIT
[Unit]
Description=Read-only Docker access for holmes-node (socket for the group $AG)

[Socket]
ListenStream=/run/holmes-docker-gateway/docker.sock
SocketUser=root
SocketGroup=$AG
SocketMode=0660
DirectoryMode=0755
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
UNIT
    sudo tee /etc/systemd/system/holmes-docker-gateway.service >/dev/null <<UNIT
[Unit]
Description=Read-only Docker access for holmes-node: lists containers, reads their state and logs
Requires=holmes-docker-gateway.socket
After=docker.service podman.service

[Service]
ExecStart=$PY -I /usr/local/lib/holmes-docker-gateway/docker_gateway.py --upstream $SOCK
User=holmes-gw
Group=holmes-gw
SupplementaryGroups=$SG
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
MemoryMax=128M
TasksMax=64
Restart=on-failure
UNIT
    sudo systemctl daemon-reload
    sudo systemctl stop holmes-docker-gateway.service 2>/dev/null || true   # an upgrade: the next read starts the new one
    sudo systemctl enable --quiet holmes-docker-gateway.socket
    sudo systemctl restart holmes-docker-gateway.socket
    say "Containers: read-only Docker gateway for $TARGET (lists containers, reads their state and logs; nothing else)."
    if id -nG "$TARGET" | tr " " "\n" | grep -qx "$SG"; then
        sudo gpasswd -d "$TARGET" "$SG" >/dev/null
        changed="$changed -$SG"
        say "Took $TARGET out of the group $SG, which is as powerful as root: the gateway gives it what it needs."
    fi
}
if [ "$(id -un)" = "$TARGET" ]; then
    sh "$D/holmes_node/install.sh" "$@"
    if [ -n "$(docker_socket)" ] && [ -n "$DOCKER_GW" ]; then
        say "Containers: the read-only Docker gateway needs sudo; install with a login that has it to add the gateway."
    fi
else
    command -v sudo >/dev/null 2>&1 || { say "The agent runs as $TARGET, not you: that needs sudo here (or log in as $TARGET)."; exit 1; }
    if ! id "$TARGET" >/dev/null 2>&1; then
        sudo useradd --create-home --shell /bin/sh "$TARGET"
        say "Created the user $TARGET (no password: only the control plane's key reaches it)."
    fi
    case "$(getent passwd "$TARGET" | cut -d: -f7)" in
        */nologin|*/false|"")
            say "$TARGET has no login shell, and sshd needs one to start the agent:  sudo usermod -s /bin/sh $TARGET"
            exit 1 ;;
    esac
    changed=""
    if [ -n "$GROUPS_TOO" ]; then
        for g in systemd-journal adm; do
            if getent group "$g" >/dev/null && ! id -nG "$TARGET" | tr " " "\n" | grep -qx "$g"; then
                sudo usermod -aG "$g" "$TARGET" && changed="$changed $g"
            fi
        done
        [ -z "$changed" ] || say "Added $TARGET to:$changed (read-only: the journal and /var/log)."
    fi
    [ -z "$DOCKER_GW" ] || docker_gateway
    sudo loginctl enable-linger "$TARGET" 2>/dev/null || true
    if [ -n "$changed" ]; then  # services get their groups from the user's service manager: restart it
        sudo systemctl try-restart "user@$(id -u "$TARGET").service" 2>/dev/null || true
    fi
    W=$(sudo -u "$TARGET" mktemp -d)
    (cd "$D" && tar -cf - holmes_node) | sudo -u "$TARGET" tar -xf - -C "$W"
    sudo -iu "$TARGET" sh "$W/holmes_node/install.sh" "$@"
    sudo -u "$TARGET" rm -rf "$W"
fi
FP=""
for t in ed25519 ecdsa rsa; do
    f="/etc/ssh/ssh_host_${t}_key.pub"
    if [ -r "$f" ]; then FP="$FP $(ssh-keygen -lf "$f" | cut -d" " -f2)"; fi
done
say ""
say "Host key fingerprints:$FP"
EOS
} > "$CM/pkg/run.sh"

say "Copying holmes-node ..."
# shellcheck disable=SC2086
DIR="$(tar -C "$CM/pkg" -cf - run.sh holmes_node | ssh $SSH_OPTS "$DEST" \
    "sh -c 'umask 077; d=\$(mktemp -d) && tar -xf - -C \"\$d\" && echo \"\$d\"'")" \
    || fail "could not copy the agent to $LOGIN"
printf '%s' "$DIR" | grep -Eq '^/[A-Za-z0-9._/-]+$' || fail "unexpected answer from $LOGIN: $DIR"

say "Installing as $TARGET ..."
# A terminal (-t), so sudo can ask for your password; POSIX sh has no pipefail, hence the status file.
# shellcheck disable=SC2086
{ ssh $SSH_OPTS -t "$DEST" "sh -c 'sh $DIR/run.sh; s=\$?; rm -rf $DIR; exit \$s'"; echo $? > "$CM/rc"; } | tee "$CM/out"
[ "$(cat "$CM/rc")" = 0 ] || fail "the install on $LOGIN did not finish (see above)"
FP="$(sed -n 's/^Host key fingerprints: *//p' "$CM/out" | tr -d '\r' | cut -d ' ' -f 1)"

say ""
if ./fleet signals "$NAME" --limit 1 >/dev/null 2>&1; then
    say "$NAME is already in the fleet: agent upgraded. Pulling it now ..."
    ./fleet pull "$NAME"
elif [ -n "$FP" ]; then
    say "Adding $NAME as $ADDRESS, trusting the host key read over your login ($FP) ..."
    ./fleet add "$NAME" "$ADDRESS" --fingerprint "$FP"
else
    say "Could not read the server's host key fingerprint; add it and compare by hand:"
    ./fleet add "$NAME" "$ADDRESS"
fi
