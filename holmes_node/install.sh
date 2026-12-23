#!/bin/sh
# Install holmes-node for the current user. Never needs root, and refuses to run as root.
#
#   sh holmes_node/install.sh --key "ssh-ed25519 AAAA... control-plane"
#   sh holmes_node/install.sh                      # install or upgrade, no key change
#   sh holmes_node/install.sh --uninstall [--purge]
#
# Options:
#   --key KEY       the control plane's public key (or its .pub file); it may only run "holmes-node serve"
#   --ca            KEY is an SSH CA: accept any key it signs
#   --from ADDRS    accept the key only from these addresses (e.g. 203.0.113.7)
#   --uninstall     stop the watcher and remove holmes-node (keeps the collected data)
#   --purge         with --uninstall: also delete the collected data and config
#
# What it does:
#   1. copies the agent to ~/.local/share/holmes-node and adds the command ~/.local/bin/holmes-node
#   2. runs the watcher as a user service that starts at boot
#      (or, if that isn't possible here, writes a system unit for an admin to install)
#   3. adds the control plane's key to ~/.ssh/authorized_keys, locked to "holmes-node serve"
set -eu

KEY=""; CA=""; FROM=""; UNINSTALL=""; PURGE=""
while [ $# -gt 0 ]; do
    case "$1" in
        --key) KEY="${2:?--key needs a value}"; shift 2 ;;
        --ca) CA="--ca"; shift ;;
        --from) FROM="${2:?--from needs a value}"; shift 2 ;;
        --uninstall) UNINSTALL=1; shift ;;
        --purge) PURGE=1; shift ;;
        -h|--help) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "install.sh: unknown option $1 (see --help)" >&2; exit 2 ;;
    esac
done

say() { printf '%s\n' "$*"; }
fail() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -ne 0 ] || fail "do not run this as root. Run it as the user that should run holmes-node, e.g.:
  sudo useradd --create-home --shell /bin/sh holmes
  sudo -iu holmes sh $0 ..."
[ "$(uname -s)" = "Linux" ] || fail "holmes-node runs on Linux only"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || fail "HOME is not set to a folder"

USER_NAME="$(id -un)"
SRC="$(cd "$(dirname "$0")" && pwd)"
SHARE="$HOME/.local/share/holmes-node"
LIB="$SHARE/lib"
BIN_DIR="$HOME/.local/bin"
BIN="$BIN_DIR/holmes-node"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
UNIT="$UNIT_DIR/holmes-node.service"
SYSTEM_UNIT="$SHARE/holmes-node.service"

# systemctl --user needs the user's runtime dir; "sudo -iu holmes" does not set it.
if [ -z "${XDG_RUNTIME_DIR:-}" ] && [ -d "/run/user/$(id -u)" ]; then
    XDG_RUNTIME_DIR="/run/user/$(id -u)"; export XDG_RUNTIME_DIR
fi
user_systemd() { systemctl --user show-environment >/dev/null 2>&1; }

if [ -n "$UNINSTALL" ]; then
    if user_systemd; then
        systemctl --user disable --now holmes-node.service >/dev/null 2>&1 || true
    fi
    rm -f "$UNIT"
    user_systemd && systemctl --user daemon-reload >/dev/null 2>&1 || true
    if [ -x "$BIN" ]; then "$BIN" authorize --remove all || true; fi
    rm -rf "$LIB" "$SYSTEM_UNIT" "$BIN"
    if [ -n "$PURGE" ]; then
        rm -rf "${XDG_STATE_HOME:-$HOME/.local/state}/holmes-node" "${XDG_CONFIG_HOME:-$HOME/.config}/holmes-node" "$SHARE"
        say "holmes-node removed, with its data and config."
    else
        say "holmes-node removed. Its data is still in ${XDG_STATE_HOME:-$HOME/.local/state}/holmes-node (--purge deletes it)."
    fi
    if [ -f /etc/systemd/system/holmes-node.service ]; then
        say "An admin installed a system unit; remove it with:"
        say "  sudo systemctl disable --now holmes-node && sudo rm /etc/systemd/system/holmes-node.service"
    fi
    exit 0
fi

# ---- 1. python and files
# python3 first; then versioned ones, which is where e.g. RHEL 8 puts a newer Python (python3 stays 3.6 there)
PY=""
for candidate in /usr/bin/python3 /usr/local/bin/python3 "$(command -v python3 2>/dev/null || true)" \
        /usr/bin/python3.13 /usr/bin/python3.12 /usr/bin/python3.11 /usr/bin/python3.10 /usr/bin/python3.9 \
        /usr/bin/python3.8 /usr/local/bin/python3.12 /usr/local/bin/python3.11 /usr/local/bin/python3.10 \
        /usr/local/bin/python3.9 /usr/local/bin/python3.8; do
    if [ -n "$candidate" ] && [ -x "$candidate" ] && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 7))' 2>/dev/null; then
        PY="$candidate"; break
    fi
done
[ -n "$PY" ] || fail "needs Python 3.7 or newer. Install it with the distro's package manager, then run this again:
  RHEL, Rocky, Alma 8:   sudo dnf install python39
  Ubuntu 18.04:          sudo apt install python3.8
  Others:                the python3 package"
[ -f "$SRC/cli.py" ] && [ -f "$SRC/__init__.py" ] || fail "run the install.sh that sits inside the holmes_node folder"

mkdir -p "$LIB" "$BIN_DIR"
chmod 700 "$SHARE"
rm -rf "$LIB/holmes_node.new"
mkdir "$LIB/holmes_node.new"
for f in "$SRC"/*.py "$SRC"/install.sh; do cp "$f" "$LIB/holmes_node.new/"; done
rm -rf "$LIB/holmes_node.old"
[ -d "$LIB/holmes_node" ] && mv "$LIB/holmes_node" "$LIB/holmes_node.old"
mv "$LIB/holmes_node.new" "$LIB/holmes_node"
rm -rf "$LIB/holmes_node.old"

# -I: ignore PYTHON* variables, the user site and the current folder
cat > "$BIN.new" <<EOF
#!$PY -I
import sys
sys.path.insert(0, "$LIB")
from holmes_node.cli import main
sys.exit(main())
EOF
chmod 755 "$BIN.new"
mv "$BIN.new" "$BIN"
VERSION="$("$BIN" --version)" || fail "the installed command does not start: $BIN --version"

# ---- 2. watcher service
mkdir -p "$UNIT_DIR"
cat > "$UNIT" <<EOF
[Unit]
Description=holmes-node watcher: records problems on this server for the Holmes control plane
After=network-online.target

[Service]
ExecStart=$BIN watch
Restart=always
RestartSec=10
Nice=10
NoNewPrivileges=yes

[Install]
WantedBy=default.target
EOF

cat > "$SYSTEM_UNIT" <<EOF
[Unit]
Description=holmes-node watcher: records problems on this server for the Holmes control plane
After=network-online.target

[Service]
User=$USER_NAME
ExecStart=$BIN watch
Restart=always
RestartSec=10
Nice=10
NoNewPrivileges=yes
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF

SERVICE=""
LINGER="$(loginctl show-user "$USER_NAME" -p Linger --value 2>/dev/null || true)"
if [ "$LINGER" != "yes" ]; then
    loginctl enable-linger "$USER_NAME" >/dev/null 2>&1 || true
    LINGER="$(loginctl show-user "$USER_NAME" -p Linger --value 2>/dev/null || true)"
    if [ "$LINGER" = "yes" ] && [ -z "${XDG_RUNTIME_DIR:-}" ]; then
        sleep 1
        if [ -d "/run/user/$(id -u)" ]; then XDG_RUNTIME_DIR="/run/user/$(id -u)"; export XDG_RUNTIME_DIR; fi
    fi
fi
if [ -f /etc/systemd/system/holmes-node.service ]; then
    SERVICE="system"  # an admin installed the system unit earlier: it runs the same command, now upgraded
elif [ "$LINGER" = "yes" ] && user_systemd; then
    systemctl --user daemon-reload
    systemctl --user enable holmes-node.service >/dev/null 2>&1
    systemctl --user restart holmes-node.service || fail "the watcher did not start; see: journalctl --user -u holmes-node"
    SERVICE="user"
fi

# ---- 3. control plane key
KEY_MSG=""
if [ -n "$KEY" ]; then
    set -- "$KEY"
    [ -n "$CA" ] && set -- --ca "$@"
    [ -n "$FROM" ] && set -- --from "$FROM" "$@"
    "$BIN" authorize "$@" >/dev/null || fail "the control plane key was not added (see above)"
    KEY_MSG="key allowed; it can only run 'holmes-node serve' (no shell, no forwarding)"
fi

# ---- summary
say ""
say "holmes-node $VERSION installed for user $USER_NAME."
case "$SERVICE" in
    user) say "  Watcher:        running (user service, starts at boot)" ;;
    system)
        say "  Watcher:        system unit found; restart it to use this version:"
        say "                  sudo systemctl restart holmes-node" ;;
    *)
        say "  Watcher:        NOT STARTED. Ask an admin to run ONE of these, then run install.sh again:"
        say "                  sudo loginctl enable-linger $USER_NAME"
        say "                or, to run it as a system service:"
        say "                  sudo cp $SYSTEM_UNIT /etc/systemd/system/ && sudo systemctl enable --now holmes-node" ;;
esac
if [ -n "$KEY_MSG" ]; then
    say "  Control plane:  $KEY_MSG"
elif [ -z "$("$BIN" authorize 2>/dev/null | grep -v '^No control plane key' || true)" ]; then
    say "  Control plane:  no key yet. Add it with:  $BIN authorize '<its public key>'"
fi
case ":$PATH:" in
    *":$BIN_DIR:"*) say "  Check it with:  holmes-node" ;;
    *) say "  Check it with:  $BIN   (log in again to use just 'holmes-node')" ;;
esac
