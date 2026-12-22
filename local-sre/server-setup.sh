#!/usr/bin/env bash
# Set up the Holmes SRE agent on a server (docker-compose.prod.yaml). Safe to re-run.
#
#   ./local-sre/server-setup.sh                       # first run: checks, keys, group IDs, first UI user
#   ./local-sre/server-setup.sh add-user NAME         # add a UI login, or reset its password
#   ./local-sre/server-setup.sh remove-user NAME
#   ./local-sre/server-setup.sh list-users
#   ./local-sre/server-setup.sh kubeconfig [FILE [CONTEXT]]
#                                                     # install one context of a kubeconfig for the agent
#                                                     # (default ~/.kube/config, current context)
#   ./local-sre/server-setup.sh kubeconfig-from-cluster [CONTEXT]
#                                                     # create the read-only identity in a cluster and
#                                                     # install a kubeconfig that uses it (needs cluster admin)
#   ./local-sre/server-setup.sh rotate-keys           # new agent API key and approval signing key
#
# Run it as the user who runs `docker compose` (in the docker group). It uses sudo only to give
# the agent's user ('nobody') read access to the kubeconfig.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"
ENV_FILE="$ROOT/.env"
HTPASSWD="$HERE/ui-users.htpasswd"
KUBE_DIR="$HERE/.kube"
AGENT_UID=65534
AGENT_GID=65534

die() { echo "ERROR: $*" >&2; exit 1; }
info() { echo "==> $*"; }

need() { command -v "$1" >/dev/null 2>&1 || die "'$1' is required but not installed"; }

ensure_env() {
  [ -f "$ENV_FILE" ] || { (umask 077; cp "$ROOT/.env.example" "$ENV_FILE"); info "Created .env from .env.example"; }
  chmod 600 "$ENV_FILE"
}

get_var() { sed -n "s/^$1=//p" "$ENV_FILE" | tail -1; }

set_var() {  # set_var KEY VALUE - replace or append KEY=VALUE in .env (values here are [A-Za-z0-9._/-])
  if grep -q "^$1=" "$ENV_FILE"; then sed -i "s|^$1=.*|$1=$2|" "$ENV_FILE"; else echo "$1=$2" >> "$ENV_FILE"; fi
}

random_hex() { openssl rand -hex 32; }
random_password() { openssl rand -base64 30 | tr -d '/+=\n' | cut -c1-24; }

# Literal (not regex) matches on the user-name field: names may contain '.'.
has_user() { awk -F: -v n="$1" '$1 == n { found = 1 } END { exit !found }'; }
without_user() { awk -F: -v n="$1" '$1 != n'; }

valid_user() { printf '%s' "$1" | grep -Eq '^[a-z_][a-z0-9_.-]{0,31}$' || die "invalid user name '$1' (lowercase letters, digits, . _ -)"; }

with_root() { if [ "$(id -u)" = 0 ]; then "$@"; else need sudo; sudo "$@"; fi; }

# ---------------------------------------------------------------------------------------------

cmd_init() {
  need docker; need openssl; need getent
  [ -d /run/systemd/system ] || die "this host doesn't run systemd; the agent reads the journal and D-Bus"
  docker info >/dev/null 2>&1 || die "can't talk to Docker: add your user to the 'docker' group and log in again"
  local cv; cv="$(docker compose version --short 2>/dev/null || true)"
  [ -n "$cv" ] || die "Docker Compose v2 plugin is required (docker compose version)"
  # env_file with path/required needs Compose 2.24+.
  local major minor; major="${cv%%.*}"; minor="$(echo "$cv" | cut -d. -f2)"
  if [ "$major" -lt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -lt 24 ]; }; then
    die "Docker Compose $cv is too old; 2.24 or newer is required"
  fi

  ensure_env

  local docker_gid journal_gid
  docker_gid="$(getent group docker | cut -d: -f3 || true)"
  journal_gid="$(getent group systemd-journal | cut -d: -f3 || true)"
  [ -n "$docker_gid" ] || die "no 'docker' group on this host"
  [ -n "$journal_gid" ] || die "no 'systemd-journal' group on this host"
  set_var DOCKER_GID "$docker_gid"
  set_var JOURNAL_GID "$journal_gid"
  info "DOCKER_GID=$docker_gid JOURNAL_GID=$journal_gid"

  # Journal directories. Bind-mounting a missing /var/log/journal would make Docker create it,
  # and journald would then start persisting logs to disk; mount an empty directory instead.
  mkdir -p "$HERE/empty-journal"
  if [ -d /var/log/journal ]; then set_var JOURNAL_DIR /var/log/journal; else set_var JOURNAL_DIR ./local-sre/empty-journal; fi
  if [ -d /run/log/journal ]; then set_var RUNTIME_JOURNAL_DIR /run/log/journal; else set_var RUNTIME_JOURNAL_DIR ./local-sre/empty-journal; fi
  info "JOURNAL_DIR=$(get_var JOURNAL_DIR) RUNTIME_JOURNAL_DIR=$(get_var RUNTIME_JOURNAL_DIR)"

  # `docker compose` in the repo root now uses the production stack.
  set_var COMPOSE_FILE docker-compose.prod.yaml

  [ -n "$(get_var HOLMES_API_KEY)" ] || { set_var HOLMES_API_KEY "$(random_hex)"; info "Generated HOLMES_API_KEY (agent API key, used by the UI's nginx)"; }
  [ -n "$(get_var HOLMES_APPROVAL_SIGNING_KEY)" ] || { set_var HOLMES_APPROVAL_SIGNING_KEY "$(random_hex)"; info "Generated HOLMES_APPROVAL_SIGNING_KEY (pending approvals survive restarts)"; }

  mkdir -p "$KUBE_DIR"
  [ -f "$HTPASSWD" ] || { : > "$HTPASSWD"; chmod 644 "$HTPASSWD"; }
  if ! grep -q '^[^#:][^:]*:' "$HTPASSWD"; then
    local first="${SUDO_USER:-${USER:-admin}}"
    first="$(printf '%s' "$first" | tr 'A-Z' 'a-z' | sed 's/@.*//; s/[^a-z0-9_.-]/_/g' | cut -c1-32)"
    case "$first" in [a-z_]*) ;; *) first="admin" ;; esac
    cmd_add_user "$first"
  fi

  echo
  if ! grep -Eq '^(OPENROUTER|OPENAI|ANTHROPIC|GEMINI|AZURE_API|AWS_ACCESS)_[A-Z_]*KEY[A-Z_]*=.+' "$ENV_FILE"; then
    echo "Next: put your LLM API key and MODEL in $ENV_FILE"
  fi
  [ -s "$KUBE_DIR/config" ] || echo "Optional: give the agent read-only Kubernetes access: $0 kubeconfig-from-cluster"
  echo "Then, from $ROOT:  docker compose up -d --build"
  echo "Open the UI from your laptop:  ssh -L 8088:127.0.0.1:$(get_var UI_PORT | grep . || echo 8088) <you>@$(hostname -f 2>/dev/null || hostname)"
  echo "                                then browse to http://127.0.0.1:8088 and log in"
}

cmd_add_user() {
  local name="${1:-}"; [ -n "$name" ] || die "usage: $0 add-user NAME"
  valid_user "$name"; need openssl
  local pw hash tmp
  pw="$(random_password)"
  hash="$(printf '%s' "$pw" | openssl passwd -6 -stdin)"
  [ -f "$HTPASSWD" ] || : > "$HTPASSWD"
  tmp="$(mktemp "$HERE/.htpasswd.XXXXXX")"
  without_user "$name" < "$HTPASSWD" > "$tmp"
  echo "$name:$hash" >> "$tmp"
  # 644: nginx (uid 101) must read it; the hashes are of random 24-character passwords.
  chmod 644 "$tmp"; mv "$tmp" "$HTPASSWD"
  info "UI user '$name' password (shown once): $pw"
  echo "    The UI picks up changes on restart: docker compose restart ui"
}

cmd_remove_user() {
  local name="${1:-}"; [ -n "$name" ] || die "usage: $0 remove-user NAME"
  valid_user "$name"
  [ -f "$HTPASSWD" ] && has_user "$name" < "$HTPASSWD" || die "no UI user '$name'"
  local tmp; tmp="$(mktemp "$HERE/.htpasswd.XXXXXX")"
  without_user "$name" < "$HTPASSWD" > "$tmp"
  chmod 644 "$tmp"; mv "$tmp" "$HTPASSWD"
  info "Removed UI user '$name'. Apply with: docker compose restart ui"
}

cmd_list_users() { [ -f "$HTPASSWD" ] && cut -d: -f1 "$HTPASSWD" | grep -v '^#' || true; }

install_kubeconfig() {  # install_kubeconfig SRC - readable by the agent ('nobody') and root only
  mkdir -p "$KUBE_DIR"
  with_root install -m 640 -o 0 -g "$AGENT_GID" "$1" "$KUBE_DIR/config"
  info "Installed $KUBE_DIR/config (owner root, group $AGENT_GID, mode 640). Apply with: docker compose restart agent"
}

cmd_kubeconfig() {
  need kubectl
  local src="${1:-$HOME/.kube/config}" ctx="${2:-}" tmp
  [ -f "$src" ] || die "no kubeconfig at $src"
  [ -n "$ctx" ] || ctx="$(KUBECONFIG="$src" kubectl config current-context)"
  # One context, with referenced cert/key files inlined: the agent container can't see host paths.
  tmp="$(umask 077; mktemp)"
  KUBECONFIG="$src" kubectl config view --raw --flatten --minify --context "$ctx" > "$tmp" \
    || { rm -f "$tmp"; die "couldn't read context '$ctx' from $src"; }
  # Credential plugins (aws eks get-token, gke-gcloud-auth-plugin, kubelogin, ...) aren't in the
  # agent image and would need cloud credentials it shouldn't have.
  if grep -Eq '^[[:space:]]+(exec|auth-provider):' "$tmp"; then
    rm -f "$tmp"
    die "context '$ctx' authenticates with a credential plugin (exec/auth-provider), which can't run in the agent. Use: $0 kubeconfig-from-cluster $ctx"
  fi
  echo "Note: the agent can do whatever this kubeconfig allows (read-only tools, but any command you"
  echo "approve runs with it). Prefer '$0 kubeconfig-from-cluster' for a read-only identity."
  install_kubeconfig "$tmp"
  rm -f "$tmp"
}

cmd_kubeconfig_from_cluster() {
  need kubectl; need base64
  local ctx="${1:-$(kubectl config current-context)}"
  [ -n "$ctx" ] || die "no kubectl context"
  info "Creating the read-only identity in context '$ctx' (local-sre/k8s/holmes-readonly-rbac.yaml)"
  kubectl --context "$ctx" apply -f "$HERE/k8s/holmes-readonly-rbac.yaml"

  local token="" i
  for i in $(seq 1 30); do
    token="$(kubectl --context "$ctx" -n holmes-sre get secret holmes-sre-agent-token -o jsonpath='{.data.token}' 2>/dev/null | base64 -d 2>/dev/null || true)"
    [ -n "$token" ] && break
    sleep 1
  done
  [ -n "$token" ] || die "the token controller didn't fill secret holmes-sre/holmes-sre-agent-token"

  # Reuse the admin context's cluster entry (server, CA, tls-server-name, proxy-url): the API
  # endpoint's certificate isn't always signed by the in-cluster CA (OpenShift, load balancers).
  local server ca tls_name proxy_url insecure tmp err
  local view=(kubectl config view --raw --flatten --minify --context "$ctx" -o)
  server="$("${view[@]}" jsonpath='{.clusters[0].cluster.server}')"
  ca="$("${view[@]}" jsonpath='{.clusters[0].cluster.certificate-authority-data}')"
  tls_name="$("${view[@]}" jsonpath='{.clusters[0].cluster.tls-server-name}')"
  proxy_url="$("${view[@]}" jsonpath='{.clusters[0].cluster.proxy-url}')"
  insecure="$("${view[@]}" jsonpath='{.clusters[0].cluster.insecure-skip-tls-verify}')"
  [ -n "$ca" ] || [ "$insecure" = "true" ] || ca="$(kubectl --context "$ctx" -n holmes-sre get secret holmes-sre-agent-token -o jsonpath='{.data.ca\.crt}')"
  [ -n "$server" ] || die "couldn't read the API server URL for '$ctx'"
  [ -n "$ca" ] || [ "$insecure" = "true" ] || die "couldn't find a CA for '$ctx'"
  case "$server" in
    https://127.*|https://localhost*) echo "Note: the API server is $server. The agent uses host networking, so this works only if it is reachable from this host." ;;
  esac

  tmp="$(umask 077; mktemp)"
  cat > "$tmp" <<EOF
apiVersion: v1
kind: Config
clusters:
  - name: $ctx
    cluster:
      server: $server
${ca:+      certificate-authority-data: $ca
}${tls_name:+      tls-server-name: $tls_name
}${proxy_url:+      proxy-url: $proxy_url
}${insecure:+      insecure-skip-tls-verify: $insecure
}users:
  - name: holmes-sre-agent
    user:
      token: $token
contexts:
  - name: $ctx
    context:
      cluster: $ctx
      user: holmes-sre-agent
current-context: $ctx
EOF
  if ! err="$(KUBECONFIG="$tmp" kubectl auth can-i list pods -A 2>&1)"; then
    rm -f "$tmp"; die "the new kubeconfig can't list pods: $err"
  fi
  if KUBECONFIG="$tmp" kubectl auth can-i get secrets -A >/dev/null 2>&1; then
    rm -f "$tmp"; die "the new identity can read secrets; refusing to install it"
  fi
  install_kubeconfig "$tmp"
  rm -f "$tmp"
  info "Revoke later with: kubectl --context $ctx delete -f local-sre/k8s/holmes-readonly-rbac.yaml"
}

cmd_rotate_keys() {
  need openssl; ensure_env
  set_var HOLMES_API_KEY "$(random_hex)"
  set_var HOLMES_APPROVAL_SIGNING_KEY "$(random_hex)"
  info "Rotated HOLMES_API_KEY and HOLMES_APPROVAL_SIGNING_KEY. Apply with: docker compose up -d"
  echo "    Approvals pending before the rotation will be refused; ask the question again."
}

case "${1:-init}" in
  init) cmd_init ;;
  add-user) cmd_add_user "${2:-}" ;;
  remove-user) cmd_remove_user "${2:-}" ;;
  list-users) cmd_list_users ;;
  kubeconfig) cmd_kubeconfig "${2:-}" "${3:-}" ;;
  kubeconfig-from-cluster) cmd_kubeconfig_from_cluster "${2:-}" ;;
  rotate-keys) cmd_rotate_keys ;;
  -h|--help|help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//' ;;
  *) die "unknown command '$1' (see $0 --help)" ;;
esac
