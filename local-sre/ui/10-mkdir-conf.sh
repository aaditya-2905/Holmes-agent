#!/bin/sh
# Runs before 20-envsubst-on-templates.sh: the rendered config goes to the /tmp tmpfs
# (the rootfs is read-only), and the stock script requires the directory to exist.
set -eu
CONF_DIR="${NGINX_ENVSUBST_OUTPUT_DIR:-/tmp/nginx-conf}"
mkdir -p "$CONF_DIR"

# Login for the UI. The production stack sets UI_REQUIRE_AUTH=true and mounts an htpasswd
# file; refuse to start without users rather than serve the agent unauthenticated.
HTPASSWD=/etc/nginx/htpasswd
case "$(printf '%s' "${UI_REQUIRE_AUTH:-false}" | tr 'A-Z' 'a-z')" in
  true|1|yes|on) REQUIRE_AUTH=true ;;
  false|0|no|off|"") REQUIRE_AUTH=false ;;
  *) echo "UI_REQUIRE_AUTH must be true or false, got '${UI_REQUIRE_AUTH}'" >&2; exit 1 ;;
esac
if [ "$REQUIRE_AUTH" = "true" ]; then
  if [ ! -r "$HTPASSWD" ] || ! grep -q '^[^#:][^:]*:' "$HTPASSWD"; then
    echo "UI_REQUIRE_AUTH=true but $HTPASSWD has no users. Add one with: local-sre/server-setup.sh add-user <name>" >&2
    exit 1
  fi
  printf 'auth_basic "Holmes SRE agent";\nauth_basic_user_file %s;\n' "$HTPASSWD" > "$CONF_DIR/auth.inc"
else
  : > "$CONF_DIR/auth.inc"
fi
