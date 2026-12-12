#!/usr/bin/env bats
# SSL target paths come from the PasarGuard .env: files land exactly there.

load helpers

setup() {
  pgctb_test_dirs
  # shellcheck disable=SC1091
  source "${REPO_ROOT}/lib/levels.sh"
  # shellcheck disable=SC1091
  source "${REPO_ROOT}/modules/ssl.sh"
  T="$BATS_TEST_TMPDIR"
  SSL_STATE_DIR="${PGCTB_STATE_DIR}/ssl"
  SSL_CONFIG_FILE="${SSL_STATE_DIR}/config.env"
  SSL_DEPLOY_HOOK="${SSL_STATE_DIR}/deploy-hook.sh"
  SSL_PRE_HOOK="${SSL_STATE_DIR}/acme-pre-hook.sh"
  SSL_POST_HOOK="${SSL_STATE_DIR}/acme-post-hook.sh"
  SSL_POST_HOOK_FAILED="${SSL_STATE_DIR}/acme-post-hook.failed"
  SSL_PANEL_ROOT="${T}/var-lib-pasarguard"
  SSL_NODE_ROOT="${T}/var-lib-pg-node"
  SSL_PANEL_CERT_DIR="${SSL_PANEL_ROOT}/certs"
  SSL_NODE_CERT_DIR="${SSL_NODE_ROOT}/certs"
  SSL_HAPROXY_CERT_DIR="${T}/no-haproxy/certs"
  SSL_PANEL_APP_DIR="${T}/opt-pasarguard"
  SSL_NODE_APP_DIR="${T}/opt-pg-node"
  SSL_ACME_HOME="${T}/acme"
  SSL_ACME_BIN="${SSL_ACME_HOME}/acme.sh"
  PROXY_CONFIG_FILE="${T}/proxy/none.env"
  PROXY_HAPROXY_CFG="${T}/haproxy.cfg"
  SSL_VERIFY_TRIES=1
  sleep() { :; }
  mkdir -p "${SSL_STATE_DIR}/live" "$SSL_PANEL_APP_DIR" "$SSL_NODE_APP_DIR"
  # docker not available in these tests (compose file is parsed instead)
  mkdir -p "${T}/bin"
  printf '#!/usr/bin/env bash\nexit 1\n' >"${T}/bin/docker"
  chmod +x "${T}/bin/docker"
  PATH="${T}/bin:$PATH"
  printf 'NEW-CERT\n' >"${SSL_STATE_DIR}/live/fullchain.cer"
  printf 'NEW-KEY\n' >"${SSL_STATE_DIR}/live/key.pem"
}

run_hook() {
  PGCTB_SSL_STATE_DIR="$SSL_STATE_DIR" run bash "$SSL_DEPLOY_HOOK"
}

@test "panel: custom UVICORN_SSL_* paths in .env are used verbatim" {
  cat >"${SSL_PANEL_APP_DIR}/.env" <<EOF
UVICORN_PORT = 8443
UVICORN_SSL_CERTFILE = "${SSL_PANEL_ROOT}/certs/my/cert.crt"
UVICORN_SSL_KEYFILE = "${SSL_PANEL_ROOT}/certs/my/private.key"
EOF
  _ssl_resolve_targets panel panel.example.com
  [ "$SSL_PANEL_PATH_SOURCE" = env ]
  [ "$SSL_PANEL_CERT_FILE" = "${SSL_PANEL_ROOT}/certs/my/cert.crt" ]
  _ssl_save_config panel panel.example.com panel.example.com
  run_hook
  [ "$status" -eq 0 ]
  [ "$(cat "${SSL_PANEL_ROOT}/certs/my/cert.crt")" = NEW-CERT ]
  [ "$(cat "${SSL_PANEL_ROOT}/certs/my/private.key")" = NEW-KEY ]
  [ "$(stat -c %a "${SSL_PANEL_ROOT}/certs/my/private.key")" = 600 ]
  # no extra official-layout folder next to the user's own path
  [ ! -e "${SSL_PANEL_CERT_DIR}/panel.example.com" ]
}

@test "panel: container path in .env is mapped through the compose bind mount" {
  cat >"${SSL_PANEL_APP_DIR}/docker-compose.yml" <<EOF
services:
  pasarguard:
    image: pasarguard/panel:latest
    volumes:
      - ${SSL_PANEL_ROOT}:/var/lib/pasarguard
      - "./certs:/etc/panel-certs:ro"
EOF
  cat >"${SSL_PANEL_APP_DIR}/.env" <<'EOF'
UVICORN_SSL_CERTFILE = "/var/lib/pasarguard/certs/a.example.com/fullchain.pem"
UVICORN_SSL_KEYFILE = '/etc/panel-certs/key.pem'
EOF
  _ssl_resolve_targets panel a.example.com
  [ "$SSL_PANEL_CERT_FILE" = "${SSL_PANEL_ROOT}/certs/a.example.com/fullchain.pem" ]
  [ "$SSL_PANEL_KEY_FILE" = "${SSL_PANEL_APP_DIR}/certs/key.pem" ]
}

@test "panel: no path in .env → official default layout; our own old path follows a new primary" {
  printf '# UVICORN_SSL_CERTFILE = "/var/lib/pasarguard/certs/example.com/fullchain.pem"\n' \
    >"${SSL_PANEL_APP_DIR}/.env"
  _ssl_resolve_targets panel one.example.com
  [ "$SSL_PANEL_PATH_SOURCE" = default ]
  [ "$SSL_PANEL_CERT_FILE" = "${SSL_PANEL_CERT_DIR}/one.example.com/fullchain.pem" ]
  # PGClockTB wrote that default path into .env earlier …
  cat >"${SSL_PANEL_APP_DIR}/.env" <<EOF
UVICORN_SSL_CERTFILE = "${SSL_PANEL_CERT_DIR}/one.example.com/fullchain.pem"
UVICORN_SSL_KEYFILE = "${SSL_PANEL_CERT_DIR}/one.example.com/privkey.pem"
EOF
  # … so a new primary does not reuse the old domain's folder
  _ssl_resolve_targets panel two.example.com
  [ "$SSL_PANEL_CERT_FILE" = "${SSL_PANEL_CERT_DIR}/two.example.com/fullchain.pem" ]
}

@test "node: SSL_CERT_FILE / SSL_KEY_FILE from node .env get the files, nothing else" {
  cat >"${SSL_NODE_APP_DIR}/.env" <<EOF
SERVICE_PORT = 62050
SSL_CERT_FILE = ${SSL_NODE_ROOT}/certs/node.crt
SSL_KEY_FILE = ${SSL_NODE_ROOT}/certs/node.key
EOF
  cp "${SSL_NODE_APP_DIR}/.env" "${T}/node.env.orig"
  _ssl_resolve_targets node n.example.com
  [ "$SSL_NODE_PATH_SOURCE" = env ]
  _ssl_save_config node n.example.com n.example.com
  run_hook
  [ "$status" -eq 0 ]
  [ "$(cat "${SSL_NODE_ROOT}/certs/node.crt")" = NEW-CERT ]
  [ "$(cat "${SSL_NODE_ROOT}/certs/node.key")" = NEW-KEY ]
  [ ! -e "${SSL_NODE_CERT_DIR}/ssl_cert.pem" ]
  _ssl_restart_compose() { echo "$*" >>"${T}/restarts"; }
  _ssl_apply_env_paths node n.example.com
  cmp "${SSL_NODE_APP_DIR}/.env" "${T}/node.env.orig"   # .env untouched
  [ ! -f "${T}/restarts" ]                                # hook already restarted
}

@test "node: path only in docker-compose environment is honoured" {
  cat >"${SSL_NODE_APP_DIR}/docker-compose.yml" <<EOF
services:
  node:
    image: pasarguard/node:latest
    environment:
      SSL_CERT_FILE: "${SSL_NODE_ROOT}/c.pem"
      SSL_KEY_FILE: "${SSL_NODE_ROOT}/k.pem"
EOF
  _ssl_resolve_targets node n.example.com
  [ "$SSL_NODE_CERT_FILE" = "${SSL_NODE_ROOT}/c.pem" ]
  [ "$SSL_NODE_KEY_FILE" = "${SSL_NODE_ROOT}/k.pem" ]
}

@test "default panel path: .env written, container re-created (not just restarted)" {
  printf 'UVICORN_PORT = 8443\n' >"${SSL_PANEL_APP_DIR}/.env"
  _ssl_resolve_targets panel p.example.com
  _ssl_save_config panel p.example.com p.example.com
  _ssl_panel_sees_path() { return 0; }
  _ssl_verify_served_cert() { return 0; }
  _ssl_restart_compose() { echo "$3" >>"${T}/restarts"; }
  _ssl_apply_env_paths panel p.example.com
  grep -q "^UVICORN_SSL_CERTFILE = \"${SSL_PANEL_CERT_DIR}/p.example.com/fullchain.pem\"" "${SSL_PANEL_APP_DIR}/.env"
  grep -qx recreate "${T}/restarts"
  # from now on the path is "the user's": renewals keep deploying there
  grep -q '^SSL_PANEL_PATH_SOURCE=env$' "$SSL_CONFIG_FILE"
}

@test "env panel path already right: no .env rewrite and no restart when CA type is public" {
  cat >"${SSL_PANEL_APP_DIR}/.env" <<EOF
UVICORN_PORT = 8443
UVICORN_SSL_CERTFILE = "${SSL_PANEL_ROOT}/x/full.pem"
UVICORN_SSL_KEYFILE = "${SSL_PANEL_ROOT}/x/key.pem"
UVICORN_SSL_CA_TYPE = "public"
EOF
  cp "${SSL_PANEL_APP_DIR}/.env" "${T}/env.orig"
  _ssl_resolve_targets panel p.example.com
  _ssl_verify_served_cert() { return 0; }
  _ssl_restart_compose() { echo "$*" >>"${T}/restarts"; }
  _ssl_apply_env_paths panel p.example.com
  cmp "${SSL_PANEL_APP_DIR}/.env" "${T}/env.orig"
  [ ! -f "${T}/restarts" ]
}

@test "hooks bake in the real state dir (cron renewals have no PGCTB_SSL_STATE_DIR)" {
  _ssl_save_config panel p.example.com p.example.com
  grep -qF "STATE_DIR=\"\${PGCTB_SSL_STATE_DIR:-${SSL_STATE_DIR}}\"" "$SSL_DEPLOY_HOOK"
  grep -qF "${SSL_STATE_DIR}" "$SSL_PRE_HOOK"
  grep -qF "${SSL_STATE_DIR}" "$SSL_POST_HOOK"
  ! grep -q '__PGCTB_SSL_STATE_DIR__' "$SSL_DEPLOY_HOOK"
  env -u PGCTB_SSL_STATE_DIR bash "$SSL_DEPLOY_HOOK"
  [ -f "${SSL_PANEL_CERT_DIR}/p.example.com/fullchain.pem" ]
}

@test "deploy hook refuses relative target paths from a tampered config" {
  _ssl_save_config panel p.example.com p.example.com
  sed -i 's|^SSL_PANEL_CERT_FILE=.*|SSL_PANEL_CERT_FILE=relative/cert.pem|' "$SSL_CONFIG_FILE"
  run_hook
  [ "$status" -ne 0 ]
  [[ "$output" == *"unsafe target path"* ]]
}

@test "dig CNAME targets are not mistaken for IP addresses" {
  mkdir -p "${T}/bin"
  printf '#!/usr/bin/env bash\n[[ "$*" == *AAAA* ]] && exit 0\necho face.cafe.\necho 203.0.113.7\n' >"${T}/bin/dig"
  chmod +x "${T}/bin/dig"
  [ "$(_ssl_resolve_domain x.example.com)" = 203.0.113.7 ]
}

@test "end to end: issue → files at the .env paths, .env untouched, renew redeploys there" {
  command -v openssl >/dev/null || skip "openssl missing"
  make_cert "${T}/le" panel.example.com
  mkdir -p "$SSL_ACME_HOME"
  # fake acme.sh: --issue succeeds; --install-cert copies + runs the reload cmd
  cat >"$SSL_ACME_BIN" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"${T}/acme.log"
args=("\$@"); fc="" kf="" rc=""
for ((i=0; i<\${#args[@]}; i++)); do
  case "\${args[i]}" in
    --fullchain-file) fc="\${args[i+1]}" ;;
    --key-file) kf="\${args[i+1]}" ;;
    --reloadcmd) rc="\${args[i+1]}" ;;
  esac
done
if [[ "\$*" == *--install-cert* ]]; then
  cp "${T}/le/fullchain.cer" "\$fc"; cp "${T}/le/key.pem" "\$kf"
  bash "\$rc"
fi
exit 0
EOF
  chmod +x "$SSL_ACME_BIN"
  cat >"${SSL_PANEL_APP_DIR}/.env" <<EOF
UVICORN_PORT = 8443
UVICORN_SSL_CERTFILE = "${T}/mycerts/panel.crt"
UVICORN_SSL_KEYFILE = "${T}/mycerts/panel.key"
UVICORN_SSL_CA_TYPE = "public"
EOF
  cp "${SSL_PANEL_APP_DIR}/.env" "${T}/env.orig"
  rm -f "${SSL_STATE_DIR}/live/"*
  _ssl_existing_cert_ok() { return 1; }
  _ssl_preflight_issue() { return 0; }
  _ssl_verify_served_cert() { return 0; }
  _ssl_restart_compose() { echo "$*" >>"${T}/restarts"; }
  have_tty() { return 1; }
  SSL_METHOD=http
  _ssl_resolve_targets panel panel.example.com
  _ssl_save_config panel panel.example.com panel.example.com
  _ssl_issue_cert panel panel.example.com panel.example.com
  _ssl_apply_env_paths panel panel.example.com
  cmp "${T}/le/fullchain.cer" "${T}/mycerts/panel.crt"
  cmp "${T}/le/key.pem" "${T}/mycerts/panel.key"
  cmp "${SSL_PANEL_APP_DIR}/.env" "${T}/env.orig"
  [ ! -f "${T}/restarts" ]
  # user moves the files in .env later → Renew now follows
  sed -i "s|${T}/mycerts/|${T}/moved/|" "${SSL_PANEL_APP_DIR}/.env"
  make_cert "${T}/le" panel.example.com
  PGCTB_DRY_RUN=0
  ssl_renew_now || true
  cmp "${T}/le/fullchain.cer" "${T}/moved/panel.crt" || cmp "${SSL_STATE_DIR}/live/fullchain.cer" "${T}/moved/panel.crt"
}
