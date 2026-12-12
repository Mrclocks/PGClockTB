#!/usr/bin/env bats
# DNS apply on every resolver layout (Ubuntu 22.04–26.04, Debian 12–13):
# resolved + networkd (netplan), resolved + NetworkManager, resolvconf,
# static resolv.conf + dhclient — verify, rollback, and restore.

load helpers

setup() {
  pgctb_test_dirs
  # shellcheck disable=SC1091
  source "${REPO_ROOT}/lib/net.sh"
  T="$BATS_TEST_TMPDIR"
  E="${T}/etc"
  mkdir -p "${E}/systemd/network" "${E}/dhcp" "${T}/run" "${T}/bin"
  DNS_RESOLV_CONF="${E}/resolv.conf"
  DNS_RESOLVED_DROPIN="${E}/systemd/resolved.conf.d/99-securebox-dns.conf"
  DNS_NETWORKD_ETC="${E}/systemd/network"
  DNS_DHCLIENT_CONF="${E}/dhcp/dhclient.conf"
  DNS_RESOLVCONF_HEAD="${E}/resolvconf/resolv.conf.d/head"
  NET_DEFAULT_IFACE=eth0
  LOG="${T}/cmd.log"
  : >"$LOG"
  sleep() { :; }
  network_has_default_route() { return 0; }
  apt_install_safe() { return 1; }
  # Every external tool is a logging stub; behaviour comes from env flags
  local c
  for c in systemctl networkctl nmcli resolvconf chattr lsattr; do
    printf '#!/usr/bin/env bash\necho "%s $*" >>"%s"\nexit 0\n' "$c" "$LOG" >"${T}/bin/${c}"
  done
  # resolvectl status reflects the resolved drop-in (what resolved would use)
  cat >"${T}/bin/resolvectl" <<EOF
#!/usr/bin/env bash
echo "resolvectl \$*" >>"$LOG"
[[ "\$1" == status ]] && cat "$DNS_RESOLVED_DROPIN" 2>/dev/null
exit 0
EOF
  # dig: answers unless DIG_FAIL=1
  cat >"${T}/bin/dig" <<'EOF'
#!/usr/bin/env bash
[[ "${DIG_FAIL:-0}" == 1 ]] && exit 9
printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\ncloudflare.com. 60 IN A 104.16.132.229\n'
EOF
  cat >"${T}/bin/getent" <<'EOF'
#!/usr/bin/env bash
[[ "${GETENT_FAIL:-0}" == 1 ]] && exit 2
echo "104.16.132.229 STREAM cloudflare.com"
EOF
  chmod +x "${T}/bin/"*
  PATH="${T}/bin:$PATH"
}

@test "resolved + networkd (netplan): link DNS replaced by a drop-in, restart before runtime override" {
  printf '[Match]\nName=eth0\n[Network]\nDHCP=ipv4\n' >"${T}/run/10-netplan-eth0.network"
  ln -s "${T}/run/stub-resolv.conf" "$DNS_RESOLV_CONF"
  DNS_MANAGER=systemd-resolved DNS_LINK_MANAGER=networkd DNS_NETWORKD_FILE="${T}/run/10-netplan-eth0.network"
  apply_dns_servers 1.1.1.1 1.0.0.1
  local nd="${E}/systemd/network/10-netplan-eth0.network.d/99-pgclocktb-dns.conf"
  grep -qx 'DNS=' "$nd"                    # resets netplan/DHCP servers
  grep -qx 'DNS=1.1.1.1' "$nd"
  grep -qx 'DNS=1.0.0.1' "$nd"
  [ "$(grep -c '^UseDNS=no$' "$nd")" -eq 3 ]
  ! grep -qiE 'Address|Gateway|DHCP=' "$nd" # addressing untouched
  grep -qx 'DNS=1.1.1.1 1.0.0.1' "$DNS_RESOLVED_DROPIN"
  grep -q 'networkctl reload' "$LOG"
  local r d
  r="$(grep -n 'systemctl restart systemd-resolved' "$LOG" | head -n1 | cut -d: -f1)"
  d="$(grep -n 'resolvectl dns eth0 1.1.1.1 1.0.0.1' "$LOG" | cut -d: -f1)"
  [ -n "$r" ] && [ -n "$d" ] && [ "$r" -lt "$d" ]
  [ -L "$DNS_RESOLV_CONF" ]                # stub symlink kept
}

@test "resolved with a plain resolv.conf file: the file is updated too" {
  printf 'nameserver 10.0.0.2\nsearch corp.local\n' >"$DNS_RESOLV_CONF"
  DNS_MANAGER=systemd-resolved DNS_LINK_MANAGER=none
  apply_dns_servers 9.9.9.9 ""
  grep -qx 'nameserver 9.9.9.9' "$DNS_RESOLV_CONF"
  ! grep -q '10.0.0.2' "$DNS_RESOLV_CONF"
  grep -qx 'search corp.local' "$DNS_RESOLV_CONF"
}

@test "resolved + NetworkManager: connection DNS set, auto DNS ignored (v4 + v6)" {
  ln -s "${T}/run/stub-resolv.conf" "$DNS_RESOLV_CONF"
  DNS_MANAGER=systemd-resolved DNS_LINK_MANAGER=NetworkManager DNS_NM_CONN="Wired 1"
  apply_dns_servers 8.8.8.8 8.8.4.4
  grep -q 'nmcli connection modify Wired 1 ipv4.ignore-auto-dns yes ipv4.dns 8.8.8.8 8.8.4.4 ipv6.ignore-auto-dns yes' "$LOG"
  grep -q 'nmcli device reapply eth0' "$LOG"
}

@test "static resolv.conf + dhclient (Debian ifupdown): renewals keep our servers; re-apply is idempotent" {
  printf 'nameserver 10.0.0.2\n' >"$DNS_RESOLV_CONF"
  printf 'request subnet-mask, routers;\n' >"$DNS_DHCLIENT_CONF"
  DNS_MANAGER=static-resolv DNS_LINK_MANAGER=ifupdown
  apply_dns_servers 1.1.1.1 1.0.0.1
  grep -qx 'nameserver 1.1.1.1' "$DNS_RESOLV_CONF"
  grep -qx 'supersede domain-name-servers 1.1.1.1, 1.0.0.1;' "$DNS_DHCLIENT_CONF"
  grep -qx 'request subnet-mask, routers;' "$DNS_DHCLIENT_CONF"
  PGCTB_RUN_ID=second
  apply_dns_servers 9.9.9.9 ""
  [ "$(grep -c 'supersede domain-name-servers' "$DNS_DHCLIENT_CONF")" -eq 1 ]
  grep -qx 'supersede domain-name-servers 9.9.9.9;' "$DNS_DHCLIENT_CONF"
}

@test "resolvconf (Debian): head block written, resolvconf -u run" {
  mkdir -p "$(dirname "$DNS_RESOLVCONF_HEAD")"
  ln -s "${T}/run/resolvconf-resolv.conf" "$DNS_RESOLV_CONF"
  printf 'nameserver 1.1.1.1\n' >"${T}/run/resolvconf-resolv.conf"
  DNS_MANAGER=resolvconf DNS_LINK_MANAGER=ifupdown
  apply_dns_servers 1.1.1.1 1.0.0.1
  grep -qx 'nameserver 1.0.0.1' "$DNS_RESOLVCONF_HEAD"
  grep -q 'resolvconf -u' "$LOG"
  [ -L "$DNS_RESOLV_CONF" ]
}

@test "unreachable DNS server: refused before anything changes" {
  printf 'nameserver 10.0.0.2\n' >"$DNS_RESOLV_CONF"
  cp "$DNS_RESOLV_CONF" "${T}/orig"
  DNS_MANAGER=static-resolv DNS_LINK_MANAGER=none
  DIG_FAIL=1 run apply_dns_servers 203.0.113.53 ""
  [ "$status" -ne 0 ]
  cmp "$DNS_RESOLV_CONF" "${T}/orig"
  [ ! -e "$DNS_RESOLVED_DROPIN" ]
}

@test "resolution broken after the change: every file restored exactly (absent ones removed)" {
  printf '[Network]\nDHCP=yes\n' >"${T}/run/10-netplan-eth0.network"
  printf 'nameserver 10.0.0.2\n' >"$DNS_RESOLV_CONF"
  cp "$DNS_RESOLV_CONF" "${T}/orig"
  DNS_MANAGER=systemd-resolved DNS_LINK_MANAGER=networkd DNS_NETWORKD_FILE="${T}/run/10-netplan-eth0.network"
  export GETENT_FAIL=1
  run apply_dns_servers 1.1.1.1 ""
  [ "$status" -ne 0 ]
  cmp "$DNS_RESOLV_CONF" "${T}/orig"
  [ ! -e "$DNS_RESOLVED_DROPIN" ]
  [ ! -e "${E}/systemd/network/10-netplan-eth0.network.d" ]
}

@test "timed rollback uses the generated stand-alone restore script" {
  printf 'nameserver 10.0.0.2\n' >"$DNS_RESOLV_CONF"
  cp "$DNS_RESOLV_CONF" "${T}/orig"
  DNS_MANAGER=static-resolv DNS_LINK_MANAGER=none
  apply_dns_servers 1.1.1.1 ""
  grep -qx 'nameserver 1.1.1.1' "$DNS_RESOLV_CONF"
  local script
  script="$(cat "${PGCTB_STATE_DIR}/dns-restore-script")"
  [ -f "$script" ]
  env -i PATH="$PATH" bash "$script"
  cmp "$DNS_RESOLV_CONF" "${T}/orig"
  grep -q 'dns-restore-script' "${REPO_ROOT}/lib/rollback.sh"
}

@test "detect: resolved via stub symlink; networkd link file from networkctl" {
  ln -s /run/systemd/resolve/stub-resolv.conf "$DNS_RESOLV_CONF"
  printf '[Network]\n' >"${T}/run/10-netplan-eth0.network"
  cat >"${T}/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
[[ "$*" == *"is-active --quiet systemd-resolved"* || "$*" == *"is-active --quiet systemd-networkd"* ]]
EOF
  cat >"${T}/bin/networkctl" <<EOF
#!/usr/bin/env bash
echo "       Network File: ${T}/run/10-netplan-eth0.network"
EOF
  chmod +x "${T}/bin/systemctl" "${T}/bin/networkctl"
  detect_dns_manager
  [ "$DNS_MANAGER" = systemd-resolved ]
  [ "$DNS_LINK_MANAGER" = networkd ]
  [ "$DNS_NETWORKD_FILE" = "${T}/run/10-netplan-eth0.network" ]
}
