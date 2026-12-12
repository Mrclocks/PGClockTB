#!/usr/bin/env bash
# PGClockTB — network path detection + SAFE apply helpers
# CRITICAL RULE: never write configs that redefine an interface's addressing
# (DHCP/static/gateway). MTU/DNS persistence must not steal the NIC.
# shellcheck shell=bash

NET_STACK=""          # netplan | networkd | networkmanager | ifupdown | unknown
NET_DEFAULT_IFACE=""
NET_DEFAULT_MTU=""
DNS_MANAGER=""        # systemd-resolved | NetworkManager | resolvconf | static-resolv | unknown
DNS_LINK_MANAGER=""   # who feeds per-link DNS: networkd | NetworkManager | ifupdown | none
DNS_NETWORKD_FILE=""  # .network file systemd-networkd uses for the default iface
DNS_NM_CONN=""        # active NetworkManager connection of the default iface
DNS_RESOLV_PATH="/etc/resolv.conf"
DNS_CURRENT=()
DNS_RESOLV_CONF="${DNS_RESOLV_CONF:-/etc/resolv.conf}"
DNS_RESOLVED_DROPIN="${DNS_RESOLVED_DROPIN:-/etc/systemd/resolved.conf.d/99-securebox-dns.conf}"
DNS_NETWORKD_DROPIN_NAME="99-pgclocktb-dns.conf"
DNS_DHCLIENT_CONF="${DNS_DHCLIENT_CONF:-/etc/dhcp/dhclient.conf}"
DNS_RESOLVCONF_HEAD="${DNS_RESOLVCONF_HEAD:-/etc/resolvconf/resolv.conf.d/head}"
DNS_MARK_BEGIN="# BEGIN PGClockTB DNS"
DNS_MARK_END="# END PGClockTB DNS"
NETPLAN_FILE=""
NETWORKD_FILE=""
export NETPLAN_FILE NETWORKD_FILE

detect_network_stack() {
  NET_DEFAULT_IFACE="$(default_iface || true)"
  if [[ -n "$NET_DEFAULT_IFACE" ]]; then
    NET_DEFAULT_MTU="$(iface_mtu "$NET_DEFAULT_IFACE" || true)"
  fi

  if have_cmd netplan && [[ -d /etc/netplan ]] && compgen -G '/etc/netplan/*.yaml' >/dev/null 2>&1; then
    NET_STACK="netplan"
    NETPLAN_FILE="$(ls -1 /etc/netplan/*.yaml 2>/dev/null | head -n1)"
  elif have_cmd nmcli && systemctl is-active --quiet NetworkManager 2>/dev/null; then
    NET_STACK="networkmanager"
  elif [[ -d /etc/systemd/network ]] && systemctl is-active --quiet systemd-networkd 2>/dev/null; then
    NET_STACK="networkd"
    NETWORKD_FILE="$(ls -1 /etc/systemd/network/*.{network,netdev} 2>/dev/null | head -n1 || true)"
  elif [[ -f /etc/network/interfaces ]]; then
    NET_STACK="ifupdown"
  else
    NET_STACK="unknown"
  fi
}

_dns_unit_active() {
  have_cmd systemctl && systemctl is-active --quiet "$1" 2>/dev/null
}

_dns_detect_link_manager() {
  # Who pushes per-interface DNS (DHCP / netplan nameservers) for the default iface
  local iface="${NET_DEFAULT_IFACE:-}" nf=""
  DNS_LINK_MANAGER="none"
  DNS_NETWORKD_FILE=""
  DNS_NM_CONN=""
  [[ -n "$iface" ]] || iface="$(default_iface 2>/dev/null || true)"
  NET_DEFAULT_IFACE="${iface}"
  [[ -n "$iface" ]] || return 0
  if have_cmd networkctl && _dns_unit_active systemd-networkd; then
    nf="$(networkctl status "$iface" --no-pager 2>/dev/null \
      | awk -F': ' '/Network File:/ {print $2; exit}')"
    nf="$(trim "$nf")"
    if [[ "$nf" == /* && -f "$nf" ]]; then
      DNS_LINK_MANAGER="networkd"
      DNS_NETWORKD_FILE="$nf"
      return 0
    fi
  fi
  if have_cmd nmcli && _dns_unit_active NetworkManager; then
    DNS_NM_CONN="$(nmcli -t -f NAME,DEVICE connection show --active 2>/dev/null \
      | awk -F: -v d="$iface" '$2==d{print $1; exit}')"
    if [[ -n "$DNS_NM_CONN" ]]; then
      DNS_LINK_MANAGER="NetworkManager"
      return 0
    fi
  fi
  if [[ -f /etc/network/interfaces ]] && grep -qsE "^[[:space:]]*iface[[:space:]]+${iface}[[:space:]]" \
      /etc/network/interfaces /etc/network/interfaces.d/* 2>/dev/null; then
    DNS_LINK_MANAGER="ifupdown"
  fi
}

detect_dns_manager() {
  DNS_CURRENT=()
  local target=""
  if [[ -L "$DNS_RESOLV_CONF" ]]; then
    target="$(readlink -f "$DNS_RESOLV_CONF" 2>/dev/null || true)"
    DNS_RESOLV_PATH="${target:-$DNS_RESOLV_CONF}"
  else
    DNS_RESOLV_PATH="$DNS_RESOLV_CONF"
  fi

  if _dns_unit_active systemd-resolved || [[ "$target" == */systemd/resolve/* ]]; then
    DNS_MANAGER="systemd-resolved"
  elif have_cmd nmcli && _dns_unit_active NetworkManager; then
    DNS_MANAGER="NetworkManager"
  elif [[ "$target" == */resolvconf/* ]] \
      || { have_cmd resolvconf && [[ -d "$(dirname "$DNS_RESOLVCONF_HEAD")" ]]; }; then
    DNS_MANAGER="resolvconf"
  elif [[ -f "$DNS_RESOLV_CONF" ]]; then
    DNS_MANAGER="static-resolv"
  else
    DNS_MANAGER="unknown"
  fi
  _dns_detect_link_manager

  if [[ -r "$DNS_RESOLV_CONF" ]]; then
    mapfile -t DNS_CURRENT < <(awk '/^nameserver / {print $2}' "$DNS_RESOLV_CONF")
  fi

  if [[ "$DNS_MANAGER" == "systemd-resolved" ]] && have_cmd resolvectl; then
    local upstreams
    upstreams="$(resolvectl dns 2>/dev/null \
      | awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) print $i}' \
      | awk '!seen[$0]++')"
    if [[ -n "$upstreams" ]]; then
      mapfile -t DNS_CURRENT <<<"$upstreams"
    fi
  fi
}

print_network_facts() {
  ui_box_start "Network detection"
  ui_kv "Stack" "${NET_STACK}"
  ui_kv "Default iface" "${NET_DEFAULT_IFACE:-unknown} (MTU ${NET_DEFAULT_MTU:-?})"
  ui_kv "DNS manager" "${DNS_MANAGER} (link: ${DNS_LINK_MANAGER:-none})"
  ui_kv "resolv.conf" "${DNS_RESOLV_PATH}"
  if ((${#DNS_CURRENT[@]})); then
    ui_kv "Current DNS" "${DNS_CURRENT[*]}"
  else
    ui_kv "Current DNS" "(none detected)"
  fi
  [[ -n "$NETPLAN_FILE" ]] && ui_kv "Netplan file" "$NETPLAN_FILE"
  ui_box_end
}

# True if we still have a default IPv4 route (gateway present)
network_has_default_route() {
  ip -4 route show default 2>/dev/null | grep -q .
}

# Soft reload networkd without hard restart when possible
_networkd_soft_reload() {
  if have_cmd networkctl; then
    networkctl reload >/dev/null 2>&1 || true
    return 0
  fi
  # Avoid systemctl restart — that can drop DHCP leases / gateway
  systemctl reload systemd-networkd >/dev/null 2>&1 || true
}

# Remove ANY PGClockTB artifacts that can steal addressing / break gateway
heal_network_safety() {
  local f changed=0

  # 1) Old .network drop-ins without [Network] (killed DHCP/gateway)
  for f in /etc/systemd/network/10-securebox-*.network; do
    [[ -e "$f" ]] || continue
    backup_file "$f"
    rm -f "$f"
    ui_warn "Removed dangerous networkd file: $(basename "$f")"
    changed=1
  done

  # 2) Netplan stubs that redefine ethernets.<iface> with only mtu/nameservers
  #    These can conflict with cloud-init match:/set-name: layouts and drop addressing.
  for f in /etc/netplan/99-securebox-mtu.yaml /etc/netplan/99-securebox-dns.yaml; do
    [[ -e "$f" ]] || continue
    backup_file "$f"
    rm -f "$f"
    ui_warn "Removed risky netplan stub: $(basename "$f")"
    changed=1
  done

  if (( changed )); then
    if have_cmd netplan; then
      netplan generate >/dev/null 2>&1 || true
      # Do NOT netplan apply here — can flap interfaces; live config already running
    fi
    _networkd_soft_reload
    ui_info "Network safety heal done (no hard network restart)"
  fi
}

# Persist MTU via systemd .link matched by MAC (not OriginalName — renames break that)
_mtu_iface_mac() {
  local iface="$1"
  local mac=""
  if [[ -r "/sys/class/net/${iface}/address" ]]; then
    mac="$(tr -d '[:space:]' <"/sys/class/net/${iface}/address")"
  fi
  printf '%s\n' "$mac"
}

_mtu_write_link_file() {
  local iface="$1"
  local mtu="$2"
  mkdir -p /etc/systemd/network
  local linkfile="/etc/systemd/network/10-securebox-${iface}.link"
  local mac
  mac="$(_mtu_iface_mac "$iface")"
  backup_file "$linkfile"
  {
    echo "# Managed by PGClockTB ${PGCTB_VERSION}"
    echo "# SAFE: .link sets MTU only — does NOT touch IP / DHCP / gateway"
    echo "[Match]"
    if [[ -n "$mac" && "$mac" != "00:00:00:00:00:00" ]]; then
      echo "MACAddress=${mac}"
    else
      echo "OriginalName=${iface}"
    fi
    echo
    echo "[Link]"
    echo "MTUBytes=${mtu}"
  } >"$linkfile"
}

# Apply persistent MTU — connectivity-safe
apply_persistent_mtu() {
  local iface="$1"
  local mtu="$2"
  [[ -n "$iface" && -n "$mtu" ]] || return 1

  if ! network_has_default_route; then
    ui_warn "No default route before MTU change — refusing to modify networking"
    return 1
  fi

  # Store old MTU for live restore
  local old_mtu
  old_mtu="$(iface_mtu "$iface" || echo "")"
  if [[ -n "$old_mtu" ]]; then
    # Refresh every change — once-only baselines go stale after later edits
    state_record "mtu_${iface}" "$old_mtu"
    state_record "mtu_iface" "$iface"
  fi

  # Detect netplan/DHCP MTU overrides that may fight us on reboot
  if [[ "$NET_STACK" == "netplan" ]] && [[ -d /etc/netplan ]]; then
    if grep -RqsE 'mtu:[[:space:]]*[0-9]+' /etc/netplan/*.yaml 2>/dev/null; then
      ui_warn "Netplan YAML already sets mtu — our .link may be overridden after reboot."
    fi
  fi
  if [[ -r "/var/lib/dhcp/dhclient.${iface}.leases" ]] || [[ -d /run/systemd/netif/leases ]]; then
    if grep -Rqs 'interface-mtu\|mtu' /run/systemd/netif/leases 2>/dev/null; then
      ui_warn "DHCP may push an interface-mtu — live MTU can be overwritten on renew."
    fi
  fi

  # Live apply only (does not touch addressing)
  if ! ip link set dev "$iface" mtu "$mtu"; then
    return 1
  fi

  case "$NET_STACK" in
    networkmanager)
      local conn
      conn="$(nmcli -t -f NAME,DEVICE connection show --active 2>/dev/null | awk -F: -v d="$iface" '$2==d{print $1; exit}')"
      if [[ -n "$conn" ]]; then
        local kf
        for kf in "/etc/NetworkManager/system-connections/${conn}.nmconnection" \
                  "/etc/NetworkManager/system-connections/${conn}"; do
          [[ -f "$kf" ]] && backup_file "$kf"
        done
        # Modify only — do NOT nmcli connection up (that flaps the NIC / can lose GW)
        nmcli connection modify "$conn" 802-3-ethernet.mtu "$mtu" 2>/dev/null \
          || nmcli connection modify "$conn" ethernet.mtu "$mtu" 2>/dev/null \
          || true
        if have_cmd nmcli; then
          nmcli device reapply "$iface" >/dev/null 2>&1 || true
        fi
      fi
      _mtu_write_link_file "$iface" "$mtu"
      ;;
    *)
      # NEVER write netplan ethernets stubs — they can override cloud-init addressing.
      _mtu_write_link_file "$iface" "$mtu"
      ;;
  esac

  # Re-assert live MTU
  ip link set dev "$iface" mtu "$mtu" || true

  if ! network_has_default_route; then
    ui_error "Default route disappeared after MTU change — this should not happen (live MTU only)"
    return 1
  fi
  return 0
}

# --- DNS apply / verify / rollback ------------------------------------------
# Works the same on Ubuntu 22.04–26.04 and Debian 12–13, whatever owns DNS:
#   systemd-resolved   → global drop-in + the link's own DNS replaced
#                        (networkd .network drop-in, or the NM connection)
#   NetworkManager     → connection ipv4/ipv6 DNS, auto-DNS ignored
#   resolvconf         → resolv.conf.d/head + dhclient supersede
#   static resolv.conf → file rewritten + dhclient supersede (renewals keep it)
# Nothing here touches addressing / gateways.

_dns_server_works() {
  # 0 = SERVER answers a real query (NOERROR + A record) · 1 = it does not · 2 = no dig
  local server="$1" name out
  have_cmd dig || return 2
  for name in cloudflare.com google.com; do
    out="$(dig +time=3 +tries=1 @"$server" "$name" A +noall +answer +comments 2>/dev/null)" || continue
    grep -q 'status: NOERROR' <<<"$out" || continue
    grep -qE '[[:space:]]IN[[:space:]]+A[[:space:]]' <<<"$out" && return 0
  done
  return 1
}

_dns_system_resolves() {
  # 0 when the system resolver (what apps use) resolves public names
  local _
  for _ in 1 2 3 4 5; do
    if getent ahostsv4 cloudflare.com >/dev/null 2>&1 || getent ahostsv4 google.com >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

_dns_networkd_dropin() {
  [[ -n "$DNS_NETWORKD_FILE" ]] || return 1
  printf '%s/%s.d/%s\n' "${DNS_NETWORKD_ETC:-/etc/systemd/network}" \
    "$(basename "$DNS_NETWORKD_FILE")" "$DNS_NETWORKD_DROPIN_NAME"
}

_dns_snapshot_dir() {
  printf '%s\n' "${PGCTB_STATE_DIR}/dns-snap-${PGCTB_RUN_ID}"
}

_dns_snap_file() {
  # _dns_snap_file PATH → remember PATH as it is now (present or absent)
  local path="$1" snap n
  snap="$(_dns_snapshot_dir)"
  mkdir -p "${snap}/files"
  grep -qF "|${path}" "${snap}/manifest" 2>/dev/null && return 0
  n="$(wc -l <"${snap}/manifest" 2>/dev/null || echo 0)"
  n="$(trim "$n")"
  if [[ -e "$path" || -L "$path" ]]; then
    cp -a "$path" "${snap}/files/${n}" 2>/dev/null || return 1
    printf 'present|%s|%s\n' "$n" "$path" >>"${snap}/manifest"
  else
    printf 'absent|%s|%s\n' "$n" "$path" >>"${snap}/manifest"
  fi
  backup_file "$path" 2>/dev/null || true   # also for Tools → Undo
}

_dns_snapshot_save() {
  local snap nd kf
  snap="$(_dns_snapshot_dir)"
  rm -rf "${snap:?}"
  mkdir -p "${snap}/files"
  : >"${snap}/manifest"
  _dns_snap_file "$DNS_RESOLVED_DROPIN"
  _dns_snap_file "$DNS_RESOLV_CONF"
  if [[ -f "$DNS_DHCLIENT_CONF" ]] || have_cmd dhclient; then
    _dns_snap_file "$DNS_DHCLIENT_CONF"
  fi
  [[ -d "$(dirname "$DNS_RESOLVCONF_HEAD")" ]] && _dns_snap_file "$DNS_RESOLVCONF_HEAD"
  if nd="$(_dns_networkd_dropin)"; then
    _dns_snap_file "$nd"
  fi
  printf '%s\n' "${NET_DEFAULT_IFACE:-}" >"${snap}/iface"
  if [[ -n "$DNS_NM_CONN" ]] && have_cmd nmcli; then
    printf '%s\n' "$DNS_NM_CONN" >"${snap}/nm-connection-name"
    nmcli -g ipv4.dns,ipv4.ignore-auto-dns,ipv6.dns,ipv6.ignore-auto-dns \
      connection show "$DNS_NM_CONN" >"${snap}/nm-dns.txt" 2>/dev/null || true
    for kf in "/etc/NetworkManager/system-connections/${DNS_NM_CONN}.nmconnection" \
              "/etc/NetworkManager/system-connections/${DNS_NM_CONN}"; do
      [[ -f "$kf" ]] && { backup_file "$kf"; break; }
    done
  fi
  _dns_write_restore_script
}

_dns_write_restore_script() {
  # Stand-alone restore: used by the immediate rollback AND by the timed
  # rollback, which runs later from systemd without these libraries loaded.
  local snap script
  snap="$(_dns_snapshot_dir)"
  script="${snap}/restore.sh"
  {
    printf '#!/usr/bin/env bash\n'
    printf '# PGClockTB DNS restore — generated %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'set -uo pipefail\n'
    printf 'SNAP=%q\n' "$snap"
    cat <<'RESTORE'
[[ -f "${SNAP}/manifest" ]] || exit 0
while IFS='|' read -r state n path; do
  [[ -n "$path" ]] || continue
  immutable=0
  if command -v lsattr >/dev/null 2>&1 && [[ -f "$path" && ! -L "$path" ]] \
      && lsattr -d "$path" 2>/dev/null | awk '{print $1}' | grep -q i; then
    chattr -i "$path" 2>/dev/null && immutable=1
  fi
  if [[ "$state" == present ]]; then
    mkdir -p "$(dirname "$path")"
    rm -f "$path"
    cp -a "${SNAP}/files/${n}" "$path"
  else
    rm -f "$path"
    case "$path" in */systemd/network/*.network.d/*) rmdir "$(dirname "$path")" 2>/dev/null ;; esac
  fi
  (( immutable )) && chattr +i "$path" 2>/dev/null
done <"${SNAP}/manifest"
iface="$(cat "${SNAP}/iface" 2>/dev/null || true)"
if [[ -f "${SNAP}/nm-connection-name" ]] && command -v nmcli >/dev/null 2>&1; then
  conn="$(cat "${SNAP}/nm-connection-name")"
  v=()
  mapfile -t v <"${SNAP}/nm-dns.txt" 2>/dev/null
  nmcli connection modify "$conn" ipv4.dns "${v[0]:-}" ipv4.ignore-auto-dns "${v[1]:-no}" \
    ipv6.dns "${v[2]:-}" ipv6.ignore-auto-dns "${v[3]:-no}" >/dev/null 2>&1 || true
  if [[ -n "$iface" ]]; then nmcli device reapply "$iface" >/dev/null 2>&1 || true; fi
fi
if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
  systemctl restart systemd-resolved >/dev/null 2>&1 || true
fi
if command -v networkctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-networkd 2>/dev/null; then
  networkctl reload >/dev/null 2>&1 || true
fi
if command -v resolvconf >/dev/null 2>&1; then resolvconf -u >/dev/null 2>&1 || true; fi
if command -v resolvectl >/dev/null 2>&1; then resolvectl flush-caches >/dev/null 2>&1 || true; fi
exit 0
RESTORE
  } >"$script"
  chmod 700 "$script"
  # The timed rollback (lib/rollback.sh) runs the newest one
  printf '%s\n' "$script" >"${PGCTB_STATE_DIR}/dns-restore-script"
}

_dns_snapshot_restore() {
  local script
  script="$(_dns_snapshot_dir)/restore.sh"
  [[ -f "$script" ]] || return 0
  bash "$script" || true
}

_dns_write_file() {
  # _dns_write_file PATH  (content on stdin) — atomic; survives chattr +i;
  # a symlink at PATH is replaced by a regular file
  local path="$1" tmp immutable=0
  mkdir -p "$(dirname "$path")" || return 1
  if [[ -L "$path" ]]; then
    rm -f "$path"
  elif [[ -f "$path" ]] && have_cmd lsattr \
      && lsattr -d "$path" 2>/dev/null | awk '{print $1}' | grep -q i; then
    chattr -i "$path" 2>/dev/null && immutable=1
  fi
  tmp="$(mktemp "$(dirname "$path")/.pgctb-dns.XXXXXX")" || return 1
  if ! cat >"$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  chmod 644 "$tmp"
  mv -f "$tmp" "$path" || { rm -f "$tmp"; return 1; }
  if (( immutable )); then chattr +i "$path" 2>/dev/null || true; fi
  return 0
}

_dns_strip_block() {
  # Print FILE without our marker block
  [[ -f "$1" ]] || return 0
  awk -v b="$DNS_MARK_BEGIN" -v e="$DNS_MARK_END" '
    $0==b {skip=1; next} $0==e {skip=0; next} !skip' "$1"
}

_dns_apply_dhclient() {
  # dhclient (ifupdown, Debian) rewrites resolv.conf on every lease renewal:
  # tell it to keep our servers.
  [[ -f "$DNS_DHCLIENT_CONF" ]] || have_cmd dhclient || return 0
  local list content
  list="$(printf '%s, ' "$@")"
  list="${list%, }"
  content="$(_dns_strip_block "$DNS_DHCLIENT_CONF")"
  {
    [[ -n "$content" ]] && printf '%s\n' "$content"
    printf '%s\n' "$DNS_MARK_BEGIN"
    printf 'supersede domain-name-servers %s;\n' "$list"
    printf '%s\n' "$DNS_MARK_END"
  } | _dns_write_file "$DNS_DHCLIENT_CONF"
}

_dns_write_static_resolv() {
  local s search
  search="$(awk '/^(search|domain)[[:space:]]/' "$DNS_RESOLV_CONF" 2>/dev/null | head -n1)"
  {
    echo "# Managed by PGClockTB ${PGCTB_VERSION:-}"
    for s in "$@"; do echo "nameserver $s"; done
    [[ -n "$search" ]] && echo "$search"
    echo "options timeout:2 attempts:3"
  } | _dns_write_file "$DNS_RESOLV_CONF"
}

_dns_apply_networkd_link() {
  # Replace the link's DNS (DHCP / netplan nameservers) by ours. A drop-in only
  # ADDS keys to the existing .network file — addressing stays untouched.
  local nd s
  nd="$(_dns_networkd_dropin)" || return 1
  {
    echo "# Managed by PGClockTB ${PGCTB_VERSION:-} — DNS only (addressing untouched)"
    echo "[Network]"
    echo "DNS="
    for s in "$@"; do echo "DNS=$s"; done
    echo
    echo "[DHCPv4]"
    echo "UseDNS=no"
    echo
    echo "[DHCPv6]"
    echo "UseDNS=no"
    echo
    echo "[IPv6AcceptRA]"
    echo "UseDNS=no"
  } | _dns_write_file "$nd" || return 1
  # reload re-reads .network files (no restart: leases and routes stay)
  networkctl reload >/dev/null 2>&1 || true
}

_dns_apply_nm() {
  local conn="${DNS_NM_CONN:-}"
  have_cmd nmcli || return 1
  if [[ -z "$conn" ]]; then
    conn="$(nmcli -t -f NAME connection show --active 2>/dev/null | head -n1)"
  fi
  [[ -n "$conn" ]] || return 1
  nmcli connection modify "$conn" ipv4.ignore-auto-dns yes ipv4.dns "$*" \
    ipv6.ignore-auto-dns yes >/dev/null 2>&1 \
    || nmcli connection modify "$conn" ipv4.ignore-auto-dns yes ipv4.dns "$*" >/dev/null 2>&1 \
    || return 1
  # Prefer reapply over connection up (avoids a full link flap)
  if [[ -n "${NET_DEFAULT_IFACE:-}" ]]; then
    nmcli device reapply "$NET_DEFAULT_IFACE" >/dev/null 2>&1 \
      || nmcli connection up "$conn" >/dev/null 2>&1 || true
  else
    nmcli connection up "$conn" >/dev/null 2>&1 || true
  fi
}

_dns_apply_resolved() {
  local -a servers=("$@")
  {
    echo "# Managed by PGClockTB ${PGCTB_VERSION:-}"
    echo "[Resolve]"
    echo "DNS=${servers[*]}"
    # Keep public fallbacks — an empty FallbackDNS can blackhole resolution
    echo "FallbackDNS=1.0.0.1 8.8.8.8"
  } | _dns_write_file "$DNS_RESOLVED_DROPIN" || return 1

  # Per-link DNS from DHCP / netplan is queried too and usually answers
  # first — replace it wherever the link manager is known.
  case "$DNS_LINK_MANAGER" in
    networkd) _dns_apply_networkd_link "${servers[@]}" || true ;;
    NetworkManager) _dns_apply_nm "${servers[@]}" || true ;;
    ifupdown) _dns_apply_dhclient "${servers[@]}" || true ;;
  esac

  # Restart FIRST: a restart drops runtime per-link settings, so the runtime
  # override must come after it (the old order lost it right away).
  systemctl restart systemd-resolved >/dev/null 2>&1 || true
  sleep 1
  if have_cmd resolvectl && [[ -n "${NET_DEFAULT_IFACE:-}" ]]; then
    resolvectl dns "$NET_DEFAULT_IFACE" "${servers[@]}" >/dev/null 2>&1 || true
    resolvectl flush-caches >/dev/null 2>&1 || true
  fi

  # A plain-file resolv.conf bypasses resolved entirely (some VPS images
  # ship one): keep it in line too.
  if [[ -f "$DNS_RESOLV_CONF" && ! -L "$DNS_RESOLV_CONF" ]] \
      && ! grep -qE '^nameserver[[:space:]]+127\.0\.0\.53' "$DNS_RESOLV_CONF"; then
    _dns_write_static_resolv "${servers[@]}"
  fi
  return 0
}

_dns_apply_resolvconf() {
  local s content
  content="$(_dns_strip_block "$DNS_RESOLVCONF_HEAD")"
  {
    [[ -n "$content" ]] && printf '%s\n' "$content"
    echo "$DNS_MARK_BEGIN"
    for s in "$@"; do echo "nameserver $s"; done
    echo "$DNS_MARK_END"
  } | _dns_write_file "$DNS_RESOLVCONF_HEAD" || return 1
  _dns_apply_dhclient "$@" || true
  resolvconf -u >/dev/null 2>&1 || true
  # resolv.conf not maintained by resolvconf (plain file)? write it as well
  if [[ ! -L "$DNS_RESOLV_CONF" ]]; then
    _dns_write_static_resolv "$@"
  fi
  return 0
}

_dns_effective_has() {
  # 0 when the resolver really in use lists SERVER
  local re="${1//./\\.}"
  if [[ "$DNS_MANAGER" == systemd-resolved ]] && have_cmd resolvectl \
      && { [[ -L "$DNS_RESOLV_CONF" ]] || grep -qE '^nameserver[[:space:]]+127\.0\.0\.53' "$DNS_RESOLV_CONF" 2>/dev/null; }; then
    resolvectl status 2>/dev/null | grep -qE "(^|[^0-9.])${re}([^0-9.]|$)"
    return $?
  fi
  grep -qE "^nameserver[[:space:]]+${re}([[:space:]]|$)" "$DNS_RESOLV_CONF" 2>/dev/null
}

apply_dns_servers() {
  local primary="$1"
  local secondary="${2-}"
  local -a servers=("$primary")
  [[ -n "$secondary" && "$secondary" != "$primary" ]] && servers+=("$secondary")
  [[ -n "$DNS_MANAGER" ]] || detect_dns_manager
  [[ -n "$DNS_LINK_MANAGER" ]] || _dns_detect_link_manager

  # 0) Test the new server BEFORE touching anything (UDP/53 may be filtered)
  if ! have_cmd dig; then
    apt_install_safe dnsutils >/dev/null 2>&1 || apt_install_safe bind9-dnsutils >/dev/null 2>&1 || true
  fi
  local rc=0
  _dns_server_works "$primary" || rc=$?
  if (( rc == 1 )); then
    ui_error "DNS ${primary} does not answer from this server (port 53 filtered?) — nothing changed"
    return 1
  fi
  if [[ -n "$secondary" ]] && (( rc == 0 )) && ! _dns_server_works "$secondary"; then
    ui_warn "Secondary DNS ${secondary} does not answer — kept as a backup anyway"
  fi

  _dns_snapshot_save
  ui_info "DNS owner: ${DNS_MANAGER} · link: ${DNS_LINK_MANAGER}${NET_DEFAULT_IFACE:+ (${NET_DEFAULT_IFACE})}"

  case "$DNS_MANAGER" in
    systemd-resolved)
      _dns_apply_resolved "${servers[@]}" || { _dns_snapshot_restore; return 1; }
      ;;
    NetworkManager)
      if ! _dns_apply_nm "${servers[@]}"; then
        ui_error "No active NetworkManager connection to configure"
        _dns_snapshot_restore
        return 1
      fi
      ;;
    resolvconf)
      _dns_apply_resolvconf "${servers[@]}" || { _dns_snapshot_restore; return 1; }
      ;;
    *)
      _dns_write_static_resolv "${servers[@]}" || { _dns_snapshot_restore; return 1; }
      _dns_apply_dhclient "${servers[@]}" || true
      ;;
  esac

  # 1) Apps must still resolve through the system resolver
  if ! _dns_system_resolves; then
    ui_warn "System DNS resolution failed after the change — rolling back"
    _dns_snapshot_restore
    return 1
  fi

  # 2) The new server must really be the one in use
  local _ ok=0
  for _ in 1 2 3; do
    if _dns_effective_has "$primary"; then ok=1; break; fi
    sleep 1
  done
  if (( ! ok )); then
    ui_error "Active resolver does not list ${primary} — rolling back"
    _dns_snapshot_restore
    return 1
  fi
  if [[ "$DNS_MANAGER" == systemd-resolved && "$DNS_LINK_MANAGER" == none ]]; then
    ui_info "Link DNS manager unknown — global DNS set; DHCP-provided DNS may still be queried"
  fi

  if ! network_has_default_route; then
    ui_warn "Default route missing after DNS change — rolling back"
    _dns_snapshot_restore
    return 1
  fi
  ui_info "Active DNS confirmed: ${servers[*]}"
  return 0
}

disable_ipv6_persistent() {
  # sysctl is enough — do NOT edit GRUB (ipv6.disable=1 is hard to undo and
  # can surprise admins; sysctl covers the runtime + boot via /etc/sysctl.d).
  write_sysctl_dropin /etc/sysctl.d/99-securebox-disable-ipv6.conf \
    "net.ipv6.conf.all.disable_ipv6 = 1" \
    "net.ipv6.conf.default.disable_ipv6 = 1" \
    "net.ipv6.conf.lo.disable_ipv6 = 1"

  if [[ -f /etc/default/ufw ]]; then
    backup_file /etc/default/ufw
    sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw || true
  fi

  sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null 2>&1 || true
  sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null 2>&1 || true
  sysctl -w net.ipv6.conf.lo.disable_ipv6=1 >/dev/null 2>&1 || true
}
