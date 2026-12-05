#!/usr/bin/env bash
# =============================================================================
# PGClockTB — VPN Hardening & Optimization
# Ubuntu 22–26 · Debian 12–13
# =============================================================================
# One-liner (always latest release — no version pin needed):
#   curl -fsSL https://github.com/Mrclocks/PGClockTB/releases/latest/download/install.sh | sudo bash
# After first install, re-run anytime without network:
#   sudo pgclock      (legacy alias: mrclock)
# =============================================================================
set -o pipefail

# Accept pre-0.4.0 overrides (SECUREBOX_DRY_RUN=1 …) as PGCTB_* equivalents.
for __pgctb_v in $(compgen -e); do
  [[ "$__pgctb_v" == SECUREBOX_* ]] || continue
  __pgctb_n="PGCTB_${__pgctb_v#SECUREBOX_}"
  [[ -n "${!__pgctb_n+x}" ]] || export "${__pgctb_n}=${!__pgctb_v}"
done
unset __pgctb_v __pgctb_n

PGCTB_REPO="${PGCTB_REPO:-Mrclocks/PGClockTB}"
# "latest" resolves to the newest GitHub Release tag automatically
PGCTB_REF="${PGCTB_REF:-latest}"
PGCTB_INSTALL_DIR="${PGCTB_INSTALL_DIR:-/opt/pgclocktb}"
PGCTB_BIN_LINK="${PGCTB_BIN_LINK:-/usr/local/bin/pgclock}"
# Pre-0.4.0 names (MrClock ToolBox): kept working as aliases / symlinks
PGCTB_LEGACY_INSTALL_DIR="${PGCTB_LEGACY_INSTALL_DIR:-/opt/mrclock-toolbox}"
PGCTB_LEGACY_BIN_LINK="${PGCTB_LEGACY_BIN_LINK:-/usr/local/bin/mrclock}"

# --- Bootstrap: local install first, then one-liner fetch ---
_pgctb_have_tree() {
  # Require a complete install tree — including abuse CIDR data files.
  # (Checking only that data/ exists allowed empty dirs to pass bootstrap,
  # then fail later with "missing abuse ranges file".)
  local root="$1"
  [[ -n "$root" ]] \
    && [[ -f "${root}/lib/common.sh" ]] \
    && [[ -f "${root}/lib/runner.sh" ]] \
    && [[ -d "${root}/modules" ]] \
    && [[ -d "${root}/data" ]] \
    && [[ -r "${root}/data/abuse-ranges.txt" ]] \
    && [[ -r "${root}/data/abuse-ranges-aggressive.txt" ]]
}

_pgctb_resolve_ref() {
  local ref="${1:-${PGCTB_REF:-latest}}"
  if [[ "$ref" != "latest" ]]; then
    printf '%s\n' "$ref"
    return 0
  fi

  # Prefer /releases/latest redirect (no api.github.com rate limits)
  local tag loc
  # Take the redirect that names a tag: a renamed repo adds an extra
  # repo-level redirect first (…/releases/latest → new name), skip that one.
  loc="$(curl -fsSIL --connect-timeout 15 --max-time 30 \
    "https://github.com/${PGCTB_REPO}/releases/latest" 2>/dev/null \
    | tr -d '\r' \
    | awk 'tolower($1)=="location:" && $2 ~ /\/releases\/tag\// {print $2; exit}')"
  if [[ -n "$loc" ]]; then
    tag="${loc##*/}"
  fi

  # Fallback: parse HTML of releases/latest
  if [[ -z "$tag" || "$tag" == "latest" ]]; then
    tag="$(curl -fsSL --connect-timeout 15 \
      "https://github.com/${PGCTB_REPO}/releases/latest" 2>/dev/null \
      | sed -n 's|.*releases/tag/\([^"<> ]*\).*|\1|p' \
      | head -n1)"
  fi

  if [[ -z "$tag" || "$tag" == "null" || "$tag" == "latest" ]]; then
    echo "[PGClockTB] ERROR: could not resolve latest release tag via /releases/latest." >&2
    return 1
  fi
  printf '%s\n' "$tag"
}

_pgctb_verify_release_assets() {
  # Trust model: SHA256SUMS (+ optional .asc) MUST be separate GitHub Release
  # assets — NEVER trust a checksum file that arrived inside the same tarball.
  # Fail-closed by default. Override only with PGCTB_ALLOW_INSECURE=1.
  # Optional pinned key: PGCTB_GPG_FINGERPRINT=ABCD... (requires .asc)
  local archive="$1"
  local tag="$2"
  local asset_dir="$3"
  local sums="${asset_dir}/SHA256SUMS"
  local sig="${asset_dir}/SHA256SUMS.asc"
  local allow_insecure=0
  case "${PGCTB_ALLOW_INSECURE:-0}" in
    1|y|yes|true|on) allow_insecure=1 ;;
  esac

  if [[ ! -f "$sums" ]]; then
    if (( allow_insecure )); then
      echo "[PGClockTB] WARN: SHA256SUMS missing — continuing because PGCTB_ALLOW_INSECURE=1" >&2
      return 0
    fi
    echo "[PGClockTB] ERROR: SHA256SUMS release asset missing. Refusing to continue." >&2
    echo "[PGClockTB] Tip: publish SHA256SUMS as a Release asset, or set PGCTB_ALLOW_INSECURE=1" >&2
    return 1
  fi

  # Signature: ONLY against the pinned release key (embedded below or an
  # explicit override). Any other key in root's keyring proves nothing.
  local fp
  fp="$(_pgctb_release_fpr)"
  if [[ -n "$fp" ]]; then
    if [[ ! -f "$sig" ]]; then
      echo "[PGClockTB] ERROR: release key is pinned but SHA256SUMS.asc is missing." >&2
      return 1
    fi
    if ! _pgctb_gpg_verify_pinned "$sig" "$sums" "$fp"; then
      echo "[PGClockTB] ERROR: SHA256SUMS.asc is not a valid signature by ${fp}." >&2
      return 1
    fi
    echo "[PGClockTB] SHA256SUMS signature OK (pinned key ${fp})" >&2
  elif [[ "${PGCTB_REQUIRE_SIGNATURE:-0}" == "1" ]]; then
    echo "[PGClockTB] ERROR: PGCTB_REQUIRE_SIGNATURE=1 but no release key is pinned." >&2
    return 1
  else
    echo "[PGClockTB] NOTE: release signing key not pinned in this build — checksum only." >&2
  fi

  local archive_base want got
  archive_base="$(basename "$archive")"
  want="$(awk -v f1="PGClockTB-${tag}.tar.gz" -v f0="ToolBox-${tag}.tar.gz" -v f2="$archive_base" '
    $NF==f1 || $NF==f0 || $NF==f2 {print $1; exit}
  ' "$sums")"
  if [[ -z "$want" ]]; then
    if (( allow_insecure )); then
      echo "[PGClockTB] WARN: SHA256SUMS has no entry for ${archive_base} — continuing (ALLOW_INSECURE)" >&2
      return 0
    fi
    echo "[PGClockTB] ERROR: SHA256SUMS has no entry for archive ${archive_base}" >&2
    return 1
  fi
  got="$(sha256sum "$archive" | awk '{print $1}')"
  if [[ "$got" != "$want" ]]; then
    echo "[PGClockTB] ERROR: archive SHA256 mismatch (got ${got}, want ${want})." >&2
    return 1
  fi
  echo "[PGClockTB] Archive SHA256 verified against release asset SHA256SUMS" >&2
  return 0
}

# --- release signing key ----------------------------------------------------
# Maintainer: set the fingerprint and paste the ASCII-armored PUBLIC key (see
# docs/RELEASE.md). Empty = releases are verified by checksum only.
PGCTB_RELEASE_FPR=""
PGCTB_RELEASE_PUBKEY=""

_pgctb_release_fpr() {
  local fp="${PGCTB_GPG_FINGERPRINT:-$PGCTB_RELEASE_FPR}"
  fp="${fp// /}"
  printf '%s\n' "${fp^^}"
}

_pgctb_gpg_verify_pinned() {
  # _pgctb_gpg_verify_pinned SIG FILE FPR → 0 only for a good signature whose
  # signing key or primary key is FPR, checked in a throwaway GnuPG home.
  local sig="$1" file="$2" fp="$3" home status rc=1
  command -v gpg >/dev/null 2>&1 || { echo "[PGClockTB] ERROR: gpg is required to verify the release signature." >&2; return 1; }
  home="$(mktemp -d)"
  chmod 700 "$home"
  if [[ -n "${PGCTB_RELEASE_PUBKEY_FILE:-}" && -f "${PGCTB_RELEASE_PUBKEY_FILE}" ]]; then
    gpg --homedir "$home" --batch --quiet --import "$PGCTB_RELEASE_PUBKEY_FILE" >/dev/null 2>&1
  elif [[ -n "$PGCTB_RELEASE_PUBKEY" ]]; then
    printf '%s\n' "$PGCTB_RELEASE_PUBKEY" | gpg --homedir "$home" --batch --quiet --import >/dev/null 2>&1
  fi
  status="$(gpg --homedir "$home" --batch --status-fd 1 --verify "$sig" "$file" 2>/dev/null || true)"
  rm -rf "$home"
  if grep -q '^\[GNUPG:\] GOODSIG ' <<<"$status" \
      && grep -E '^\[GNUPG:\] VALIDSIG ' <<<"$status" | tr ' ' '\n' | grep -qx "$fp"; then
    rc=0
  fi
  return "$rc"
}

_pgctb_install_persistent() {
  local src="$1"
  [[ -n "$src" ]] && _pgctb_have_tree "$src" || return 1
  # Running FROM the installed tree (sudo pgclock): never copy a tree onto
  # itself — that used to delete lib/ modules/ data/ before copying them.
  if [[ -d "$PGCTB_INSTALL_DIR" ]] && [[ "$src" -ef "$PGCTB_INSTALL_DIR" ]]; then
    :
  elif _pgctb_tree_same "$src" "$PGCTB_INSTALL_DIR"; then
    # Same files already installed: no copy, and <dir>.prev keeps pointing at
    # the real previous version (a re-copy used to overwrite it every run).
    :
  else
    _pgctb_atomic_install "$src" || return 1
  fi
  _pgctb_write_launcher "$PGCTB_BIN_LINK"
  # Legacy command keeps working for people (and docs/scripts) using `mrclock`
  if [[ -n "$PGCTB_LEGACY_BIN_LINK" && "$PGCTB_LEGACY_BIN_LINK" != "$PGCTB_BIN_LINK" ]]; then
    _pgctb_write_launcher "$PGCTB_LEGACY_BIN_LINK"
  fi
  _pgctb_retire_legacy_install "$src"
  echo "[PGClockTB] Installed to ${PGCTB_INSTALL_DIR} (command: pgclock)" >&2
}

_pgctb_tree_same() {
  # 0 when DST already holds exactly the files we would install from SRC
  local src="$1" dst="$2" f
  [[ -d "$dst" ]] && _pgctb_have_tree "$dst" || return 1
  command -v diff >/dev/null 2>&1 || return 1
  diff -rq "${src}/lib" "${dst}/lib" >/dev/null 2>&1 || return 1
  diff -rq "${src}/modules" "${dst}/modules" >/dev/null 2>&1 || return 1
  diff -rq "${src}/data" "${dst}/data" >/dev/null 2>&1 || return 1
  for f in install.sh VERSION; do
    [[ -f "${src}/${f}" ]] || continue
    cmp -s "${src}/${f}" "${dst}/${f}" || return 1
  done
  return 0
}

_pgctb_atomic_install() {
  # Build the new tree next to the old one, check it, then swap with renames.
  # The previous tree is kept as <dir>.prev (update --rollback).
  local src="$1" dir="$PGCTB_INSTALL_DIR" new prev f
  new="${dir}.new"
  prev="${dir}.prev"
  rm -rf "${new:?}"
  mkdir -p "$new" || return 1
  cp -a "${src}/lib" "${src}/modules" "${src}/data" "$new/" || { rm -rf "${new:?}"; return 1; }
  cp -a "${src}/install.sh" "$new/install.sh" || { rm -rf "${new:?}"; return 1; }
  for f in VERSION LICENSE README.md CHANGELOG.md; do
    [[ -f "${src}/${f}" ]] && cp -a "${src}/${f}" "${new}/${f}"
  done
  chmod 755 "${new}/install.sh"
  if ! _pgctb_have_tree "$new" || ! bash -n "${new}/install.sh" 2>/dev/null; then
    echo "[PGClockTB] ERROR: new tree failed checks — keeping the installed one" >&2
    rm -rf "${new:?}"
    return 1
  fi
  if [[ -d "$dir" && ! -L "$dir" ]]; then
    rm -rf "${prev:?}"
    mv "$dir" "$prev" || { rm -rf "${new:?}"; return 1; }
  fi
  if ! mv "$new" "$dir"; then
    [[ -d "$prev" ]] && mv "$prev" "$dir"
    return 1
  fi
  return 0
}

_pgctb_version_gt() {
  # _pgctb_version_gt A B → 0 when version A is newer than B
  [[ "$1" != "$2" ]] && [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n1)" == "$1" ]]
}

_pgctb_tree_syntax_ok() {
  local f
  for f in "$1"/install.sh "$1"/lib/*.sh "$1"/modules/*.sh; do
    bash -n "$f" 2>/dev/null || { echo "[PGClockTB] ERROR: syntax error in ${f#"$1"/}" >&2; return 1; }
  done
}

pgctb_update() {
  # pgctb_update [check|apply|rollback]
  local mode="${1:-apply}" latest ver extracted newver dir="$PGCTB_INSTALL_DIR"
  if [[ "$mode" == rollback ]]; then
    if [[ ! -d "${dir}.prev" ]]; then
      ui_error "No previous version kept at ${dir}.prev"
      return 1
    fi
    if ! bash -n "${dir}.prev/install.sh" 2>/dev/null || ! _pgctb_have_tree "${dir}.prev"; then
      ui_error "${dir}.prev is incomplete — refusing to roll back onto it"
      return 1
    fi
    rm -rf "${dir}.failed"
    if ! mv "$dir" "${dir}.failed"; then
      ui_error "Rollback failed — could not move ${dir} aside (nothing changed)"
      return 1
    fi
    if ! mv "${dir}.prev" "$dir"; then
      # Never leave the system without an installed tree
      mv "${dir}.failed" "$dir" 2>/dev/null || true
      ui_error "Rollback failed — kept the current version (check ${dir}*)"
      return 1
    fi
    rm -rf "${dir}.failed"
    ui_success "Rolled back to $(tr -d '[:space:]' <"${dir}/VERSION" 2>/dev/null || echo 'previous version')"
    return 0
  fi

  if ! latest="$(_pgctb_resolve_ref latest)"; then
    ui_error "Could not resolve the latest release (network?)"
    return 1
  fi
  ver="${latest#v}"
  ui_kv "Installed" "$PGCTB_VERSION"
  ui_kv "Latest" "$ver"
  if ! _pgctb_version_gt "$ver" "$PGCTB_VERSION"; then
    ui_success "PGClockTB is up to date"
    return 0
  fi
  if [[ "$mode" == check ]]; then
    ui_info "Update available: ${PGCTB_VERSION} → ${ver}  (sudo pgclock update)"
    return 0
  fi
  if [[ "${PGCTB_ASSUME_YES:-0}" != 1 ]]; then
    if ! have_tty; then
      ui_error "No TTY to confirm — run: sudo pgclock update --yes"
      return 1
    fi
    ui_confirm "Update PGClockTB ${PGCTB_VERSION} → ${ver}?" "Y" || { ui_warn "Cancelled."; return 0; }
  fi

  # Download + checksum (+ pinned signature) verification happens in fetch
  if ! extracted="$(PGCTB_REF="$latest" _pgctb_fetch_tree)" || [[ -z "$extracted" ]]; then
    ui_error "Download or verification failed — nothing was changed"
    return 1
  fi
  newver="$(tr -d '[:space:]' <"${extracted}/VERSION" 2>/dev/null || true)"
  if [[ "$newver" != "$ver" ]]; then
    ui_error "Downloaded tree reports version '${newver}', expected ${ver} — refusing"
    _pgctb_cleanup_fetch "$extracted"
    return 1
  fi
  if ! _pgctb_tree_syntax_ok "$extracted"; then
    _pgctb_cleanup_fetch "$extracted"
    return 1
  fi
  if ! _pgctb_atomic_install "$extracted"; then
    ui_error "Install failed — previous version kept"
    _pgctb_cleanup_fetch "$extracted"
    return 1
  fi
  _pgctb_cleanup_fetch "$extracted"
  # Smoke test the new tree; roll back automatically if it cannot even start
  if ! bash "${dir}/install.sh" --help >/dev/null 2>&1; then
    ui_error "New version failed its smoke test — rolling back"
    pgctb_update rollback
    return 1
  fi
  _pgctb_write_launcher "$PGCTB_BIN_LINK"
  PGCTB_UPDATED=1
  ui_success "Updated to ${ver} (previous kept: sudo pgclock update rollback)"
  return 0
}

_pgctb_cleanup_fetch() {
  # Remove the temporary download dir that holds an extracted tree
  local d="$1"
  while [[ -n "$d" && "$d" != / ]]; do
    if [[ "$(basename "$d")" == pgclocktb-fetch.* ]]; then
      rm -rf "${d:?}"
      return 0
    fi
    d="$(dirname "$d")"
  done
}

_pgctb_write_launcher() {
  local dest="$1"
  mkdir -p "$(dirname "$dest")"
  # Preserve SSH_* across sudo env_reset when the wrapper itself elevates.
  # When already invoked as `sudo pgclock`, install.sh recovers SSH_* via /proc.
  cat >"${dest}.tmp.$$" <<EOF
#!/usr/bin/env bash
set -euo pipefail
INSTALL_SH="${PGCTB_INSTALL_DIR}/install.sh"
if [[ "\${EUID:-\$(id -u)}" -ne 0 ]]; then
  exec sudo --preserve-env=SSH_CONNECTION,SSH_CLIENT,SSH_TTY,SSH_AUTH_SOCK,PGCTB_ALLOW_INSECURE,PGCTB_GPG_FINGERPRINT,PGCTB_ROLLBACK_SECONDS,SECUREBOX_ALLOW_INSECURE,SECUREBOX_GPG_FINGERPRINT,SECUREBOX_ROLLBACK_SECONDS \\
    bash "\$INSTALL_SH" "\$@"
fi
exec bash "\$INSTALL_SH" "\$@"
EOF
  chmod 755 "${dest}.tmp.$$"
  mv -f "${dest}.tmp.$$" "$dest"
}

_pgctb_retire_legacy_install() {
  # Replace the pre-0.4.0 install dir with a symlink to the new one, so armed
  # rollback units or scripts that reference /opt/mrclock-toolbox still work.
  local src="$1" legacy="$PGCTB_LEGACY_INSTALL_DIR" self_dir=""
  [[ -n "$legacy" && "$legacy" != "$PGCTB_INSTALL_DIR" ]] || return 0
  [[ -d "$legacy" && ! -L "$legacy" ]] || return 0
  _pgctb_have_tree "$legacy" || return 0           # only ever remove our own tree
  [[ "$legacy" -ef "$PGCTB_INSTALL_DIR" || "$legacy" -ef "$src" ]] && return 0
  if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    self_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    [[ "$self_dir" -ef "$legacy" ]] && return 0      # never delete the running tree
  fi
  rm -rf "${legacy:?}" && ln -s "$PGCTB_INSTALL_DIR" "$legacy" \
    && echo "[PGClockTB] Replaced legacy ${legacy} with a symlink to ${PGCTB_INSTALL_DIR}" >&2
}

_pgctb_fetch_tree() {
  local tmp archive url resolved
  resolved="$(_pgctb_resolve_ref "${PGCTB_REF}")" || exit 1
  PGCTB_REF="$resolved"
  export PGCTB_REF

  tmp="$(mktemp -d /tmp/pgclocktb-fetch.XXXXXX)"
  archive="${tmp}/pgclocktb.tgz"

  # Prefer the release-asset tarball (PGClockTB-<tag>.tar.gz; ToolBox-<tag>.tar.gz
  # before 0.4.0); fall back to GitHub source archive.
  local asset_archive got_asset=0
  echo "[PGClockTB] Downloading ${PGCTB_REPO}@${PGCTB_REF} ..." >&2
  for asset_archive in "PGClockTB-${PGCTB_REF}.tar.gz" "ToolBox-${PGCTB_REF}.tar.gz"; do
    url="https://github.com/${PGCTB_REPO}/releases/download/${PGCTB_REF}/${asset_archive}"
    if curl -fsSL --connect-timeout 20 --retry 3 --retry-delay 2 "$url" -o "$archive" 2>/dev/null; then
      got_asset=1
      break
    fi
  done
  if (( got_asset == 0 )); then
    url="https://github.com/${PGCTB_REPO}/archive/refs/tags/${PGCTB_REF}.tar.gz"
    curl -fsSL --connect-timeout 20 --retry 3 --retry-delay 2 "$url" -o "$archive" || {
      url="https://codeload.github.com/${PGCTB_REPO}/tar.gz/refs/tags/${PGCTB_REF}"
      curl -fsSL --connect-timeout 20 --retry 3 --retry-delay 2 "$url" -o "$archive" || {
        echo "[PGClockTB] ERROR: failed to download release archive." >&2
        echo "[PGClockTB] Tip: if this is a re-run, try:  sudo pgclock" >&2
        rm -rf "$tmp"
        return 1
      }
    }
  fi

  # Download SHA256SUMS as a SEPARATE release asset (never from inside the tarball)
  local sums_dir="${tmp}/release-assets"
  mkdir -p "$sums_dir"
  local sums_url="https://github.com/${PGCTB_REPO}/releases/download/${PGCTB_REF}/SHA256SUMS"
  if curl -fsSL --connect-timeout 15 "$sums_url" -o "${sums_dir}/SHA256SUMS" 2>/dev/null; then
    curl -fsSL --connect-timeout 15 \
      "https://github.com/${PGCTB_REPO}/releases/download/${PGCTB_REF}/SHA256SUMS.asc" \
      -o "${sums_dir}/SHA256SUMS.asc" 2>/dev/null || true
  fi
  # Fail-closed verify (missing sums ⇒ error unless PGCTB_ALLOW_INSECURE=1)
  _pgctb_verify_release_assets "$archive" "$PGCTB_REF" "$sums_dir" || {
    rm -rf "$tmp"
    return 1
  }

  tar -xzf "$archive" -C "$tmp" || {
    echo "[PGClockTB] ERROR: failed to extract archive." >&2
    rm -rf "$tmp"
    return 1
  }

  local extracted="" d
  # Preferred: PGClockTB-<tag>/ (release asset). Also GitHub source zip / flat layout.
  while IFS= read -r d; do
    if _pgctb_have_tree "$d"; then
      extracted="$d"
      break
    fi
  done < <(find "$tmp" -mindepth 1 -maxdepth 1 -type d \( -name 'PGClockTB-*' -o -name 'Mrclocks-PGClockTB-*' -o -name 'ToolBox-*' -o -name 'Mrclocks-ToolBox-*' \) 2>/dev/null | sort)

  if [[ -z "$extracted" ]] && _pgctb_have_tree "$tmp"; then
    extracted="$tmp"
  fi

  if [[ -z "$extracted" ]]; then
    while IFS= read -r d; do
      if _pgctb_have_tree "$d"; then
        extracted="$d"
        break
      fi
    done < <(find "$tmp" -mindepth 1 -maxdepth 3 -type d -name lib 2>/dev/null | while read -r libdir; do dirname "$libdir"; done)
  fi

  if [[ -z "$extracted" ]] || ! _pgctb_have_tree "$extracted"; then
    echo "[PGClockTB] ERROR: archive layout unexpected." >&2
    rm -rf "$tmp"
    return 1
  fi

  printf '%s\n' "$extracted"
}

_pgctb_bootstrap() {
  local candidate=""

  # 1) Running from a full tree next to this script (git clone OR /opt/pgclocktb OR extracted)
  if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    candidate="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    if _pgctb_have_tree "$candidate"; then
      PGCTB_ROOT="$candidate"
      # A checkout refreshes /opt from main() — only for runs that change the
      # system (never for --dry-run, status, doctor, alert checks or --help).
      return 0
    fi
  fi

  if [[ -n "${PGCTB_ROOT:-}" ]] && _pgctb_have_tree "$PGCTB_ROOT"; then
    return 0
  fi

  if [[ "${PGCTB_BOOTSTRAPPED:-0}" == "1" ]]; then
    echo "[PGClockTB] ERROR: bootstrap loop detected." >&2
    exit 1
  fi

  # 2) One-liner / bare install.sh: ALWAYS fetch latest and refresh /opt
  #    (do not reuse a stale /opt copy — that caused old DNS bugs to stick around)
  local extracted
  # NOTE: exit inside $() only kills the subshell — must check status here.
  if ! extracted="$(_pgctb_fetch_tree)"; then
    echo "[PGClockTB] ERROR: could not download a usable PGClockTB tree." >&2
    exit 1
  fi
  if [[ -z "$extracted" ]] || ! _pgctb_have_tree "$extracted"; then
    echo "[PGClockTB] ERROR: fetched tree incomplete at '${extracted:-<empty>}'." >&2
    exit 1
  fi
  _pgctb_install_persistent "$extracted" || true
  export PGCTB_BOOTSTRAPPED=1
  export PGCTB_ROOT="${PGCTB_INSTALL_DIR}"
  if ! _pgctb_have_tree "$PGCTB_ROOT"; then
    PGCTB_ROOT="$extracted"
  fi
  if [[ -z "$PGCTB_ROOT" ]] || [[ ! -f "${PGCTB_ROOT}/install.sh" ]]; then
    echo "[PGClockTB] ERROR: install.sh missing under ${PGCTB_ROOT:-<empty>}." >&2
    exit 1
  fi
  echo "[PGClockTB] Starting from ${PGCTB_ROOT}" >&2
  exec bash "${PGCTB_ROOT}/install.sh" "$@"
}

# Tests source this file for its installer helpers without bootstrapping
if [[ "${PGCTB_INSTALL_LIB_ONLY:-0}" == "1" ]]; then
  return 0 2>/dev/null || exit 0
fi

_pgctb_bootstrap "$@"

# shellcheck disable=SC1091
source "${PGCTB_ROOT}/lib/common.sh"
# shellcheck disable=SC1091
source "${PGCTB_ROOT}/lib/ui.sh"
# shellcheck disable=SC1091
source "${PGCTB_ROOT}/lib/os.sh"
# shellcheck disable=SC1091
source "${PGCTB_ROOT}/lib/net.sh"
# shellcheck disable=SC1091
source "${PGCTB_ROOT}/lib/safety.sh"
# shellcheck disable=SC1091
source "${PGCTB_ROOT}/lib/questions.sh"
# shellcheck disable=SC1091
source "${PGCTB_ROOT}/lib/rollback.sh"
# shellcheck disable=SC1091
source "${PGCTB_ROOT}/lib/plan.sh"
# shellcheck disable=SC1091
source "${PGCTB_ROOT}/lib/pgclockmg.sh"
# shellcheck disable=SC1091
source "${PGCTB_ROOT}/lib/runner.sh"
# shellcheck disable=SC1091
source "${PGCTB_ROOT}/lib/levels.sh"
# shellcheck disable=SC1091
source "${PGCTB_ROOT}/lib/menu.sh"

source_modules
usage() {
  cat <<EOF
${PGCTB_NAME} v${PGCTB_VERSION}

Usage: sudo pgclock [command] [options]

Commands:
  (none)               Interactive menu
  status               Status report + verify, then exit
  doctor [--share]     Health check (PASS/WARN/FAIL); --share masks IPs/domains
  update [--check|rollback]
                       Self-update from the latest signed release (atomic,
                       previous version kept for rollback)
  --version            Print the version
  alerts check|test|status
                       Telegram alerts (check runs from the systemd timer)
  portcheck <host> "<ports>"
                       TCP test of another server FROM this one (run it on a
                       second server to test this one from outside)
  optimize low|mid     Apply the 🟢 Safe or 🟡 Balanced level (add --yes without a TTY)
  ssl status|renew|repair
                       SSL certificate status / force renew / repair auto-renew
  proxy status         HAProxy status

Modes:
  --one-click          Non-interactive Apply All with safe defaults (legacy)
  --dry-run            Plan only — show what would change, do not apply
  --verify             Run the verify module and exit
  --yes, -y            Do not ask for confirmation (levels / one-click)
  --help, -h           Show this help

Risk levels: 🟢 low · 🟡 mid · 🔴 high. Levels never touch 🔴 SSH / UFW /
abuse block — use the Security menu for those (one at a time, typed YES).

SSH / network:
  --ssh-port <port>    SSH port (1–65535) for --one-click
  --mtu <value>        MTU (1280–9000) or 'keep'
  --dns <id>           cloudflare|google|quad9|opendns|adguard|keep
  --disable-ipv6       Disable IPv6 in --one-click

UFW:
  --ufw                Enable UFW in --one-click
  --no-ufw             Do not enable UFW (default for one-click)
  --ufw-ports <list>   Extra allows, e.g. "443 51820/udp 1000:2000/tcp"
  --ufw-discover       Auto-allow discovered public listeners
  --ufw-reset          Reset UFW rules before applying (dangerous for NAT)

Abuse / extras:
  --block-abuse        Enable abuse CIDR blocking (minimal profile)
  --no-abuse-block     Skip abuse CIDR blocking (default)
  --abuse-profile <p>  minimal|aggressive (with --block-abuse)
  --fail2ban           Enable Fail2Ban
  --unattended         Enable unattended-upgrades

Safety:
  --rollback-seconds N Arm timed auto-rollback for SSH/UFW/DNS/MTU (default 120)
  --no-rollback        Disable timed auto-rollback

Exit status: non-zero if any module failed.
Interactive mode (default): menu with Apply All + individual features.
EOF
}

defaults_one_click() {
  detect_network_stack
  detect_dns_manager
  questionnaire_common_safety
  PGCTB_ANSWERS[continue_on_error]=yes
  # Conservative one-click: only core safe steps unless flags opt in
  PGCTB_ANSWERS[do_update]=yes
  PGCTB_ANSWERS[do_timesync]=yes
  PGCTB_ANSWERS[do_bbr]=yes
  PGCTB_ANSWERS[do_ssh]=no
  PGCTB_ANSWERS[do_logs]=no
  PGCTB_ANSWERS[logs_truncate_active]=no
  PGCTB_ANSWERS[logs_docker_prune]=no
  PGCTB_ANSWERS[dns_choice]=6
  PGCTB_ANSWERS[dns_id]=keep
  PGCTB_ANSWERS[mtu]=keep
  PGCTB_ANSWERS[ssh_current_port]="$(_ssh_current_port)"
  PGCTB_ANSWERS[ssh_port]="${PGCTB_CLI_SSH_PORT:-${PGCTB_ANSWERS[ssh_current_port]}}"
  if [[ -n "${PGCTB_CLI_SSH_PORT:-}" ]]; then
    PGCTB_ANSWERS[do_ssh]=yes
  fi
  PGCTB_ANSWERS[ssh_wait_confirm]=no
  PGCTB_ANSWERS[ssh_password_auth]=keep
  PGCTB_ANSWERS[ssh_permit_root]=keep
  PGCTB_ANSWERS[ssh_max_auth_tries]=5
  PGCTB_ANSWERS[disable_ipv6]="${PGCTB_CLI_DISABLE_IPV6:-no}"
  PGCTB_ANSWERS[block_abuse]="${PGCTB_CLI_BLOCK_ABUSE:-no}"
  PGCTB_ANSWERS[abuse_profile]="${PGCTB_CLI_ABUSE_PROFILE:-minimal}"
  PGCTB_ANSWERS[ufw_enable]="${PGCTB_CLI_UFW_ENABLE:-no}"
  PGCTB_ANSWERS[ufw_auto_discover]="${PGCTB_CLI_UFW_DISCOVER:-no}"
  PGCTB_ANSWERS[ufw_ports]="${PGCTB_CLI_UFW_PORTS:-}"
  PGCTB_ANSWERS[ufw_reset]="${PGCTB_CLI_UFW_RESET:-no}"
  PGCTB_ANSWERS[enable_fail2ban]="${PGCTB_CLI_FAIL2BAN:-no}"
  PGCTB_ANSWERS[unattended]="${PGCTB_CLI_UNATTENDED:-no}"
  PGCTB_ANSWERS[unattended_reboot]=no
  PGCTB_ANSWERS[disable_unused]=no
  PGCTB_ANSWERS[disable_snapd]=no
  PGCTB_ANSWERS[f2b_bantime]=1h
  PGCTB_ANSWERS[f2b_findtime]=10m
  PGCTB_ANSWERS[f2b_maxretry]=4
  if [[ -n "${PGCTB_CLI_MTU:-}" ]]; then
    PGCTB_ANSWERS[mtu]="$PGCTB_CLI_MTU"
  fi
  if [[ -n "${PGCTB_CLI_DNS:-}" ]]; then
    case "$PGCTB_CLI_DNS" in
      cloudflare) PGCTB_ANSWERS[dns_choice]=1; PGCTB_ANSWERS[dns_id]=cloudflare; PGCTB_ANSWERS[dns_primary]=1.1.1.1; PGCTB_ANSWERS[dns_secondary]=1.0.0.1 ;;
      google) PGCTB_ANSWERS[dns_choice]=2; PGCTB_ANSWERS[dns_id]=google; PGCTB_ANSWERS[dns_primary]=8.8.8.8; PGCTB_ANSWERS[dns_secondary]=8.8.4.4 ;;
      quad9) PGCTB_ANSWERS[dns_choice]=3; PGCTB_ANSWERS[dns_id]=quad9; PGCTB_ANSWERS[dns_primary]=9.9.9.9; PGCTB_ANSWERS[dns_secondary]=149.112.112.112 ;;
      opendns) PGCTB_ANSWERS[dns_choice]=4; PGCTB_ANSWERS[dns_id]=opendns; PGCTB_ANSWERS[dns_primary]=208.67.222.222; PGCTB_ANSWERS[dns_secondary]=208.67.220.220 ;;
      adguard) PGCTB_ANSWERS[dns_choice]=5; PGCTB_ANSWERS[dns_id]=adguard; PGCTB_ANSWERS[dns_primary]=94.140.14.14; PGCTB_ANSWERS[dns_secondary]=94.140.15.15 ;;
      keep) PGCTB_ANSWERS[dns_choice]=6; PGCTB_ANSWERS[dns_id]=keep ;;
      *) ui_error "Invalid --dns value: ${PGCTB_CLI_DNS}"; exit 1 ;;
    esac
  fi
}

parse_args() {
  PGCTB_MODE=menu
  PGCTB_DRY_RUN=0
  PGCTB_ASSUME_YES=0
  PGCTB_CMD_ARG=""
  # Optional leading subcommand
  case "${1-}" in
    status) PGCTB_MODE=status; shift ;;
    doctor)
      PGCTB_MODE=doctor; shift
      [[ "${1-}" == "--share" ]] && { PGCTB_CMD_ARG=--share; shift; }
      ;;
    update)
      shift
      case "${1-}" in
        --check|check) PGCTB_MODE=update; PGCTB_CMD_ARG=check; shift ;;
        rollback) PGCTB_MODE=update; PGCTB_CMD_ARG=rollback; shift ;;
        *) PGCTB_MODE=update; PGCTB_CMD_ARG=apply ;;
      esac
      ;;
    --version|version)
      printf '%s\n' "${PGCTB_VERSION:-unknown}"
      exit 0
      ;;
    alerts)
      case "${2-}" in
        check|test|status) PGCTB_MODE=alerts; PGCTB_CMD_ARG="$2"; shift 2 ;;
        *) ui_error "alerts needs: check | test | status"; exit 1 ;;
      esac
      ;;
    portcheck)
      [[ -n "${2-}" && -n "${3-}" ]] || { ui_error 'portcheck needs: <host> "<ports>"'; exit 1; }
      PGCTB_MODE=portcheck; PGCTB_CMD_ARG="$2"; PGCTB_CMD_ARG2="$3"; shift 3
      ;;
    optimize|optimise)
      case "${2-}" in
        low|mid) PGCTB_MODE=level; PGCTB_CMD_ARG="$2"; shift 2 ;;
        *) ui_error "optimize needs: low | mid"; exit 1 ;;
      esac
      ;;
    ssl)
      case "${2-}" in
        status|renew|repair) PGCTB_MODE=ssl; PGCTB_CMD_ARG="$2"; shift 2 ;;
        *) ui_error "ssl needs: status | renew | repair"; exit 1 ;;
      esac
      ;;
    proxy)
      case "${2-}" in
        status) PGCTB_MODE=proxy; PGCTB_CMD_ARG="$2"; shift 2 ;;
        *) ui_error "proxy needs: status"; exit 1 ;;
      esac
      ;;
  esac
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --yes|-y) PGCTB_ASSUME_YES=1; shift ;;
      --one-click) PGCTB_MODE=one_click; shift ;;
      --dry-run) PGCTB_DRY_RUN=1; PGCTB_MODE="${PGCTB_MODE:-menu}"; shift ;;
      --verify) PGCTB_MODE=verify; shift ;;
      --ssh-port)
        [[ -n "${2-}" ]] || { ui_error "--ssh-port requires a value"; exit 1; }
        if ! is_port "$2"; then
          ui_error "Invalid --ssh-port: $2 (need 1–65535)"
          exit 1
        fi
        PGCTB_CLI_SSH_PORT="$2"; shift 2 ;;
      --disable-ipv6) PGCTB_CLI_DISABLE_IPV6=yes; shift ;;
      --mtu)
        [[ -n "${2-}" ]] || { ui_error "--mtu requires a value"; exit 1; }
        if [[ "$2" != "keep" ]] && { ! is_uint "$2" || (( $2 < 1280 || $2 > 9000 )); }; then
          ui_error "Invalid --mtu: $2 (need 1280–9000 or 'keep')"
          exit 1
        fi
        PGCTB_CLI_MTU="$2"; shift 2 ;;
      --dns)
        [[ -n "${2-}" ]] || { ui_error "--dns requires a value"; exit 1; }
        case "$2" in
          cloudflare|google|quad9|opendns|adguard|keep) ;;
          *) ui_error "Invalid --dns: $2 (cloudflare|google|quad9|opendns|adguard|keep)"; exit 1 ;;
        esac
        PGCTB_CLI_DNS="$2"; shift 2 ;;
      --no-abuse-block) PGCTB_CLI_BLOCK_ABUSE=no; shift ;;
      --block-abuse) PGCTB_CLI_BLOCK_ABUSE=yes; shift ;;
      --abuse-profile)
        [[ -n "${2-}" ]] || { ui_error "--abuse-profile requires minimal|aggressive"; exit 1; }
        case "$2" in
          minimal|aggressive) PGCTB_CLI_ABUSE_PROFILE="$2" ;;
          *) ui_error "Invalid --abuse-profile: $2"; exit 1 ;;
        esac
        shift 2 ;;
      --no-ufw) PGCTB_CLI_UFW_ENABLE=no; shift ;;
      --ufw) PGCTB_CLI_UFW_ENABLE=yes; shift ;;
      --ufw-ports)
        [[ -n "${2-}" ]] || { ui_error "--ufw-ports requires a value"; exit 1; }
        PGCTB_CLI_UFW_PORTS="$2"; shift 2 ;;
      --ufw-discover) PGCTB_CLI_UFW_DISCOVER=yes; shift ;;
      --ufw-reset) PGCTB_CLI_UFW_RESET=yes; shift ;;
      --fail2ban) PGCTB_CLI_FAIL2BAN=yes; shift ;;
      --unattended) PGCTB_CLI_UNATTENDED=yes; shift ;;
      --rollback-seconds)
        if [[ -z "${2-}" ]] || ! is_uint "$2"; then
          ui_error "--rollback-seconds requires a number"
          exit 1
        fi
        PGCTB_ROLLBACK_SECONDS="$2"; shift 2 ;;
      --no-rollback) PGCTB_ROLLBACK_SECONDS=0; shift ;;
      --help|-h) usage; exit 0 ;;
      *) ui_error "Unknown option: $1"; usage; exit 1 ;;
    esac
  done
  export PGCTB_DRY_RUN PGCTB_ROLLBACK_SECONDS
}

_pgctb_mode_mutates() {
  case "$PGCTB_MODE" in
    status|verify|doctor|portcheck) return 1 ;;
    update) [[ "$PGCTB_CMD_ARG" == check ]] && return 1 ;;
    ssl|proxy) [[ "$PGCTB_CMD_ARG" == status ]] && return 1 ;;
    alerts) [[ "$PGCTB_CMD_ARG" == check || "$PGCTB_CMD_ARG" == status || "$PGCTB_CMD_ARG" == test ]] && return 1 ;;
  esac
  return 0
}

main() {
  # Allow --help without root
  for __arg in "$@"; do
    case "$__arg" in
      --help|-h) usage; exit 0 ;;
      --version) printf '%s\n' "${PGCTB_VERSION:-unknown}"; exit 0 ;;
    esac
  done

  require_root
  parse_args "$@"
  # Read-only modes (status, doctor, alert checks run by a timer…) never heal,
  # reinstall, migrate or take the lock — they must be safe to run unattended.
  local mutating=0
  if ! is_dry_run && _pgctb_mode_mutates; then
    mutating=1
  fi
  if (( mutating )); then
    pgctb_prune_files "$PGCTB_LOG_DIR" 'run-*.log' "${PGCTB_KEEP_LOGS:-60}"
  else
    pgctb_use_shared_log
  fi
  # One-time move of MrClock ToolBox (< 0.4.0) state/log/backup dirs
  if (( mutating )) && declare -F pgctb_migrate_legacy_dirs >/dev/null 2>&1; then
    pgctb_migrate_legacy_dirs || ui_warn "Could not fully migrate legacy /var/*/securebox dirs (see log)"
  fi
  # Never let two runs edit /etc at the same time
  if (( mutating )); then
    pgctb_lock_acquire || exit 1
  fi
  # sudo env_reset drops SSH_CONNECTION — recover before any IPv6/port/f2b logic
  if declare -F recover_ssh_env >/dev/null 2>&1; then
    recover_ssh_env || true
    if [[ -z "${SSH_CONNECTION:-}" ]]; then
      ui_warn "SSH_CONNECTION unset (common under sudo). Prefer: sudo --preserve-env=SSH_CONNECTION,SSH_CLIENT pgclock"
    fi
  fi
  # Default timed-rollback window (MTU/SSH/UFW/DNS share this; 0 disables)
  PGCTB_ROLLBACK_SECONDS="${PGCTB_ROLLBACK_SECONDS:-120}"
  export PGCTB_ROLLBACK_SECONDS
  assert_supported_os
  detect_network_stack
  detect_dns_manager

  # Dry-run / read-only: never heal, never install to /opt, never mutate state
  if (( mutating )); then
    # Auto-heal outbound abuse blocks from older betas so re-runs / updates work
    if declare -F _abuse_repair_outbound >/dev/null 2>&1; then
      _abuse_repair_outbound
    fi
    # An interrupted system update must not leave Docker on hold forever
    if declare -F _update_release_held >/dev/null 2>&1; then
      _update_release_held
    fi
    # Auto-heal ANY artifacts that can steal DHCP/gateway
    if declare -F heal_network_safety >/dev/null 2>&1; then
      heal_network_safety
    elif declare -F heal_networkd_mtu_dropins >/dev/null 2>&1; then
      heal_networkd_mtu_dropins
    fi

    # Ensure local launcher exists for next run without curl
    if _pgctb_have_tree "${PGCTB_ROOT}"; then
      _pgctb_install_persistent "${PGCTB_ROOT}" 2>/dev/null || true
    fi
  elif is_dry_run; then
    ui_warn "DRY-RUN: skipping heal / persistent install / all /etc writes"
  fi

  log INFO "PGClockTB toolbox ${PGCTB_VERSION} starting on ${OS_PRETTY}"

  case "$PGCTB_MODE" in
    one_click)
      ui_banner
      defaults_one_click
      if is_dry_run && declare -F show_plan_screen >/dev/null 2>&1; then
        show_plan_screen
        ui_success "Dry-run complete — no changes applied"
        exit 0
      fi
      if declare -F show_plan_screen >/dev/null 2>&1; then
        show_plan_screen || true
        if have_tty && ! ui_confirm "Execute this plan?" "Y"; then
          ui_warn "Cancelled."
          exit 1
        fi
      else
        review_answers
      fi
      run_pipeline_all
      if ((${#PGCTB_FAILED_MODULES[@]} > 0)); then
        exit 1
      fi
      ;;
    verify)
      ui_banner
      if declare -F module_verify >/dev/null 2>&1; then
        module_verify
      else
        run_single report
      fi
      if ((${#PGCTB_FAILED_MODULES[@]} > 0)); then
        exit 1
      fi
      ;;
    status)
      ui_banner
      run_single report
      run_single verify
      ((${#PGCTB_FAILED_MODULES[@]} == 0)) || exit 1
      ;;
    doctor)
      module_doctor "$PGCTB_CMD_ARG" || exit 1
      ;;
    update)
      pgctb_update "$PGCTB_CMD_ARG" || exit 1
      ;;
    alerts)
      case "$PGCTB_CMD_ARG" in
        check) alerts_check || exit 1 ;;
        test) alerts_send_test || exit 1 ;;
        status) alerts_status ;;
      esac
      ;;
    portcheck)
      # shellcheck disable=SC2086
      portcheck_run "$PGCTB_CMD_ARG" $PGCTB_CMD_ARG2 || exit 1
      ;;
    level)
      ui_banner
      run_level "$PGCTB_CMD_ARG" "$PGCTB_ASSUME_YES" || exit 1
      ;;
    ssl)
      case "$PGCTB_CMD_ARG" in
        status) ssl_status ;;
        renew) ssl_renew_now || exit 1 ;;
        repair) ssl_repair_autorenew || exit 1 ;;
      esac
      ;;
    proxy)
      proxy_status
      ;;
    menu)
      menu_loop
      ;;
  esac
}

main "$@"
