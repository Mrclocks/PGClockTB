#!/usr/bin/env bats
# Menu input: no readline (bash 5.3 `read -e -u FD` hid input and ignored
# Ctrl-C on Ubuntu 26.04), EOF never makes a menu spin.

load helpers

setup() { pgctb_test_dirs; }

@test "ui_read never uses readline (-e) or a separate fd (-u)" {
  local body
  body="$(sed -n '/^ui_read() {/,/^}/p;/^ui_read_secret() {/,/^}/p' "${REPO_ROOT}/lib/ui.sh" | grep -v '^\s*#')"
  ! grep -qE 'read [^#]*-e\b' <<<"$body"
  ! grep -qE 'read [^#]*-u\b' <<<"$body"
}

@test "ui_read returns 1 on EOF without a terminal; menus treat EOF as 0 (Back)" {
  local v=x
  run bash -c "source '${REPO_ROOT}/lib/common.sh'; source '${REPO_ROOT}/lib/ui.sh'; ui_read v </dev/null; echo \"rc=\$? v=[\$v]\"" </dev/null
  [[ "$output" == *"rc=1 v=[]"* ]] || [[ -e /dev/tty ]]
  grep -q 'ui_read __c; then' "${REPO_ROOT}/lib/menu.sh"
  ! grep -rnE '^\s*ui_read (choice|__sel)$' "${REPO_ROOT}/lib" "${REPO_ROOT}/modules"
}
