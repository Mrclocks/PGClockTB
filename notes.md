
### Fixed
- **Menu frozen on Ubuntu 26.04 (bash 5.3)**: typed numbers were not shown,
  no option reacted and Ctrl-C did not work. Input is now read in the
  terminal's normal line mode (no readline over a separate fd), which works
  the same on every bash version — including `curl … | sudo bash`
- Ctrl-D (EOF) at a menu acts as "Back" instead of looping forever; starting
  the menu without a terminal prints a clear error
- `have_tty` no longer opens fd 3 (could clobber a caller's descriptor)

**Upgrade on a server where the menu is frozen:** `sudo pgclock update --yes`
(no menu or prompt needed), or re-run the install one-liner.


## Install / upgrade
```bash
curl -fsSL https://github.com/Mrclocks/PGClockTB/releases/latest/download/install.sh | sudo bash
# or, on an installed server:
sudo pgclock update --yes
```

| Asset | SHA-256 |
|---|---|
| `PGClockTB-v1.0.1.tar.gz` | `a8a67e585b6db861a110164c809c7b0e6434e0fb918d6f4e8f89d6db06a30263` |

Checksum-verified release (signing key not pinned yet).
