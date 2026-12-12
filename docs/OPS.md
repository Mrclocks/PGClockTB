# Ops guide — SSL, Reverse Proxy, Backup

Short English reference for the categorized PGClockTB menus.

## Recommended order

1. **SSL Certificates → Issue / Setup** (domains only)
2. **Reverse Proxy → Setup HAProxy** (panel or node mode)
3. Set panel `.env` as printed (local HTTP behind the proxy)
4. **Backup** / **Restore & Migrate** when you need PGClockMG

## SSL Certificates

**Where the files go — read from your PasarGuard `.env`.** The certificate is
written exactly to the paths the panel / node already use, under exactly those
file names:

| Role | Read from | Default when `.env` has no path |
|------|-----------|---------------------------------|
| Panel | `/opt/pasarguard/.env` → `UVICORN_SSL_CERTFILE`, `UVICORN_SSL_KEYFILE` | `/var/lib/pasarguard/certs/<domain>/fullchain.pem` + `privkey.pem` |
| Node | `/opt/pg-node/.env` (or compose `environment:`) → `SSL_CERT_FILE`, `SSL_KEY_FILE` | `/var/lib/pg-node/certs/ssl_cert.pem` + `ssl_key.pem` |

The paths in `.env` are container paths; they are mapped to host paths through
the compose bind mounts (`docker inspect`, else the `volumes:` of the compose
file). Issue / Setup shows the resolved targets before anything is requested;
Renew now and Repair re-read `.env`, so editing the paths later is picked up,
and Status warns when `.env` changed since the last deploy. Existing files keep
their owner; keys are `600`. Same path for cert and key ⇒ one combined PEM.

| Item | Path |
|------|------|
| Live copy | `/var/lib/pgclocktb/ssl/live/` |
| HAProxy PEM | `/etc/haproxy/certs/<domain>.pem` |

Files from older ToolBox versions (`<domain>.cer`) keep being refreshed only if
they already exist.

Menu:

1. Issue / Setup — role, domains, method, optional staging test, auto-renew
2. Status — expiry, method, cron, live check, node-certificate alerts
3. Renew now — force renew + redeploy + live check
4. Show `.env` / path instructions
5. Repair auto-renew — reinstall cron + deploy hook
6. Node certificate — show it, mark as pasted, restore the original

**Validation method**

- **HTTP-01** (port 80, standalone) — default.
- **DNS-01 via Cloudflare API** — for domains behind the Cloudflare proxy (orange
  cloud is detected from the A record), when port 80 is closed, and required for
  wildcards (`example.com *.example.com`). The token needs Zone → DNS → Edit and
  Zone → Zone → Read; it is read hidden, checked with Cloudflare's
  `tokens/verify`, and stored by acme.sh (`account.conf`) for renewals.

**Rate limits** — an existing certificate that is valid for 30+ more days and
lists every requested name is reused instead of requesting a new one. An
optional **staging test** runs against the Let's Encrypt test CA in a throwaway
directory first (nothing is installed).

**Node certificates are pinned by the panel.** The node installer creates a
self-signed certificate that you paste into Panel → Nodes. Replacing it (role
Node / Panel + Node) breaks panel↔node until the new one is pasted — and again
after every renewal. So the default role is **Panel only**, node roles need a
typed `YES`, the original node certificate is kept as
`ssl_cert.pem.pre-pgclocktb`, every change raises an alert in Status, and
**Node certificate → Restore** puts the original back and stops node deployment.

**Panel `.env` is applied as a transaction** — when `.env` already has paths
they are kept untouched (only `UVICORN_SSL_CA_TYPE = "public"` is ensured).
Otherwise PGClockTB checks that a panel container mounts the certificate path,
writes `UVICORN_SSL_CERTFILE` / `UVICORN_SSL_KEYFILE`, **re-creates** the
container (`docker compose up -d --force-recreate` — a plain `restart` keeps the
old environment and would never load the new paths), and then requires the
panel to serve exactly the new certificate (`openssl s_client` fingerprint). If
it does not, the previous `.env` is restored and the panel re-created again.
Certificate-only changes (renewals) use a plain restart.

Preflight checks DNS (all A/AAAA answers vs. every local address; behind NAT
it says "cannot verify"; a clear mismatch asks before spending a Let's Encrypt
attempt) and port **80**. With an AAAA record the standalone server also
listens on IPv6 (`--listen-v6`) — Let's Encrypt validates over IPv6 first.
acme.sh is installed from GitHub directly (works where `get.acme.sh` is
filtered) with Let's Encrypt as default CA. If
HAProxy/nginx/caddy hold `:80`, ACME **pre/post hooks** stop them briefly for
HTTP-01 (including cron renew), then restore. If the post-hook cannot restart a
service it retries, logs to syslog (`pgclocktb-acme`), and leaves
`/var/lib/pgclocktb/ssl/acme-post-hook.failed`; Status / Renew report it.

The deploy hook exits non-zero on any failed copy, HAProxy reload or compose
restart, so **Renew now** only reports success when deploy really succeeded.
Restarts are skipped when the certificate did not change since the last deploy.

State files (`ssl/config.env`, `proxy/config.env`) are plain `KEY=value` and are
**parsed, never sourced** — nothing in them is executed.

After **Issue / Setup**, only when `.env` had **no** certificate path,
PGClockTB writes the default paths into:

- Panel: `/opt/pasarguard/.env` → `UVICORN_SSL_CERTFILE`, `UVICORN_SSL_KEYFILE`,
  `UVICORN_SSL_CA_TYPE` (`UVICORN_PORT` is never changed; `UVICORN_UDS` is
  commented for direct TLS)
- Node: `/opt/pg-node/.env` (+ compose `SSL_CERT_FILE` / `SSL_KEY_FILE` when present)

and re-creates the matching docker compose stack so the new values load.

Behind HAProxy later: remove `UVICORN_SSL_*` and listen on `127.0.0.1:8000`
(Reverse Proxy setup does this automatically). Renew does **not** re-enable
Uvicorn TLS; Show `.env` defaults to skip re-apply and respects HAProxy mode.

Menu item **Show .env / path instructions** can optionally re-apply (keeps
local HTTP when HAProxy panel mode is detected).

## Reverse Proxy

HAProxy only — layout follows the PasarGuard single-port pattern (`listen
front`, mode http, Host ACL, deny default, PEM dir).

**Panel mode — mostly automatic**

- Domains come from the SSL config, the panel port from `/opt/pasarguard/.env`.
  A panel that listens on 443/80 itself is moved to local `127.0.0.1:8000`.
- Preflight refuses when 443 / 80 / extra ports belong to another process (for
  example an Xray inbound on 443) or the panel port collides with a HAProxy port.
- Every domain must have a certificate that really covers it.
- Applied as one transaction (`haproxy.cfg` + panel `.env` + proxy state):
  `haproxy -c`, start, panel switched to local HTTP, then a real HTTPS request
  through HAProxy must reach the panel and an unknown Host must get **403**.
  Otherwise everything is rolled back and services restarted.
- Host ACL ignores `:port` (`hdr(host),field(1,:)`), so extra ports like 8443 work.
- Binds are dual-stack when the kernel has IPv6, IPv4-only otherwise.
- `/.well-known/acme-challenge/` is routed to acme.sh on a local port (default
  `18080`), so certificate issue/renew **never stops HAProxy**; the acme.sh
  domain conf is switched for cron renewals too.

**Remove** stops HAProxy, restores the original `haproxy.cfg`, restores the
panel `.env` saved before the first setup (so the panel is reachable again) and
switches acme.sh renewals back to port 80.

**Node mode** — `listen front_node`, TCP/SNI, REALITY `send-proxy`, fallback
backend. Inbound ports live in the panel database, so they are still entered by
hand.

## Backup / Restore & Migrate

Bridges to [PGClockMG](https://github.com/Mrclocks/PGClockMG) with PGClockTB UI:

| Menu | Upstream |
|------|----------|
| Backup | PGClockBackup (`/opt/pg-backup`, port 7001) |
| Restore & Migrate | Wizard (`/opt/pg-migrator`, port 7000) |

Install downloads a **pinned release** of the upstream `install.sh` (SHA-256
verified) and runs `PG_MIGRATOR_ACTION=install-backup|install-wizard` with your
chosen port. Prefer SSH tunnel / UFW-restrict access; tokens are not put in URLs.

## Safety core

Every change follows **Preflight → Snapshot → Apply → Verify → Rollback**.

- **One run at a time** — `/run/pgclocktb.lock`; a second run exits instead of
  racing `/etc` edits (dry-run is read-only and not locked).
- **Admin IPs are never blocked** — your SSH client IP, other `who --ips`
  sessions and `PGCTB_ADMIN_IPS="1.2.3.4 5.6.7.8"` get an explicit allow rule
  *before* the abuse drop rule. Without a known admin IP the blocklist asks
  (TTY) or refuses (no TTY).
- **Verify with real traffic** — MTU changes are checked with an HTTPS fetch
  (DNS + TCP + TLS, i.e. large packets) before and after; if it worked before
  and fails after, the live MTU, the `.link` file and NetworkManager are
  reverted immediately. DNS tests the new server *before* changing anything,
  then requires the system resolver to work and to really use it; otherwise
  every touched file is restored.
- **DNS on every Ubuntu / Debian layout** — systemd-resolved (global drop-in +
  the interface's own DNS replaced: networkd `.network.d` drop-in for netplan
  hosts, or the NetworkManager connection), NetworkManager, resolvconf
  (`resolv.conf.d/head`), plain `resolv.conf`; `dhclient.conf` gets a
  `supersede` so DHCP renewals do not bring the old servers back. Timed
  rollback and Undo restore all of it.
- **IPv6-only hosts** — disabling IPv6 is refused when there is no IPv4 default route.
- **Risk levels** — 🟢 low: update, timesync, BBR, logs, unattended ·
  🟡 mid: DNS, MTU, IPv6, services, Fail2Ban · 🔴 high: SSH, UFW, abuse block.
  Unknown modules count as high.
- **Existing guards kept** — UFW never enables without SSH allow rules; password
  login is never disabled without a usable SSH key; IPv6 disable refuses over an
  IPv6 SSH session; timed rollback for SSH/UFW/DNS/MTU on a TTY.
- **CI** runs `scripts/scenario-smoke.sh` on a real VM (systemd, netfilter):
  real UFW/sshd/nft/MTU changes are applied and reverted.

## Doctor & external port check

`sudo pgclock doctor` (or Status & Doctor → Doctor) runs a **read-only** check
and prints PASS / WARN / FAIL lines for: disk, memory, reboot-required, NTP;
default route, DNS, outbound HTTPS; panel container, port, local HTTP answer;
node container, service port, node certificate (and "changed" alerts);
certificate expiry (<21 days WARN, <7 FAIL), acme.sh cron, failed post-hook,
served-certificate match; HAProxy active / config valid / ports held; SSH
listeners, `sshd -t`, UFW allows SSH, Fail2Ban, abuse-block admin allow rule;
armed timed rollbacks. The exit status is non-zero when anything FAILs.
A copy is saved under `/var/lib/pgclocktb/doctor/`.

`sudo pgclock doctor --share` masks IPs, managed domains and e-mail addresses
so the report can be posted for support. Secrets are never printed.

**External port check.** A port open locally can still be blocked upstream
(provider firewall, national filtering). The honest test is a connection from
outside, so PGClockTB does not ask a third-party service; instead:

- Status & Doctor → External port check prints the important ports of this
  server and ready-to-run commands, and
- on **another server you own** (ideally in your users' country) run
  `sudo pgclock portcheck <this-host> "443 80 2222"` — or the printed bash
  one-liner where PGClockTB is not installed.

## Telegram alerts

Tools → Telegram alerts: bot token (hidden input), chat id, optional proxy and
API base URL, then a test message and a systemd timer (`pgclocktb-alerts.timer`,
every 15 minutes, `pgclock alerts check`).

Alerts: panel / node container down, HAProxy down, PGClockBackup service down,
disk ≥ 90 %, certificate expiring in < 14 days (renewal not working), services
that did not restart after a renewal, node certificate changed. An open problem
is repeated every 6 hours; a "Recovered" message is sent when it clears; every
successful certificate renewal is announced once.

The token is stored in `/var/lib/pgclocktb/alerts/telegram.env` (root, 600),
never logged, and passed to curl through its stdin config (not visible in `ps`).

**Servers in Iran** usually cannot reach `api.telegram.org`. Set a proxy (for
example a local SOCKS inbound, `socks5h://127.0.0.1:1080`) or a relay URL you
control as the API base.

Read-only commands (`status`, `doctor`, `portcheck`, `alerts check`, `ssl status`,
`proxy status`) never heal, reinstall, migrate or take the run lock, so the
timer is safe to run unattended.

