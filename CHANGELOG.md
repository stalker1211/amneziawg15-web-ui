# CHANGELOG

What changed in each version, in short. The entries in full: [2.10 to 2.15.6](https://github.com/stalker1211/amneziawg15-web-ui/blob/v2.15.6/CHANGELOG.md),
[2.9.1 and older](https://github.com/stalker1211/amneziawg15-web-ui/blob/v2.14.7/CHANGELOG.md).

**Updating:** nothing since 2.14.7 makes a working device re-import its config. From 2.14.8 or older, read
[Before you update](#before-you-update) first.

## Version 2.15.8 (2026-12-30)

- **Without a password, removing a passkey takes another one**: a passkey no longer confirms its own removal, so one that
  works always stays. With a password nothing changes.

## Version 2.15.7 (2026-12-30)

- **Passwordless login** (⚙ → Access): click "Remove the password" and sign in with passkeys only. The link shows only
  when this browser signed in over https://, at least one passkey is registered and `NGINX_PASSWORD` is not set. Signing
  in over http:// and scripts that send the password stop working then; `NGINX_PASSWORD` and a restart are the way back.
- `scripts/api_status.py` reads `/api/summary` with the **monitor sign-in**, no longer with the main password: change the user
  and the password it is given. `--refresh-egress` is gone.
- Clearer dialogs: removing a passkey does not delete it from the device, and a new password leaves the passkeys.
- Fixed: a full disk refused every passkey.

## Version 2.15.6 (2026-12-29)

- **Firewall rules** are in each server's own ⚙ → Networking, no longer in the panel's ⚙ → About.

## Version 2.15.5 (2026-12-29)

There is no 2.15.4.

- **Passkeys**: sign in with Face ID, Touch ID or the device's PIN. Add and remove them in ⚙ → Access. They need the
  panel's https name; the password stays.
- A new server's subnet that would cut the panel off is refused.
- Fixed: live updates could outlive their sign-in by up to a day.

## Version 2.15.3 (2026-12-29)

- **Events** in the Traffic dialog shows or hides the marks on the graph.

## Version 2.15.2 (2026-12-29)

- Traffic is read every 5 s instead of 7; *Old config* and *Maybe blocked* come about a quarter sooner.

## Version 2.15.1 (2026-12-29)

- **7 days in the Traffic dialog**, a point per hour (`range=7d` in the API).
- The traffic history is saved every hour, so a crash takes at most the last one.

## Version 2.14.10 (2026-12-28)

- Internal only: the sign-in's code is in files of its own.

## Version 2.14.9 (2026-12-28)

A sign-in page in place of the browser's own prompt.

### Before you update
- **A panel still on `changeme` opens nothing until you choose a password**; the API answers `403` until then. The VPN
  runs on. If `NGINX_PASSWORD` sets `changeme`, give it a new value.
- **No proxy is trusted until you name it** in ⚙ → Access → Trusted proxies (`TRUSTED_PROXIES`). Docker's default bridge
  used to be.
- **Scripts must send the password themselves**: `curl -u` does, `wget` needs `--auth-no-challenge`. More than 100
  requests at once, then 5 a second, get a `429`.
- `POST /api/settings` takes a new user name or password only by itself, with no settings beside it.

### Changes
- **The sign-in page** works with password managers, on iPhone and iPad too. A new panel asks for its password there.
- **A sign-in lasts 30 days**, or 14 without use. ⚙ → Access lists who is signed in and can end any of them; a changed
  password ends all the others.
- Sign-ins and sign-outs are in Activity. Guessing a password is slowed, and the commonest passwords are refused.
- API answers are no longer cached by the browser; stricter security headers.
- nginx's error log is emptied past 10 MB, and its request lines have `user=` only for a request with a password.
- Fixed: `NGINX_PASSWORD` could reset the wrong line of `.htpasswd`; an unusual line there kept the panel from starting.

## Version 2.14.8 (2026-12-27)

A review of the whole backend and the page.

- **Security**: a request without a password could forge log lines, and so failed sign-ins in Activity. A server that
  failed to stop ran on without NAT and *Block private LAN ranges*.
- **Full disk**: the servers still start, a change that cannot be saved is undone, and `NGINX_PASSWORD` no longer empties
  the stored sign-in.
- **Servers**: a failed start or stop is reported; deleting a server that does not stop is refused; a missing or damaged
  `.conf` is written again.
- **Clients**: an emptied field is the default again. *Old config* and *Maybe blocked* no longer repeat every two minutes.
  Clients of servers from before 1.6 without obfuscation get a config that loads.
- **The page**: unsaved changes ask before they are lost, and so does switching off a client that is online. Late or lost
  answers no longer reload the page, empty it or show old data.
- Graphs go on when the clock is set back; no false health alert while the panel restarts a server.
- A user name that starts with `#` and a password over 256 bytes are refused.

## Version 2.14.7 (2026-12-27)

- The daemon is built with Go 1.26.12.

## Version 2.14.6 (2026-12-27)

- **A restart loses nothing**: the newest 1000 Activity events, the graphs and each client's Last seen are kept, in
  `web_activity.jsonl` and `web_state.json`. Both hold clients' IP addresses, so a backup of `/etc/amnezia` does too.
- **Country warning**, per client: Activity and Telegram warn when it connects from a country you did not pick. It never
  blocks.
- **GeoIP**: ipinfo.io answers when ipapi.co does not; a service that refuses is left alone for an hour.

## Version 2.14.5 (2026-12-26)

- **DNS on the server card**: who really answers the clients, with *Leak*, *Cut off* or *No answer*.
- **A server's DNS can be changed** after it was created (`POST /api/servers/<id>/dns`); its clients re-import.
- **A lost egress or DNS server** is in Activity, once when it goes and once when it is back.
- **⚙ is half as long and has no Save**: a switch or a list applies at once.
- Settings mark unsaved changes in purple; every form has the same fields.
- Fixed: a double press of Create made two clients; two NAT changes at once doubled the firewall rules and turned the
  container unhealthy.

## Version 2.14.2 (2026-12-25)

- **"new version, reload"** shows when the open page is older than the panel.
- ⚙ → Telegram is one switch; switched off, the bot is kept.

## Version 2.14.1 (2026-12-25)

- **A "To re-import" warning says why**: what changed, from what to what, and when.

## Version 2.14 (2026-12-25)

- **New keys for a client** (⋯ → New keys), for a leaked config or a lost phone: the old config stops at once, and the
  rest of the client stays.
- **Telegram**: Activity events to one chat through your own bot, off until you set it up (`TELEGRAM_TOKEN`,
  `TELEGRAM_CHAT`, `TELEGRAM_EVENTS`).
- **DNS check**: which resolver answers the clients, and a *DNS leak* mark on the card.
- **Events are marked on the traffic graph.**
- The QR dialog names the app version that reads the config.

## Version 2.13.2 (2026-12-24)

- **Touch**: on a phone or a tablet the first tap shows the tip, the second acts; buttons act at once.
- *To re-import* lists only what is in the client's config.
- Fixed: a slow scheduled egress check could replace a newer result.

## Version 2.13.1 (2026-12-24)

- **The public IP and each server's egress are checked every 6 hours** (⚙ → Privacy, `IP_CHECK`). A new public IP goes
  into the client configs at once.
- **The main page**: a server's actions are icons, a stopped server's clients are folded, a card's last line is its newest
  event.
- **Tips** on servers and clients show the last 24 hours.

## Version 2.12.3 (2026-12-23)

- A client's row has two lines; long names and places fit.

## Version 2.12.2 (2026-12-23)

- A roomier main page; Traffic and Egress are equally wide.

## Version 2.12.1 (2026-12-23)

- **A client's config as a `vpn://` link** for AmneziaVPN. Proposed by [freekspb](https://github.com/freekspb).

## Version 2.12 (2026-12-23)

- **A denser main page**: clients are a table, and a name opens its settings, with the on/off switch on top.
- **Shorter forms**: a client needs only a name, a server a name and a protocol; the rest is under Advanced. A new
  client's QR code opens by itself.
- Fixed: another protocol in New server kept the first one's parameters; a server whose restart failed was saved as
  stopped.

## Version 2.11 (2026-12-23)

- **Monitor sign-in** for dashboards (⚙ → Access, `MONITOR_PASSWORD`): user `monitor` reads `GET /api/summary` and nothing
  else, with no keys in it.

## Version 2.10 (2026-12-07)

- **A new look**, flatter and more compact, light and dark.
- **What needs a look**: a verdict (✓ ⚠ ✗) on each server, and an Attention box at the top.
- **Every Internet address** shows its flag, place and owner (`GET /api/geo/<ip>`).
- Change password is a dialog of its own.

## Version 2.9.1 (2026-11-22)

- amneziawg-go `v3.1.20261116`, built with Go 1.26.11.
- The panel says what `DisableCookies` costs: under a flood new devices wait longer. It stays off by default.

## Version 2.9 (2026-11-21)

- **A GeoIP provider of your own** (⚙ → Privacy, `GEOIP_PROVIDER`), with a Test. When it fails, ipapi.co answers.

## Version 2.8.2 (2026-10-22)

- Package updates against known CVEs.

## Version 2.8.1 (2026-10-15)

- Go 1.26.9 and newer `golang.org/x` packages, against known CVEs.

## Version 2.8 (2026-10-06)

- **Why a device can't connect** (experimental, off by default per server): *Old config* and *Maybe blocked* on the
  client's row, with the evidence, and in Activity. It needs `CAP_NET_RAW`, which Docker grants by default.

## Version 2.7.2 (2026-10-05)

- **Trusted proxies** (⚙ → Access, `TRUSTED_PROXIES`): the log shows the visitor's address, not the proxy's.
- nginx's request lines follow the panel's log level; `/static/` is no longer logged.
- `/status` answers only the container itself; a trusted proxy could pass that rule.

## Version 2.7.1 (2026-10-05)

- **The whole log in `docker logs`**: the panel, nginx and supervisord. `/var/log/webui/` and `/var/log/supervisor/` are
  gone; the AWG daemon's log stays in its file.

## Version 2.7 (2026-10-02)

- **Activity**: what happened in the panel, in a view, in `docker logs` as JSON lines, and at `GET /api/activity`.
- **Random trailers without packet loss**: Randomize draws equal S1–S4 with them, and the form warns when they differ
  (amneziawg-go#186).
- A RekeyAfterTime of 180 s or more warns.
- Online means a handshake within 300 s.

## Version 2.6 (2026-10-01)

- **I1–I5 from a shape**: QUIC Initial, DNS query or random. Junk, timers and padding have a Generate each.
- **Server totals** beside the traffic graph, since the server started.
- Notices are readable in the light theme.

## Version 2.5 (2026-10-01)

- **Block LAN keeps a server's clients off the panel too.** It is on by default: a device that opened the panel through
  its tunnel no longer can, until you turn it off for that server.
- **Traffic history and graphs** for 1, 6 and 24 hours. ↓ and ↑ are now from the device's side.
- **`unhealthy` means a VPN is down or has drifted from the panel**; `docker inspect` names it.
- Live updates are Server-Sent Events (`GET /api/events`) instead of Socket.IO.
- A new server starts from your newest one. A server's egress is checked again after a start and a NAT change.
- Retired variables: `ALLOWED_ORIGINS`, `AUTO_START_SERVERS`, `DEFAULT_MTU`, `DEFAULT_SUBNET`, `DEFAULT_PORT`,
  `DEFAULT_DNS`, `ENABLE_NAT`, `BLOCK_LAN_CIDRS`.

## Version 2.4 (2026-09-30)

- **Security**: the API answered without a password on the container's own address (macvlan networks); it listens on
  127.0.0.1 now. A Content-Security-Policy allows no inline scripts.
- **Panel settings in ⚙**: the sign-in (stored hashed), log levels, GeoIP. A set variable pins its setting.
- **Every new server gets its own random parameters.**
- **Split tunnelling** per client (AllowedIPs), and an **endpoint host** per server, such as a dynamic DNS name.
- A restart brings back what was running. The daemon's log is `error` by default.
- `API_TOKEN` is gone.
- Fixed: a panel `LOG_LEVEL` hung every server's start; ↻ during an outage wrote a wrong address into every config;
  stopping one server removed a rule the others relied on; subnets other than /24 got a wrong server address.

## Version 2.3 (2026-09-28)

- **Re-import marks** on every device whose config no longer matches, and a count of them before you save a change.
- **A redesigned page**: a card per server, and forms in a side drawer, checked by the server as you type.

## Version 2.2.1 (2026-09-28)

- Release scripts only; the image is that of 2.2.

## Version 2.2 (2026-09-26)

- **No private key in any API answer** that lists servers or clients.
- **No request to other hosts**: styles and scripts are served from the image.
- The build label comes from git tags.
- Fixed: invalid client parameters or a full subnet gave an error page instead of the reason.

## Version 2.1 (2026-08-15, updated to 2026-09-26)

- **AWG 3.1**: `RandomTrailers` and `DisableCookies`.
- The build label under the heading.
- Go and package updates against known CVEs.
- Fixed: iPadOS Safari asked for the password again and again; a stopped server logged an error every 7 seconds.

## Version 2.0 (2026-08-07)

- **AWG 3.0**: header protection, content padding, tunable timings. Older servers and clients keep working. The daemon and
  the tools must be of the same generation.
- **Security**: a command injection through `subnet`, and requests forged by another site (CSRF): mutating requests must
  send JSON now. Key files are 0600. Known CVEs went from 85 to 1.
- A port in use or an overlapping subnet is refused.
- Fixed: deleting one of two clients with the same name removed both; subnets other than /24 gave clients wrong addresses.

## Version 1.x (to 2026-05-16)

- **1.6.1**: a newer daemon (S4 fixed for keepalive packets) and tools; updates against known CVEs.
- **1.6**: full AWG 2.0 (S3/S4, H1–H4 ranges); suspend a client; rename servers and clients; the next free address, port
  and subnet are picked by themselves; redesigned controls.
- **1.5.1**: the egress IP of each server, with its country and place.
- **1.5**: a server's obfuscation parameters can be edited; the daemon and the tools are built from source; the daemon's
  log in the panel (`AWG_LOG_LEVEL`, `AWG_LOG_FILE`).
- **1.4.3**: NAT and LAN blocking per server; the outbound interface is detected, or set by `WAN_IF`; dark theme.
- **1.4.2**: live traffic without a page refresh; `scripts/api_status.py`; `API_TOKEN` and `ALLOWED_ORIGINS` (both retired
  since).
- **1.4.1**: a client's address, country (`ENABLE_GEOIP`) and last handshake.
- **1.4.0**: AWG 1.5 (I1–I5 per client); VPN clients are kept off `192.168.0.0/16`; NAT can be switched off.
- **1.3.2**: Jmin and Jmax can be set by hand; fixes to the generated parameters and the default MTU.
- **1.3.1**: the health check works on a custom port (`/status`).
- **1.3.0**: traffic per client.
- **1.2.0**: QR codes for client configs.
- **1.1.1**: fixed: a client added to or removed from a running server did not take effect.
- **1.1**: a password for the panel (nginx Basic Auth).
- **1.0**: the first release.
