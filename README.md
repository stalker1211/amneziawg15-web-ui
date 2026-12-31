# AmneziaWG Web UI

A web panel for [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go): WireGuard with obfuscation that DPI cannot
easily recognise. Run your own VPN servers, add devices and hand out their configs from the browser. One Docker
container, light and dark, on a tablet or phone too.

- **Add device in a minute**: name it, scan the QR code. Also as a `.conf` file or a `vpn://` link
- **[AWG 1.5 to 3.1](#-obfuscation-parameters)**, with random parameters for every server
- **[Protocol mimicry](#i1i5-custom-signature-packets)** built in: a connection can open with packets shaped like QUIC or
  DNS, generated in the panel
- **[Passkeys](#passkeys)**: sign in with Face ID, Touch ID or a PIN (over https), beside a password or
  [without any](#without-a-password)
- **[Monitor sign-in](#https)**: a read-only login for a dashboard or a status script, which then needs no admin password
- **Leaked configs**: a [country warning](#country-warning) when a client connects from somewhere unexpected, and
  **New keys** to stop the old config at once
- **[Why a device cannot connect](#-connection-analyzer-experimental)** (experimental), and a mark on each one whose config
  is out of date
- **[Live traffic](#-traffic-and-activity)** per client, graphs up to 7 days, and a log of what happened
- **[GeoIP, egress and DNS checks](#-traffic-and-activity)**: where clients are, where traffic leaves, whether DNS leaks.
  GeoIP asks ipapi.co and ipinfo.io, or your own service first (if configured)
- **[Telegram messages](#-telegram)** through your own bot (paste its token): alerts only, changes too, or everything

Current version: **2.15.8**. Updating from an older one? Read [what changed](CHANGELOG.md) first.

Reachable from the internet? Read [Before you open it to the internet](#-before-you-open-it-to-the-internet): https, passkeys
and [no password at all](#without-a-password).

<p>
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="screenshot-light.png">
    <img src="screenshot.png" alt="The main page" width="49%" align="top"/>
  </picture>
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="screenshot-login-light.png">
    <img src="screenshot-login.png" alt="The sign-in page" width="49%" align="top"/>
  </picture>
</p>

## 🚀 Quick start

```bash
docker run -d --name amnezia-web-ui \
  --cap-add NET_ADMIN --device /dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  --sysctl net.ipv4.conf.all.src_valid_mark=1 \
  -p 8080:80 -p 51820:51820/udp \
  -v amnezia-data:/etc/amnezia \
  --restart unless-stopped \
  stalker1211/amneziawg15-web-ui:latest
```

1. Open `http://<host>:8080` and **choose a password**, right after the install: whoever opens the panel first chooses it.
   You then sign in as `admin`.
2. **New server**: give it a name and pick a protocol. The first one gets port 51820; publish a UDP port (`-p`) for each
   further one.
3. **+ Client** on the server's card: give the device a name. Its QR code opens.
4. Scan it with **AmneziaVPN**, or an AmneziaWG app that supports the protocol. The line under the code says which app
   version it needs.

From outside your network, the router has to forward the server's UDP port to this host. With Compose:
[Docker Deployment](#-docker-deployment).

## 🧭 Everyday tasks

| I want to… | Where |
|---|---|
| Add a device | **+ Client** on the server's card |
| Show a config again | **QR** on the client's row: the code, the `.conf`, the `vpn://` link |
| Pause a device | Click its name, switch **Enabled** off |
| Stop a leaked config or a lost phone | The client's **⋯ → New keys**: the old config stops at once |
| Be warned when a config leaks | Click the client's name, **Country warning** |
| Send only some traffic through the VPN | Click the client's name, **AllowedIPs** |
| Survive a changing public IP | Click the server's name, **Endpoint host**: a dynamic DNS name |
| Change DNS, NAT or access to your LAN | Click the server's name |
| Fix a **Re-import** mark | Click it and scan the new code on that device |
| Get alerts on the phone | **⚙ → Telegram** ([how](#-telegram)) |
| Change or remove the password, add a passkey, see who is signed in | **⚙ → Access** |
| Feed a dashboard | **⚙ → Access → Monitor sign-in**: it reads one summary, no keys |

**Update** (servers, clients and settings stay in the volume):

```bash
docker pull stalker1211/amneziawg15-web-ui:latest
docker stop amnezia-web-ui && docker rm amnezia-web-ui
# then the same `docker run` as above
```

**Back up**: `docker cp amnezia-web-ui:/etc/amnezia ./amnezia-backup/`. It holds private keys, so keep it safe. To restore,
put it back and restart the container.

## 🩹 It does not connect

A device that never connects usually fails on the way to the server, where the panel sees
nothing. In this order:

1. **Docker publishes the port as UDP**: `-p 51820:51820/udp`. Without `/udp` it is TCP.
   `docker port amnezia-web-ui` lists what is published; each server needs its own.
2. **The router forwards that UDP port** to the Docker host.
3. **The provider's firewall** (a cloud security group, the host's own) lets it in.
4. **The configs dial the right address**: `Endpoint` in the client's config is the detected
   public IP, or the server's endpoint host. Behind a provider's shared address (CGNAT) no port
   forward helps.
5. **The app reads the protocol**: the line under the QR code names the version. And the
   device has the current config: a client marked **Re-import** does not.

If the device's packets do reach the server, the [Connection
analyzer](#-connection-analyzer-experimental) says why it still fails. If it connects and no
site opens by name, look at the DNS line on the server's card: *Cut off* is a private
address while **Block private LAN ranges** is on.

## 🔒 Before you open it to the internet

- **Put https in front**, with a [reverse proxy](#https). Over plain `http://` the password can be read on the way.
- **Add the proxy** to **⚙ → Access → Trusted proxies**, or every visitor looks the same to the log and to the limits on
  guessing.
- **Add a [passkey](#passkeys)**: it works only over https.
- **Then [remove the password](#without-a-password)**, if you can do without it: nobody can guess or steal one that is not
  there. Signing in over `http://` and scripts that send it stop working. A dashboard uses the [monitor sign-in](#https).

**Forgot the password, or locked out without one?** Delete its file and restart, then open the page at once and choose a new
one (or set `NGINX_PASSWORD` and restart, so that nobody can be faster):

```bash
docker exec amnezia-web-ui rm /etc/amnezia/.htpasswd
docker restart amnezia-web-ui
```

Servers, clients and passkeys stay. If the container sets `NGINX_PASSWORD`, that is the password: look there instead. A
passkey still signs you in without the password, and a lost one is removed in **⚙ → Access**.

More: [Security](#security) · [Variables](#environment-variables) · [Parameters](#-obfuscation-parameters) ·
[Logging](#-logging) · [API](#-api-endpoints) · [Debugging](#-logs-backup-and-debugging)

---

## Security

People sign in on a page; scripts send the password with each request. There is one user and no accounts.

> [!IMPORTANT]
> Over plain `http://` the password and the sign-in's cookie can be read on the way, and the page says so. Use
> it on a network you trust, and put a reverse proxy with HTTPS in front for any other.

A new panel asks for a password as its page is first opened, and does nothing else until it has one. Whoever opens
it first chooses it, so do that right after the install, or set `NGINX_PASSWORD`. It has 8 characters or more
(longer is better, and a few words are fine) and is none of those that anybody tries first. Change it in
**⚙ → Access → Change password**: that signs every other browser out.

It is stored hashed in `/etc/amnezia/.htpasswd` and survives image updates; the page knows only that file's first line.
`NGINX_PASSWORD` pins it instead (its fields turn read-only), which is also **the way back in**: set it, restart, sign
in, remove it. So is [deleting that file](#-before-you-open-it-to-the-internet) and restarting: the page then asks for a new one.

### Passkeys

<picture>
  <source media="(prefers-color-scheme: light)" srcset="screenshot-passkeys-light.png">
  <img src="screenshot-passkeys.png" alt="Passkeys in the panel's settings" width="50%"/>
</picture>

A passkey signs you in with Face ID, Touch ID or the device's PIN. There is nothing to type and nothing that a false page
could take from you. The panel keeps its public key alone, which signs nobody in.

1. Open the panel at its **https** name (a [proxy](#https) in front) and sign in with the password.
2. **⚙ → Access → Add a passkey**, confirm, and pick where to keep it: Apple Passwords, Google, Windows Hello, 1Password
   and so on. One that your devices share works on all of them.
3. From then on the sign-in page has **Sign in with a passkey**.

- **It belongs to one name.** One made at `https://awg.example.com` does nothing at `http://192.168.1.10:8080`, where
  browsers have no passkeys at all: there the password signs in.
- **The password stays** until you remove it, for scripts, for plain http and for the day the phone is lost. A new password
  leaves the passkeys.
- **⚙ → Access** lists them, with where and when each last signed in; **×** removes one. A passkey also confirms that, or
  ending a sign-in, in place of the password. [Without a password](#without-a-password) none confirms its own removal:
  use another one.
- They are in `/etc/amnezia/passkeys.json`, up to 20.

#### Without a password

**⚙ → Access → Remove the password** leaves passkeys as the only way in, so there is no password to guess or steal. It is for
a panel that the internet reaches. Signing in over `http://` and scripts that send the password **stop working**: if you need
either, keep it. The monitor sign-in stays.

**Locked out** (the passkey is lost, or the https name is down)? Set `NGINX_PASSWORD`, restart the container and sign in with
it, over `http://` too. Remove the variable afterwards: the password stays, and can be changed or removed again in ⚙.

### Sign-ins

**A sign-in lasts** 30 days, or 14 without use, over restarts and updates too. **⚙ → Access** says who is signed in,
with **Sign out** for this browser and an **×** for any other, which asks for your password or a passkey. Each sign-in,
sign-out and failed sign-in is an Activity event.

**Guessing is slowed**: from one address (of an IPv6 one, its /64 network) 5 tries on the page, passkeys included, at once and then 10 a
minute, and 5 a second for requests with a password after the first 100. Where every visitor has the same address to
the container, as behind a proxy that is not listed under **Trusted proxies**, somebody guessing keeps you from signing
in too, though not a browser that is signed in. A panel that the internet reaches belongs behind a proxy or a firewall
of your own.

### HTTPS

HTTPS is the proxy's part. With Caddy:

```
awg.example.com {
    # Tells browsers to use https for this name only. Leave it out while you also open
    # http://awg.example.com:8080.
    header Strict-Transport-Security "max-age=31536000; includeSubDomains"
    reverse_proxy 192.168.1.10:8080
}
```

Caddy says by itself that the visitor came over https (`X-Forwarded-Proto`), which marks the cookie as secure
and lets browsers use passkeys; another proxy has to be told to. Then add the proxy's address to **⚙ → Access → Trusted proxies**: none is trusted
until you do, and every visitor has the proxy's address.

**A dashboard does not need that password**, which creates clients and downloads their
configs. Give it the monitor sign-in instead: **⚙ → Access → Monitor sign-in**. Switching
it on asks for its password, which must differ from yours, and for yours (or a passkey, when there is none), to confirm;
user `monitor` then reads `GET /api/summary` and nothing else.
Switching it off removes the password, and the summary answers `403`. It is stored hashed in
`/etc/amnezia/.htpasswd-monitor`, so a backup carries it. `MONITOR_PASSWORD` can set it
instead (in a compose file a `$` is written `$$`) and pins it, as `NGINX_PASSWORD` does
the main one.

```bash
curl -u monitor:pass http://localhost:8080/api/summary
```

> [!NOTE]
> The built-in nginx cannot filter by client IP: in Docker's bridge mode the
> container may not see the real address. Do it in a reverse proxy in front.

## 📈 Traffic and Activity

Download (↓) and upload (↑) are from the device's side. The traffic history is
kept every 5 s for an hour, per minute for a day and per hour for 7 days. A restart of the
container leaves only a gap in it, and the clients keep their Last seen and place; a crash or a
power cut takes at most the last hour. A server's totals, beside its
graph, are its interface's kernel counters since it started, so clients deleted since still
count. A server's Traffic graph marks what changed on it (a restart, new parameters, a new IP);
**Events** hides the marks, and the browser remembers it.

Under **Egress** a card shows where the clients' traffic leaves, and under **DNS** the
address they are given and who really answers it. *Leak*: their names go to your own
provider while the traffic exits elsewhere. *Cut off*: a private address while LAN is
blocked, so no name resolves; give the server another DNS in its settings. *No answer*: the DNS
server resolves nothing. ↻ checks both again. When a way out or a DNS server that worked stops working,
Activity says so once, and once when it is back; a server that never had a way out says nothing.
It is noticed at a check: every 6 hours by default (⚙ → Privacy), at ↻, a start or a NAT change,
and after a failed one every 10 minutes. With the checks off, only at those.

Activity lists what happened, newest first: changes to servers, clients and settings
(old → new, never a key), clients online and offline, a client in a country not on its
list, Old config / Maybe blocked and recovery, health problems, egress and public IP
changes, a lost exit or DNS, failed sign-ins. Open it from the
header's clock button, or for one server alone from the clock on its card or from the card's
last line, which shows its newest event and its last alert. The newest 1000 are kept,
over a restart too; each is also a JSON line in `docker logs` ([Logging](#-logging)).

### Country warning

A leaked config shows as its client connecting from somewhere else. In a client's settings switch
on **Country warning** and pick the countries it may connect from: the ones it was seen in come
first, none is picked for you. When it connects from any other, Activity warns, and Telegram with
its *Alerts*: once for a country, until the client is back in one of yours. It never blocks, and
nothing changes in the client's config. The country comes from GeoIP (⚙ → Privacy): without an
answer there is no warning. If it was not you, **New keys** in the client's ⋯ menu stops the old
config.

## 📨 Telegram

The panel can send Activity events to one Telegram chat. It only sends; the bot takes no
commands.

1. In Telegram, write `/newbot` to [@BotFather](https://t.me/BotFather) and copy the token
   it gives you. Switch on **⚙ → Telegram** and paste it into the dialog that opens.
2. Write anything to your new bot (or add it to a group and write there), leave **Chat**
   empty and press **Test**: it lists the chats that wrote to it. Pick one.
3. **Test** again sends a message; then **Save**. The switch is on from then.

⚙ shows where it sends and when it last did. **Change** opens the token and the chat again, to
replace or remove them. Switched off, the bot is kept for the next time, and
**Send** starts at *Alerts* again.

**Send** picks what goes: *Alerts* (health problems, a new public or egress IP, Old config,
Maybe blocked, country warnings, failed sign-ins, and their end), *Alerts and changes*, or *Everything*,
clients online and offline, sign-ins with their address, and a lost exit or DNS too. The names of your servers and clients, their IP addresses
and what was changed go to Telegram; S and H parameters go by name only. A panel that is down sends nothing, so watch the container by other
means too. The token is stored in `web_config.json` beside the servers' private keys and is
never shown again.

## 🩺 Connection analyzer (experimental)

Says why a client's device cannot connect, on the client's row. Experimental: tested
against real daemons in containers, not yet over time on real networks, so a verdict
may be missed or wrong.

- **Old config** (red): the device knocks with parameters the server no longer uses
  (S1, H1, the header protection key, random trailers). The panel reads the handshake
  with the server's key, so it names the client even when its Re-import mark was
  cleared by a QR the device never scanned.
- **Maybe blocked** (orange): the server reads and answers the device's handshakes,
  and none completes, so packets are lost on the way.

The pill opens the evidence: what the device sent against what the server expects,
from where, since when. A verdict ends when the device connects.

Off by default, per server: click the server's name, then **Networking → Connection
analyzer**. The radar icon at the end of the server's facts shows whether it is on.
It reads only a failing device's handshake packets (a capture of at most 10 s), never
the tunnel's traffic; idle, it costs about 0.2 % of a CPU core. It needs `CAP_NET_RAW`,
which Docker grants by default. A device whose packets never reach the server looks
switched off, and is not detected.

<details>
<summary>What it can and cannot see</summary>

The analyzer reads the device's **handshake initiation**, the first packet it sends,
so it sees only the parameters that packet carries. The other server-side parameters
pad or label packets it does not read: the server's response and cookie reply travel
to the device, and data packets are not inspected. A device left on an old value of
one of those is diagnosed less precisely, or not at all:

| Parameter on the device differs | What happens to the device | What the panel shows |
| --- | --- | --- |
| `S1`, `H1`, `HeaderProtectionKey`, `RandomTrailers` | The server cannot read its handshake and never answers | **Old config**, naming the parameter |
| `S2`, `H2` | The server answers, the device cannot read the answer and keeps retrying | **Maybe blocked**; the dialog adds that the server's parameters changed after its last handshake |
| `S4`, `H4` | The handshake completes on the device, but the server drops all its data, so nothing passes | **Nothing** (at most, rarely, Maybe blocked) |
| `S3`, `H3` | Nothing while the server is idle: a cookie reply is sent only under a handshake flood | Nothing; under load the device may fail to connect undiagnosed |
| `Jc`, `Jmin`, `Jmax`, `I1`–`I5`, 3.0's client timings and padding | Nothing: they live only in the client's config, and the server accepts any | Nothing (there is nothing to diagnose) |

In practice the gap is narrow: **Randomize** redraws S1–S4 and H1–H4 together, so a
change made with it always moves S1 and H1, and a device left behind shows as **Old
config**. Only a hand edit of S2–S4 or H2–H4 alone is diagnosed as above. In that case
the client's **Re-import** mark still flags it, unless the config was shown again
since (a QR displayed counts as issued, scanned or not). The Activity log keeps every
parameter change, old → new.

</details>

## 📊 Obfuscation Parameters

- **Server-side**: identical on both ends, written into the server config *and* every
  client config, so changing one means clients must re-import. The server settings
  say how many devices a change affects before you save.
- **Client-side**: may differ per client; only in client configs.

| Parameter | Side | Protocol | Notes |
| --- | --- | --- | --- |
| `Jc` | client | 1.5+ | Junk packets sent before each handshake (4–12 typical; 0 sends none) |
| `Jmin` / `Jmax` | client | 1.5+ | Junk packet size range; `Jmin` ≤ `Jmax`, keep `Jmax` < MTU or packets fragment |
| `I1`–`I5` | client | 1.5+ | Custom signature packets (below). Empty values are omitted |
| `S1` | server | 1.5+ | Padding of the handshake initiation message. `S1 + 56 ≠ S2` |
| `S2` | server | 1.5+ | Padding of the handshake response message |
| `S3` / `S4` | server | 2.0+ | Padding of the cookie / transport messages |
| `H1`–`H4` | server | 1.5+ | Message header values. 2.0+ also accepts a range (`1200-1400`); ranges must not overlap |
| `HeaderProtectionKey` | server | 3.0+ | Encrypts packet headers. Requires each of S1–S4 ≥ 12 |
| `ContentPaddingAddition` | client | 3.0+ | Extra random bytes per data packet (`10-40`) |
| `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts` | client | 3.0+ | Override WireGuard's fixed timings; ranges allowed. Empty = protocol default. Keep RekeyAfterTime under 180: the server drops the session at 180 s (the form warns) |
| `RandomTrailers` | server | **3.1** | Appends a random number of bytes to packets. Keep S1–S4 equal with it, or amneziawg-go drops some data packets as false handshakes ([#186](https://github.com/amnezia-vpn/amneziawg-go/issues/186)); Randomize draws them equal and the form warns. Without it, equal S1–S4 get a warning instead |
| `DisableCookies` | server | **3.1** | No cookie replies and no handshake rate limit under load: a replay flood gets no answer, but new devices wait longer. Off by default |
| `MTU` | — | all | Interface MTU (1280–1440) |
| `AllowedIPs` | client | all | What the device sends through the tunnel: `0.0.0.0/0` (the default) is all IPv4, a narrower list is split tunnelling. `::/0` sends IPv6 in too, where the server drops it |
| `Endpoint` | server | all | The detected public IP, or the server's **endpoint host** (a DNS name or IPv4). With a dynamic DNS name, a new public IP needs no re-import |

What hides what: **I1–I5** (a protocol's shape) and **Jc/Jmin/Jmax** (random junk)
precede the handshake; **S1–S3** and **H1–H3** disguise the handshake messages; **S4**,
**H4** and on 3.x `ContentPaddingAddition` every data packet; 3.x **header protection**
and 3.1 **random trailers** both. The form shows only the selected protocol's fields
and checks them as you type.

Every new server draws its own random parameters (ported from
[AmneziaWG Architect](https://github.com/Vadim-Khristenko/Any-Tech-ARCHITECT)): four
disjoint H ranges, S sizes that never make two message types the same length, a small
junk train, and on 3.x a header protection key, content padding and timers.
**Randomize** draws a fresh set. In a client's drawer each group (junk, I1–I5, 3.x
timers and padding) has its own **Generate**. Nothing is saved until **Save**, and
nothing is generated for a client by itself.

### I1–I5 (custom signature packets)

Sent before every handshake, client-side only. `I1` is the primary packet (empty `I1`
skips the chain); `I2`–`I5` follow in order. The server's I1–I5 are defaults for new
clients only; changing them leaves existing clients alone.
[Reference](https://github.com/amnezia-vpn/amneziawg-go#custom-signature-packets).

Tags: `<b 0x[hex]>` static bytes, `<r [size]>` random bytes, `<rd [size]>` random
digits, `<rc [size]>` random letters, `<t>` unix timestamp (4 bytes). Example:
`I1 = <b 0xf6ab3267fa><t><r 10>`. A packet larger than the MTU fragments, which can
look suspicious to DPI.

**Generate** fills them with a shape:

| Shape | I1 | I2 | I3–I5 |
|---|---|---|---|
| **QUIC Initial** | a QUIC client Initial, 1200–1252 bytes as browsers send it | a second Initial | short packets, as a QUIC connection carries next |
| **DNS query** | an A query for the host (a common name when left empty) | the AAAA query | — |
| **Random** | random bytes and tags | the same | the same |

What a real client picks per connection (connection ids, a DNS transaction id) is a
random tag, so it changes on every handshake. Wireshark reads the packets as QUIC and
DNS, but a DPI that decrypts QUIC Initials finds them broken. A note says when the
server's port is not the protocol's usual one (UDP 443, 53). For other shapes the
drawer links to [AmneziaWG Architect](https://architect.vai-rice.space).

Long I1–I5 can make a config too large for one QR code; then use **Config → Download** or
**vpn:// link → Copy** in the QR dialog, a link to paste into AmneziaVPN. The browser allows
the copy buttons only over HTTPS or on localhost; otherwise press **Show** there and
copy the text by hand. The link is encoded, not encrypted: like the `.conf` and the QR
code, it holds the client's private key.

## 🐳 Docker Deployment

Image: https://hub.docker.com/r/stalker1211/amneziawg15-web-ui. `:latest` is the
newest build, `:2.15.8` and so on pin a release; the version under the page heading shows
which one runs. A plain `docker run` is in [Quick start](#-quick-start).

### Environment variables

**Settings**, each also in **⚙**. A set variable is copied into the stored settings at
every boot and makes the field read-only; remove it and the last value stays, editable.
An invalid value is logged and ignored.

| Variable | Default | Setting |
|----------|---------|---------|
| `NGINX_USER` / `NGINX_PASSWORD` | `admin` / none | The sign-in, stored hashed in `/etc/amnezia/.htpasswd`; without a password the page asks for one as it is first opened; `changeme` counts as none and opens nothing; see [Security](#security) |
| `MONITOR_PASSWORD` | *(none)* | A second sign-in, user `monitor`, for a dashboard: it opens `GET /api/summary` and nothing else. Not needed when it is set in ⚙; see [Security](#security) |
| `ENABLE_GEOIP` | `1` | Country, city and owner of endpoint, public and egress IPs (asks ipapi.co, and ipinfo.io when that fails) |
| `GEOIP_PROVIDER` | `ipapi.co` | Where those places come from: the `https://` base URL of a service answering `<url>/<ip>/json/` in ipapi.co's shape, so addresses stay on your network. When it fails, ipapi.co answers, then ipinfo.io. ⚙ → Privacy can test it |
| `IP_CHECK` | `6h` | How often the public IP and each running server's egress and DNS are checked: `off`, `15m`, `30m`, `1h`, `6h`, `12h`, `1d`. It asks api.ipify.org, ident.me or icanhazip.com, and each server's DNS for whoami.ds.akahelp.net (Akamai), which names the resolver behind it. A new public IP goes into the client configs at once |
| `AWG_LOG_LEVEL` | `error` | The VPN daemon's log: `off`, `error`, `debug` |
| `LOG_LEVEL` | `INFO` | The web panel's log, and which requests nginx logs |
| `TELEGRAM_TOKEN` | *(none)* | The bot that sends Activity events to a chat, from @BotFather; see [Telegram](#-telegram). Never shown in ⚙, a log or the API |
| `TELEGRAM_CHAT` | *(none)* | The chat: a number, negative for a group, or a channel's `@name` |
| `TELEGRAM_EVENTS` | `alerts` | What is sent: `off`, `alerts`, `changes` (alerts too), `all` (sessions and a lost exit or DNS too) |
| `TRUSTED_PROXIES` | *(none)* | Reverse proxies whose `X-Forwarded-For` names the client (IPs or CIDRs, comma-separated) |

**Deployment.**

| Variable | Default | Description |
|----------|---------|-------------|
| `NGINX_PORT` | `80` | Port nginx listens on inside the container |
| `WAN_IF` | *(auto)* | Outbound interface for NAT and forwarding; detected from the default route |
| `AWG_LOG_FILE` | `/var/log/amnezia/amneziawg-go.log` | Where the daemon's log goes |

Retired, ignored with a warning: `API_TOKEN`, `AUTO_START_SERVERS`, `ALLOWED_ORIGINS`,
`DEFAULT_MTU`, `DEFAULT_SUBNET`, `DEFAULT_PORT`, `DEFAULT_DNS`, `ENABLE_NAT`,
`BLOCK_LAN_CIDRS` (a new server starts from your newest one). `SYS_MODULE` is not
needed: the daemon runs in userspace.

### Docker Compose

```yaml
services:
  amnezia-web-ui:
    image: stalker1211/amneziawg15-web-ui:latest
    container_name: amnezia-web-ui
    ports:
      - "8080:80/tcp"
      - "51820:51820/udp"
    volumes:
      - amnezia-data:/etc/amnezia
    cap_add:
      - NET_ADMIN
    devices:
      - /dev/net/tun
    sysctls:
      - net.ipv4.ip_forward=1
      - net.ipv4.conf.all.src_valid_mark=1
    restart: unless-stopped
volumes:
  amnezia-data:
```

### Local build

`./run.sh` builds the image and (re)starts a local container. `BUILD=0` skips the
build, `INTERACTIVE=1` runs it in the foreground, `ENTRYPOINT=/bin/sh INTERACTIVE=1`
gives a shell.

## 🔍 Logs, backup and debugging

```bash
# Web UI, nginx, supervisord and the Activity events, together
docker logs -f amnezia-web-ui
docker logs amnezia-web-ui 2>&1 | grep -E ' (ERROR|WARNING) |\[(error|warn)\]| (error|warning) [0-9]{3} '

# The AWG daemon's log (also the AWG Logs icon on a card)
docker exec amnezia-web-ui tail -f /var/log/amnezia/amneziawg-go.log

# Backup: config plus every generated .conf
docker cp amnezia-web-ui:/etc/amnezia ./amnezia-backup/

# Live VPN state, straight from the daemon
docker exec amnezia-web-ui awg show
docker exec amnezia-web-ui awg showconf wg-<server-id>

# Health and firewall checks
docker inspect -f '{{range .State.Health.Log}}{{.Output}}{{end}}' amnezia-web-ui   # why unhealthy
curl -u admin:pass http://localhost:8080/api/system/status
curl -u admin:pass "http://localhost:8080/api/system/iptables-test?server_id=<server-id>"
```

Server ids are 6 characters (e.g. `a1b2c3`); the interface is `wg-<id>`. To restore,
put `/etc/amnezia` back and restart the container: the servers that were running come
back up. The backup holds the settings, the Telegram bot's token among them, and the hashed
sign-in too. `web_activity.jsonl` and `web_state.json` hold your clients' IP addresses, and the first the
user names typed at failed sign-ins, where a password lands now and then; without them the panel
starts with an empty Activity and empty graphs. `web_tickets.json` signs nobody in by itself (it holds
hashes), but an older copy of it brings back sign-ins that you ended since: change the password after
restoring one. In the same way an older `passkeys.json` brings back passkeys that you removed: look at the list.

## 📝 Logging

Everything but the AWG daemon's log goes to the container's output, so `docker logs`
(and Promtail/Loki) see it all: the web UI, nginx, supervisord and the Activity events.
Both levels are in **⚙ → Logging**.

**AWG daemon** (`amneziawg-go`): `off`, `error` (the default) or `debug`, which adds
every handshake and "Received message with unknown type" (a client with outdated
parameters, or a scanner). Read when a server starts, so the drawer offers to restart
the running ones. `AWG_LOG_LEVEL` (`verbose` = `debug`, `silent` = `off`); the file is
`AWG_LOG_FILE`. Shown per server by the **AWG Logs** icon on its card.

**Web UI**: `ERROR`/`WARNING`/`INFO` (default)/`DEBUG`, applied at once. `LOG_LEVEL`.

```
2026-08-07 17:49:02 INFO    [services.amnezia_manager] Server myvpn started successfully
```

**nginx**: one line per request, its level from the status (`error` 5xx, `warning`
other 4xx, `debug` the rest and what anybody can cause: 401, 413 and 429). Which requests
are logged follows the Web UI level:

| Web panel level | Requests logged |
|---|---|
| Debug | every request |
| Info, Warnings | the failed ones: 4xx (but 401, 413 and 429) and 5xx |
| Errors | 5xx |

`/static/` and the health check's `/status` are never logged. nginx's own warnings and
errors follow in its format, and stay in `/var/log/nginx/error.log` too, which the panel
empties past 10 MB.

```
2026-10-05T18:04:21+00:00 debug 200 POST /api/servers/a1b2c3/stop 192.168.1.50 bytes=21
2026-10-05T18:04:21+00:00 debug 200 GET /api/servers 192.168.1.60 user=admin bytes=5120
2026/10/05 18:04:21 [error] 41#41: *11 user "admin": password mismatch, client: 192.168.1.50, ...
```

`user=` is there when the request came with a password, as a script's does, and not for somebody signed in on
the page.

**Behind a reverse proxy**, every request comes from the proxy's address. List it in
**⚙ → Access → Trusted proxies** (`TRUSTED_PROXIES`) and nginx takes the client from
`X-Forwarded-For`. Trust only proxies that set that header themselves. Saving reloads
nginx; an open page reconnects within ~10 s.

**supervisord**: process starts and exits. `reaped unknown pid … (exit status 0)` is a
daemon ending when its server stops.

Docker keeps a container's output unbounded unless told otherwise (about a hundred
lines a day besides the events); `--log-opt max-size=10m --log-opt max-file=3` caps it.

**Activity events**: one JSON line each, `"src": "awg-webui"`, with a `level`: `error`
for `health.problem`; `warning` for `auth.fail`, `egress.change`, `public_ip.change`, `client.old_config`,
`client.maybe_blocked` and `client.country` (so a Loki alert can catch a device that cannot
connect, or a leaked config);
`info` for the rest.

```
{"src": "awg-webui", "level": "info", "seq": 42, "ts": "2026-10-02T19:32:52Z", "kind": "change", "event": "client.params", "server_id": "abc123", "server": "home", "client_id": "cl1", "client": "iphone", "detail": {"changes": [{"field": "MTU", "old": 1420, "new": 1380}]}}
```

In Grafana: `{container="..."} | json | src="awg-webui"`.

<details>
<summary>Promtail: plain lines with a <code>level</code> label, for the events and the rest of the log</summary>

Each event as a plain line:

```
awg-webui client.offline server="home" client="iphone" duration=0h50m down=670.70MiB up=21.06MiB
```

```yaml
pipeline_stages:
  - docker: {}
  - json: { expressions: { src: src, level: level, event: event, server: server, client: client, detail: detail, ts: ts } }
  - labels: { src: }
  - match:
      selector: '{src="awg-webui"}'
      stages:
        - labels: { level: }
        - timestamp: { source: ts, format: RFC3339 }
        - template:
            source: message
            template: |-
              awg-webui {{ .event }}
              {{- with .server }} server={{ printf "%q" . }}{{ end }}
              {{- with .client }} client={{ printf "%q" . }}{{ end }}
              {{- $d := .detail | fromJson }}
              {{- if eq .event "client.online" }} endpoint={{ $d.endpoint }} country={{ $d.country }}{{ end }}
              {{- if eq .event "client.offline" }} duration={{ printf "%dh%02dm" (div $d.duration_s 3600) (mod (div $d.duration_s 60) 60) }} down={{ printf "%.2fMiB" (divf $d.sent_bytes 1048576) }} up={{ printf "%.2fMiB" (divf $d.received_bytes 1048576) }}{{ end }}
        - output: { source: message }
```

`down`/`up` are the device's (`sent_bytes` is the server's tx). Keep Promtail's
`positions.filename` on persistent storage, or a lost one re-reads the whole log.

The other lines take the same shape (`webui [services.amnezia_manager] Server myvpn
stopped successfully`) with a second `match` after the first (the regex has no `$`: the
`docker` stage leaves the newline on):

```yaml
  - match:
      selector: '{container="amnezia-web-ui"} |~ "^\\d{4}[-/]\\d\\d[-/]\\d\\d[ T]\\d\\d:"'
      stages:
        - regex:
            expression: '^(?:\d{4}-\d\d-\d\d \d\d:\d\d:\d\d (?P<py_lvl>[A-Z]+) +(?P<py_msg>.*)|\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+ (?P<sv_lvl>[A-Z]+) (?P<sv_msg>.*)|\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[(?P<ng_lvl>[a-z]+)\] \d+#\d+: (?:\*\d+ )?(?P<ng_msg>.*)|\d{4}-\d\d-\d\dT\S+ (?P<ac_lvl>[a-z]+) (?P<ac_msg>.*))'
        - template:
            source: src
            template: '{{ if .py_lvl }}webui{{ else if .sv_lvl }}supervisord{{ else if or .ng_lvl .ac_lvl }}nginx{{ end }}'
        - template:
            source: level
            template: >-
              {{- $l := lower (or .py_lvl .sv_lvl .ng_lvl .ac_lvl) -}}
              {{- if hasPrefix "warn" $l }}warning
              {{- else if hasPrefix "err" $l }}error
              {{- else if has $l (list "crit" "critical" "alert" "emerg") }}critical
              {{- else if hasPrefix "deb" $l }}debug
              {{- else if eq $l "notice" }}info
              {{- else }}{{ $l }}{{ end -}}
        - template:
            source: message
            template: '{{ .src }} {{ or .py_msg .sv_msg .ng_msg .ac_msg }}'
        - labels: { src: , level: }
        - output: { source: message }
```

</details>

## 🔧 API Endpoints

Every `/api/*` route needs a sign-in ([Security](#security)); the web UI listens on 127.0.0.1 only, so
nothing reaches it around nginx. Scripts send the user name and the password with each request (HTTP Basic
Auth): `curl -u` does. A refusal does not ask for them, so a tool that waits to be asked has to be told to
send them (`wget --auth-no-challenge`). `/api/summary` takes only the monitor sign-in. **Mutating requests
must send `Content-Type: application/json`** (`415` otherwise): this stops another site's page from driving
the API as you.

`401` is no sign-in or a wrong one, `403` a panel that has no password yet, `429` too many requests with a password
at once (100, then 5 a second from an address).

<details>
<summary>All endpoints</summary>

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/servers` | everything the page shows: servers with live status, their clients and each client's traffic (bytes and bit/s over the last 5 s, endpoint, handshake age, `diagnosis`), and a running server's `totals` since its interface came up (`received_bytes`, `sent_bytes`, `since`) |
| GET | `/api/summary` | for a dashboard, with the monitor sign-in only: `{"health": {"checked_at", "problems"}, "servers": [...]}`. `health` is what the last `/status` found (`checked_at` null before the first check, about a minute after a start). The servers and clients are named and shaped as in `/api/servers`, with `should_run` (false: stopped in the panel) and without any key or obfuscation parameter; a `diagnosis` leaves out its `device` and `server` |
| GET | `/api/events` | live updates, a Server-Sent Events stream: `traffic_update` (every 5 s per running server: its time `at`, the same per-client shape as `traffic` above, and its `totals`), `server_status` (after a start or stop), `activity` (each new event, as in `/api/activity`), `ping` (every 15 s when idle) |
| GET | `/api/activity` | the newest 1000 Activity events: `{"events": [...newest first], "since": "<how far back they reach>"}` |
| GET | `/api/geo/<ip>` | where a public address is and who holds it: `{"ip", "place", "country_code", "owner"}` (GeoIP's cache or one lookup) |
| GET | `/api/servers/<id>/traffic?range=1h\|6h\|24h\|7d` | the traffic history per client, in bit/s: every 5 s for `1h` (the default), per minute for `6h` and `24h`, per hour for `7d`; `null` where there is no data; totals in bytes; `since`, how far back the history reaches |
| POST | `/api/servers` | create (`name` required; `protocol`, `port`, `subnet`, `mtu`, `dns`, `endpoint_host`, `auto_start`, `enable_nat`, `block_lan_cidrs`, `connection_analyzer`, `transport_params`, `client_defaults`) |
| DELETE | `/api/servers/<id>` | delete server and its clients |
| POST | `/api/servers/<id>/start` \| `/stop` | bring the interface up/down |
| GET | `/api/servers/<id>/info` | summary (status, keys, params, client count) |
| GET | `/api/servers/<id>/config` \| `/config/download` | the generated `.conf` |
| POST | `/api/servers/<id>/transport-params` | protocol + S1–S4 / H1–H4 / `HeaderProtectionKey` / AWG 3.1 toggles; restarts if running |
| POST | `/api/servers/<id>/networking` | NAT / LAN-block / `connection_analyzer`; a NAT or LAN change reapplies iptables and, on a running server, re-checks the egress |
| POST | `/api/servers/<id>/rename` | `{"name": "..."}` |
| POST | `/api/servers/<id>/endpoint-host` | `{"endpoint_host": "vpn.example.com"}`: what client configs dial (empty: the detected IP) |
| POST | `/api/servers/<id>/dns` | `{"dns": "1.1.1.1, 9.9.9.9"}`: the DNS servers in the client configs; no restart |
| POST | `/api/servers/<id>/egress-ip` | probe the server's outbound IP and its DNS (also done by itself after a start or a networking change, and on the `IP_CHECK` schedule) |
| POST | `/api/servers/<id>/clients` | add (`name`, optional `client_params`, `copy_from_client_id`, `allowed_ips`) |
| DELETE | `/api/servers/<id>/clients/<cid>` | delete client |
| GET | `/api/servers/<id>/clients/<cid>/config` | download client `.conf` |
| GET | `/api/servers/<id>/clients/<cid>/config-both` | JSON: clean + commented, for QR |
| POST | `/api/servers/<id>/clients/<cid>/client-params` | update Jc/Jmin/Jmax, I1–I5, AWG 3.x timings, and optionally `allowed_ips` |
| POST | `/api/servers/<id>/clients/<cid>/rename` \| `/suspend` | rename, or toggle access |
| POST | `/api/servers/<id>/clients/<cid>/new-keys` | a new key pair and preshared key, everything else kept; `"applied": false` when the running server did not take them (the old config still works) |
| POST | `/api/servers/<id>/clients/<cid>/country-warning` | `{"on": true, "countries": ["DE", "NL"]}` (ISO 3166-1 codes; a part left out stays): an Activity warning when the client connects from another country; its config does not change |
| POST | `/api/servers/<id>/clients/<cid>/issued` | record that the current config was handed to the device (clears `config_outdated`) |
| POST | `/api/logout` | signs this browser out |
| GET | `/api/signins` | who is signed in on the page: browser, address, since when, last used |
| POST | `/api/signins/end` | `{"password", "id"}` ends one of them |
| GET | `/api/passkeys` | the passkeys: where each is kept, the browser it was added in, the name it is for, since when, last used and from where |
| POST | `/api/passkeys/end` | `{"password", "id"}` removes one of them |
| GET | `/api/settings` | panel settings: values, where each comes from (`env`, `panel`, `default`), the sign-in's state, versions |
| POST | `/api/settings` | one of three: `{"settings": {...}}`; `{"access": {"current_password", "user", "password"}}`, the user name, the password or both, or `{"access": {"remove": true, "passkey"}}`, no password; `{"monitor": {...}}`: `{"current_password", "password"}` switches the monitor sign-in on (`current_password` is the main one), `{"enabled": false}` off. Nothing applies unless all of it is valid |
| POST | `/api/settings/restart-servers` | restart the running servers (a new daemon log level) |
| POST | `/api/settings/geoip-test` | `{"provider"}`: ask a GeoIP provider, as typed, where the public IP is (once, no fallback; saves nothing) |
| POST | `/api/settings/telegram-test` | `{"token", "chat"}`, each the stored one when left out: one message, or with an empty chat the chats that wrote to the bot; saves nothing |
| POST | `/api/generate` | random parameters for a protocol: `{"protocol", "mtu"}` → `{"transport_params", "client_defaults"}`; with `{"signature_profile", "server_id", "host"}` also I1–I5 in a shape; saves nothing |
| POST | `/api/validate` | dry-run a form: `{"server": {...}}`, `{"server_id", "protocol", "transport_params", "endpoint_host", "dns"}` or `{"server_id", "client_params", "allowed_ips"}` → `{"errors", "warnings"}` (a transport change also gets the re-import counts) |
| GET | `/api/system/status` | health, counts, public IP and its last check, the running build |
| GET | `/api/system/awg-log` | tail the daemon log (`?interface=&lines=`) |
| POST | `/api/system/refresh-ip` | re-detect the public IP (`502`, nothing changed, when detection fails) |
| GET | `/api/system/iptables-test` | a server's firewall rules as they are now (`?server_id=`), as its own **⚙ → Networking → Firewall rules** shows them |
| GET | `/status` | container uptime, plain text (localhost only); a 503 with a line per problem — a server that should be running but is down, a running server whose peers differ from its clients, or whose firewall rules differ from its switches — which the Docker health check turns into `unhealthy` |

</details>

```bash
curl -u admin:pass -H 'Content-Type: application/json' \
  -d '{"name":"My VPN","protocol":"AWG 3.0","subnet":"10.10.0.0/24","port":51820}' \
  http://localhost:8080/api/servers
```

## 🏗️ Architecture

One container, three kinds of process under supervisord: **nginx** (lets in who has signed in,
reverse proxy), the **Flask web UI** (127.0.0.1:5000), and one **`amneziawg-go`**
daemon per server. State lives in `/etc/amnezia/web_config.json`; the WireGuard
`.conf` files under `/etc/amnezia/amneziawg/` are generated from it, never parsed back.
Beside it `web_activity.jsonl` keeps the Activity events, a line each, and `web_state.json` the
traffic history and each client's Last seen, written once an hour and when the container stops.
`web_tickets.json` holds who is signed in, `passkeys.json` the passkeys' public keys.

```
web-ui/
├── app.py          Flask entrypoint
├── core/           request guards, live updates, settings, logging
├── routes/         the /api routes
├── services/       the manager, traffic history, Activity, Connection analyzer
├── templates/      page shell
└── static/js/      the page: state, forms, dialogs, charts
```

## Support

No support is provided and no regular updates are planned. Issues may be fixed if time
permits.
