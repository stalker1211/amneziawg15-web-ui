# CHANGELOG

## Version 2.15.6 (2026-12-29)

No device has to re-import its config.

- **Firewall rules are in each server's own ⚙ → Networking**, under NAT and Block LAN, which make them; they were in the
  panel's ⚙ → About. One line says "9 of 9 in place" and unfolds them in columns, with the verdicts in colour; hover the
  line for the whole list as iptables has it, or a row for its own line. They are read again after each switch, and a
  wrong count opens by itself.
- A server's settings: even lines in the Overview, and a shorter notice over Protocol and transport.

## Version 2.15.5 (2026-12-29)

Passkeys. No device has to re-import its config; the password and the sign-ins stay. There is no 2.15.4.

- **Sign in with a passkey**: Face ID, Touch ID or the device's PIN in place of the password. It needs the panel's https
  name; over plain `http://` the password alone signs in, since browsers have no passkeys there.
- **⚙ → Access → Passkeys**: *Add a passkey*, and the list: where each is kept (Apple Passwords, Windows Hello and
  others), the address and the time of its last sign-in, and an × that removes it.
- **Where a passkey has worked** in a browser, the sign-in page shows it alone, with "Use the password instead" under it.
- **A passkey does in ⚙'s dialogs too**, for ending a sign-in and for adding or removing a passkey. *Change password* and
  the monitor sign-in still ask for the password.
- **A new password** signs the other browsers out and leaves the passkeys.
- Activity and Telegram say when a passkey was added or removed. A sign-in's tip says where it was signed in from.
- **Live updates** that opened just as their sign-in ended could go on for up to a day; they end now.
- **A new server's subnet cannot cut the panel off.** One that contains the address you open the panel from, or that
  overlaps the container's own network, is refused with the reason. Servers you already have are left as they are.

## Version 2.15.3 (2026-12-29)

No device has to re-import its config.

- **Events** in the Traffic dialog shows or hides the event marks on the graph. On by default; the browser
  remembers it.

## Version 2.15.2 (2026-12-29)

No device has to re-import its config.

- **Traffic every 5 s** instead of 7, on the page, in the 1 h graph and in `traffic_update`.
- **Old config and Maybe blocked come sooner**, by about a quarter: the Connection analyzer looks at each reading.
- The graphs in a client's and a server's tip are a little narrower.

## Version 2.15.1 (2026-12-29)

No device has to re-import its config.

- **7 days in the Traffic dialog**, beside 1 h, 6 h and 24 h: a point per hour, the busiest hour, and when each
  client was online. After the update it starts with the day the panel already has and fills up over the week.
- **The traffic history is saved once an hour** as well as when the container stops, so a crash or a power cut takes
  at most the last hour of it. Until now it took everything since the last clean stop.
- The graphs in a client's and a server's tip are wider.
- `GET /api/servers/<id>/traffic` takes `range=7d`, and its `since` reaches back up to 7 days.

## Version 2.14.10 (2026-12-28)

The sign-in's code is in files of its own, so that another panel can use it. Nothing changes in the panel, and no
device has to re-import its config.

## Version 2.14.9 (2026-12-28)

A sign-in page in place of the browser's own prompt, which iPhone and iPad could not fill. No device has to
re-import its config.

### Before you update
- **A panel still on `changeme` opens nothing until you choose a password.** Its page asks for one, with no sign-in
  before it; until then the API answers `403`. The VPN runs on. If `NGINX_PASSWORD` sets `changeme`, give the variable
  a new value: the page only says so. Any other password goes on working.
- **No proxy is trusted until you name it.** With one in front, add its address in ⚙ → Access → Trusted proxies
  (`TRUSTED_PROXIES`), or the logs and the limits on guessing see only the proxy's. Until now Docker's default bridge
  (`172.17.0.0/16`) was trusted, and with it whoever came through its gateway.
- **Scripts go on working** when they send the password themselves (`curl -u`). A tool that waits to be asked for it
  has to be told to send it: `wget --auth-no-challenge`. More than 100 requests at once, then 5 a second, get a `429`.
  One that changes the user name or the password sends that alone: `POST /api/settings` takes no settings beside it.
- A browser that is signed in the old way stays in until it is closed, *Sign out* or not.

### Signing in
- **A page, for people.** Password managers fill it, on iPhone and iPad too, and offer a strong password where a
  new one is asked for.
- **A new panel asks for a password as it is first opened**, in place of `admin` / `changeme`. You then sign in as
  `admin`, or as `NGINX_USER` says.
- **A sign-in lasts 30 days**, or 14 without use, and over restarts and updates. A changed password or user name ends
  every other one.
- **Who is signed in** is in ⚙ → Access: this browser first, then the others, each with its address and flag, since
  when and last used; the tooltip says when it ends. *Sign out* is for this one, an × for any other.
- A sign-in, a sign-out and an ended sign-in are in Activity, beside the failed ones, and in Telegram with
  *Everything*.

### Security
- **Guessing a password is slowed**: on the page 5 tries at once and 10 a minute from an address, 100 and 5 a second
  for scripts, 10 a minute in the panel's own dialogs. An IPv6 visitor counts by its /64 network.
- **A new password** has 8 characters or more, as before, and is none of those that anybody tries first.
- Over https the cookie is marked for https alone. Over http the page says that the connection is not encrypted.
- No answer of the API is kept in the browser's cache: some hold private keys.
- Two headers are tighter: `Cross-Origin-Opener-Policy`, and `base-uri 'none'` and `form-action` in the
  Content-Security-Policy.

### Logs
- nginx's request lines have `user=` only for a request with a password. Those of a `429` and a `413` are at *Debug*.
- nginx's error log inside the container is emptied past 10 MB. Nothing did, and anybody could fill the disk with it.
- With no password stored, as after `.htpasswd` was deleted, the log says that nobody can sign in, and the way out.

### Fixes
- With a second line in `.htpasswd`, `NGINX_PASSWORD` lets the panel's own user back in. It went to the other one.
- A hash in `.htpasswd` with `rounds=`, or a name that is not UTF-8, no longer keeps the panel from starting.

## Version 2.14.8 (2026-12-27)

A review of the whole backend and of the page's scripts, and the fixes to what it found. No device that connects
today has to re-import its config.

### Security
- **Nobody without the password can forge a line in the log any more.** A request for a missing file under
  `/static/`, which asks for no sign-in, could put a line of its own into nginx's error log: a failed
  sign-in that never was, in Activity and Telegram, and enough of them pushed the real events out.
- **A server that does not stop keeps its firewall rules.** They went first, so when the stop failed it ran
  on without NAT and without *Block private LAN ranges*.
- Rules are removed by their tag, so none stays behind after the container's network or the panel's port
  changed. A rule that cannot be added is logged.

### Clients
- **An emptied field is the default again.** Clearing a timer, the padding or Jc, Jmin or Jmax in a client's
  settings said "saved" and kept the old value.
- **Old config and Maybe blocked are judged anew** when the client was re-imported but is still blocked, and
  when the server's parameters change. With one config on two devices, of which one was re-imported, the
  alert came every two minutes; now once.
- AllowedIPs takes no address with a scope id (`fe80::1%eth0`), which no device can use.
- Clients of a server from before 1.6 without obfuscation get a config their device can load: it had
  `H1 = 0`.

### Servers
- **Deleting a server that does not stop is refused.** It said "deleted" while the interface ran on. One whose
  daemon had died left its firewall rules behind.
- **A start that fails says so** after creating a server or saving its parameters; the page said "started" or
  "saved".
- A missing or damaged `.conf` is written again at each start.

### When the disk is full
- **The servers come up.** A new public IP or a changed variable kept the panel, and every server, from
  starting.
- **A change that cannot be saved is undone**, and the page says why. The panel went on with it until its
  next restart. A server's `.conf` is no longer emptied.
- `NGINX_PASSWORD` no longer empties the stored sign-in, after which nobody could sign in.

### Alerts, graphs and checks
- **No false health alert** when Docker's check falls into the panel's own restart of a server.
- **The traffic graphs go on when the clock is set back.** They stopped until it had caught up, then drew
  the whole pause as one spike.
- A failed egress check gives the real reason ("timed out"), not "Name has no usable address".
- Telegram that stops for good after an outage says so in the log.
- A user name that starts with `#` and a password over 256 bytes are refused: with either nobody could sign in.
- `scripts/api_status.py --refresh-egress` says when an egress was not refreshed.

### The page, when an answer is late or missing
- **Changing the password brings up no sign-in prompt.** Over anything but a local link the browser asked for
  the new password, and Cancel reloaded the page.
- **The cards stay when the servers cannot be loaded**, and the page asks again by itself. One failed request
  left "Failed to load servers" in their place, beside a green *Live*.
- **One lost request no longer reads as a changed password.** After a change of network the page could reload
  and drop a form being filled in.
- **A Save answered late closes only its own form**, not another one opened since.
- An older answer no longer replaces a newer one: a client just suspended could show as enabled.
- A tab hidden and shown again within two seconds loads what it missed, and an event that comes while the page
  loads is not lost.
- An error no longer turns the public IP into "Not detected".
- The graphs on an open page go on too when the panel's clock is set back.
- *Traffic* draws its chart after a first load that failed, and names the right range over the totals.
- *Activity* says "loading…" while it loads, not "Nothing recorded yet."

### Forms and dialogs
- **Unsaved changes are not lost by accident.** ×, Escape and a click beside ask first, in every form and in
  the dialogs of ⚙; Cancel closes at once. A client's *QR code* button waits until its changes are saved
  or undone: it dropped them and showed the old config.
- **Switching off a client that is online asks first**, as stopping a server does. An offline one is suspended
  at once.
- **A question no longer closes the dialog under it**: Cancel at "Remove the bot?" dropped what was typed there.
- In the dialogs of ⚙ a Save that was refused, or a check without an answer, leaves the button on, as in the
  other forms.
- Notices of a failure start the same way, "Could not …"; for a start, a stop, a delete, a suspend
  and new keys they name the server or client.
- *AWG Logs* stays where you read; at the end of the log it goes on.
- The password dialog is not armed for a moment by the check of what was typed before.
- With the keyboard: Tab stays in an open dialog, and the focus comes back to the button that opened it.

## Version 2.14.7 (2026-12-27)

### Image
- **Go 1.26.12** for the daemon's build, with the newest `golang.org/x/crypto`, `x/net` and `x/sys`.
  The advisories it fixes are in Go's HTTP code, which the daemon does not contain. Servers behave as
  before, and no device has to re-import its config.

## Version 2.14.6 (2026-12-27)

### A restart loses nothing
- **Activity is kept.** The newest 1000 events outlive a restart of the container, an image update and
  a crash, in `web_activity.jsonl` beside `web_config.json`. "To re-import" keeps its reason with them.
- **The traffic graphs go on**, with a gap for the time the panel was down.
- **Last seen and place stay**, for a client that has not connected since its server started. It is
  offline all the same, and `GET /api/summary` has them too.
- **A stop ends the sessions**: Activity has "went offline" for each connected client, with its time and
  traffic, then the servers' start, then the clients as they come back.
- A health problem from before a restart is cleared once it is gone.
- The graphs, Last seen and the end of a session are saved when the container stops, in
  `web_state.json`. After a crash the graphs are from the stop before it.
- Both files hold the clients' IP addresses, so a backup of `/etc/amnezia` has them now. An older image
  ignores them.
- The Traffic and Activity dialogs say since when they reach back.

### Country warning
- **Activity warns when a client connects from a country you did not pick**, which is how a leaked
  config shows. Switch it on in the client's settings, under **Enabled**, and pick the countries: those
  it was seen in come first, and none is picked for you.
- Once for a country, until the client is back in one of yours. It is also a `warning` line in `docker
  logs` (`client.country`) and one of Telegram's *Alerts*.
- It never blocks, and the client's config stays as it is: nothing to re-import. Without GeoIP there is
  no warning, and the row says so.
- `POST /api/servers/<id>/clients/<cid>/country-warning`.

### GeoIP
- **ipinfo.io answers when ipapi.co does not**, so a refusal ("too many requests") no longer leaves the
  page without flags and places. A GeoIP provider of your own is still asked first.
- **A service that refuses is left alone for an hour**: asking on only prolonged it.
- Each source but the last gets one second of a lookup's two; ipapi.co had both.

## Version 2.14.5 (2026-12-26)

### The server card
- **DNS has a line of its own**: the address the clients are given and who really answers it, with
  *Leak*, *Cut off* or *No answer* when something is wrong. It used to show only in a tip.
- **A DNS server that Block private LAN ranges cuts off is a warning**: ⚠ on the server and a row in
  the Attention box. Its clients connect and resolve no name, which the card used to pass as fine.
- **The totals moved beside the graph**, next to the rate now, with the date they count from.
- **The ↻'s tip shows both checks**, the egress and the DNS: through what, the address found with
  its flag, place and owner, and when it is checked next. The words **Egress** and **DNS** have
  their own part of it.
- A place that does not fit loses its country, then its region, instead of taking a second line.
- The graph has a tip with the last hour's peak and average.
- A tip over the totals no longer closes at each update.

### Activity
- **A lost way out is in Activity and in `docker logs`**: "No external access from home" when a
  server's egress check fails after it had worked, "home has external access again" when it is back,
  and the same for its DNS server. Once each, however often it is checked. A server that never had a
  way out says nothing, and the card's mark stays as it is. Not among Telegram's *Alerts*, only in
  *Everything*.
- **An egress check asks a second service when the first fails**, so the card no longer says "No
  external access" while one of them is down. A DNS server that answers only SERVFAIL is *No answer*,
  and one that is silent about Akamai's test name alone no longer is.
- A lost DNS server is checked again after 10 minutes, as a lost exit is.

### Panel settings
- **⚙ is half as long**: a row per setting, with its state or what it does in a few words. The rest is
  in the row's tip or in the dialog that changes it.
- **There is no Save.** A switch or a list applies at once and goes back if the panel refuses it. The
  trusted proxies, the GeoIP provider and the Telegram bot have a dialog each, with their own Save.
- **Telegram**: switching it on without a bot opens the bot's dialog, and it is on once that is saved.
  **Change** replaces the bot or removes it.
- **Firewall rules** are a line per server with its count, and Show opens them. A server whose count is
  wrong opens by itself.

### Server settings
- **A server's DNS can be changed.** It could only be set when the server was created, so a DNS server
  cut off by Block private LAN ranges stayed cut off. Nothing restarts; the clients re-import. Also
  `POST /api/servers/<id>/dns`.
- NAT, Block private LAN ranges and the connection analyzer apply at once, without Save.
- The drawer is a fifth shorter: the overview takes three lines.
- **What is changed and not saved is purple**, here and in a client's settings, until it is saved or
  put back.

### Client settings
- **What a client takes from its server is on top**, grey with a lock: it is changed on the server.
- The signature packets stay folded and say how many are set.
- Add client and New server no longer open with a red box about the missing name.

### Fields
- **Every field is one box with its name inside**, so the boxes of a form line up. Names, values and
  buttons have one size, and what a machine reads is in the fixed-width font.
- **The sections' titles stand out**: larger and in the text's colour, in every form.

### Fixed
- A second press of Create or Save while the first was being saved made two clients.
- Two changes of a server's NAT or Block LAN at the same moment doubled its firewall rules, and the
  container turned unhealthy.
- Switching the GeoIP lookups off left the flags and places on the page until a reload.
- A Telegram Test that went through did not clear the refusal ⚙ was showing.
- An endpoint host that could not be written to disk was refused, and used until a restart.
- Of two checks of a server at the same moment the older could win, and a clock set back held up
  every check until it caught up.

## Version 2.14.2 (2026-12-25)

- **"new version, reload"** beside the build label, when the panel runs another build than the
  open page's; a click loads the page again. A page open on 2.14.1 or older does not know it yet:
  reload it once after this upgrade.
- **⚙ → Telegram is one switch.** Off, there is nothing under it. On without a bot, it asks for the
  token, the chat and what to send; with one, a line says where it sends and when it last did,
  beside Test and **Change bot**, which opens the token and the chat again, with Remove bot and
  Cancel. Switched off, the bot is kept for the next time. Stored settings and the `TELEGRAM_*`
  variables work as before.
- Switched off and on, Telegram tries again after a refusal (a blocked bot, a wrong chat).
- A second click on ⚙ no longer opens a drawer that cannot save.

## Version 2.14.1 (2026-12-25)

- **A "To re-import" warning says why**: the public IP and its old and new address, the endpoint
  host, the transport parameters, the client's own parameters or new keys, and when. It used to
  say only that the config had changed. After a restart that emptied Activity it still does.
- Several public IP changes count as one there and in the Re-import tip, from the address the
  config was handed out with to today's, and as none once that address is back.

## Version 2.14 (2026-12-25)

### New keys for a client
- **⋯ → New keys**, for a leaked config or a lost phone: the client gets a new key pair and
  preshared key, and its old config stops working at once. Its name, address, AllowedIPs,
  parameters and traffic history stay. The QR of the new config opens by itself.
- The old config still shows what all the server's clients share: its address, S and H values
  and any header protection key. Only new transport parameters replace those.

### Telegram messages
- **⚙ → Telegram sends Activity events to one chat**, through a bot of your own: nothing,
  alerts (health problems, a new public or egress IP, Old config, Maybe blocked, failed
  sign-ins, and their end), changes too, or everything. The default is alerts, and nothing is
  sent without a token and a chat, so an upgrade sends nothing.
- Events of the same few seconds come as one message. Without a network they wait and go out
  later with their time, up to 200; a restart of the container loses what was waiting.
- **Test** sends one message with the fields as typed; without a chat it lists the chats that
  wrote to the bot, to pick from.
- The token is kept with the servers' keys and never shown again, in the panel or in a log.
  It only sends: the bot takes no commands. The names of servers and clients, their IPs and
  what was changed go to Telegram; S and H parameters go by name only.
- New variables: `TELEGRAM_TOKEN`, `TELEGRAM_CHAT`, `TELEGRAM_EVENTS`.

### The DNS check
- **Each egress check also asks which resolver answers the clients' DNS server**, from the
  tunnel's own address; ↻'s tip on the card says who it is. It asks one question for
  whoami.ds.akahelp.net (Akamai), and never more often than the egress is checked.
- **A "DNS leak" pill** on the card when the traffic exits elsewhere but the names are looked up
  by the public IP's own provider (without GeoIP, only when it is the public IP itself). A
  device or a browser with its own DNS (DoH) is not seen.
- **New server warns about a private DNS address with Block private LAN ranges on**: the clients
  would connect, and no name would resolve.

### The Traffic dialog
- **Events are marked on the graph**: a server's start, stop, transport and networking changes,
  a new egress or public IP, a health problem, Old config and Maybe blocked. Each is a dashed
  line under Activity's badge, and the readout beside it says what happened. With a client
  picked, its suspend, resume, parameter changes and new keys too.

### The QR dialog
- **The line under the code names the app version that reads it**: AmneziaVPN 4.8.12.9 for
  AWG 2.0, 5.0.0.5 for 3.0, 5.0.1.5 for 3.1, or an AmneziaWG app that supports the protocol.

### Documentation
- The README has a short list for a device that does not connect.

## Version 2.13.2 (2026-12-24)

### Touch
- **On an iPad or a phone, a tap shows the tip first.** A server's or client's name, the
  Old config, Maybe blocked and Re-import pills and a card's last line show their tip on the
  first tap, which says what a second one does ("tap again: settings"). Buttons, icons,
  switches and ↻ still act at once, and so do a mouse and a keyboard.
- **A form opens without the cursor in a field**, so an iPad shows its keyboard bar only once
  you tap one. Tab goes to the first control.

### Tips
- **Colour where it means something**: ↓ and ↑ as in the graphs, a warning's and a failure's
  words, and the handshake's own symbol in its tip.
- **To re-import** lists only changes that are in the client's config. It also named NAT and
  LAN changes, and a new public IP where clients dial an endpoint host.

### The main page
- **A card's last line and its tip repeat Activity**: the same icon, words and time.

### Fixes
- A slow scheduled egress check no longer replaces the result of a newer one, such as the one
  after a NAT change.
- A scheduled IP check no longer redraws the page over a name being edited.

## Version 2.13.1 (2026-12-24)

### The main page
- **A server's actions are icons on its line**: Settings, Traffic, Activity, AWG Logs and Full
  config; ⋯ keeps Rename and Delete, and on a phone the rest too. A stopped server has a
  **Start** button. A client's ⋯ menu starts with **Settings**, as a server's.
- **Each server's head has its own ground**, + Client is violet, and Total's arrows are in the
  graphs' colours.
- **A card's last line is the newest event** of that server, with its last alert beside it when
  that is older. It used to show alerts only.
- **Last seen** says how long a client is online and, under it, how old its last handshake is:
  green up to 3 minutes, yellow to 5, grey after.
- **A stopped server's clients are folded** into one line; press it to see them.
- **New server is in the header**, and the status strip is four even cells: one row on a tablet,
  two by two on a phone.
- **The table starts at 1000 px** (it was 1100), and Traffic and Egress stay side by side on a
  tablet.
- **The QR dialog has a row per thing to hand out**: Config, vpn:// link and QR image, with
  Show, Copy and Download in columns.

### IP checks on a schedule
- **The public IP and each running server's egress are checked every 6 hours**, or as often as
  **⚙ → Privacy → Check public and egress IPs** says (off, 15 minutes to a day; `IP_CHECK`).
  A failed check is tried again after 10 minutes.
- **A new public IP is used at once** in the client configs, and is an event in Activity. Until
  now it took a press of ↻, so a changed one could go unseen.
- **Each ↻ shows how its last check went**: green, yellow (overdue), red (failed), grey (never).
  Its tip has the time, the owner, the IP before and the next check.
- **⚙ → Privacy** says plainly what its switch hides (each IP's country, city and owner, never
  the IPs or their checks); with it off, the GeoIP provider is greyed out.

### Tips
- **One format**: a bold first line, then what the page does not show. A client's and a
  server's (the name, the dot or the mark) have the last 24 hours: totals, a graph and, for a
  client, when it was online, with its IP, city and provider. Others: the last seven events, a graph's peak and average, what
  changed since a config was handed out, what an Old config differs in.
- Tips that only repeated the page are gone.

### Activity
- **The Health filter also lists Old config, Maybe blocked and recoveries.**

## Version 2.12.3 (2026-12-23)

- **A client's row has two lines at the same height**: the address under the name, the
  place under the IP it connects from, upload under download, with the arrows in the
  graphs' colours. Long names and places fit; on a tablet or a phone a long place wraps
  instead of being cut.

## Version 2.12.2 (2026-12-23)

- **A roomier main page**, between 2.11 and 2.12: a server's facts are on their own line
  under its name, a client's row is taller with larger text, and the page is a little
  wider, so longer client names fit.
- **Traffic and Egress are equally wide.** The place of the egress address shows in full;
  how long ago it was checked is at the end of the Total line (not on a phone), and when
  and through which service in the place's tip.

## Version 2.12.1 (2026-12-23)

- **A client's config as a `vpn://` link**, to paste into AmneziaVPN: **Copy vpn:// link** in
  the QR dialog, which also shows the link as text for a browser that blocks the
  clipboard. Proposed by [freekspb](https://github.com/freekspb).

## Version 2.12 (2026-12-23)

### A denser main page
- **One line per thing.** A server's card is two rows and its clients a table with one line
  each: name and address, where from, last handshake, traffic now, totals. On a tablet a
  client takes two lines, on a phone three. The status strip and New server share a row.
- **A name opens its settings.** Click a server's name for its settings and a client's for
  its parameters; the ⋯ menus start with the same. The ⚙ on a card and the Edit button on a
  row are gone.
- **The switches moved into those drawers**, on top: Running for a server, Enabled for a
  client. They act at once, without Save. Stopping a server now asks first and names who is
  online.
- **The foot of a card shows only when there was an alert**, and which service checked the
  egress address is in that line's tip.

### Shorter forms
- **Add client asks for a name, New server for a name and a protocol.** A line says what the
  rest will be and follows every change; the rest is under Advanced, which opens by itself
  when something in it needs fixing.
- **A new client's QR code opens right after Create client**, which counts as handing its
  config out.

### Fixes
- Picking another protocol in New server draws a new set of parameters for it, as it was
  meant to; the ones drawn for the first protocol used to stay.
- A server whose restart fails (after a change to its settings, or from ⚙) is no longer
  saved as stopped: the health check reports it as down, and the next boot starts it again.

## Version 2.11 (2026-12-23)

### A sign-in for dashboards
- **A second sign-in that only reads a summary.** Switch it on in **⚙ → Access → Monitor
  sign-in** and give it a password: user `monitor` opens `GET /api/summary` and nothing
  else, so a dashboard no longer holds the sign-in that creates clients and downloads
  their configs. Only a hash is stored; switching it off removes it. `MONITOR_PASSWORD`
  can set it instead. It must differ from the panel's own password.
- **`GET /api/summary`**: the servers and clients as in `/api/servers` (status, traffic,
  egress, a client that cannot connect and why), without any key or obfuscation
  parameter; whether a server that is down should be running; and what the last health
  check found.

## Version 2.10 (2026-12-07)

### A new look
- **Flatter and more compact**, light and dark: new greys, segmented controls, verdict
  pills, inset wells and one focus outline; flat cards; buttons and fields 30 px tall
  with 13 px text; a 24-hour clock and dates without a comma.
- **Addresses coloured by kind:** an Internet address violet with its flag, a private
  one teal. A server's name is now in the text colour, so violet means only "on the
  Internet".

### What needs a look
- **A verdict before each server's name:** ✗ when the server itself is broken (down
  though it should run, or its peers or firewall rules differ from the panel's), ⚠ when
  a client needs a look (an old config, maybe blocked, a config to re-import), ✓ when
  it runs and nothing does, – when stopped. A server that warns or fails gets a border
  in that colour. Its tip lists why.
- **An Attention box at the top** replaces the default-password banner: "1 problem ·
  3 warnings", then a row each (the default password, a health problem, Old config,
  Maybe blocked, to re-import), each with the button that shows it.
- **A server's last alert at the foot of its card** (a client that may be blocked or
  connects again, a health problem or its clearing, an egress change); a click opens its
  Activity.

### Tips
- **Every title shows in the page's own tip**, and on a phone or an iPad too: the first
  tap on a piece of information shows its tip, a second tap or a scroll hides it;
  buttons and switches act at once.
- **Lists as tables:** the servers, the clients online and each server's traffic, from
  the status strip; why a server warns, from its mark.
- **Every Internet address, wherever it shows** (clients, egress, the public IP,
  Activity, the evidence of a device that cannot connect): its flag, its place and who
  holds it, as the GeoIP provider names it (`org`, which ipapi.co and GeoLite2-based
  services send). An address no page data placed is asked once, through `GET /api/geo/<ip>`.
- **The public IP shows its flag** in the status strip.

### Sign-in
- **Change password is its own dialog**, from ⚙ → Access (which shows the user name)
  or from the Attention box: user name, current password, new password and its repeat,
  checked as you type.

## Version 2.9.1 and older

Shortened: what matters when you come from one of them. The full text is in
[CHANGELOG.md at v2.14.7](https://github.com/stalker1211/amneziawg15-web-ui/blob/v2.14.7/CHANGELOG.md).

### 2.9.1 (2026-11-22)
- amneziawg-go `v3.1.20261116`, Go 1.26.11. What `DisableCookies` costs under a flood, measured; it stays off by default.

### 2.9 (2026-11-21)
- **A GeoIP provider of your own** (⚙ → Privacy, `GEOIP_PROVIDER`), with a Test and a line on how it has answered.
- The page's JavaScript is type-checked; `publish_dockerhub.sh --scan-remote` scans a published image.

### 2.8 (2026-10-06)
- **Why a device can't connect** (experimental, off by default per server): *Old config* and *Maybe blocked* on the client's
  row, with the evidence. It needs `CAP_NET_RAW`, which Docker grants by default.

### 2.7 to 2.7.2 (2026-10-02 to 10-05)
- **Activity**: what happened in the panel, in a view, in `docker logs` (`"src": "awg-webui"`, with a level) and at
  `GET /api/activity`.
- **The whole log in `docker logs`**, nginx's request lines by the panel's log level. `/var/log/webui/` and
  `/var/log/supervisor/` are gone.
- **Trusted proxies** (⚙ → Access, `TRUSTED_PROXIES`).
- **Random trailers without packet loss**: Randomize draws equal S1–S4 with the switch on, and the form warns when they
  differ (amneziawg-go#186). A RekeyAfterTime of 180 s or more warns.
- Online means a handshake within 300 s. Every Python package is pinned.

### 2.6 (2026-10-01)
- Server totals beside the graph. **I1–I5 from a shape** (QUIC Initial, DNS query, random), and Generate per group.
- The release checker, `tests/release_check.py`; the build scripts work with a local Docker only.

### 2.5 (2026-10-01)
- **Block LAN keeps a server's clients off the panel too.** It is on by default: a device that opened the panel through its
  tunnel no longer can, until you turn it off for that server.
- **`unhealthy` means a VPN is down or has drifted from the panel**; `docker inspect` names it.
- Retired variables: `ALLOWED_ORIGINS`, `AUTO_START_SERVERS`, `DEFAULT_MTU`, `DEFAULT_SUBNET`, `DEFAULT_PORT`, `DEFAULT_DNS`,
  `ENABLE_NAT`, `BLOCK_LAN_CIDRS`. A new server starts from your newest one.
- **Traffic history and graphs** for 1, 6 and 24 hours; ↓ and ↑ are from the device's side.
- Live updates are Server-Sent Events instead of Socket.IO; `requests` and eleven other packages are gone.
- A server's egress is checked again by itself after a start and a NAT change.

### 2.4 (2026-09-30)
- **Panel settings in ⚙**, stored in `web_config.json`; the sign-in hashed in `/etc/amnezia/.htpasswd`. A set variable pins
  its setting. `API_TOKEN` is gone.
- **The API answered without a password on the container's own address** (macvlan networks); it listens on 127.0.0.1 now.
- Every new server gets its own random parameters. AllowedIPs per client, an endpoint host per server.
- A restart brings back what was running. The daemon's log is `error` by default.
- Fixed: a panel `LOG_LEVEL` hung every server's start; ↻ during an outage wrote a wrong address into every config; stopping
  one server removed a rule the others relied on.

### 2.3 (2026-09-28)
- **Re-import marks** on every device whose config no longer matches. A redesigned page: forms in a side drawer, checked by
  the server as you type.
- Every publish is scanned for CVEs first.

### 2.2, 2.2.1 (2026-09-26, 09-28)
- **No private key in any API answer; no request to other hosts** (Tailwind compiled, libraries served from the image).
- Each client is stored once. Versions come from git tags.

### 2.1 (2026-08-15, updated to 2026-09-26)
- **AWG 3.1**: `RandomTrailers`, `DisableCookies`. iPadOS Safari no longer asks for the password again and again.

### 2.0 (2026-08-07)
- **AWG 3.0**: header protection, content padding, tunable timings. The daemon and the tools must be of the same generation.
- **Security**: no shell in the backend (a command injection through `subnet`), mutating requests must send JSON (CSRF), key
  files are 0600, 85 → 1 known CVEs.
- Fixed: deleting one of two clients with the same name removed both.

### 1.x (to 2026-05-16)
- 1.6: AWG 2.0 (S3/S4, header ranges), suspend and rename. 1.5: the daemon and tools built from source, egress IP per
  server. 1.4: AWG 1.5 (I1–I5), GeoIP, live traffic, NAT and LAN blocking. 1.3: traffic per client, the health check. 1.2: QR
  codes. 1.1: a password. 1.0: the first release.
