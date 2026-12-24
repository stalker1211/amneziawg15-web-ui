// AmneziaWG Web UI - server cards and client rows.
//
// Pure renderers: they take the API payloads and return HTML. Every value goes
// through escapeHtml; buttons and switches name their action in data-action (with
// data-server / data-client), dispatched by AmneziaApp.setupActions. Ids are 6 hex chars
// from the backend, escaped anyway. Traffic reads from the device's side: ↓ download is
// what the server sent it (`sent_*`), ↑ upload what it received; the charts are
// window.Charts (charts.js).
class ServerUi {
    static flag(countryCode) {
        const cc = String(countryCode || '').trim().toUpperCase();
        return /^[A-Z]{2}$/.test(cc)
            ? String.fromCodePoint(0x1F1E6 + (cc.charCodeAt(0) - 65), 0x1F1E6 + (cc.charCodeAt(1) - 65))
            : '';
    }

    // The flag before an address or a place, 4 px from it; nothing without a country.
    static flagHtml(countryCode) {
        const flag = ServerUi.flag(countryCode);
        return flag ? `<span class="mr-1">${flag}</span>` : '';
    }

    // An address's colour by its value, not by where it shows: `addr-lan` (teal) for a
    // private, CGNAT, loopback or link-local one, v4 or v6 (a v4-mapped v6 as its v4);
    // `addr-net` (violet) for any other, a host name included. A port ("[::1]:51820") or
    // a prefix length ("10.8.0.0/24") stays in the text and out of the decision.
    static addrClass(value) {
        const host = ServerUi.hostOf(value);
        const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/);
        if (v4) {
            const [a, b] = [Number(v4[1]), Number(v4[2])];
            const lan = a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
                || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254);
            return lan ? 'addr-lan' : 'addr-net';
        }
        // ::1 however its zeros are written; fc00::/7 (ULA) and fe80::/10 (link-local) by
        // their first group, written in full.
        const lan6 = /^[0:]+:0*1$/.test(host) || /^f[cd][0-9a-f]{2}:/.test(host) || /^fe[89ab][0-9a-f]:/.test(host);
        return host.includes(':') && lan6 ? 'addr-lan' : 'addr-net';
    }

    // The host of an address as written: "[::1]:51820" → "::1", "10.8.0.0/24" → "10.8.0.0",
    // lower-cased, a v4-mapped v6 as its v4.
    static hostOf(value) {
        let host = String(value ?? '').trim();
        host = (host.match(/^\[(.+)\](?::\d+)?$/) || host.match(/^([^:]+):\d+$/) || [null, host])[1];
        return host.replace(/\/\d+$/, '').toLowerCase().replace(/^::ffff:(?=\d+\.)/, '');
    }

    // An address in its colour; `escapeHtml` is the caller's. An Internet IP (not a host
    // name) gets lan-dash's address tip, wherever it shows (AmneziaApp's 'addr' tip: its
    // place and who holds it).
    static addr(value, escapeHtml) {
        const cls = ServerUi.addrClass(value);
        const host = ServerUi.hostOf(value);
        const ip = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || (host.includes(':') && /^[0-9a-f:.]+$/.test(host));
        const tip = cls === 'addr-net' && ip ? ` data-tip="addr" data-addr="${escapeHtml(host)}" title="${escapeHtml(value)}"` : '';
        return `<span class="${cls}"${tip}>${escapeHtml(value ?? '')}</span>`;
    }

    // An address with its country's flag before it, kept on one line.
    static placedAddr(value, safe, countryCode = '') {
        return `<span class="whitespace-nowrap">${ServerUi.flagHtml(countryCode)}${ServerUi.addr(value, safe)}</span>`;
    }

    // "5 min ago" style, for the egress check time.
    static ago(epochSeconds) {
        const ts = Number(epochSeconds);
        if (!Number.isFinite(ts) || ts <= 0) return '';
        const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
        if (s < 45) return 'just now';
        if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
        if (s < 86400) return `${Math.round(s / 3600)} h ago`;
        return `${Math.round(s / 86400)} d ago`;
    }

    static MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

    // "3 Sep 21:15" for when a config was handed out (lan-dash's dates: no comma).
    static stamp(epochSeconds) {
        const ts = Number(epochSeconds);
        if (!Number.isFinite(ts) || ts <= 0) return '';
        const d = new Date(ts * 1000);
        return `${d.getDate()} ${ServerUi.MONTHS[d.getMonth()]} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
    }

    // Byte counts as `awg show` prints them: "0 B", "1.39 MiB".
    static bytes(value) {
        let n = Math.max(0, Number(value) || 0);
        const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
        let unit = 0;
        while (n >= 1024 && unit < units.length - 1) {
            n /= 1024;
            unit += 1;
        }
        return unit === 0 ? `${n} B` : `${n.toFixed(2)} ${units[unit]}`;
    }

    // "57 s ago", "3 min 5 s ago", "2 h 10 min ago", "4 d ago": a handshake's age.
    static since(seconds) {
        const s = Number(seconds);
        if (seconds === null || seconds === undefined || !Number.isFinite(s) || s < 0) return '';
        const part = (big, bigUnit, small, smallUnit) => `${big} ${bigUnit}${small ? ` ${small} ${smallUnit}` : ''} ago`;
        if (s < 60) return `${s} s ago`;
        if (s < 3600) return part(Math.floor(s / 60), 'min', s % 60, 's');
        if (s < 86400) return part(Math.floor(s / 3600), 'h', Math.floor((s % 3600) / 60), 'min');
        return `${Math.floor(s / 86400)} d ago`;
    }

    static isOnline(server, client, clientTraffic, isActive) {
        return server.status === 'running' && !client.suspended && isActive(clientTraffic);
    }

    static renderServersHtml({ servers, escapeHtml, renderServerClients, verdictOf = null, footOf = null }) {
        if (!Array.isArray(servers) || servers.length === 0) {
            return `<p class="rounded-xl border border-dashed border-gray-400 dark:border-[#334155] p-8 text-center text-sm text-gray-700 dark:text-[#bac5d4]">
                No servers yet. Create one with New server.</p>`;
        }
        return servers.map((server) => ServerUi.serverCardHtml({
            server, escapeHtml, renderServerClients,
            verdict: verdictOf ? verdictOf(server) : ServerUi.verdict(server, server.traffic || {}),
            foot: footOf ? footOf(server) : '',
        })).join('');
    }

    // --- a server's verdict, lan-dash's ✓ ⚠ ✗ ---------------------------------------------
    // ✗ only for the server itself: a health problem /status reports for it (from the
    // Activity ring, AmneziaApp.healthProblems). A client's trouble (an old config, maybe
    // blocked, to re-import) makes it ⚠ at most: the server works, the client's row says
    // what is wrong. Otherwise ok while it runs, off when stopped. `items` say why, worst
    // first, each at its own level (an old config stays bad in the tip): {level, name, words, own}.
    static verdict(server, traffic, problems = []) {
        const items = problems.map((p) => ({ level: 'bad', name: 'Health', words: p.line, own: true }));
        (server.clients || []).forEach((c) => {
            const diagnosis = traffic?.[c.id]?.diagnosis?.verdict;
            if (diagnosis === 'old_config') items.push({ level: 'bad', name: c.name, words: 'trying with an old config', own: false });
            if (diagnosis === 'maybe_blocked') items.push({ level: 'warn', name: c.name, words: 'maybe blocked', own: false });
            if (c.config_outdated) items.push({ level: 'warn', name: c.name, words: 'to re-import', own: false });
        });
        items.sort((a, b) => (a.level === b.level ? 0 : a.level === 'bad' ? -1 : 1));
        const level = items.some((i) => i.own) ? 'bad' : items.length ? 'warn'
            : server.status === 'running' ? 'ok' : 'off';
        return { level, items };
    }

    // U+FE0E keeps ⚠ a text glyph in the verdict's colour, not an emoji.
    static GLYPH = { ok: '✓', warn: '⚠\uFE0E', bad: '✗', off: '–' };
    // The mark's colour per level, written out whole: Tailwind builds a component only
    // when its name appears in the source.
    static VMARK = { ok: 'vmark vmark-ok', warn: 'vmark vmark-warn', bad: 'vmark vmark-bad', off: 'vmark vmark-off' };

    // A tip row's swatch per level (Ui.registerTip tables).
    static SWATCH = {
        ok: 'bg-green-500 dark:bg-[#16a34a]',
        warn: 'bg-amber-500 dark:bg-[#f59e0b]',
        bad: 'bg-red-500 dark:bg-[#ef4444]',
        off: 'ring-1 ring-inset ring-gray-400 dark:ring-[#7b8aa1]',
    };

    // The card's own classes: a warning's or a failure's border, else the plain one.
    static cardClass(level) {
        const border = level === 'warn' ? 'card-warn' : level === 'bad' ? 'card-bad' : 'border-gray-400 dark:border-[#334155]';
        return `server-card rounded-xl border bg-white dark:bg-[#1f2937] ${border}`;
    }

    // The mark's title in words (its tip is the table, AmneziaApp's 'verdict' tip).
    static verdictWords(verdict) {
        if (verdict.items.length) return verdict.items.map((i) => `${i.name}: ${i.words}`).join('; ');
        return verdict.level === 'ok' ? 'Running: nothing to look at' : 'Stopped';
    }

    static markAttrs(verdict) {
        return { className: `${ServerUi.VMARK[verdict.level]} text-[15px]`, text: ServerUi.GLYPH[verdict.level], title: ServerUi.verdictWords(verdict) };
    }

    // A card in two rows: the mark, the name (it opens the settings), Running or Stopped and
    // the facts, then + Client and ⋯; under them the last hour's graph, with the egress and
    // the totals beside it. A stopped server has the first row only, and the foot shows only
    // when there was an alert. The switch is in the settings drawer (FormUi.stateSection).
    static serverCardHtml({ server, escapeHtml, renderServerClients, verdict = ServerUi.verdict(server, server.traffic || {}), foot = '' }) {
        const safe = (v) => escapeHtml(v ?? '');
        const icon = window.Ui.icon;
        const id = safe(server.id);
        const running = server.status === 'running';
        const sep = '<span aria-hidden="true" class="text-gray-400 dark:text-[#475569]">·</span>';
        // The Connection analyzer, last: a tap opens the drawer where its switch is (a title
        // shows nothing on a touch screen).
        const analyzer = `Connection analyzer ${server.connection_analyzer ? 'on' : 'off'}`;
        const facts = [
            `<span class="font-medium text-gray-900 dark:text-[#e5e7eb]">${safe(server.protocol || window.Protocols.DEFAULT)}</span>`,
            `<span>UDP <span class="font-mono">${safe(server.port)}</span></span>`,
            ServerUi.addr(server.subnet, safe),
            `<span class="font-mono">${safe(server.interface)}</span>`,
            ...(server.endpoint_host ? [`<span title="Clients dial this host">→ ${ServerUi.addr(server.endpoint_host, safe)}</span>`] : []),
            `<span>NAT ${server.enable_nat ? 'on' : 'off'}</span>`,
            `<span>LAN ${server.block_lan_cidrs ? 'blocked' : 'allowed'}</span>`,
            `<button type="button" data-action="server-settings" data-server="${id}"
                class="inline-flex p-[3px] -m-[3px] rounded-md ${server.connection_analyzer ? 'text-purple-700 dark:text-[#c084fc]' : 'text-gray-500 dark:text-[#7b8aa1]'}"
                title="${analyzer}" aria-label="${analyzer}">${icon('radar', 'w-4 h-4')}</button>`,
        ].join(sep);

        const probe = server.egress_probe && typeof server.egress_probe === 'object' ? server.egress_probe : null;
        let egress = '<span>not checked yet</span>';
        if (probe?.external_ip) {
            const via = probe.service_name || probe.service;
            const cc = String(probe.external_ip_geo_country_code || '').toUpperCase();
            const place = probe.external_ip_geo || cc;
            // When and through what: in the tip, so the place has the line's room; how long ago
            // is at the end of the Total line.
            const at = ServerUi.stamp(probe.checked_at);
            const checked = at ? `Checked ${at}${via ? ` through ${via}` : ''}` : '';
            egress = `${ServerUi.placedAddr(probe.external_ip, safe, cc)}
                <span class="card-city" title="${safe([place, checked].filter(Boolean).join('. '))}">${safe(place || checked)}</span>`;
        } else if (probe) {
            egress = `<span class="text-red-700 dark:text-[#f87171]" title="${safe(probe.error || '')}">No external access</span>`;
        }

        // The last hour of a running server; a click opens the Traffic dialog. AmneziaApp
        // draws the chart and the rates into it (drawTraffic): the chart needs its width.
        const band = running ? `
            <div class="card-band">
                <button type="button" data-action="server-traffic" data-server="${id}" aria-label="Traffic of ${safe(server.name)}: open its history"
                    class="card-graph well text-left transition hover:bg-gray-100 hover:border-gray-400 dark:hover:bg-[#273449] dark:hover:border-[#475569]">
                    <span class="flex flex-col gap-0.5 flex-none">
                        <span class="section-title">Traffic</span>
                        <span class="text-xs text-gray-600 dark:text-[#98a6ba]">last hour</span>
                    </span>
                    <span data-band-plot="${id}" class="flex-1 min-w-0 h-11"></span>
                    <span data-band-now="${id}" class="flex flex-col gap-0.5 flex-none text-xs tabular-nums text-right text-gray-700 dark:text-[#bac5d4]">${ServerUi.bandNowHtml(server.traffic || {})}</span>
                </button>
                <div class="card-side well text-gray-700 dark:text-[#bac5d4]">
                    <div class="card-line"><span class="section-title">Egress</span>${egress}
                        <button type="button" class="icon-btn card-again" data-action="probe-egress" data-server="${id}" aria-label="Check egress IP again" title="Check egress IP again">${icon('refresh', 'w-3.5 h-3.5')}</button></div>
                    <div class="card-line" data-total="${id}">${ServerUi.totalHtml(server.totals, probe)}</div>
                </div>
            </div>` : '';

        const mark = ServerUi.markAttrs(verdict);
        const dim = running ? '' : 'opacity-75 dimmed';
        const dot = running ? 'bg-green-500 dark:bg-[#16a34a]' : 'ring-1 ring-inset ring-gray-400 dark:ring-[#7b8aa1]';
        // The foot is :empty without an alert, so no space around it.
        return `
        <article class="${ServerUi.cardClass(verdict.level)}" aria-label="${safe(server.name)}" data-server-id="${id}">
            <div class="card-head">
                <div class="card-name">
                    <span data-mark="${id}" data-tip="verdict" data-server="${id}" class="${mark.className}" title="${safe(mark.title)}">${mark.text}</span>
                    <h3 class="min-w-0 flex"><button type="button" class="name-link text-[15px] text-gray-900 dark:text-[#f1f5f9] truncate"
                        data-action="server-settings" data-server="${id}" data-name="${id}" title="${safe(server.name)}">${safe(server.name)}</button></h3>
                    <span class="flex-none inline-flex items-center gap-1.5 text-[13px] text-gray-700 dark:text-[#bac5d4]"><span class="w-2 h-2 rounded-full flex-none ${dot}"></span>${running ? 'Running' : 'Stopped'}</span>
                </div>
                <p class="card-facts text-gray-700 dark:text-[#bac5d4] ${dim}">${facts}</p>
                <div class="card-btns">
                    <button type="button" class="btn btn-secondary btn-sm" data-action="add-client" data-server="${id}">${icon('userPlus', 'w-3.5 h-3.5')}Client</button>
                    <button type="button" class="icon-btn" data-action="server-menu" data-server="${id}" aria-label="More actions for ${safe(server.name)}" aria-haspopup="menu" title="More">${icon('dots')}</button>
                </div>
            </div>${band}
            <div id="clients-${id}" class="border-t border-gray-300 dark:border-[#334155] ${dim}">${renderServerClients(server.id, server.clients || [])}</div>
            <button type="button" data-action="server-activity" data-server="${id}" data-foot="${id}" title="Open this server's activity"
                class="card-foot w-full flex items-baseline gap-1.5 rounded-b-xl border-t border-gray-300 dark:border-[#334155] text-left text-xs text-gray-700 dark:text-[#bac5d4] hover:bg-gray-100 dark:hover:bg-[#273449]">${foot}</button>
        </article>`;
    }

    // A server's rates now, the sum over its clients: "↓ 4.4 Mbit/s" over "↑ 0.2 Mbit/s".
    static bandNowHtml(traffic) {
        const C = window.Charts.C;
        const sum = (key) => Object.values(traffic || {}).reduce((a, t) => a + (Number(t?.[key]) || 0), 0) / 1e6;
        const line = (key, arrow, dir) => `<span class="inline-flex items-center justify-end gap-1.5"><span class="w-3 h-0.5 rounded-full ${key}"></span>${arrow} <strong class="font-semibold ${C.text}">${window.Charts.rateNum(sum(dir))}</strong> Mbit/s</span>`;
        return line(C.dKey, '↓', 'sent_bps') + line(C.uKey, '↑', 'received_bps');
    }

    // A server's totals since its interface came up (`totals`, the kernel's counters, so a
    // suspended or deleted client's share stays in them), on one line: "Total ↓ 19.15 GiB
    // ↑ 3.87 GiB since 09:14"; the uptime on hover. The line's end says how old the egress
    // above it is, where there is room (.card-checked): redrawn at each tick, so it stays true.
    static totalHtml(totals, probe = null) {
        const C = window.Charts.C;
        const t = totals || {};
        const started = Number(t.since);
        const known = Number.isFinite(started) && started > 0;
        let since = 'since start';
        if (known) {
            since = new Date(started * 1000).toDateString() === new Date().toDateString()
                ? `since ${window.Charts.hhmm(started)}` : `since ${ServerUi.stamp(started)}`;
        }
        const title = known ? `Up ${ServerUi.uptime(Date.now() / 1000 - started)}` : 'Since the server started';
        const part = (arrow, key) => {
            const [num, unit] = ServerUi.bytes(t[key]).split(' ');
            return `<span class="tabular-nums">${arrow} <strong class="font-semibold ${C.text}">${num}</strong> ${unit}</span>`;
        };
        return `<span class="section-title">Total</span>${part('↓', 'sent_bytes')}${part('↑', 'received_bytes')}`
            + `<span class="text-gray-600 dark:text-[#98a6ba]" title="${title}">${since}</span>`
            + (probe?.checked_at ? `<span class="card-checked text-gray-600 dark:text-[#98a6ba]">IP checked ${ServerUi.ago(probe.checked_at)}</span>` : '');
    }

    // "3 d 4 h", "2 h 10 min", "5 min": how long an interface has been up.
    static uptime(seconds) {
        const s = Math.max(0, Math.floor(Number(seconds) || 0));
        const [d, h, m] = [Math.floor(s / 86400), Math.floor((s % 86400) / 3600), Math.floor((s % 3600) / 60)];
        if (d) return `${d} d${h ? ` ${h} h` : ''}`;
        if (h) return `${h} h${m ? ` ${m} min` : ''}`;
        return `${m} min`;
    }

    // Beside the table's Clients: "2 of 5 online".
    static summaryHtml({ server, clients, traffic, isClientActiveFromTraffic }) {
        const online = clients.filter((c) => ServerUi.isOnline(server, c, traffic[c.id], isClientActiveFromTraffic)).length;
        return `<strong class="font-semibold">${online}</strong> of ${clients.length} online`;
    }

    static SPARK_TITLE = 'The last hour (download above the line, upload below) and the rate now';

    // The Clients table of one card, rendered with the servers: its heads say once what
    // every row used to. Telemetry then patches the data-cell elements in place
    // (patchClients), so the buttons, keyboard focus, a text selection and an open ⋯ menu
    // survive every update. `sparks` holds each online client's last hour, bucketed
    // ({down, up}; AmneziaApp.sparks).
    static renderServerClientsHtml({ server, clients, traffic, sparks = {}, escapeHtml, isClientActiveFromTraffic }) {
        const safe = (v) => escapeHtml(v ?? '');
        const head = `<div class="cl-row cl-heads text-gray-600 dark:text-[#98a6ba]">
            <span class="cl-name">Clients<span class="cl-count text-gray-700 dark:text-[#bac5d4]" data-cell="summary">${ServerUi.summaryHtml({ server, clients, traffic, isClientActiveFromTraffic })}</span></span>
            <span class="cl-from">From</span><span class="cl-seen">Handshake</span><span class="cl-now" title="${ServerUi.SPARK_TITLE}">Now</span>
            <span class="cl-total" title="Downloaded and uploaded by the device">Total</span><span class="cl-ctl"></span></div>`;
        if (clients.length === 0) {
            return `${head}<p class="px-3.5 md:px-5 pt-1 pb-3 text-[13px] text-gray-700 dark:text-[#bac5d4]">No clients yet. Add one with + Client.</p>`;
        }
        const rows = clients.map((client) => ServerUi.clientRowHtml({
            server, client, clientTraffic: traffic[client.id] || {}, spark: sparks[client.id], safe, isClientActiveFromTraffic,
        })).join('');
        return `${head}<ul>${rows}</ul>`;
    }

    // The 2.8 verdicts (a client's `diagnosis` in its traffic entry): the pill, which opens
    // the evidence (ModalUi.showClientDiagnosis), and the row's tint.
    static DIAGNOSES = {
        old_config: {
            label: 'Old config',
            pill: 'pill-bad hover:bg-red-200 dark:hover:bg-[#5c1a1a]',
            row: 'bg-red-50 dark:bg-[#2a1c24]',
            title: 'Its handshakes carry parameters this server no longer uses. Show the evidence.',
        },
        maybe_blocked: {
            label: 'Maybe blocked',
            pill: 'bg-orange-100 text-orange-800 hover:bg-orange-200 dark:bg-[#431407] dark:text-[#fdba74] dark:hover:bg-[#5c1d0a]',
            row: 'bg-orange-50 dark:bg-[#29221e]',
            title: 'The server answers its handshakes and none completes. Show the evidence.',
        },
    };

    static ROW_CLASS = 'cl-row border-t border-gray-300 dark:border-[#334155]';

    // What the telemetry-driven cells of a row show; shared by the render and the patch.
    // An online row shows its last hour (`spark`) and its rate under Now; any other row
    // nothing there. A row with a verdict is tinted and gets its pill there.
    static liveCells({ server, client, clientTraffic, spark = null, safe, isClientActiveFromTraffic }) {
        const suspended = !!client.suspended;
        const on = ServerUi.isOnline(server, client, clientTraffic, isClientActiveFromTraffic);
        const endpoint = clientTraffic.endpoint || '';
        const cc = String(clientTraffic.geo_country_code || '').toUpperCase();
        const where = clientTraffic.geo || cc; // the flag says the country; the code only without a city
        const verdict = clientTraffic.diagnosis?.verdict;
        const diagnosis = ServerUi.DIAGNOSES[verdict] || null;
        const moved = Number(clientTraffic.sent_bytes) || Number(clientTraffic.received_bytes);
        return {
            rowClass: `${ServerUi.ROW_CLASS}${diagnosis ? ` ${diagnosis.row}` : ''}`,
            verdict: diagnosis ? verdict : '',
            diagnosis: diagnosis
                ? `<button type="button" class="pill flex-none ${diagnosis.pill}" data-action="client-diagnosis"
                       data-server="${safe(server.id)}" data-client="${safe(client.id)}" title="${diagnosis.title}">${window.Ui.icon('alert', 'w-3 h-3')}${diagnosis.label}</button>`
                : '',
            dotClass: `w-2 h-2 rounded-full flex-none ${suspended ? 'bg-amber-500'
                : on ? 'bg-green-500 dark:bg-[#16a34a]' : 'ring-1 ring-inset ring-gray-400 dark:ring-[#7b8aa1]'}`,
            dotTitle: suspended ? 'Suspended' : on ? 'Online: handshake in the last 5 minutes' : 'Offline',
            place: endpoint
                ? `${ServerUi.placedAddr(endpoint, safe, cc)}${where ? ` <span>${safe(where)}</span>` : ''}`
                : suspended ? '' : '<span class="text-gray-600 dark:text-[#98a6ba]">Not connected</span>',
            handshake: endpoint ? ServerUi.since(clientTraffic.latest_handshake_seconds) : '',
            totalClass: `cl-total ${moved ? 'text-gray-700 dark:text-[#bac5d4]' : 'text-gray-600 dark:text-[#98a6ba]'}${suspended ? ` ${ServerUi.DIM}` : ''}`,
            down: ServerUi.bytes(clientTraffic.sent_bytes),
            up: ServerUi.bytes(clientTraffic.received_bytes),
            ...ServerUi.sparkCell(on, clientTraffic, spark),
        };
    }

    // A suspended client's cells; `dimmed` puts its addresses in the text's colour.
    static DIM = 'opacity-70 dimmed';

    static sparkCell(on, clientTraffic, spark) {
        if (!on) return { sparkClass: 'hidden', sparkTitle: '', spark: '' };
        const { maxOf, mirrored, rate } = window.Charts;
        const down = spark?.down || [];
        const up = spark?.up || [];
        const now = ((Number(clientTraffic.sent_bps) || 0) + (Number(clientTraffic.received_bps) || 0)) / 1e6;
        return {
            sparkClass: 'cl-spark',
            sparkTitle: ServerUi.SPARK_TITLE,
            spark: `${mirrored({ w: 64, h: 20, down, up, dTop: Math.max(maxOf(down), 0.5), uTop: Math.max(maxOf(up), 0.25) }).svg}<span>${rate(now)}</span>`,
        };
    }

    // One line: the name (it opens the client's drawer, where Edit and the Enabled switch
    // are) and its address, where from, the handshake, now, the totals, QR and ⋯.
    static clientRowHtml({ server, client, clientTraffic, spark, safe, isClientActiveFromTraffic }) {
        const icon = window.Ui.icon;
        const sid = safe(server.id);
        const cid = safe(client.id);
        const suspended = !!client.suspended;
        const cells = ServerUi.liveCells({ server, client, clientTraffic, spark, safe, isClientActiveFromTraffic });
        const dim = suspended ? ServerUi.DIM : '';

        const suspendedPill = suspended
            ? '<span class="pill pill-warn">Suspended</span>' : '';
        const issuedOn = ServerUi.stamp(client.config_issued_at);
        const reimportPill = client.config_outdated
            ? `<button type="button" class="pill flex-none bg-rose-100 text-rose-800 hover:bg-rose-200 dark:bg-[#4c0519] dark:text-[#fda4af] dark:hover:bg-[#6b0f2a]"
                   data-action="client-qr" data-server="${sid}" data-client="${cid}"
                   title="The config changed after it was handed out${issuedOn ? ` on ${safe(issuedOn)}` : ''}. Show the new one.">${icon('refresh', 'w-3 h-3')}Re-import</button>`
            : '';

        return `
        <li class="${cells.rowClass}" data-client-id="${cid}">
            <div class="cl-name ${dim}">
                <span data-cell="dot" class="${cells.dotClass}" title="${cells.dotTitle}"></span>
                <button type="button" class="name-link text-[14px] text-sky-700 dark:text-[#60a5fa] truncate" data-action="client-edit" data-server="${sid}" data-client="${cid}" data-name="${cid}" title="${safe(client.name)}">${safe(client.name)}</button>
                <span class="text-xs ${ServerUi.addrClass(client.client_ip)}">${safe(client.client_ip)}</span>
            </div>
            <div class="cl-from text-gray-700 dark:text-[#bac5d4]"><span data-cell="place" class="min-w-0 truncate ${dim}">${cells.place}</span>${reimportPill}</div>
            <div class="cl-seen text-gray-600 dark:text-[#98a6ba] ${dim}"><span data-cell="handshake"${cells.handshake ? '' : ' hidden'}>${safe(cells.handshake)}</span></div>
            <div class="cl-now text-gray-700 dark:text-[#bac5d4]"><span data-cell="diagnosis" class="contents" data-verdict="${cells.verdict}">${cells.diagnosis}</span>${suspendedPill}<span data-cell="spark" class="${cells.sparkClass}" title="${cells.sparkTitle}">${cells.spark}</span></div>
            <div data-cell="total" class="${cells.totalClass}">
                <span title="Downloaded by the device"><span class="traffic-arrow" data-cell="down-arrow">↓</span> <span data-cell="down">${safe(cells.down)}</span></span>
                <span title="Uploaded by the device"><span class="traffic-arrow" data-cell="up-arrow">↑</span> <span data-cell="up">${safe(cells.up)}</span></span>
            </div>
            <div class="cl-ctl">
                <button type="button" class="btn btn-ghost btn-sm" data-action="client-qr" data-server="${sid}" data-client="${cid}">${icon('qr', 'w-3.5 h-3.5')}QR</button>
                <button type="button" class="icon-btn icon-btn-sm" data-action="client-menu" data-server="${sid}" data-client="${cid}" aria-label="More actions for ${safe(client.name)}" aria-haspopup="menu">${icon('dots')}</button>
            </div>
        </li>`;
    }

    // The HTML patchClients last wrote into a cell.
    static written = new WeakMap();

    // Apply a telemetry update to a rendered card: only the data-cell elements change.
    // `previous` is the traffic the rows show now, to flash the arrows of totals that grew.
    static patchClients({ container, server, traffic, previous, sparks = {}, escapeHtml, isClientActiveFromTraffic }) {
        if (!container) return;
        const safe = (v) => escapeHtml(v ?? '');
        const clients = server.clients || [];
        const summary = container.querySelector('[data-cell="summary"]');
        if (summary) summary.innerHTML = ServerUi.summaryHtml({ server, clients, traffic, isClientActiveFromTraffic });
        container.querySelectorAll('li[data-client-id]').forEach((row) => {
            const client = clients.find((c) => c.id === row.dataset.clientId);
            if (!client) return;
            const now = traffic[client.id] || {};
            const before = previous[client.id] || {};
            const cells = ServerUi.liveCells({ server, client, clientTraffic: now, spark: sparks[client.id], safe, isClientActiveFromTraffic });
            const cell = (name) => row.querySelector(`[data-cell="${name}"]`);
            if (row.className !== cells.rowClass) row.className = cells.rowClass;
            const diagnosis = cell('diagnosis');
            if (diagnosis && diagnosis.dataset.verdict !== cells.verdict) { // only on a change: keeps the pill's focus
                diagnosis.dataset.verdict = cells.verdict;
                diagnosis.innerHTML = cells.diagnosis;
            }
            const dot = cell('dot');
            if (dot) {
                dot.className = cells.dotClass;
                dot.title = cells.dotTitle;
            }
            // Compared with what was written, not read back: a tip sets its title aside.
            const place = cell('place');
            if (place && ServerUi.written.get(place) !== cells.place) {
                place.innerHTML = cells.place;
                ServerUi.written.set(place, cells.place);
            }
            const handshake = cell('handshake');
            if (handshake) {
                handshake.textContent = cells.handshake;
                handshake.hidden = !cells.handshake;
            }
            const total = cell('total');
            if (total && total.className !== cells.totalClass) total.className = cells.totalClass;
            const spark = cell('spark');
            if (spark) {
                spark.className = cells.sparkClass;
                spark.title = cells.sparkTitle;
                spark.innerHTML = cells.spark;
            }
            [['down', 'sent_bytes'], ['up', 'received_bytes']].forEach(([name, key]) => {
                const value = cell(name);
                if (value) value.textContent = cells[name];
                const arrow = cell(`${name}-arrow`);
                if (arrow && before[key] !== undefined && now[key] !== before[key]) {
                    arrow.classList.remove('traffic-flash');
                    void arrow.offsetWidth; // restart the animation
                    arrow.classList.add('traffic-flash');
                }
            });
        });
    }
}

window.ServerUi = ServerUi;
