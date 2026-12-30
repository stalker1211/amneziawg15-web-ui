// The page's tips (Ui.registerTip): what the page has no room for, on a rest of the mouse,
// a keyboard focus, or a tap on a piece of information.
//
// One format: a head, the thing's name bold and its state; then short lines; a list as
// rows. A tip adds the bigger picture and never repeats only what is beside it. A plain
// `title` gets the same look from ui.js, each "\n" a line.
//
// Colour is for what means something: the traffic's arrows (ServerUi.ARROW), a warning's or
// a failure's words. Names, times and a normal state stay ink.
//
// Installed onto AmneziaApp's prototype, like forms.js and modals.js: `this` is the app.

class TipUi {
    static DAY_KEPT_MS = 5 * 60 * 1000;
    static DAY_WIDTH = 260;

    // `head` and every line and cell already escaped.
    tipHtml(head, lines = [], extra = '') {
        return `<div class="tip-head">${head}</div>${lines.filter(Boolean).map((line) => `<div class="tip-line">${line}</div>`).join('')}${extra}`;
    }

    // [mark, ...cells] rows under a head; a mark is a level, drawn as its swatch, or HTML. A
    // rate's cell ("↓ 4.1") is right-aligned.
    /** @this {AmneziaApp} */
    tipTable(head, rows) {
        const S = window.ServerUi;
        const cells = (list) => list.map((c) => `<td${/^[↓↑]/.test(c) ? ' class="num"' : ''}>${c.replace(/^[↓↑]/, (arrow) => S.ARROW[arrow])}</td>`).join('');
        return this.tipHtml(head, [], rows.length ? `<table class="tx"><tbody>${rows.map(([mark, ...rest]) =>
            `<tr><td>${S.SWATCH[mark] ? `<span class="sw ${S.SWATCH[mark]}"></span>` : mark}</td>${cells(rest)}</tr>`).join('')}</tbody></table>` : '');
    }

    // The server and the client an element of a card belongs to.
    /** @this {AmneziaApp} */
    tipSubject(el) {
        const server = (this.lastServers || []).find((s) => s.id === el.closest('[data-server-id]')?.dataset.serverId) || null;
        const client = (server?.clients || []).find((c) => c.id === el.closest('[data-client-id]')?.dataset.clientId) || null;
        return { server, client, traffic: (client && (server.traffic || {})[client.id]) || {} };
    }

    /** @this {AmneziaApp} */
    registerTips() {
        const tips = {
            server: this.serverTip, client: this.clientTip, handshake: this.handshakeTip, spark: this.sparkTip, band: this.bandTip,
            events: this.eventsTip, egress: this.egressTip, 'egress-part': this.egressPart, 'dns-part': this.dnsPart, 'public-ip': this.publicIpTip,
            diagnosis: this.diagnosisTip, reimport: this.reimportTip, dns: this.dnsTip, addr: this.addressTip, signin: this.signinTip, passkey: this.passkeyTip,
            rules: this.rulesTip, rule: this.ruleTip,
            servers: this.serversTip, clients: this.clientsTip, traffic: this.trafficTip,
        };
        Object.entries(tips).forEach(([name, tip]) => window.Ui.registerTip(name, (el) => tip.call(this, el)));
    }

    // [name, value] rows under a head, the values already escaped: a sign-in's and a passkey's.
    /** @this {AmneziaApp} */
    tipFacts(head, rows) {
        return this.tipHtml(head, [], `<table class="tx tx-facts"><tbody>${rows.map(([name, value]) => `<tr><td>${name}</td><td>${value}</td></tr>`).join('')}</tbody></table>`);
    }

    // ", from <address>" with its flag, in its colour, as the row under the tip has it.
    /** @this {AmneziaApp} */
    tipFrom(address) {
        const S = window.ServerUi;
        return address ? `, from ${S.placedAddr(address, (v) => this.escapeHtml(v ?? ''), this.geo.get(S.hostOf(address))?.cc)}` : '';
    }

    // --- a server and a client: its state, how much, and the last 24 hours -----------------

    /** @this {AmneziaApp} */
    serverTip(el) {
        const S = window.ServerUi;
        const safe = (v) => this.escapeHtml(v ?? '');
        const { server } = this.tipSubject(el);
        if (!server) return '';
        const running = server.status === 'running';
        const clients = server.clients || [];
        const online = clients.filter((c) => S.isOnline(server, c, (server.traffic || {})[c.id], (t) => this.isClientActiveFromTraffic(t))).length;
        const since = Number(server.totals?.since);
        const up = since > 0 ? `up ${S.uptime(Date.now() / 1000 - since)}` : 'running';
        const day = this.dayPart(server, clients.map((c) => c.id));
        const verdict = this.serverVerdict(server);
        return `<div class="tip-narrow">${this.tipHtml(`<span class="sw ${S.SWATCH[running ? 'ok' : 'off']}"></span><strong>${safe(server.name)}</strong> · ${running ? up : 'stopped'}`, [
            `${safe(server.protocol)} · ${running ? `${online} of ${clients.length} online` : `${clients.length} client${clients.length === 1 ? '' : 's'}`}`,
            day.line,
            ...verdict.items.map((i) => `<span class="${i.level === 'bad' ? 'tip-bad' : 'tip-warn'}">${i.own ? '' : `${safe(i.name)}: `}${safe(i.words)}</span>`),
        ], day.graph)}</div>`;
    }

    /** @this {AmneziaApp} */
    clientTip(el) {
        const S = window.ServerUi;
        const safe = (v) => this.escapeHtml(v ?? '');
        const { server, client, traffic } = this.tipSubject(el);
        if (!client) return '';
        const on = S.isOnline(server, client, traffic, (t) => this.isClientActiveFromTraffic(t));
        const ip = traffic.endpoint ? S.hostOf(traffic.endpoint) : '';
        const seen = ip ? S.since(traffic.latest_handshake_seconds) : '';
        const state = client.suspended ? '<span class="tip-warn">suspended</span>' : on ? S.onlineFor(traffic.online_since) : seen ? `last seen ${seen}` : 'not connected';
        const day = this.dayPart(server, [client.id], true);
        return `<div class="tip-narrow">${this.tipHtml(`<span class="sw ${S.SWATCH[client.suspended ? 'warn' : on ? 'ok' : 'off']}"></span><strong>${safe(client.name)}</strong> · ${state}`, [
            ip ? `${S.flagHtml(traffic.geo_country_code)}<span class="${S.addrClass(ip)}">${safe(ip)}</span>${traffic.geo ? ` · ${safe(traffic.geo)}` : ''}` : '',
            safe(traffic.geo_owner),
            day.line,
        ], day.graph)}</div>`;
    }

    // The last 24 hours of `ids` on a server: the line with their totals and the graph
    // (download above, upload below; `presence`: a strip of when the client was online).
    // The page holds the last hour only, so the first tip asks for the day (dayOf) and is
    // drawn again when it is here.
    /** @this {AmneziaApp} */
    dayPart(server, ids, presence = false) {
        const { buckets, sumSeries, mirrored, maxOf, presenceSvg, hhmm } = window.Charts;
        const S = window.ServerUi;
        const day = this.dayOf(server.id);
        if (!day) return { line: 'loading the last 24 h…', graph: '<div class="tip-day"></div>' };
        const own = ids.filter((id) => day.data?.clients[id]);
        const first = day.data?.t.find((_, i) => own.some((id) => /[os-]/.test(day.data.clients[id].state[i] || '')));
        if (!own.length || !first) return { line: '', graph: '' };
        const { data } = day;
        const t1 = data.now;
        const whole = first - (t1 - 86400) < 1800;
        const t0 = whole ? t1 - 86400 : first;
        const total = (key) => own.reduce((a, id) => a + (data.totals[id]?.[key] || 0), 0);
        const from = whole ? '24 h ago' : `since ${t1 - t0 < 72000 ? hhmm(t0) : S.stamp(t0)}`;
        if (!total('down') && !total('up') && !own.some((id) => data.clients[id].state.includes('o'))) {
            return { line: `no traffic ${whole ? 'in the last 24 h' : from}`, graph: '' };
        }
        const w = TipUi.DAY_WIDTH;
        const series = (key) => buckets(data.t, sumSeries(own.map((id) => data.clients[id][key]), data.t.length), t0, t1, 120);
        const down = series('down');
        const up = series('up');
        const strip = presence ? presenceSvg({ t: data.t, states: data.clients[own[0]].state, t0, t1, step: data.step, w, h: 5 }) : '';
        return {
            line: `${S.ARROW['↓']} ${S.bytes(total('down'))} ${S.ARROW['↑']} ${S.bytes(total('up'))} ${whole ? 'in 24 h' : from}`,
            graph: `<div class="tip-day">${mirrored({ w, h: 36, down, up, dTop: Math.max(maxOf(down), 0.5), uTop: Math.max(maxOf(up), 0.5) }).svg}${strip}`
                + `<div class="tip-axis"><span>${from}</span><span>now</span></div></div>`,
        };
    }

    // A server's last 24 h ({data}, null data when the panel had none), or null while it is
    // on its way; asked at most every 5 minutes.
    /** @this {AmneziaApp} */
    dayOf(serverId) {
        const kept = this.dayTraffic.get(serverId);
        if ((!kept || Date.now() - kept.at > TipUi.DAY_KEPT_MS) && !this.dayPending.has(serverId)) this.loadDay(serverId);
        return kept || null;
    }

    /** @this {AmneziaApp} */
    async loadDay(serverId) {
        this.dayPending.add(serverId);
        let data = null;
        try {
            data = window.Charts.fromApi(await this.getJson(`/api/servers/${serverId}/traffic?range=24h`));
        } catch (error) {
            console.error('Error loading the last 24 hours:', error);
        }
        this.dayPending.delete(serverId);
        this.dayTraffic.set(serverId, { at: Date.now(), data });
        window.Ui.refreshTip();
    }

    // --- a client's cells ------------------------------------------------------------------

    static HANDSHAKE = {
        fresh: 'Fresh: renewed about every 2 min',
        late: '<span class="tip-warn">Late</span>: over 3 min, its session is over',
        old: 'Old: over 5 min, offline',
        gone: 'Offline: the server has no session of it',
    };

    // The row's own symbol before what it means.
    /** @this {AmneziaApp} */
    handshakeTip(el) {
        const S = window.ServerUi;
        const { traffic } = this.tipSubject(el);
        const at = Number(traffic.latest_handshake_at);
        if (!at) return '';
        const level = S.handshakeLevel(traffic.latest_handshake_seconds, traffic.active);
        const says = level === 'old' && traffic.latest_handshake_seconds <= 300 ? 'gone' : level;
        return this.tipHtml(`<strong>Last handshake</strong> ${this.tipTime(at, true)}`, [
            level && `<span class="tip-hs" data-level="${level}">${S.handshakeIcon(level)}</span>${TipUi.HANDSHAKE[says]}`,
        ]);
    }

    /** @this {AmneziaApp} */
    sparkTip(el) {
        const { server, client } = this.tipSubject(el);
        return this.lastHourTip(client && this.sparks(server)[client.id]);
    }

    /** @this {AmneziaApp} */
    bandTip(el) {
        const { server } = this.tipSubject(el);
        return this.lastHourTip(server && this.trafficHistory[server.id] && this.lastHour([server], 60));
    }

    // The peak and the average of a last hour in 60 buckets, a client's or a server's.
    lastHourTip(spark) {
        if (!spark) return '';
        const { maxOf, isNum, rateNum } = window.Charts;
        const line = (arrow, series) => {
            const known = series.filter(isNum);
            const mean = known.reduce((a, v) => a + v, 0) / Math.max(1, known.length);
            return `${window.ServerUi.ARROW[arrow]} peak ${rateNum(maxOf(series))} · average ${rateNum(mean)} Mbit/s`;
        };
        return this.tipHtml('<strong>Last hour</strong>', [line('↓', spark.down), line('↑', spark.up)]);
    }

    /** @this {AmneziaApp} */
    diagnosisTip(el) {
        const { traffic } = this.tipSubject(el);
        const d = traffic.diagnosis;
        const kind = window.ServerUi.DIAGNOSES[d?.verdict];
        if (!kind) return '';
        const safe = (v) => this.escapeHtml(v ?? '');
        const t = window.ModalUi.diagnosisText(d);
        const tries = `${t.attempts} handshake${t.attempts === 1 ? '' : 's'}`;
        return this.tipHtml(`<strong class="${kind.tip}">${kind.label}</strong> since ${safe(t.since)}`, d.verdict === 'old_config'
            ? [d.mismatch?.length ? `${d.mismatch.map(safe).join(', ')} differ${d.mismatch.length === 1 ? 's' : ''}` : '', `${tries} captured`]
            : [`${tries} answered, none completed`]);
    }

    // The events that changed a client's config since it was handed out, newest first, while
    // Activity still has them: only what a client config holds, so not the server's networking,
    // nor the public IP where clients dial an endpoint host. The public IP's count as one, from
    // the address handed out to today's, and as none when that one is back.
    /** @this {AmneziaApp} */
    reimportChanges(server, client) {
        const issued = Math.floor(Number(client.config_issued_at));
        const changes = this.recentActivity.filter((e) => Date.parse(e.ts) / 1000 >= issued
            && ((e.event === 'public_ip.change' && !server.endpoint_host) || (/^client\.(params|keys)$/.test(e.event) && e.client_id === client.id && !window.ModalUi.isPanelOnly(e))
                || (/^server\.(transport|endpoint|dns)$/.test(e.event) && e.server_id === server.id)));
        const moves = changes.filter((e) => e.event === 'public_ip.change');
        const from = moves[moves.length - 1]?.detail?.old;
        return changes.filter((e) => e.event !== 'public_ip.change' || (e === moves[0] && e.detail?.new !== from))
            .map((e) => (e === moves[0] ? { ...e, detail: { ...e.detail, old: from } } : e));
    }

    // The newest of them for the Attention box's row; '' when Activity no longer has it (a
    // restart). The Re-import pill's tip lists them all.
    /** @this {AmneziaApp} */
    reimportReason(server, client) {
        const [e, ...more] = this.reimportChanges(server, client);
        if (!e) return '';
        const safe = (v) => this.escapeHtml(v ?? '');
        const { addr } = window.ServerUi;
        const words = {
            'public_ip.change': `public IP changed ${addr(e.detail?.old, safe)} → ${addr(e.detail?.new, safe)}`,
            'server.endpoint': 'endpoint host changed',
            'server.dns': 'DNS changed',
            'server.transport': 'transport parameters changed',
            'client.params': 'its parameters changed',
            'client.keys': 'it got new keys',
        }[e.event];
        const when = this.tipTime(Date.parse(e.ts) / 1000);
        return `${words} ${when.includes(' ') ? 'on' : 'at'} ${when}, after its config was handed out`
            + (more.length ? ` (and ${more.length} more change${more.length === 1 ? '' : 's'})` : '');
    }

    /** @this {AmneziaApp} */
    reimportTip(el) {
        const { server, client } = this.tipSubject(el);
        if (!client) return '';
        const issued = Number(client.config_issued_at);
        const words = (e) => (e.event === 'client.keys' ? 'new keys'
            : `${e.event === 'public_ip.change' ? 'public IP ' : ''}${this.activityText(e)[3]}`);
        const changes = this.reimportChanges(server, client).map(words).filter(Boolean);
        return this.tipHtml('<strong class="text-rose-800 dark:text-[#fda4af]">To re-import</strong>', [
            issued ? `Handed out ${window.ServerUi.stamp(issued)}` : '',
            changes.length ? `Changed: ${changes.slice(0, 3).join(' · ')}${changes.length > 3 ? ' …' : ''}` : '',
        ]);
    }

    // --- the last events, the IPs ----------------------------------------------------------

    // "11:05", with the day when it is not today's; `seconds` too for a handshake.
    tipTime(at, seconds = false) {
        const d = new Date(at * 1000);
        const clock = window.ModalUi.clock(d);
        if (d.toDateString() !== new Date().toDateString()) return window.ServerUi.stamp(at);
        return seconds ? clock : clock.slice(0, 5);
    }

    // The newest seven as Activity shows them (activityLine), and the last alert when it is
    // older than those.
    /** @this {AmneziaApp} */
    eventsTip(el) {
        const all = this.recentActivity.filter((e) => e.server_id === el.dataset.foot);
        const rows = all.slice(0, 7);
        const alert = all.find((e) => window.ModalUi.FOOT_EVENTS.has(e.event));
        if (alert && !rows.includes(alert)) rows.push(alert);
        return this.tipTable('<strong>Last events</strong>', rows.map((e) => {
            const { badge, when, words } = this.activityLine(e);
            return [badge, `<span class="tabular-nums">${when}</span>`, words];
        }));
    }

    // When an IP is checked next: a failed check comes again within 10 minutes.
    /** @this {AmneziaApp} */
    nextCheck(at, ok) {
        const every = this.ipCheckSeconds;
        const next = Number(at) + (ok ? every : Math.min(every, 600)) - Date.now() / 1000;
        return !every ? 'Not checked by itself: ⚙, Privacy' : !at ? '' : next > 60 ? `Next check in ${window.ServerUi.uptime(next)}` : 'Next check any moment';
    }

    // The address an Activity event says was there before.
    /** @this {AmneziaApp} */
    wasLine(change) {
        const safe = (v) => this.escapeHtml(v ?? '');
        return change?.detail?.old ? `Was ${window.ServerUi.addr(change.detail.old, safe)} until ${this.tipTime(Date.parse(change.ts) / 1000)}` : '';
    }

    // A card's ↻ checks two things, so its tip has a part for each: through what, then the
    // address found as a client's tip shows one, with its place and owner. Under a line, when
    // that was and when it is next.
    /** @this {AmneziaApp} */
    egressTip(el) {
        const { server } = this.tipSubject(el);
        if (!server) return '';
        const { checked_at: at, external_ip: ip } = server.egress_probe || {};
        const ok = !!ip && !server.dns_probe?.lost; // tried again soon otherwise (ip_checks_due)
        return this.egressPart(el)
            + `<div class="tip-part">${this.dnsPart(el)}</div>`
            + `<div class="tip-part tip-line">${[at && `Checked ${this.tipTime(at)}`, this.nextCheck(at, ok)].filter(Boolean).join(' · ')}</div>`;
    }

    // Its two parts, each also the tip of the card's own word (Egress, DNS): through what, then
    // the address found, or why there is none.
    /** @this {AmneziaApp} */
    egressPart(el) {
        const { server } = this.tipSubject(el);
        if (!server) return '';
        const safe = (v) => this.escapeHtml(v ?? '');
        const probe = server.egress_probe || {};
        const at = probe.checked_at;
        const egress = !at ? ['not checked yet']
            : probe.external_ip ? this.placeLines(probe.external_ip, probe.external_ip_geo_country_code, probe.external_ip_geo, probe.external_ip_geo_owner)
                : ['<span class="tip-bad">No external access</span>', safe(probe.error)];
        const service = safe(probe.service_name || probe.service);
        return this.tipHtml(`<strong>Egress</strong>${at && service ? ` via ${service}` : ''}`, [
            ...egress,
            this.wasLine(this.recentActivity.find((e) => e.event === 'egress.change' && e.server_id === server.id)),
        ]);
    }

    /** @this {AmneziaApp} */
    dnsPart(el) {
        const { server } = this.tipSubject(el);
        if (!server) return '';
        const safe = (v) => this.escapeHtml(v ?? '');
        const dns = server.dns_probe || {};
        const answer = !dns.server ? ['not checked yet']
            : dns.resolver ? this.placeLines(dns.resolver, dns.resolver_geo_country_code, dns.resolver_geo, dns.resolver_geo_owner)
                : [dns.blocked ? '<span class="tip-warn">Cut off</span>: LAN is blocked' : dns.answered ? 'Resolver unknown' : '<span class="tip-warn">No answer</span>'];
        return this.tipHtml(`<strong>DNS</strong>${dns.server ? ` via ${window.ServerUi.placedAddr(dns.server, safe, dns.server_geo_country_code)}` : ''}`, answer);
    }

    // An address a check found: flag, address and place, then its owner.
    /** @this {AmneziaApp} */
    placeLines(ip, cc, geo, owner) {
        const safe = (v) => this.escapeHtml(v ?? '');
        return [`${window.ServerUi.placedAddr(ip, safe, cc)}${geo ? ` · ${safe(geo)}` : ''}`, safe(owner)];
    }

    // What the DNS line's pill, or its "unknown", means for the clients.
    /** @this {AmneziaApp} */
    dnsTip(el) {
        const dns = this.tipSubject(el).server?.dns_probe;
        if (!dns) return '';
        const error = dns.error ? this.escapeHtml(dns.error) : '';
        if (dns.blocked) {
            return this.tipHtml('<strong class="tip-warn">DNS cut off</strong>', [
                'Clients connect, and names do not resolve:<br>a private address, and LAN is blocked',
            ]);
        }
        if (dns.leak) {
            return this.tipHtml('<strong class="tip-warn">DNS leak</strong>', [
                'The names clients look up go to the public IP\'s provider,<br>while their traffic exits elsewhere',
            ]);
        }
        return dns.answered
            ? this.tipHtml('<strong>Resolver unknown</strong>', ['It answers, and does not say who does:<br>the clients\' names may well resolve', error])
            : this.tipHtml('<strong class="tip-warn">No answer</strong>', ['Clients connect, and names may not resolve', error]);
    }

    /** @this {AmneziaApp} */
    publicIpTip() {
        const { at = 0, ok = false } = this.publicIpCheck || {};
        return this.tipHtml(`<strong>Public IP</strong> ${!at ? 'never checked' : ok ? `checked ${this.tipTime(at)}` : `<span class="tip-bad">check failed</span> ${this.tipTime(at)}`}`, [
            at && !ok ? 'No service answered' : '',
            this.wasLine(this.recentActivity.find((e) => e.event === 'public_ip.change')),
            this.nextCheck(at, ok),
        ]);
    }

    // Every Internet IP's (ServerUi.addr), the same wherever it shows: flag and address, its
    // place, who holds it. An address no payload placed is asked once (lookupGeo).
    /** @this {AmneziaApp} */
    addressTip(el) {
        const S = window.ServerUi;
        const safe = (v) => this.escapeHtml(v ?? '');
        const ip = el.dataset.addr;
        if (S.addrClass(ip) === 'addr-lan') return this.tipHtml(`<span class="whitespace-nowrap addr-lan">${safe(ip)}</span>`, []); // no place to look up
        const geo = this.geo.get(ip);
        if (!geo) this.lookupGeo(ip);
        return this.tipHtml(`<span class="whitespace-nowrap">${S.flagHtml(geo?.cc)}<span class="${S.addrClass(ip)}">${safe(ip)}</span></span>`,
            !geo ? ['looking up…'] : geo.place || geo.owner ? [safe(geo.place), safe(geo.owner)] : ['no place known']);
    }

    // A line of ⚙ → Access's sign-ins: one end, whichever of the two comes first (core/tickets.py:
    // 30 days after the sign-in, 14 after the last use). This browser is in use, so its 30 days count.
    /** @this {AmneziaApp} */
    signinTip(el) {
        const S = window.ServerUi;
        const signin = this.signins.find((s) => s.id === el.dataset.signin);
        if (!signin) return '';
        const safe = (v) => this.escapeHtml(v ?? '');
        const DAY = 86400, last = signin.issued + 30 * DAY, idle = signin.used + 14 * DAY;
        const unused = !signin.this && idle < last;
        return this.tipFacts(`<strong>${safe(signin.browser)}</strong>`, [
            ['signed in', `${safe(S.stamp(signin.issued))}${this.tipFrom(signin.address)}`],
            ['last used', signin.this ? 'now' : safe(S.stamp(signin.used))],
            ['ends', `${safe(S.stamp(unused ? idle : last))}${unused ? ', unless used' : ''}`],
        ]);
    }

    /** @this {AmneziaApp} */
    passkeyTip(el) {
        const S = window.ServerUi;
        const passkey = this.passkeys.list.find((k) => k.id === el.dataset.passkey);
        if (!passkey) return '';
        const safe = (v) => this.escapeHtml(v ?? '');
        return this.tipFacts(`<strong>${safe(this.passkeyName(passkey))}</strong>`, [
            ['made for', `<span class="addr-net">${safe(passkey.name)}</span>`],
            ['added', `${safe(S.stamp(passkey.added))}, in ${safe(passkey.browser)}`],
            ['last used', passkey.used ? `${safe(S.stamp(passkey.used))}${this.tipFrom(passkey.address)}` : 'never'],
        ]);
    }

    // A server's firewall rules as iptables has them: all, over their count, or the one of a row.
    /** @this {AmneziaApp} */
    rulesTip() {
        return `<div class="rules">${(this.rules?.lines || []).map((line) => `<div>${this.ruleHtml(line)}</div>`).join('')}</div>`;
    }

    /** @this {AmneziaApp} */
    ruleTip(el) {
        const line = this.rules?.lines[Number(el.dataset.rule)];
        return line ? `<div class="rules">${this.ruleHtml(line)}</div>` : '';
    }

    // --- the strip --------------------------------------------------------------------------

    /** @this {AmneziaApp} */
    serversTip() {
        const S = window.ServerUi;
        const safe = (v) => this.escapeHtml(v ?? '');
        return this.tipTable('<strong>Servers</strong>', (this.lastServers || []).map((s) => {
            const clients = s.clients || [];
            const online = clients.filter((c) => S.isOnline(s, c, (s.traffic || {})[c.id], (t) => this.isClientActiveFromTraffic(t))).length;
            return s.status === 'running'
                ? ['ok', safe(s.name), `running · ${online} of ${clients.length} online`]
                : ['off', safe(s.name), `stopped · ${clients.length} client${clients.length === 1 ? '' : 's'}`];
        }));
    }

    /** @this {AmneziaApp} */
    clientsTip() {
        const S = window.ServerUi;
        const safe = (v) => this.escapeHtml(v ?? '');
        const rows = [];
        (this.lastServers || []).forEach((s) => (s.clients || []).forEach((c) => {
            const t = (s.traffic || {})[c.id] || {};
            if (!S.isOnline(s, c, t, (x) => this.isClientActiveFromTraffic(x))) return;
            const cc = String(t.geo_country_code || '').toUpperCase();
            rows.push(['ok', safe(c.name), safe(s.name), t.endpoint ? `${S.flagHtml(cc)}${S.addr(t.endpoint, safe)}` : '']);
        }));
        return this.tipTable(`<strong>${rows.length ? 'Clients online' : 'No client online'}</strong>`, rows);
    }

    /** @this {AmneziaApp} */
    trafficTip() {
        const safe = (v) => this.escapeHtml(v ?? '');
        const rate = (s, key) => window.Charts.rateNum(Object.values(s.traffic || {})
            .reduce((a, t) => a + (Number(t?.[key]) || 0), 0) / 1e6);
        return this.tipTable('<strong>Traffic now</strong> Mbit/s', (this.lastServers || []).filter((s) => s.status === 'running')
            .map((s) => ['ok', safe(s.name), `↓ ${rate(s, 'sent_bps')}`, `↑ ${rate(s, 'received_bps')}`]));
    }
}

// Install onto AmneziaApp, so `this` is the app in every method.
Object.getOwnPropertyNames(TipUi.prototype)
    .filter((name) => name !== 'constructor')
    .forEach((name) => {
        AmneziaApp.prototype[name] = TipUi.prototype[name];
    });

window.TipUi = TipUi;
