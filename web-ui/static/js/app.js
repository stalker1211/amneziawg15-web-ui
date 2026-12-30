// AmneziaWG Web UI - Main Application JavaScript
//
// One class, AmneziaApp; forms.js (the drawer forms), modals.js (the dialog views) and
// tips.js add their methods to its prototype, and the instance is the top-level `amneziaApp`.
// What is in here, in file order (DEVELOPMENT.md §12 groups the methods by job):
//
//   state and boot                 constructor, init
//   helpers                        escapeHtml, apiFetch, generateQrIntoContainer
//   the data-action dispatcher     setupActions, setupEventListeners
//   theme                          getPreferredTheme ... updateThemeButton
//   protocol field gating          toggleProtocolFields
//   live updates (/api/events)     setupLiveUpdates, openEvents, recoverEvents, updateStatus
//   public IP and egress probe     updatePublicIp, refreshPublicIp, probeServerEgressIp, patchIpChecks
//   loading and rendering          loadServers (the one request), renderServers, updateServerTraffic
//   traffic history and charts     loadTrafficHistory, appendTrafficTick, drawTraffic, lastHour, sparks
//   page actions                   deleteServer ... toggleServer, getJson/postJson, showTempMessage
class AmneziaApp {
    constructor() {
        this.api = new window.ApiClient();
        // Live updates (openEvents): the EventSource while one is open, the retry
        // after the browser gave one up, and when the last message arrived.
        this.events = null;
        this.eventsRetryTimer = null;
        this.lastEventAt = 0;
        // The only page state: GET /api/servers, each server with its clients and
        // its last telemetry snapshot (`traffic`), kept current by traffic_update.
        this.lastServers = [];
        // Each running server's last hour for the charts (GET .../traffic?range=1h, then
        // one tick per traffic_update): {t: [epoch s], clients: {id: {down, up}}, loaded},
        // in Mbit/s from the device's side. `trafficAt` is the newest tick's time, by the
        // server's clock. server.traffic stays the snapshot.
        this.trafficHistory = {};
        this.trafficAt = 0;
        this.lastResyncAt = 0;
        this.resyncTimer = null; // a resync after one that failed (resyncSoon)
        // GET /api/servers: how many were asked, and which of them the page shows.
        this.serversAsked = 0;
        this.serversShown = 0;
        this.serversFailed = false;
        this.drawerCtx = null;
        // The Status switches being answered: a server's or a client's id → what was asked for
        // (toggleServer, toggleClientSuspend). Each its own, so one never holds up another.
        this.stateAsked = new Map();
        // The open Activity dialog's state (modals.js showActivity), else null.
        this.activityView = null;
        // The Activity ring, newest first (loadRecentActivity, then noteActivity), for the
        // cards' foot lines and the open health problems; the foot each card shows.
        this.recentActivity = [];
        // The events that came while the ring is being loaded, else null.
        this.activityPending = null;
        this.footHtml = {};
        // The stopped servers whose clients are shown (fold-clients).
        this.unfolded = new Set();
        // A render that waits for an open rename field to close (renderServers).
        this.renderWaits = false;
        // The last 24 h per server for the tips (tips.js dayOf): {at, data}, and who is asked.
        this.dayTraffic = new Map();
        this.dayPending = new Set();
        // How often the IPs are checked by themselves (0: off) and the public one's last
        // check, {at, ok}: they colour each ↻ (patchIpChecks). A server's is its egress_probe.
        this.ipCheckSeconds = 0;
        this.publicIpCheck = null;
        // Whether ⚙'s GeoIP is on, and the Country warning switches being answered, as
        // stateAsked: a client's id → on (forms.js, countryRows).
        this.geoipOn = true;
        this.countryAsked = new Map();
        this.attentionHtml = null;
        // What the page knows of each Internet IP for the address tip: {cc, place, owner},
        // from the payloads (noteGeo), else asked once (lookupGeo, GET /api/geo/<ip>).
        this.geo = new Map();
        this.geoPending = new Set();
        this.currentPublicIp = '';
        // ⚙: the last answer of /api/settings, the values being saved ({key: value}), and the
        // saves in turn (forms.js, openSettings).
        /** @type {any} */
        this.settings = null;
        this.signins = []; // who is signed in (GET /api/signins), for ⚙ → Access
        this.signinsOpen = false; // whether the other browsers are folded out there
        // GET /api/passkeys, for the same: the list; whether this address can have one, and has one.
        this.passkeys = { list: [], here: false, confirms: false };
        this.passkeysOpen = false;
        this.settingsWaiting = new Map();
        /** @type {Promise<any>} */
        this.settingsQueue = Promise.resolve();
        // A list's value picked with the keys, until it is saved (settingPicked): {el, timer}.
        this.settingPending = null;
        // An open server drawer's firewall rules (readRules), whether they are folded out, and the reads asked for.
        /** @type {{lines: string[], running: boolean, expected: number, errors: string[]} | null} */
        this.rules = null;
        /** @type {boolean | null} */
        this.rulesOpen = null; // null: as their count says
        this.rulesAsked = 0;
        // A server's networking switch being saved: server id → {key, value} (saveNetworking).
        this.networkingWaiting = new Map();
        this.currentPublicIpCountryCode = '';
        this.init();
    }

    // Online = a handshake in the last 5 minutes, as the server computed it.
    isClientActiveFromTraffic(clientTraffic) {
        return !!(clientTraffic && clientTraffic.active);
    }

    init() {
        document.addEventListener('DOMContentLoaded', () => {
            console.log("AmneziaWG Web UI initializing...");
            this.applyTheme(this.getPreferredTheme(), false);
            this.renderAttention();
            this.registerTips();
            this.setupEventListeners();
            this.setupLiveUpdates();
            this.loadInitialData();
        });
    }

    // Utility function to safely get elements
    getElement(id) {
        const element = document.getElementById(id);
        if (!element) {
            console.warn(`Element with id '${id}' not found`);
        }
        return element;
    }

    // A form control by id, or null. Typed for tsc as an input, so .value, .checked and
    // .disabled check (a plain HTMLElement has none of them); selects, textareas and
    // buttons come through here too.
    /** @param {string} id @returns {HTMLInputElement | null} */
    control(id) {
        return /** @type {HTMLInputElement | null} */ (document.getElementById(id));
    }

    // Escape user-controlled strings for safe HTML rendering
    escapeHtml(value) {
        return String(value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    // A server's transport parameters as "S1=50", "HeaderProtection=on"...
    transportTokens(protocol, transportParams = {}) {
        const orderedKeys = (window.Protocols.supportsS34(protocol))
            ? ['S1', 'S2', 'S3', 'S4', 'H1', 'H2', 'H3', 'H4']
            : ['S1', 'S2', 'H1', 'H2', 'H3', 'H4'];
        const parts = orderedKeys
            .filter((key) => transportParams[key] !== undefined && transportParams[key] !== null && transportParams[key] !== '')
            .map((key) => `${key}=${transportParams[key]}`);

        // Never the key itself: these are shown in the client drawers.
        if (window.Protocols.supportsAwg3(protocol) && String(transportParams.HeaderProtectionKey || '').trim()) {
            parts.push('HeaderProtection=on');
        }
        if (window.Protocols.supportsAwg31(protocol) && transportParams.RandomTrailers) {
            parts.push('RandomTrailers=on');
        }
        if (window.Protocols.supportsAwg31(protocol) && transportParams.DisableCookies) {
            parts.push('DisableCookies=on');
        }

        return parts;
    }

    async apiFetch(input, init = {}) {
        return this.api.fetch(input, init);
    }

    async downloadBlob(url, fallbackFilename) {
        return this.api.downloadBlob(url, fallbackFilename);
    }

    autosizeTextarea(textarea, maxHeightPx = 260) {
        if (!textarea) return;
        // Let it shrink too (set to auto first)
        textarea.style.height = 'auto';
        const next = Math.min(textarea.scrollHeight, maxHeightPx);
        textarea.style.height = `${next}px`;
        textarea.style.overflowY = textarea.scrollHeight > maxHeightPx ? 'auto' : 'hidden';
    }

    enableTextareaAutosize(textarea, maxHeightPx = 260) {
        if (!textarea) return;
        textarea.style.resize = 'none';
        textarea.style.whiteSpace = 'pre-wrap';
        textarea.style.overflowWrap = 'anywhere';

        const handler = () => this.autosizeTextarea(textarea, maxHeightPx);
        textarea.removeEventListener('input', handler);
        textarea.addEventListener('input', handler);
        // Initial sizing
        handler();
    }

    // UTF-8 byte size, for the QR payload diagnostics.
    getUtf8ByteLength(text) {
        return new TextEncoder().encode(String(text)).length;
    }

    generateQrIntoContainer(qrContainer, text, size = 300) {
        if (!qrContainer) return;

        const value = String(text ?? '');
        qrContainer.innerHTML = '';

        if (!value.trim()) {
            qrContainer.innerHTML = `
                <div class="rounded-lg border px-3 py-2 text-sm callout-red">
                    No configuration text to encode.
                </div>
            `;
            return;
        }

        // M, then L for a config too large for M. H, the densest, turned a 450-byte
        // config into 109 modules a side (81 at M): harder to scan off a screen, and
        // a screen does not get dirty.
        const levels = [QRCode?.CorrectLevel?.M, QRCode?.CorrectLevel?.L].filter((l) => l !== undefined);

        let lastError = null;
        for (const level of levels) {
            try {
                qrContainer.innerHTML = '';
                new QRCode(qrContainer, {
                    text: value,
                    width: size,
                    height: size,
                    colorDark: "#000000",
                    colorLight: "#ffffff",
                    correctLevel: level,
                });
                lastError = null;
                break;
            } catch (err) {
                lastError = err;
            }
        }

        if (lastError) {
            const bytes = this.getUtf8ByteLength(value);
            const safeMsg = this.escapeHtml(lastError?.message || String(lastError));
            qrContainer.innerHTML = `
                <div class="rounded-lg border px-3 py-2 text-sm callout-red">
                    <div class="font-semibold mb-1">QR code could not be generated</div>
                    <div class="mb-2">Most commonly this happens when the config is too large for a QR code (payload: <span class=\"font-mono\">${bytes}</span> bytes).</div>
                    <div class="text-xs text-red-700 dark:text-[#f87171] font-mono break-all">${safeMsg}</div>
                    <div class="mt-2">Use Download .conf instead.</div>
                </div>
            `;
        }
    }

    // Every button and switch in generated markup names its action in data-action,
    // with data-server / data-client; one listener per event type runs it. There are
    // no inline handlers, so nginx can send script-src 'self'. Buttons act on click,
    // switches and selects on change.
    setupActions() {
        const ids = (el) => /** @type {[string, string]} */ ([el.dataset.server, el.dataset.client]);
        const actions = {
            'toggle-server': (el) => this.toggleServer(el.dataset.server, el.checked),
            'add-client': (el) => this.addClient(el.dataset.server),
            'server-settings': (el) => this.showServerConfig(el.dataset.server),
            'server-menu': (el) => this.openServerMenu(el.dataset.server, el),
            'server-traffic': (el) => this.showServerTraffic(el.dataset.server),
            'server-logs': (el) => this.openServerLogs(el.dataset.server),
            'start-server': (el) => this.toggleServer(el.dataset.server, true),
            'fold-clients': (el) => this.foldClients(el.dataset.server),
            'probe-egress': (el) => this.probeServerEgressIp(el.dataset.server, el),
            'raw-config': (el) => this.showRawServerConfig(el.dataset.server),
            'toggle-client': (el) => this.toggleClientSuspend(...ids(el)),
            'client-qr': (el) => { window.Ui.closeDrawer(); this.showClientQRCode(...ids(el)); },
            'client-edit': (el) => this.showClientParamsModal(...ids(el)),
            'client-menu': (el) => this.openClientMenu(...ids(el), el),
            'client-diagnosis': (el) => this.showClientDiagnosis(...ids(el)),
            'randomize': () => this.generateRandomParams(),
            'generate-key': () => this.fillHeaderProtectionKey('t-HeaderProtectionKey'),
            'generate-signatures': () => this.generateSignaturePackets(),
            'generate-client-group': (el) => this.generateClientGroup(el.dataset.group),
            'copy-public-key': () => this.copyText(document.getElementById('s-publicKey')?.textContent, 'Public key'),
            'show-checks': () => document.getElementById('checks')?.scrollIntoView({ block: 'nearest' }),
            'reload-page': () => window.location.reload(),
            'open-settings': () => this.openSettings(),
            'change-password': () => this.openPasswordDialog(),
            'remove-password': () => this.openRemovePasswordDialog(),
            'sign-out': (el) => this.signOut(el),
            'end-signin': (el) => this.openEndSigninDialog(el.dataset.signin),
            'toggle-signins': () => this.toggleSignins(),
            'add-passkey': () => this.openPasskeyDialog(),
            'end-passkey': (el) => this.openEndPasskeyDialog(el.dataset.passkey),
            'toggle-passkeys': () => this.togglePasskeys(),
            'toggle-monitor': (el) => this.toggleMonitor(el),
            'open-activity': () => this.showActivity(),
            'server-activity': (el) => this.showActivity(el.dataset.server),
            'toggle-rules': (el) => this.toggleRules(el),
            'change-proxies': () => this.openProxiesDialog(),
            'change-geoip': () => this.openGeoipDialog(),
            'change-bot': () => this.openBotDialog(),
            'toggle-telegram': (el) => this.toggleTelegram(el),
            'toggle-countries': (el) => this.toggleCountryWarning(el),
            'change-countries': (el) => this.openCountriesDialog(...ids(el)),
            'geoip-test': (el) => this.testGeoipProvider(el),
            'telegram-test': (el) => this.testTelegram(el),
            'telegram-chat': (el) => this.pickTelegramChat(el),
            'telegram-remove': () => this.removeTelegramBot(),
        };
        const run = (event) => {
            const el = event.target.closest('[data-action]');
            if (!el || !actions[el.dataset.action]) return;
            const onChange = el.tagName === 'INPUT' || el.tagName === 'SELECT';
            if ((event.type === 'change') !== onChange) return;
            actions[el.dataset.action](el, event);
        };
        document.addEventListener('click', run);
        document.addEventListener('change', run);
    }

    setupEventListeners() {
        this.setupActions();
        this.getElement('showCreateServerBtn')?.addEventListener('click', () => this.openCreateServerModal());
        this.getElement('themeToggleBtn')?.addEventListener('click', () => this.toggleTheme());
        this.getElement('refreshIpBtn')?.addEventListener('click', () => this.refreshPublicIp());
        // The charts are drawn to their width.
        let resizeFrame = 0;
        window.addEventListener('resize', () => {
            cancelAnimationFrame(resizeFrame);
            resizeFrame = requestAnimationFrame(() => {
                this.drawTraffic();
                this.redrawServerTraffic();
            });
        });
        this.setupDrawerForms();
    }

    // Light/dark toggle. The OS preference only picks the first theme; after a click
    // the choice is remembered. The theme is a `dark` class on <body>, which the
    // Tailwind dark: classes and the few body.dark rules in style.css key off.
    getPreferredTheme() {
        try {
            const saved = localStorage.getItem('amnezia_theme');
            if (saved === 'dark') return true;
            if (saved === 'light') return false;
        } catch (_) {
            // ignore
        }

        return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    }

    applyTheme(isDark, persist = true) {
        document.body.classList.toggle('dark', !!isDark);
        this.updateThemeButton(!!isDark);

        if (persist) {
            try {
                localStorage.setItem('amnezia_theme', isDark ? 'dark' : 'light');
            } catch (_) {
                // ignore
            }
        }
    }

    toggleTheme() {
        const isDark = document.body.classList.contains('dark');
        this.applyTheme(!isDark, true);
    }

    updateThemeButton(isDark) {
        const btn = this.getElement('themeToggleBtn');
        if (!btn) return;
        btn.innerHTML = window.Ui.icon(isDark ? 'sun' : 'moon');
        // The label from the string, not read back: the tooltip may hold the title aside.
        const label = isDark ? 'Switch to light theme' : 'Switch to dark theme';
        btn.title = label;
        btn.setAttribute('aria-label', label);
    }

    // Collapse long help text so dialogs stay short enough to show their fields
    // and action buttons without scrolling. Closed by default.
    updateTransportDescription(protocol, prefix = 't-') {
        const description = document.getElementById(`${prefix}Description`);
        if (!description) return;
        description.innerHTML = this.getTransportDescriptionHtml(protocol);
    }

    toggleProtocolFields(protocol, prefix = 't-') {
        const allowS34 = window.Protocols.supportsS34(protocol);
        const allowRanges = window.Protocols.supportsHeaderRanges(protocol);
        const allowAwg3 = window.Protocols.supportsAwg3(protocol);
        const allowAwg31 = window.Protocols.supportsAwg31(protocol);

        ['S3', 'S4'].forEach((key) => {
            const element = this.control(`${prefix}${key}`);
            if (!element) return;
            element.disabled = !allowS34;
            if (!allowS34) {
                element.value = '';
            }
            const container = /** @type {HTMLElement | null} */ (element.closest('label, div'));
            if (container) {
                container.style.display = allowS34 ? '' : 'none';
            }
        });

        ['H1', 'H2', 'H3', 'H4'].forEach((key) => {
            const element = this.control(`${prefix}${key}`);
            if (!element) return;
            element.placeholder = allowRanges ? '123 or 123-456' : '123';
        });

        // AWG 3.x header protection. Clearing the key on downgrade keeps the
        // submitted payload consistent with the protocol the user picked.
        const keyElement = this.control(`${prefix}HeaderProtectionKey`);
        if (keyElement) {
            keyElement.disabled = !allowAwg3;
            if (!allowAwg3) keyElement.value = '';
            const row = document.getElementById(`${prefix}HeaderProtectionKeyRow`)
                || keyElement.closest('label, div');
            if (row) row.style.display = allowAwg3 ? '' : 'none';
        }

        ['RandomTrailers', 'DisableCookies'].forEach((key) => {
            const element = this.control(`${prefix}${key}`);
            if (!element) return;
            element.disabled = !allowAwg31;
            if (!allowAwg31) element.checked = false;
        });
        const awg31Row = document.getElementById(`${prefix}Awg31OptionsRow`);
        if (awg31Row) awg31Row.style.display = allowAwg31 ? '' : 'none';

        this.updateTransportDescription(protocol, prefix);
    }

    // Live updates: one EventSource on /api/events (core/events.py) carrying
    // server_status, traffic_update and activity. It is an ordinary request, so the browser sends
    // the sign-in's cookie with it, reconnects a dropped stream by itself, and every
    // (re)open resyncs. The browser gives a stream up only on an answer that is not a
    // stream -- a 401 once the sign-in has ended, a 502 while the panel restarts -- and
    // then recoverEvents decides what to do.
    //
    // A hidden tab closes its stream and opens a new one when shown, which also keeps
    // the browser's six connections per host (plain HTTP) from running out across tabs.
    setupLiveUpdates() {
        document.addEventListener('visibilitychange', () => {
            if (document.visibilityState === 'visible') this.openEvents();
            else this.closeEvents();
        });
        // Back from the back/forward cache, which closed the stream.
        window.addEventListener('pageshow', (event) => {
            if (event.persisted && document.visibilityState === 'visible') this.openEvents();
        });
        window.addEventListener('online', () => {
            if (document.visibilityState === 'visible' && this.events?.readyState !== EventSource.OPEN) this.openEvents();
        });
        // EventSource has no timeout: a connection that died without a word (a network
        // change while the tab stayed visible) would just go quiet. The server sends
        // something at least every 15 s (a ping when idle), so 45 s of silence means
        // the stream is gone.
        setInterval(() => {
            if (this.events && Date.now() - this.lastEventAt > 45000) this.openEvents();
        }, 15000);
        if (document.visibilityState === 'visible') this.openEvents();
    }

    openEvents() {
        this.closeEvents();
        const source = new EventSource('/api/events');
        this.events = source;
        this.lastEventAt = Date.now();
        // Each handler ignores a replaced stream: a late event from it must not touch
        // the page.
        const on = (type, handler) => source.addEventListener(type, (event) => {
            if (source !== this.events) return;
            this.lastEventAt = Date.now();
            handler(event);
        });
        on('open', () => {
            this.updateStatus('Connected to AmneziaWG Web UI', true);
            this.resyncAppState();
            // An open Activity dialog reloads the ring: events missed while the stream
            // was down.
            this.loadActivity();
        });
        on('error', () => {
            this.updateStatus('Reconnecting to AmneziaWG Web UI...', false);
            if (source.readyState === EventSource.CLOSED) this.recoverEvents();
        });
        on('ping', () => {});
        on('server_status', () => this.loadServers());
        // A scheduled check of the public IP or a server's egress is done.
        on('ip_check', () => { this.loadPublicIp(); this.loadServers(); });
        on('traffic_update', (event) => {
            const data = JSON.parse(event.data);
            this.updateServerTraffic(data.server_id, data.traffic, data.at, data.totals);
        });
        // One Activity event; the dialog skips a seq at or below the last it has.
        on('activity', (event) => {
            const data = JSON.parse(event.data);
            this.noteActivity(data);
            this.receiveActivity(data);
            if (data.kind === 'auth' && data.event !== 'auth.fail') this.reloadSignins(); // ⚙'s list, if it is open
        });
    }

    closeEvents() {
        clearTimeout(this.eventsRetryTimer);
        this.eventsRetryTimer = null;
        if (this.events) {
            this.events.close();
            this.events = null;
            this.lastResyncAt = 0; // what happens from here on is missed: the next stream resyncs
        }
    }

    // The browser gave the stream up. One request through apiFetch tells why: a 401
    // takes ApiClient's usual way to the sign-in page; anything else means the panel is
    // restarting or out of reach, so try again.
    async recoverEvents() {
        this.closeEvents();
        try {
            const response = await this.apiFetch('/api/system/status');
            if (response.status === 401) return;
        } catch (_) {
            // Out of reach: the retry below covers it.
        }
        // A hidden tab opens its stream when it is shown again.
        if (this.api.signingIn || document.visibilityState !== 'visible' || this.events) return;
        this.eventsRetryTimer = setTimeout(() => this.openEvents(), 3000);
    }

    // The page's load and its first stream come together; one reload serves both.
    resyncAppState() {
        const now = Date.now();
        if (now - this.lastResyncAt < 2000) return;
        this.lastResyncAt = now;
        this.loadServers({ resync: true });
        this.loadPublicIp();
        this.loadRecentActivity();
    }

    // One of those got no answer, or an error: no event may come to ask again, so ask in a
    // moment. A hidden tab does when it is shown.
    resyncSoon() {
        clearTimeout(this.resyncTimer);
        this.resyncTimer = setTimeout(() => {
            if (document.visibilityState === 'visible' && !this.api.signingIn) this.resyncAppState();
        }, 5000);
    }

    // The header pill: "Live" while the stream is open (traffic arrives every 5 s),
    // "Reconnecting…" otherwise; the full message is its tooltip.
    updateStatus(message, isConnected = null) {
        const frame = this.getElement('statusFrame');
        const label = this.getElement('status');
        const dot = this.getElement('statusDot');
        if (typeof isConnected !== 'boolean') return;
        if (frame) {
            frame.dataset.state = isConnected ? 'connected' : 'reconnecting';
            frame.title = isConnected ? 'Live\nUpdates every 5 s' : `Reconnecting\n${message}`;
        }
        if (label) label.textContent = isConnected ? 'Live' : 'Reconnecting…';
        if (dot) dot.className = `w-2 h-2 rounded-full ${isConnected ? 'bg-green-500 dark:bg-[#16a34a]' : 'bg-amber-500'}`;
    }

    // The header's public IP, with its flag and address tip when GeoIP placed it.
    updatePublicIp(ip, countryCode = null, place = null, owner = null) {
        const publicIpElement = this.getElement('publicIp');
        const nextIp = String(ip || '').trim();
        if (!nextIp) return;

        const normalizedCountryCode = typeof countryCode === 'string'
            ? countryCode.trim().toUpperCase()
            : '';

        if (normalizedCountryCode) {
            this.currentPublicIpCountryCode = normalizedCountryCode;
        } else if (this.currentPublicIp && this.currentPublicIp !== nextIp) {
            this.currentPublicIpCountryCode = '';
        }

        this.currentPublicIp = nextIp;

        if (publicIpElement) {
            if (place || owner) this.noteGeo(nextIp, this.currentPublicIpCountryCode, place, owner);
            publicIpElement.innerHTML = window.ServerUi.placedAddr(nextIp, (v) => this.escapeHtml(v ?? ''), this.currentPublicIpCountryCode);
            publicIpElement.className = 'whitespace-nowrap';
        }
    }

    // A new public IP is written into every client config's Endpoint, so say how
    // many devices now hold a config pointing at the old address.
    async refreshPublicIp() {
        const button = this.control('refreshIpBtn');
        const before = this.currentPublicIp;
        if (button) button.disabled = true;
        try {
            // A 502 means detection failed and nothing was changed.
            const data = await this.postJson('/api/system/refresh-ip', {});
            this.publicIpCheck = { at: Date.now() / 1000, ok: true };
            this.updatePublicIp(data.public_ip, data.public_ip_geo_country_code, data.public_ip_geo, data.public_ip_geo_owner);
            await this.loadServers();
            if (data.public_ip === before) {
                this.showTempMessage(`Public IP is still ${data.public_ip}`, 'success');
            } else {
                const stale = this.lastServers.flatMap((s) => s.clients || []).filter((c) => c.config_outdated).length;
                this.showTempMessage(stale
                    ? `Public IP changed to ${data.public_ip}. ${stale} client config${stale === 1 ? '' : 's'} to re-import.`
                    : `Public IP changed to ${data.public_ip}`, stale ? 'info' : 'success');
            }
        } catch (error) {
            this.publicIpCheck = { at: Date.now() / 1000, ok: false };
            this.patchIpChecks();
            console.error('Error refreshing IP:', error);
            this.showTempMessage(error.message, 'error');
        } finally {
            if (button) button.disabled = false;
        }
    }

    // A card's ↻: the egress and, in the same check, the DNS. The answer is the egress alone;
    // the DNS comes with the servers, unless they could not be loaded again (an older check).
    async probeServerEgressIp(serverId, buttonElement = null) {
        const server = (this.lastServers || []).find((s) => s.id === serverId);
        if (server && server.status !== 'running') {
            this.showTempMessage(`${server.name} is stopped. Start it to check its egress IP and DNS.`, 'error');
            return;
        }
        if (buttonElement) buttonElement.disabled = true;
        try {
            const probe = await this.postJson(`/api/servers/${serverId}/egress-ip`, {});
            await this.loadServers();
            const name = server?.name || 'Server';
            const now = this.lastServers.find((s) => s.id === serverId);
            const dns = now?.egress_probe?.checked_at >= probe.checked_at ? window.ServerUi.dnsWords(now.dns_probe) : null;
            const egress = probe.external_ip ? `${name} reaches the internet as ${probe.external_ip}`
                : `${name}: no external access${probe.error ? ` (${probe.error})` : ''}`;
            this.showTempMessage(dns ? `${egress}. ${dns.text}` : egress, !probe.external_ip ? 'error' : dns && !dns.ok ? 'info' : 'success');
        } catch (error) {
            console.error('Error checking egress IP and DNS:', error);
            this.showTempMessage(`Could not check the egress IP and DNS: ${error.message}`, 'error');
            this.loadServers();
        } finally {
            if (buttonElement) buttonElement.disabled = false;
        }
    }

    // Custom signature packets I1-I5 (AWG 1.5+). Multi-line textarea fields.
    static get I_PARAM_KEYS() {
        return window.AppConfig.params?.signature || [];
    }

    // AWG 3.x client-side params. Range-valued ('a' or 'a-b'); empty means the
    // daemon keeps its built-in WireGuard default.
    static get AWG3_CLIENT_PARAM_KEYS() {
        return window.AppConfig.params?.awg3Client || [];
    }

    // AWG 3.x client-side fields. Rendered only for AWG 3.x servers, matching how
    // S3/S4 are hidden for AWG 1.5.
    autosizeClientParamTextareas(prefix, maxHeightPx = 260) {
        AmneziaApp.I_PARAM_KEYS.forEach((key) => {
            const el = document.getElementById(`${prefix}-${key}`);
            this.enableTextareaAutosize(el, maxHeightPx);
        });
    }

    // Through the throttle: the stream opens a moment later and would load it all again.
    loadInitialData() {
        this.resyncAppState();
    }

    // A page left open over an upgrade runs the old code until it is loaded again: beside
    // the build label, "new version, reload". Asked on every resync, so once the restarted
    // panel's stream opens. An answer without a label is a panel older than 2.14.2: a rollback.
    noteBuild(label) {
        const own = this.getElement('build')?.dataset.build;
        const notice = this.getElement('newBuild');
        if (notice) notice.hidden = label === own;
    }

    async loadPublicIp() {
        try {
            const data = await this.getJson('/api/system/status');
            this.noteBuild(data.build_label);
            this.ipCheckSeconds = Number(data.ip_check_seconds) || 0;
            this.publicIpCheck = data.public_ip_check || null;
            this.geoipOn = data.geoip !== false;
            this.paintCountries();
            this.patchIpChecks();
            if (data.public_ip) {
                this.updatePublicIp(data.public_ip, data.public_ip_geo_country_code, data.public_ip_geo, data.public_ip_geo_owner);
            } else {
                const el = this.getElement('publicIp');
                if (el) {
                    el.textContent = 'Not detected';
                    el.className = 'whitespace-nowrap text-gray-700 dark:text-[#bac5d4]';
                }
            }
        } catch (error) {
            console.error('Error loading public IP:', error); // what is shown stays
            this.resyncSoon();
        }
    }

    // `resync`: the page may have missed ticks (a hidden tab, a new stream), so every
    // running server's last hour is fetched again, not only a newly started one's. An answer
    // that a later request's overtook is older than what is shown, and dropped. Without an
    // answer the cards stay, and it is asked again (resyncSoon).
    async loadServers({ resync = false } = {}) {
        const asked = ++this.serversAsked;
        try {
            const servers = await this.getJson('/api/servers');
            if (asked > this.serversShown) {
                this.lastServers = Array.isArray(servers) ? servers : [];
                this.renderServers(servers);
                this.serversShown = asked;
                this.serversFailed = false;
            }
            this.loadTrafficHistory(resync);
        } catch (error) {
            console.error('Error loading servers:', error);
            if (!this.serversShown) this.showServerError('Failed to load servers. Trying again…');
            else if (!this.serversFailed && !this.api.signingIn) this.showTempMessage('Could not load the servers. Trying again…', 'error');
            this.serversFailed = true;
            this.resyncSoon();
        }
    }

    renderServers(servers) {
        const serversList = this.getElement('serversList');
        if (!serversList) return;
        (servers || []).forEach((server) => {
            const probe = server.egress_probe;
            if (probe?.external_ip) this.noteGeo(probe.external_ip, probe.external_ip_geo_country_code, probe.external_ip_geo, probe.external_ip_geo_owner);
            const dns = server.dns_probe;
            if (dns?.server) this.noteGeo(dns.server, dns.server_geo_country_code, dns.server_geo, dns.server_geo_owner);
            if (dns?.resolver) this.noteGeo(dns.resolver, dns.resolver_geo_country_code, dns.resolver_geo, dns.resolver_geo_owner);
            this.noteTrafficGeo(server.traffic);
        });

        // A render nobody asked for (an IP check is done) must not take the field being
        // typed in: it waits until the rename ends, whose save loads the servers again.
        this.renderWaits = !!serversList.querySelector('[data-rename]');
        if (this.renderWaits) return;

        // A full render replaces every button, so a ⋯ menu would stay anchored to a
        // detached one, and the focus would be lost.
        const focused = serversList.contains(document.activeElement) ? document.activeElement : null;
        window.Ui.closeMenu();
        serversList.innerHTML = window.ServerUi.renderServersHtml({
            servers,
            escapeHtml: (v) => this.escapeHtml(v),
            renderServerClients: (serverId, clients) => {
                const server = servers.find((s) => s.id === serverId) || {};
                return this.renderServerClients(serverId, clients, server.traffic || {});
            },
            verdictOf: (server) => this.serverVerdict(server),
            footOf: (server) => {
                this.footHtml[server.id] = this.serverFootHtml(server.id);
                return this.footHtml[server.id];
            },
        });
        if (focused) window.Ui.returnFocus(focused);
        this.renderAttention();
        this.syncDrawerState();
        window.Ui.syncTip(); // a tip over a button that is gone goes too
        this.drawTraffic();
    }

    renderServerClients(serverId, clients, traffic = {}) {
        const server = (this.lastServers || []).find((s) => s.id === serverId) || { id: serverId };
        return window.ServerUi.renderServerClientsHtml({
            server,
            clients,
            traffic,
            sparks: this.sparks(server),
            unfolded: this.unfolded.has(serverId),
            escapeHtml: (v) => this.escapeHtml(v),
            isClientActiveFromTraffic: (clientTraffic) => this.isClientActiveFromTraffic(clientTraffic),
        });
    }

    // A stopped server's clients, shown or folded; the focus stays on the line's button.
    foldClients(serverId) {
        if (!this.unfolded.delete(serverId)) this.unfolded.add(serverId);
        this.renderServers(this.lastServers);
        /** @type {HTMLElement | null} */ (document.querySelector(`[data-action="fold-clients"][data-server="${CSS.escape(serverId)}"]`))?.focus();
    }

    // The status strip: servers running, clients online (handshake <= 5 min), and every
    // running server's traffic: its rate now and its last hour.
    renderStrip() {
        const servers = this.lastServers || [];
        const running = servers.filter((s) => s.status === 'running').length;
        let total = 0;
        let online = 0;
        servers.forEach((server) => {
            const clients = server.clients || [];
            const traffic = server.traffic || {};
            total += clients.length;
            online += clients.filter((c) => window.ServerUi.isOnline(server, c, traffic[c.id],
                (t) => this.isClientActiveFromTraffic(t))).length;
        });
        const set = (id, value) => { const el = document.getElementById(id); if (el) el.textContent = String(value); };
        set('stripServersRunning', running);
        set('stripServersTotal', servers.length);
        set('stripClientsOnline', online);
        set('stripClientsTotal', total);

        this.patchIpChecks();
        const live = servers.filter((s) => s.status === 'running');
        const rateNow = live.reduce((a, s) => a + Object.values(s.traffic || {})
            .reduce((b, t) => b + (Number(t?.sent_bps) || 0) + (Number(t?.received_bps) || 0), 0), 0) / 1e6;
        set('stripTrafficNow', live.length ? window.Charts.rateNum(rateNow) : '–');
        const chart = document.getElementById('stripTrafficChart');
        if (chart) chart.innerHTML = live.length ? window.Charts.mirrored({ w: 76, h: 22, ...this.lastHour(live, 48) }).svg : '';
    }

    openServerLogs(serverId) {
        const server = (this.lastServers || []).find((s) => s.id === serverId);
        if (server) this.showServerLogs(serverId, server.interface);
    }

    // A server's ⋯: Rename and Delete, after the line's actions where they are not shown (a phone).
    openServerMenu(serverId, anchor) {
        const server = (this.lastServers || []).find((s) => s.id === serverId);
        if (!server) return;
        const run = {
            'server-settings': () => this.showServerConfig(serverId),
            'server-traffic': () => this.showServerTraffic(serverId),
            'server-activity': () => this.showActivity(serverId),
            'server-logs': () => this.openServerLogs(serverId),
            'raw-config': () => this.showRawServerConfig(serverId),
        };
        const hidden = window.ServerUi.LINE_ACTIONS.filter(([action]) =>
            !anchor.parentElement.querySelector(`[data-action="${action}"]`)?.getClientRects().length);
        window.Ui.openMenu(anchor, [
            ...hidden.map(([action, label, icon]) => ({ label, icon, run: run[action] })),
            { label: 'Rename', icon: 'edit', run: () => this.renameServer(serverId, document.querySelector(`[data-name="${serverId}"]`)) },
            '-',
            { label: 'Delete server', icon: 'trash', danger: true, run: () => this.deleteServer(serverId) },
        ]);
    }

    openClientMenu(serverId, clientId, anchor) {
        window.Ui.openMenu(anchor, [
            { label: 'Settings', icon: 'gear', run: () => this.showClientParamsModal(serverId, clientId) },
            { label: 'Rename', icon: 'edit', run: () => this.renameClient(serverId, clientId, document.querySelector(`[data-name="${clientId}"]`)) },
            { label: 'Download .conf', icon: 'download', run: () => this.downloadClientConfig(serverId, clientId) },
            '-',
            { label: 'New keys', icon: 'key', run: () => this.renewClientKeys(serverId, clientId) },
            { label: 'Delete client', icon: 'trash', danger: true, run: () => this.deleteClient(serverId, clientId) },
        ]);
    }

    // Every 5 s: the running server's new telemetry, patched into its rows in place, its
    // tick (`at`) appended to the last hour the charts draw, and its interface's totals.
    updateServerTraffic(serverId, traffic, at = null, totals = undefined) {
        const server = (this.lastServers || []).find((s) => s.id === serverId);
        if (!server) return;
        const previous = server.traffic || {};
        server.traffic = (traffic && typeof traffic === 'object') ? traffic : {};
        this.noteTrafficGeo(server.traffic);
        if (totals !== undefined) server.totals = totals;
        if (Number.isFinite(at)) this.appendTrafficTick(server, at);
        this.patchServerRows(server, previous);
        this.drawBand(server);
        this.renderStrip();
        this.redrawServerTraffic(serverId, 'tick');
    }

    patchServerRows(server, previous = server.traffic || {}) {
        window.ServerUi.patchClients({
            container: this.getElement(`clients-${server.id}`),
            server,
            traffic: server.traffic || {},
            previous,
            sparks: this.sparks(server),
            escapeHtml: (v) => this.escapeHtml(v),
            isClientActiveFromTraffic: (t) => this.isClientActiveFromTraffic(t),
        });
        this.patchServerHead(server);
        this.renderAttention();
        window.Ui.syncTip();
    }

    // --- verdicts, the cards' foot lines and the Attention box (lan-dash's) ----------------

    // The Activity ring (GET /api/activity, newest first): the cards' foot lines and the
    // open health problems come from it; the stream's `activity` events keep it current.
    // Events the stream brings meanwhile are kept, as in the dialog's loadActivity.
    async loadRecentActivity() {
        const pending = this.activityPending = [];
        try {
            const body = await this.getJson('/api/activity');
            if (this.activityPending !== pending) return; // a newer request has it
            const events = Array.isArray(body?.events) ? body.events : [];
            const top = events[0]?.seq ?? 0;
            this.recentActivity = [...pending.filter((e) => e.seq > top).sort((a, b) => b.seq - a.seq), ...events];
        } catch (error) {
            console.error('Error loading activity:', error);
            if (this.activityPending !== pending) return;
            this.activityPending = null;
            this.resyncSoon();
            return;
        }
        this.activityPending = null;
        this.refreshVerdicts();
    }

    // One SSE `activity` event; one at or below the newest seq is a duplicate.
    noteActivity(event) {
        if (!Number.isFinite(event?.seq)) return;
        this.activityPending?.push(event);
        if (this.recentActivity.length && event.seq <= this.recentActivity[0].seq) return;
        this.recentActivity.unshift(event);
        if (this.recentActivity.length > 1000) this.recentActivity.length = 1000;
        if (window.ModalUi.MARKS.includes(event.event)) this.redrawServerTraffic(); // its mark
        if (window.ModalUi.FOOT_EVENTS.has(event.event)) this.refreshVerdicts();
        else this.renderAttention(); // it may be a To re-import row's reason
    }

    // The lines /status reports now, as the ring tells them: a health.problem with no
    // health.clear of the same line after it. {line, serverId} (null when it names no
    // single server).
    healthProblems() {
        const open = new Map();
        for (let i = this.recentActivity.length - 1; i >= 0; i -= 1) { // oldest first
            const e = this.recentActivity[i];
            const line = e?.detail?.problem;
            if (!line) continue;
            if (e.event === 'health.problem') open.set(line, { line, serverId: e.server_id || null });
            if (e.event === 'health.clear') open.delete(line);
        }
        return [...open.values()];
    }

    serverVerdict(server) {
        return window.ServerUi.verdict(server, server.traffic || {},
            this.healthProblems().filter((p) => p.serverId === server.id));
    }

    // The card's last line: the server's newest event of any kind, and at the line's end (not
    // on a phone) its last alert or clear (ModalUi.FOOT_EVENTS) when that is an older one,
    // since clients coming and going would soon push it off. A click opens its Activity.
    // Nothing without an event: the foot hides.
    serverFootHtml(serverId) {
        const events = this.recentActivity.filter((e) => e.server_id === serverId);
        if (!events.length) return '';
        const alert = events.find((e) => window.ModalUi.FOOT_EVENTS.has(e.event));
        return this.footPartHtml(events[0], 'foot-last')
            + (alert && alert !== events[0] ? this.footPartHtml(alert, 'foot-alert') : '');
    }

    // One event on that line, as Activity says it (activityLine).
    footPartHtml(e, cls) {
        const { badge, when, words } = this.activityLine(e);
        return `<span class="${cls}">${badge}<span class="flex-none tabular-nums text-gray-600 dark:text-[#98a6ba]">${when}</span>`
            + `<span class="min-w-0 truncate">${words}</span></span>`;
    }

    // A card's verdict (its border and mark) and foot, in place: telemetry may bring a
    // diagnosis, the ring a health problem or an alert.
    patchServerHead(server) {
        const S = window.ServerUi;
        const card = document.querySelector(`article[data-server-id="${CSS.escape(server.id)}"]`);
        if (!card) return;
        const verdict = this.serverVerdict(server);
        const cls = S.cardClass(verdict.level);
        if (card.className !== cls) card.className = cls;
        const mark = /** @type {HTMLElement | null} */ (card.querySelector('[data-mark]'));
        const attrs = S.markAttrs(verdict);
        const key = `${attrs.className}|${attrs.title}`;
        if (mark && mark.dataset.verdict !== key) {
            mark.dataset.verdict = key;
            mark.className = attrs.className;
            mark.textContent = attrs.text;
            mark.title = attrs.title;
        }
        const foot = card.querySelector('[data-foot]');
        const html = this.serverFootHtml(server.id);
        if (foot && this.footHtml[server.id] !== html) {
            this.footHtml[server.id] = html;
            foot.innerHTML = html;
        }
    }

    refreshVerdicts() {
        (this.lastServers || []).forEach((server) => this.patchServerHead(server));
        this.renderAttention();
    }

    // The Attention box, lan-dash's callout: "1 problem · 3 warnings", then a row per thing
    // to look at, worst first, each with the button that shows it, drawn only when they change.
    renderAttention() {
        const box = document.getElementById('attention');
        const list = document.getElementById('attentionRows');
        if (!box || !list) return;
        const rows = this.attentionRows();
        const html = rows.map((r) => r.html).join('');
        if (this.attentionHtml !== html) {
            this.attentionHtml = html;
            list.innerHTML = html;
        }
        const bad = rows.filter((r) => r.level === 'bad').length;
        const warn = rows.length - bad;
        const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
        const head = [bad ? count(bad, 'problem') : '', warn ? count(warn, 'warning') : ''].filter(Boolean).join(' · ');
        document.getElementById('attentionHead').textContent = head;
        box.hidden = !head;
    }

    attentionRows() {
        const S = window.ServerUi;
        const safe = (v) => this.escapeHtml(v ?? '');
        const rows = [];
        const row = (level, label, words, button) => ({
            level,
            html: `<div class="attn-row"><span class="${S.VMARK[level]}">${S.GLYPH[level]}</span>`
                + `<span class="min-w-0"><strong class="font-semibold">${label}:</strong> ${words}</span>${button}</div>`,
        });
        const btn = (action, label, server = '', client = '') => `<button type="button" class="btn btn-secondary btn-sm"
            data-action="${action}"${server ? ` data-server="${safe(server)}"` : ''}${client ? ` data-client="${safe(client)}"` : ''}>${label}</button>`;
        this.healthProblems().forEach((p) => rows.push(row('bad', 'Health', safe(p.line),
            p.serverId ? btn('server-activity', 'Activity', p.serverId) : btn('open-activity', 'Activity'))));
        (this.lastServers || []).filter((s) => S.dnsCutOff(s)).forEach((s) => rows.push(row('warn', 'DNS cut off',
            `${safe(s.name)} gives its clients ${S.addr(s.dns_probe.server, safe)}, a private address, and blocks LAN: they connect, and names do not resolve.`,
            btn('server-settings', 'Settings', s.id))));
        (this.lastServers || []).forEach((s) => (s.clients || []).forEach((c) => {
            const on = `${safe(c.name)} on ${safe(s.name)}`;
            const verdict = (s.traffic || {})[c.id]?.diagnosis?.verdict;
            if (verdict === 'old_config') {
                rows.push(row('bad', 'Old config', `${on}: its handshakes carry parameters this server no longer uses.`,
                    btn('client-diagnosis', 'Evidence', s.id, c.id)));
            }
            if (verdict === 'maybe_blocked') {
                rows.push(row('warn', 'Maybe blocked', `${on}: the server answers its handshakes and none completes.`,
                    btn('client-diagnosis', 'Evidence', s.id, c.id)));
            }
            if (c.config_outdated) {
                const issued = S.stamp(c.config_issued_at);
                const reason = this.reimportReason(s, c)
                    || `its config changed after it was handed out${issued ? ` on ${safe(issued)}` : ''}`;
                rows.push(row('warn', 'To re-import', `${on}: ${reason}.`,
                    btn('client-qr', 'Show QR', s.id, c.id)));
            }
        }));
        return rows.sort((a, b) => (a.level === b.level ? 0 : a.level === 'bad' ? -1 : 1));
    }

    // --- the address tip, lan-dash's: flag and address, place, owner -------------------

    noteGeo(address, cc, place, owner) {
        const ip = window.ServerUi.hostOf(address);
        if (ip && (cc || place || owner)) this.geo.set(ip, { cc: cc || '', place: place || '', owner: owner || '' });
    }

    noteTrafficGeo(traffic) {
        Object.values(traffic || {}).forEach((t) => {
            if (t?.endpoint) this.noteGeo(t.endpoint, t.geo_country_code, t.geo, t.geo_owner);
        });
    }

    // An address no payload placed (one in Activity, a failed sign-in's): asked once, then
    // the tip shown meanwhile is drawn again.
    async lookupGeo(ip) {
        if (this.geoPending.has(ip)) return;
        this.geoPending.add(ip);
        try {
            const answer = await this.getJson(`/api/geo/${encodeURIComponent(ip)}`);
            this.geo.set(ip, { cc: answer.country_code || '', place: answer.place || '', owner: answer.owner || '' });
        } catch (error) {
            this.geo.set(ip, { cc: '', place: '', owner: '' });
        }
        this.geoPending.delete(ip);
        window.Ui.refreshTip();
    }

    // --- traffic history: the page's last hour, and the small charts drawn from it ------

    // Each running server's last hour. On a resync every one (ticks may have been
    // missed); otherwise only a server not loaded yet (just started). A stopped server's
    // goes: it has no band, and its next start fetches it again.
    async loadTrafficHistory(all = false) {
        const running = (this.lastServers || []).filter((s) => s.status === 'running');
        Object.keys(this.trafficHistory).forEach((id) => {
            if (!running.some((s) => s.id === id)) delete this.trafficHistory[id];
        });
        const wanted = running.filter((s) => all || !this.trafficHistory[s.id]?.loaded);
        if (!wanted.length) return;
        await Promise.all(wanted.map(async (server) => {
            try {
                const data = window.Charts.fromApi(await this.getJson(`/api/servers/${server.id}/traffic?range=1h`));
                const history = { t: data.t, clients: {}, loaded: true };
                Object.entries(data.clients).forEach(([id, c]) => { history.clients[id] = { down: c.down, up: c.up }; });
                // Ticks that arrived while the request was out.
                const local = this.trafficHistory[server.id];
                const last = data.t[data.t.length - 1] ?? 0;
                local?.t.forEach((t, i) => {
                    if (t <= last || t > data.now + AmneziaApp.CLOCK_STEP) return; // or from before the clock was set back
                    history.t.push(t);
                    Object.entries(local.clients).forEach(([id, c]) => {
                        history.clients[id] ??= { down: new Array(history.t.length - 1).fill(null), up: new Array(history.t.length - 1).fill(null) };
                        history.clients[id].down.push(c.down[i] ?? null);
                        history.clients[id].up.push(c.up[i] ?? null);
                    });
                });
                this.padTrafficHistory(history);
                this.trafficHistory[server.id] = history;
                if (data.now) this.noteTrafficTime(data.now);
            } catch (error) {
                console.error('Error loading traffic history:', error);
            }
        }));
        this.drawTraffic();
    }

    // How far (s) the server's clock may seem to go back without having been set back: the
    // servers' ticks and the history's answers do not come in one order.
    static CLOCK_STEP = 60;

    // The newest tick's time, where the charts end; back too when the clock was set back.
    noteTrafficTime(at) {
        if (at > this.trafficAt || at < this.trafficAt - AmneziaApp.CLOCK_STEP) this.trafficAt = at;
    }

    // One tick of a running server, from traffic_update: its clients' rates now, and
    // whatever is over an hour old falls off. What the clock recorded ahead of itself before
    // it was set back goes, as in services/history.py: else nothing is added until it has
    // caught up.
    appendTrafficTick(server, at) {
        const history = (this.trafficHistory[server.id] ??= { t: [], clients: {}, loaded: false });
        if (history.t.includes(at)) return; // the history already had it
        while (history.t.length && history.t[history.t.length - 1] > at) history.t.pop();
        this.padTrafficHistory(history);
        history.t.push(at);
        (server.clients || []).forEach((client) => {
            const t = server.traffic[client.id];
            // A new client: no data before it.
            const none = () => new Array(history.t.length - 1).fill(null);
            const c = (history.clients[client.id] ??= { down: none(), up: none() });
            c.down.push(t ? (Number(t.sent_bps) || 0) / 1e6 : null);
            c.up.push(t ? (Number(t.received_bps) || 0) / 1e6 : null);
        });
        this.padTrafficHistory(history);
        let drop = 0;
        while (drop < history.t.length && history.t[drop] <= at - 3600) drop += 1;
        if (drop) {
            history.t.splice(0, drop);
            Object.values(history.clients).forEach((c) => { c.down.splice(0, drop); c.up.splice(0, drop); });
        }
        this.noteTrafficTime(at);
    }

    // Every client's series as long as the times: null where it has no data.
    padTrafficHistory(history) {
        const n = history.t.length;
        Object.values(history.clients).forEach((c) => {
            ['down', 'up'].forEach((key) => {
                for (let i = c[key].length; i < n; i++) c[key][i] = null;
                c[key].length = n;
            });
        });
    }

    // The last hour of these servers together, in `n` buckets: {down, up}.
    lastHour(servers, n) {
        const { buckets, sumSeries } = window.Charts;
        const end = this.trafficAt || Date.now() / 1000;
        const parts = servers.map((s) => this.trafficHistory[s.id]).filter(Boolean).map((h) => {
            const list = Object.values(h.clients);
            return {
                down: buckets(h.t, sumSeries(list.map((c) => c.down), h.t.length), end - 3600, end, n),
                up: buckets(h.t, sumSeries(list.map((c) => c.up), h.t.length), end - 3600, end, n),
            };
        });
        return { down: sumSeries(parts.map((p) => p.down), n), up: sumSeries(parts.map((p) => p.up), n) };
    }

    // Each client's last hour in 60 buckets, for the sparklines in its row.
    sparks(server) {
        const history = this.trafficHistory[server?.id];
        if (!history) return {};
        const { buckets } = window.Charts;
        const end = this.trafficAt || Date.now() / 1000;
        const out = {};
        Object.entries(history.clients).forEach(([id, c]) => {
            out[id] = { down: buckets(history.t, c.down, end - 3600, end, 60), up: buckets(history.t, c.up, end - 3600, end, 60) };
        });
        return out;
    }

    // A running card's band: its last hour, and beside it the rates now and the totals.
    drawBand(server) {
        const { maxOf, mirrored } = window.Charts;
        const plot = /** @type {HTMLElement | null} */ (document.querySelector(`[data-band-plot="${server.id}"]`));
        if (plot) {
            plot.innerHTML = ''; // measured empty: the chart takes the width the rates leave
            const lh = this.lastHour([server], 120);
            plot.innerHTML = mirrored({ w: plot.clientWidth, h: 44, down: lh.down, up: lh.up,
                dTop: Math.max(maxOf(lh.down), 1), uTop: Math.max(maxOf(lh.up), 0.25) }).svg;
            plot.title = 'Last hour'; // written again, so a tip over it follows
        }
        const nums = document.getElementById(`band-${server.id}`);
        if (nums) window.ServerUi.patchBand(nums, server);
    }

    // Each IP's ↻ in the colour of its last check (ServerUi.ipCheckLevel); at each tick too,
    // since a check grows old.
    patchIpChecks() {
        const level = (at, ok) => window.ServerUi.ipCheckLevel(at, ok, this.ipCheckSeconds);
        document.querySelectorAll('[data-tip="egress"]').forEach((/** @type {HTMLElement} */ button) => {
            const probe = (this.lastServers || []).find((s) => s.id === button.dataset.server)?.egress_probe;
            button.dataset.level = level(probe?.checked_at, !!probe?.external_ip);
        });
        const button = this.getElement('refreshIpBtn');
        if (button) button.dataset.level = this.publicIpCheck ? level(this.publicIpCheck.at, this.publicIpCheck.ok) : '';
    }

    // Every chart on the page: the bands, the sparklines and the strip.
    drawTraffic() {
        (this.lastServers || []).filter((s) => s.status === 'running').forEach((server) => {
            this.drawBand(server);
            this.patchServerRows(server);
        });
        this.renderStrip();
    }

    showServerError(message) {
        const serversList = this.getElement('serversList');
        if (serversList) {
            serversList.innerHTML = `
                <div class="text-center py-8 text-red-700 dark:text-[#f87171]">
                    ${message}
                </div>
            `;
        }
    }

    // Server management methods
    async deleteServer(serverId) {
        const server = (this.lastServers || []).find(s => s.id === serverId);
        const count = (server?.clients || []).length;
        const ok = await window.Ui.confirm({
            title: `Delete ${this.escapeHtml(server?.name || 'this server')}?`,
            body: `The interface <span class="font-mono">${this.escapeHtml(server?.interface || '')}</span> stops and `
                + `${count === 1 ? 'its client config stops' : `its ${count} client configs stop`} working. This cannot be undone.`,
            confirmLabel: 'Delete server',
        });
        if (!ok) return;
        try {
            await this.postJson(`/api/servers/${serverId}`, undefined, 'DELETE');
            this.showTempMessage(`${server?.name || 'Server'} deleted`, 'success');
        } catch (error) {
            console.error('Error deleting server:', error);
            this.showTempMessage(`Could not delete ${server?.name || 'the server'}: ${error.message}`, 'error');
        }
        this.loadServers();
    }

    // For a leaked config or a lost phone: the old config stops, the client stays as it is.
    // The new config opens at once, since nothing connects until the device has it.
    async renewClientKeys(serverId, clientId) {
        const client = this.findClient(serverId, clientId);
        const name = client?.name || 'this client';
        const ok = await window.Ui.confirm({
            title: `New keys for ${this.escapeHtml(name)}?`,
            body: 'The config it has stops working right away, on every device that holds it, until the new one is imported. '
                + 'Its name, address, parameters and traffic history stay.<br><br>'
                + 'The old config still shows the server\'s address, its S and H values and any header protection key, '
                + 'which all its clients share. Only new transport parameters replace those, for everyone.',
            confirmLabel: 'New keys',
        });
        if (!ok) return;
        try {
            const data = await this.postJson(`/api/servers/${serverId}/clients/${clientId}/new-keys`, {});
            await this.loadServers();
            if (!data.applied) {
                this.showTempMessage(`The running server did not take the new keys of ${name}: the old config still works. Stop and start the server.`, 'error');
                return;
            }
            this.showTempMessage(`${name} has new keys: import the new config`, 'success');
        } catch (error) {
            console.error('Error renewing client keys:', error);
            this.showTempMessage(`Could not renew the keys of ${name}: ${error.message}`, 'error');
            return;
        }
        await this.showClientQRCode(serverId, clientId);
    }

    async deleteClient(serverId, clientId) {
        const server = (this.lastServers || []).find(s => s.id === serverId);
        const client = (server?.clients || []).find(c => c.id === clientId);
        const ok = await window.Ui.confirm({
            title: `Delete ${this.escapeHtml(client?.name || 'this client')}?`,
            body: `Its config stops working on the device right away and `
                + `${window.ServerUi.addr(client?.client_ip || '', (v) => this.escapeHtml(v))} becomes free. This cannot be undone.`,
            confirmLabel: 'Delete client',
        });
        if (!ok) return;
        try {
            await this.postJson(`/api/servers/${serverId}/clients/${clientId}`, undefined, 'DELETE');
            this.showTempMessage(`${client?.name || 'Client'} deleted`, 'success');
        } catch (error) {
            console.error('Error deleting client:', error);
            this.showTempMessage(`Could not delete ${client?.name || 'the client'}: ${error.message}`, 'error');
        }
        this.loadServers();
    }

    renderIfWaiting() {
        if (this.renderWaits) this.renderServers(this.lastServers);
    }

    // Inline rename: `target` is the element showing the name; it becomes a text field.
    renameServer(serverId, target) {
        const server = (this.lastServers || []).find(s => s.id === serverId);
        window.Ui.startRename(target, {
            value: server ? server.name : (target?.textContent || '').trim(),
            label: 'New server name',
            onKept: () => this.renderIfWaiting(),
            onSave: async (name) => {
                await this.postJson(`/api/servers/${serverId}/rename`, { name });
                this.showTempMessage(`Renamed to ${name}`, 'success');
                this.loadServers();
            },
        });
    }

    renameClient(serverId, clientId, target) {
        const client = this.findClient(serverId, clientId);
        window.Ui.startRename(target, {
            value: client ? client.name : (target?.textContent || '').trim(),
            label: 'New client name',
            onKept: () => this.renderIfWaiting(),
            inputClass: 'text-sm font-medium',
            onSave: async (name) => {
                await this.postJson(`/api/servers/${serverId}/clients/${clientId}/rename`, { name });
                if (client) client.name = name;
                this.showTempMessage(`Renamed to ${name}`, 'success');
                this.loadServers();
            },
        });
    }

    findClient(serverId, clientId) {
        const server = (this.lastServers || []).find((s) => s.id === serverId);
        return (server?.clients || []).find((c) => c.id === clientId);
    }

    // GET JSON; throws with the server's error message on a non-2xx answer, and on a
    // 2xx that is not JSON (a proxy's sign-in page, a cut-off body): an answer that
    // says nothing must not read as an empty one ("No servers yet").
    async getJson(url) {
        const response = await this.apiFetch(url);
        const data = await response.json().catch(() => undefined);
        if (!response.ok) throw new Error(data?.error || `HTTP ${response.status}`);
        if (data === undefined) throw new Error(`The answer to ${url} was not JSON`);
        return data;
    }

    // POST (or another verb) JSON and return the parsed reply; throws with the
    // server's error message on a non-2xx answer. `init`: more for fetch, such as a signal.
    /** @param {string} url @param {any} [body] @param {string} [method] @param {RequestInit} [init] */
    async postJson(url, body, method = 'POST', init = {}) {
        const response = await this.apiFetch(url, {
            ...init,
            method,
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(data?.error || `HTTP ${response.status}`);
        return data;
    }

    // The Enabled switch of a client's drawer. Suspending one that is online asks first, as a
    // server's stop does. The route flips the state it finds, so one that was suspended
    // elsewhere while the question was open is left alone.
    async toggleClientSuspend(serverId, clientId) {
        if (this.stateStillAsked(clientId)) return;
        const server = (this.lastServers || []).find((s) => s.id === serverId);
        let client = this.findClient(serverId, clientId);
        if (server && client && window.ServerUi.isOnline(server, client, (server.traffic || {})[clientId], (t) => this.isClientActiveFromTraffic(t))) {
            this.syncDrawerState();
            const ok = await window.Ui.confirm({
                title: `Suspend ${this.escapeHtml(client.name)}?`,
                body: 'It is online now. It loses the VPN until you switch it on again; its config stays valid.',
                confirmLabel: 'Suspend client',
                danger: false,
            });
            if (!ok) return;
            client = this.findClient(serverId, clientId);
            if (!client || client.suspended) { this.syncDrawerState(); return; }
        }
        this.stateAsked.set(clientId, !!client?.suspended);
        this.syncDrawerState();
        try {
            const data = await this.postJson(`/api/servers/${serverId}/clients/${clientId}/suspend`, {});
            const name = data?.client?.name || 'Client';
            this.showTempMessage(data?.suspended
                ? `${name} suspended; its config cannot connect until reactivated`
                : `${name} reactivated`, 'success');
        } catch (error) {
            console.error('Error toggling client suspend:', error);
            this.showTempMessage(`Could not ${client?.suspended ? 'reactivate' : 'suspend'} ${client?.name || 'the client'}: ${error.message}`, 'error');
        }
        await this.loadServers();
        this.stateAsked.delete(clientId);
        this.syncDrawerState();
    }

    // The Running switch of a server's drawer. Stopping asks first and names who is online;
    // the switch stays on until the answer.
    async toggleServer(serverId, shouldRun) {
        if (this.stateStillAsked(serverId)) return;
        const action = shouldRun ? 'start' : 'stop';
        const server = (this.lastServers || []).find((s) => s.id === serverId);
        if (!shouldRun) {
            this.syncDrawerState();
            const online = (server?.clients || []).filter((c) => window.ServerUi.isOnline(server, c, (server.traffic || {})[c.id],
                (t) => this.isClientActiveFromTraffic(t)));
            const names = online.map((c) => `<strong>${this.escapeHtml(c.name)}</strong>`).join(', ');
            const ok = await window.Ui.confirm({
                title: `Stop ${this.escapeHtml(server?.name || 'this server')}?`,
                body: online.length ? `Online now: ${names}. They lose the VPN until it starts again.` : 'No client is online now.',
                confirmLabel: 'Stop server',
                danger: false,
            });
            if (!ok) return;
        }
        this.stateAsked.set(serverId, shouldRun);
        this.syncDrawerState();
        try {
            await this.postJson(`/api/servers/${serverId}/${action}`, {});
            this.showTempMessage(`${server?.name || 'Server'} ${shouldRun ? 'started' : 'stopped'}`, 'success');
        } catch (error) {
            console.error(`Error ${action}ing server:`, error);
            this.showTempMessage(`Could not ${action} ${server?.name || 'the server'}: ${error.message}`, 'error');
        }
        await this.loadServers();
        this.stateAsked.delete(serverId);
        this.syncDrawerState();
    }

    // A switch flipped again before its last change was answered: back to what was asked
    // for, and say so. True when it was.
    stateStillAsked(id) {
        if (!this.stateAsked.has(id)) return false;
        this.syncDrawerState();
        this.showTempMessage('The last change is still being made. Try again in a moment.', 'info');
        return true;
    }

    // An open drawer's Status switch, and a server's "· running", as the last answer says
    // (or as asked for, while its request runs). The form under it is left alone.
    syncDrawerState() {
        const box = this.control('d-state');
        if (!box) return;
        const { server: serverId, client: clientId } = box.dataset;
        const server = (this.lastServers || []).find((s) => s.id === serverId);
        const client = clientId ? this.findClient(serverId, clientId) : null;
        if (!server || (clientId && !client)) return; // deleted meanwhile
        const running = server.status === 'running';
        box.checked = this.stateAsked.get(clientId || serverId) ?? (client ? !client.suspended : running);
        this.paintCountries();
        const word = document.getElementById('d-running');
        const text = running ? 'running' : 'stopped';
        if (!word || word.textContent === text) return;
        word.textContent = text;
        this.drawerCtx?.onStateChange?.();
        this.readRules(serverId);
    }

    async copyText(text, what = 'Text') {
        try {
            await navigator.clipboard.writeText(String(text || ''));
            this.showTempMessage(`${what} copied`, 'success');
        } catch (_) {
            this.showTempMessage('This browser blocked the clipboard; select the text and copy it instead.', 'error');
        }
    }

    showTempMessage(message, type) {
        window.Ui.toast(message, ['error', 'info'].includes(type) ? type : 'success');
    }
}

// Initialize the application
const amneziaApp = new AmneziaApp();