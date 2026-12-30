// AmneziaWG Web UI - the forms, shown in the side drawer: new server, server
// settings, add client and edit client.
//
// The rules live only in the backend: as you type, the form is sent to
// POST /api/validate (a dry run) and its errors and warnings are shown under the
// fields. The primary button is enabled when nothing is invalid and, for an edit,
// something changed. These are methods of AmneziaApp, installed onto its prototype
// at the bottom of this file, like modals.js. Buttons name their action in
// data-action (AmneziaApp.setupActions); there are no inline handlers (CSP).
//
// Field ids are fixed (one drawer at a time): f-* server basics, t-* transport
// (the prefix toggleProtocolFields works with), s-* settings, c-* client.
class FormUi {
    // --- markup helpers -----------------------------------------------------------
    // A field: one box (.field-box) with its name inside, then the value and, if given, a
    // unit; the hint under it. `long`: on a phone the value takes the line under its name.
    /** @this {AmneziaApp} */
    formField(id, label, value, { type = 'text', hint = '', cls = '', mono = false, placeholder = '', attrs = '', unit = '', long = false } = {}) {
        const safe = (v) => this.escapeHtml(v ?? '');
        return this.fieldBox(id, label,
            `<input id="${id}" type="${type}" class="field ${mono ? 'font-mono' : ''}" value="${safe(value)}" placeholder="${safe(placeholder)}" ${attrs}>`,
            { hint, cls, unit, long });
    }

    // The box itself, for any control: an input, a list, a textarea.
    /** @this {AmneziaApp} */
    fieldBox(id, label, control, { hint = '', cls = '', unit = '', long = false } = {}) {
        return `
            <div class="${cls}">
                <span class="field-box${long ? ' field-box-long' : ''}"><label class="label" for="${id}">${label}</label>${control}${unit ? `<span class="field-unit">${unit}</span>` : ''}</span>
                ${hint ? `<p class="hint">${hint}</p>` : ''}
            </div>`;
    }

    // A row: a name, its lines, one control at the end. `forId` makes the name that control's
    // label. With `whole` the row itself is the label (a switch's): a tap anywhere on it
    // counts, so a title on its lines would show no tip to a finger.
    /** @this {AmneziaApp} */
    formRow(name, lines, control, { forId = '', whole = false, cls = '' } = {}) {
        const tag = whole ? 'label' : 'div';
        const title = forId && !whole ? `<label class="row-name block" for="${forId}">${name}</label>` : `<span class="row-name block">${name}</span>`;
        return `
            <${tag} class="flex items-center justify-between gap-4 py-[3px] ${cls}"${whole && forId ? ` for="${forId}"` : ''}>
                <span class="min-w-0">${title}${[].concat(lines).filter(Boolean).join('')}</span>
                <span class="flex flex-none items-center gap-2">${control}</span>
            </${tag}>`;
    }

    // A line under a row's name, in a tone of toneClass; `title` is its tip. `cut`: kept to one
    // line, the tip has the whole.
    /** @this {AmneziaApp} */
    rowLine(html, { tone = '', title = '', id = '', cut = false } = {}) {
        return `<span class="block text-xs ${cut ? 'truncate' : '[overflow-wrap:anywhere]'} ${this.toneClass(tone)}"${id ? ` id="${id}"` : ''}${title ? ` title="${this.escapeHtml(title)}"` : ''}>${html}</span>`;
    }

    /** @this {AmneziaApp} */
    formSwitch(id, title, description, checked, disabled = false, attrs = '') {
        return this.formRow(title, this.rowLine(description),
            `<span class="switch"><input id="${id}" type="checkbox" ${checked ? 'checked' : ''} ${disabled ? 'disabled' : ''} ${attrs}><span class="track"></span></span>`,
            { forId: id, whole: true, cls: disabled ? 'opacity-60' : 'cursor-pointer' });
    }

    // A list as a field (formSelect) or alone, for a row (selectHtml).
    /** @this {AmneziaApp} */
    selectHtml(id, options, selected, { disabled = false, cls = '', attrs = '' } = {}) {
        const safe = (v) => this.escapeHtml(v ?? '');
        return `<select id="${id}" class="field ${cls}" ${disabled ? 'disabled' : ''} ${attrs}>${options.map(([value, text]) =>
            `<option value="${safe(value)}"${String(value) === String(selected) ? ' selected' : ''}>${safe(text)}</option>`).join('')}</select>`;
    }

    /** @this {AmneziaApp} */
    formSelect(id, label, options, selected, { hint = '', cls = '', disabled = false } = {}) {
        return this.fieldBox(id, label, this.selectHtml(id, options, selected, { disabled }), { hint, cls });
    }

    /** @this {AmneziaApp} */
    formSection(title, inner, extra = '') {
        return `
            <section class="flex flex-col gap-2">
                <div class="flex items-center justify-between gap-3"><h3 class="section-title">${title}</h3>${extra}</div>
                ${inner}
            </section>`;
    }

    // Status, on top of a server's or a client's drawer: its switch, which acts at once
    // (toggleServer, toggleClientSuspend), not with Save. AmneziaApp.syncDrawerState keeps
    // it as the server says. `more`: what else applies at once (a client's Country warning).
    /** @this {AmneziaApp} */
    stateSection(title, description, on, attrs, more = '') {
        return this.formSection('Status', this.formSwitch('d-state', title, `${description} Applies at once.`, on, false, attrs) + more);
    }

    // A short form (Add client, New server): the fields to fill in, a line saying what the
    // rest will be (ctx.restLine, kept current by syncRestLine), and the rest folded. It
    // opens by itself when the server's check finds an error in it (runDrawerCheck).
    /** @this {AmneziaApp} */
    shortForm(first, rest) {
        return `
            ${first}
            <p id="restLine" class="text-xs text-gray-700 dark:text-[#bac5d4]"></p>
            <details id="advanced" class="help text-sm text-gray-900 dark:text-[#e5e7eb]">
                <summary class="row-name">Advanced</summary>
                <div class="mt-2.5 flex flex-col gap-4">${rest}</div>
            </details>`;
    }

    /** @this {AmneziaApp} */
    syncRestLine() {
        const line = document.getElementById('restLine');
        if (line && this.drawerCtx?.restLine) line.innerHTML = this.drawerCtx.restLine();
    }

    /** @this {AmneziaApp} */
    formCallout(html) {
        return `<p class="rounded-lg border px-3 py-2 text-xs callout-amber">${html}</p>`;
    }

    /** @this {AmneziaApp} */
    drawerFooter(primaryLabel, left = '') {
        return `
            ${left}<span class="flex-1"></span>
            <button type="button" id="drawerStatus" hidden data-action="show-checks"
                class="px-1 text-xs font-medium text-red-700 hover:underline dark:text-[#f87171]"></button>
            <button type="button" class="btn btn-secondary" data-close="drawer" data-discard>Cancel</button>
            <button type="submit" id="drawerPrimary" class="btn btn-primary">${primaryLabel}</button>`;
    }

    // Collapsed help under the protocol select; its lines follow the protocol.
    /** @this {AmneziaApp} */
    getTransportDescriptionHtml(protocol) {
        const P = window.Protocols;
        const lines = [
            'S1 and S2 add random bytes to the handshake initiation and response. Common values are 15-150; S1 + 56 must not equal S2.',
            P.supportsS34(protocol) ? 'S3 pads cookie replies and S4 every data packet; S4 above 32 tends to cause "message too long" errors.' : '',
            P.supportsHeaderRanges(protocol)
                ? 'H1-H4 replace WireGuard\'s four message-type headers. Each can be a number or a range like 1000-1400, and the four must not overlap.'
                : 'H1-H4 replace WireGuard\'s four message-type headers, one number each.',
            P.supportsAwg3(protocol)
                ? 'Header protection encrypts the headers instead of only changing them. It needs S1-S4 each 12 or more (the first 12 bytes of each padding are the cipher nonce).'
                : '',
            P.supportsAwg31(protocol)
                ? 'Random trailers append a random number of bytes to packets; disabling cookies drops handshake cookie replies and weakens flood protection.'
                : '',
            'Clients copy all of these from the server, so changing them means every client re-imports its config.',
        ].filter(Boolean);
        return `
            <details class="help text-xs text-gray-900 dark:text-[#e5e7eb]">
                <summary class="row-name">What these values do</summary>
                <div class="mt-2 flex flex-col gap-1 leading-5">${lines.map((l) => `<p>${this.escapeHtml(l)}</p>`).join('')}</div>
            </details>`;
    }

    /** @this {AmneziaApp} */
    protocolFieldHtml(protocol) {
        return this.fieldBox('t-protocol', 'Protocol', `<select id="t-protocol" class="field">${window.Protocols.optionsHtml(protocol)}</select>`);
    }

    /** @this {AmneziaApp} */
    transportFieldsHtml(protocol, t) {
        const num = (k) => this.formField(`t-${k}`, k, t[k] ?? '', { type: 'number', mono: true, attrs: 'min="0" inputmode="numeric"' });
        return `
            <div id="t-Description"></div>
            <div class="grid grid-cols-2 sm:grid-cols-4 gap-x-3 gap-y-2">${num('S1')}${num('S2')}${num('S3')}${num('S4')}</div>
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-x-3 gap-y-2">
                ${['H1', 'H2', 'H3', 'H4'].map((k) => this.formField(`t-${k}`, k, t[k] ?? '', { mono: true })).join('')}
            </div>
            <div id="t-HeaderProtectionKeyRow">
                <label class="label" for="t-HeaderProtectionKey">Header protection key <span class="text-xs font-normal text-gray-600 dark:text-[#98a6ba]">optional</span></label>
                <div class="flex gap-2">
                    <input id="t-HeaderProtectionKey" class="field font-mono" value="${this.escapeHtml(t.HeaderProtectionKey || '')}" placeholder="empty: header protection off">
                    <button type="button" class="btn btn-secondary" data-action="generate-key">Generate</button>
                </div>
                <p class="hint">Encrypts packet headers. Needs S1-S4 each 12 or more; written into every client config.</p>
            </div>
            <div id="t-Awg31OptionsRow" class="flex flex-col">
                ${this.formSwitch('t-RandomTrailers', 'Random trailers', 'Append a random number of bytes to each packet.', t.RandomTrailers)}
                ${this.formSwitch('t-DisableCookies', 'Disable cookies', 'No cookie replies or handshake rate limit under load.', t.DisableCookies)}
            </div>`;
    }

    // Same shape as the transport-params route and /api/validate expect.
    /** @this {AmneziaApp} */
    collectTransportForm() {
        const protocol = this.control('t-protocol')?.value || window.Protocols.DEFAULT;
        const P = window.Protocols;
        const value = (k) => (this.control(`t-${k}`)?.value || '').trim();
        const number = (k) => {
            const raw = value(k);
            if (!raw) return null;
            return /^-?\d+$/.test(raw) ? Number(raw) : raw; // the server explains a bad value
        };
        return {
            protocol,
            S1: number('S1'),
            S2: number('S2'),
            S3: P.supportsS34(protocol) ? number('S3') : null,
            S4: P.supportsS34(protocol) ? number('S4') : null,
            H1: value('H1'), H2: value('H2'), H3: value('H3'), H4: value('H4'),
            HeaderProtectionKey: P.supportsAwg3(protocol) ? value('HeaderProtectionKey') : '',
            RandomTrailers: P.supportsAwg31(protocol) ? !!this.control('t-RandomTrailers')?.checked : false,
            DisableCookies: P.supportsAwg31(protocol) ? !!this.control('t-DisableCookies')?.checked : false,
        };
    }

    // What a client takes from its server, on top of its fields: read here, changed there. A
    // line each for S, H and the switches, so that no range is broken in two.
    /** @this {AmneziaApp} */
    fromServerHtml(server) {
        const protocol = server.protocol || window.Protocols.DEFAULT;
        const tokens = this.transportTokens(protocol, server.transport_params || {});
        const lines = [/^S\d=/, /^H[12]=/, /^H[34]=/, /^(?![SH]\d=)/].map((kind) => tokens.filter((t) => kind.test(t))).filter((line) => line.length);
        return `
            <div class="read-only">
                <p>${window.Ui.icon('lock', 'inline w-3 h-3 mr-1 -mt-0.5')}From the server, the same for every client: <span class="font-medium">${this.escapeHtml(protocol)}</span></p>
                ${lines.length ? `<div class="font-mono text-[13px]">${lines.map((line) =>
                    `<p class="flex flex-wrap gap-x-4">${line.map((t) => `<span class="whitespace-nowrap">${this.escapeHtml(t)}</span>`).join('')}</p>`).join('')}</div>`
                    : '<p>No transport parameters set</p>'}
            </div>`;
    }

    /** @this {AmneziaApp} */
    clientFieldsHtml(server, params) {
        const P = window.Protocols;
        const protocol = server.protocol || P.DEFAULT;
        const safe = (v) => this.escapeHtml(v ?? '');
        const group = (title, words, key) => `
            <div class="flex items-center justify-between gap-3">
                <p class="row-name">${title} <span class="text-xs font-normal text-gray-600 dark:text-[#98a6ba]">${words}</span></p>
                ${this.clientGroupButton(key)}
            </div>`;
        const junk = (key, fallback, unit, cls = '') => this.formField(`c-${key}`, key, params[key] ?? fallback, { type: 'number', mono: true, unit, cls });
        return `
            ${group('Junk packets', 'random, before every handshake', 'junk')}
            <div class="grid grid-cols-2 sm:grid-cols-3 gap-x-3 gap-y-2">
                ${junk('Jc', 8, 'junk packets', 'col-span-2 sm:col-span-1')}${junk('Jmin', 8, 'bytes')}${junk('Jmax', 80, 'bytes')}
            </div>
            <details id="c-packets" class="help text-sm text-gray-900 dark:text-[#e5e7eb]">
                <summary class="row-name">Signature packets I1-I5 <span id="c-packetsSet" class="text-xs font-normal text-gray-600 dark:text-[#98a6ba]"></span></summary>
                <div class="mt-2 flex flex-col gap-2">
                    <p class="text-xs text-gray-700 dark:text-[#bac5d4]">Sent before every handshake. Generate fills them with packets shaped like
                        QUIC or DNS, or random ones; Save keeps them. Tags: <span class="font-mono">&lt;b 0x…&gt; &lt;t&gt; &lt;r n&gt; &lt;rc n&gt; &lt;rd n&gt;</span>, checked as you type.
                        For other shapes (TLS, DTLS, SIP) try
                        <a href="https://architect.vai-rice.space" target="_blank" rel="noopener noreferrer" class="text-purple-700 hover:underline dark:text-[#c084fc]">AmneziaWG Architect</a>
                        and paste its I1-I5 here.</p>
                    ${this.signatureGeneratorHtml()}
                    ${AmneziaApp.I_PARAM_KEYS.map((k) => this.fieldBox(`c-${k}`, k,
                        `<textarea id="c-${k}" rows="1" class="field field-area" placeholder="e.g. &lt;b 0xc6000000010843&gt;&lt;r 16&gt;">${safe(params[k] || '')}</textarea>`)).join('')}
                </div>
            </details>
            ${P.supportsAwg3(protocol) ? `
            ${group('AWG 3.x timing and padding', 'a number or a range like 22-30; empty keeps the default', 'awg3')}
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-x-3 gap-y-2">
                ${AmneziaApp.AWG3_CLIENT_PARAM_KEYS.map((k) => this.formField(`c-${k}`, k, params[k] || '', { mono: true, placeholder: 'default' })).join('')}
            </div>` : ''}`;
    }

    // How many of I1-I5 are set, beside their title: they stay folded.
    /** @this {AmneziaApp} */
    syncPackets() {
        const line = document.getElementById('c-packetsSet');
        if (!line) return;
        const set = AmneziaApp.I_PARAM_KEYS.filter((k) => this.control(`c-${k}`)?.value.trim()).length;
        line.textContent = `optional${set ? ` · ${set} set` : ''}`;
    }

    // Generate for one group of client-side fields: the junk row, or the AWG 3.x timers
    // and padding. A group is drawn together (Jmin <= Jmax; the timers keep each other's
    // rules), groups apart, so redrawing one leaves the others as they are.
    /** @this {AmneziaApp} */
    clientGroupButton(group) {
        return `<button type="button" class="btn btn-secondary flex-none" data-action="generate-client-group" data-group="${group}">Generate</button>`;
    }

    // Fills the group's fields from the server's generator (POST /api/generate, the
    // client_defaults it draws for the server's protocol). Nothing is saved; the drawer
    // checks them like any edit and Save keeps them.
    /** @this {AmneziaApp} */
    async generateClientGroup(group) {
        const ctx = this.drawerCtx;
        const server = (this.lastServers || []).find((s) => s.id === ctx?.serverId);
        if (!server) return;
        const keys = group === 'awg3' ? AmneziaApp.AWG3_CLIENT_PARAM_KEYS : ['Jc', 'Jmin', 'Jmax'];
        try {
            const data = await this.fetchGenerated(server.protocol, server.mtu);
            if (ctx !== this.drawerCtx) return;
            keys.forEach((k) => {
                const el = this.control(`c-${k}`);
                if (el && data.client_defaults?.[k] !== undefined) el.value = data.client_defaults[k];
            });
            this.scheduleDrawerCheck();
        } catch (error) {
            this.showTempMessage(`Could not generate parameters: ${error.message}`, 'error');
        }
    }

    // Generate for I1-I5: a profile (page_config's signatureProfiles), a host for the
    // ones that ask for it, and the server's answer (POST /api/generate).
    /** @this {AmneziaApp} */
    signatureGeneratorHtml() {
        const profiles = window.AppConfig.signatureProfiles || [];
        const safe = (v) => this.escapeHtml(v ?? '');
        return `
            <div class="flex flex-wrap items-center gap-x-3 gap-y-2">
                ${this.fieldBox('c-iProfile', 'Shape', `<select id="c-iProfile" class="field" data-tool>${profiles.map((p) => `<option value="${safe(p.id)}">${safe(p.label)}</option>`).join('')}</select>`)}
                <div id="c-iHostBox" class="min-w-0 flex-1"${profiles[0]?.host ? '' : ' hidden'}>${this.formField('c-iHost', 'Host', '', { mono: true, placeholder: 'empty: a common name', attrs: 'data-tool' })}</div>
                <button type="button" class="btn btn-secondary" data-action="generate-signatures">Generate</button>
            </div>
            <p id="c-iNote" class="hint" hidden></p>`;
    }

    // The profile picked: show the host field if it asks for one.
    /** @this {AmneziaApp} */
    onSignatureProfileChange(profileId) {
        const profile = (window.AppConfig.signatureProfiles || []).find((p) => p.id === profileId);
        const box = document.getElementById('c-iHostBox');
        if (box) box.hidden = !profile?.host;
        const note = document.getElementById('c-iNote');
        if (note) note.hidden = true;
    }

    // Generate: I1-I5 from the server, shaped like the profile, into the fields. Nothing
    // is saved; the drawer checks them like any edit and Save keeps them.
    /** @this {AmneziaApp} */
    async generateSignaturePackets() {
        const ctx = this.drawerCtx;
        const profile = this.control('c-iProfile')?.value;
        if (!ctx?.serverId || !profile) return;
        const host = this.control('c-iHost');
        try {
            const data = await this.postJson('/api/generate', {
                server_id: ctx.serverId,
                signature_profile: profile,
                host: (host?.value || '').trim(),
            });
            if (ctx !== this.drawerCtx) return;
            Object.entries(data.signature_packets || {}).forEach(([k, v]) => {
                const el = this.control(`c-${k}`);
                if (!el) return;
                el.value = v;
                this.autosizeTextarea(el, 200);
            });
            if (host && data.signature_host) host.value = data.signature_host;
            const note = document.getElementById('c-iNote');
            if (note) {
                note.textContent = (data.signature_notes || []).join(' ');
                note.hidden = !note.textContent;
            }
            this.scheduleDrawerCheck();
        } catch (error) {
            this.showTempMessage(`Could not generate packets: ${error.message}`, 'error');
        }
    }

    // What the device routes through the tunnel: split tunnelling per client.
    /** @this {AmneziaApp} */
    allowedIpsFieldHtml(value) {
        return this.formField('c-allowed_ips', 'Allowed IPs', value, {
            mono: true,
            long: true,
            attrs: 'data-list',
            hint: 'What this device sends through the tunnel. <span class="font-mono">0.0.0.0/0</span> is all '
                + 'IPv4; a narrower list (e.g. <span class="font-mono">192.168.1.0/24</span>) is split tunnelling. '
                + 'Adding <span class="font-mono">::/0</span> sends IPv6 in too, where the server drops it '
                + '(a Linux device with IPv6 switched off cannot bring that up).',
        });
    }

    /** @this {AmneziaApp} */
    allowedIps() {
        return (this.control('c-allowed_ips')?.value || '').trim();
    }

    // Jc/Jmin/Jmax as numbers when they are numbers (the server explains anything else).
    /** @this {AmneziaApp} */
    collectClientForm() {
        const value = (k) => (this.control(`c-${k}`)?.value || '').trim();
        const number = (k) => (/^-?\d+$/.test(value(k)) ? Number(value(k)) : value(k));
        const params = { Jc: number('Jc'), Jmin: number('Jmin'), Jmax: number('Jmax') };
        AmneziaApp.I_PARAM_KEYS.forEach((k) => { params[k] = this.control(`c-${k}`)?.value || ''; });
        AmneziaApp.AWG3_CLIENT_PARAM_KEYS.forEach((k) => {
            if (document.getElementById(`c-${k}`)) params[k] = value(k);
        });
        return params;
    }

    // --- checking as you type -----------------------------------------------------
    // ctx: { validateBody(), submit(close) (it closes the drawer with `close`), and optionally edit (true: something is saved already,
    //        so Save arms only on a change), saveLabel, localErrors(), onResult(result), mount(), serverId,
    //        onStateChange() (syncDrawerState: the server was started or stopped), and for a
    //        shortForm restLine() (HTML) and shownErrors() (how many of the server's errors
    //        are about the fields outside Advanced) }
    /** @this {AmneziaApp} */
    openFormDrawer({ title, sub, body, primaryLabel, left = '', ctx }) {
        window.Ui.openDrawer({
            title,
            sub,
            body: `${body}<div id="checks" class="flex flex-col gap-2"></div>`,
            foot: this.drawerFooter(primaryLabel, left),
            onSubmit: () => this.submitDrawer(),
            onClose: () => { this.drawerCtx = null; clearTimeout(this.drawerCheckTimer); },
            mayLeave: () => this.mayLeaveDrawer(ctx),
        });
        // After it: a drawer already open (⚙ clicked twice) closes in there, and its onClose
        // would take this one's.
        this.drawerCtx = ctx;
        this.drawerCheckSeq = 0;
        ctx.mount?.();
        this.syncPackets();
        ctx.opened = this.waitingValues(); // each field's value as the form opened (changedControls)
        this.syncDrawerState(); // opened while its switch is being answered
        this.runDrawerCheck();
    }

    /** @this {AmneziaApp} */
    setupDrawerForms() {
        const body = document.getElementById('drawerBody');
        if (!body) return;
        const onEdit = (e) => {
            const ctx = this.drawerCtx;
            if (!ctx) return;
            if (e.target.tagName === 'TEXTAREA') this.autosizeTextarea(e.target, 200);
            if (e.target.id === 'c-copyFrom') this.fillClientFromCopy(e.target.value);
            if (e.type === 'change' && e.target.id === 'c-iProfile') this.onSignatureProfileChange(e.target.value);
            // Typing marks the transport values as the user's own; values filled in by the
            // generator fire no input event. Picking a protocol is not typing (a select
            // fires input before change), nor is a switch.
            if (e.type === 'input' && e.target.id.startsWith('t-') && e.target.id !== 't-protocol' && e.target.type !== 'checkbox') {
                ctx.transportEdited = true;
            }
            if (e.type === 'change' && e.target.id === 't-protocol') {
                this.toggleProtocolFields(e.target.value, 't-');
                ctx.onProtocolChange?.();
            }
            this.scheduleDrawerCheck();
        };
        body.addEventListener('input', onEdit);
        body.addEventListener('change', onEdit);
        body.addEventListener('change', (e) => {
            const el = /** @type {HTMLInputElement} */ (e.target);
            if (el.dataset.setting) this.settingPicked(el); // ⚙: no form, no Save
            if (el.dataset.networking) this.saveNetworking(el);
        });
        // How a list's value was picked (settingPicked).
        ['keydown', 'pointerdown'].forEach((type) => body.addEventListener(type, (e) => {
            const el = /** @type {HTMLElement} */ (e.target);
            if (el.matches('select[data-setting]')) el.toggleAttribute('data-keyed', type === 'keydown');
        }));
        // A folded textarea has no height to measure: size it when its section opens
        // (toggle does not bubble, hence the capture).
        body.addEventListener('toggle', (e) => {
            const box = /** @type {HTMLDetailsElement} */ (e.target);
            if (box.open) box.querySelectorAll('textarea').forEach((el) => this.autosizeTextarea(el, 200));
        }, true);
    }

    // An edit form's controls that wait for its Save: not a switch that applies at once, nor
    // what only feeds a Generate button (data-tool).
    /** @returns {HTMLInputElement[]} */
    waitingControls() {
        return [.../** @type {NodeListOf<HTMLInputElement>} */ (document.querySelectorAll('#drawerBody :is(input, select, textarea)[id]'))]
            .filter((el) => !['action', 'networking', 'tool'].some((k) => k in el.dataset));
    }

    // A control's value as a save takes it, so that 08 is 8, and a list (data-list) is the same
    // whatever its spaces.
    controlValue(el) {
        if (el.type === 'checkbox') return String(el.checked);
        const typed = el.value.trim();
        if (el.type === 'number' && /^-?\d+$/.test(typed)) return String(Number(typed));
        return 'list' in el.dataset ? typed.split(',').map((v) => v.trim()).filter(Boolean).join(', ') : typed;
    }

    /** @this {AmneziaApp} */
    waitingValues() {
        return new Map(this.waitingControls().map((el) => [el.id, this.controlValue(el)]));
    }

    // The ids of the controls changed since the form opened: in an edit form what a Save would
    // change, so what is marked, what arms Save, and what the server drawer sends; in any form
    // what leaving it would lose (mayLeaveDrawer).
    /** @this {AmneziaApp} */
    changedControls() {
        const opened = this.drawerCtx?.opened;
        return new Set(opened ? this.waitingControls().filter((el) => opened.has(el.id) && opened.get(el.id) !== this.controlValue(el)).map((el) => el.id) : []);
    }

    // What is changed and not saved, in Save's colour: the field's box, a switch's name, and
    // the summary over a folded one. Generated values fire no event, but end in a check too.
    /** @this {AmneziaApp} */
    markChanged() {
        if (!this.drawerCtx?.edit) return;
        const changed = this.changedControls();
        // A client's QR closes the form and holds the saved config: not beside changes.
        const qr = /** @type {HTMLButtonElement | null} */ (document.querySelector('#drawerFoot [data-action="client-qr"]'));
        if (qr) {
            qr.disabled = changed.size > 0;
            qr.title = changed.size ? 'Save the changes first' : '';
        }
        this.waitingControls().forEach((el) => {
            const shown = el.type === 'checkbox' ? el.closest('label') : el.closest('.field-box') || el;
            shown.classList.toggle('is-changed', changed.has(el.id));
        });
        document.querySelectorAll('#drawerBody details').forEach((group) =>
            group.querySelector('summary').classList.toggle('is-changed', !!group.querySelector(':not(summary).is-changed')));
    }

    /** @this {AmneziaApp} */
    scheduleDrawerCheck() {
        this.markChanged();
        this.syncPackets();
        const box = document.getElementById('checks');
        if (box) box.innerHTML = '<p class="text-sm text-gray-600 dark:text-[#98a6ba]">Checking…</p>';
        this.syncRestLine();
        clearTimeout(this.drawerCheckTimer);
        this.drawerCheckTimer = setTimeout(() => this.runDrawerCheck(), 280);
    }

    /** @this {AmneziaApp} */
    isDrawerDirty() {
        return !this.drawerCtx?.edit || this.changedControls().size > 0;
    }

    // ×, Escape or a click beside a form: what is typed and not saved is not lost without a
    // question. Not while it is being saved, which leaving does not stop.
    /** @this {AmneziaApp} */
    mayLeaveDrawer(ctx) {
        if (ctx.saving || !this.changedControls().size) return true;
        this.askDiscard(ctx.edit ? 'Discard the changes?' : 'Discard this form?')
            .then((ok) => { if (ok && ctx === this.drawerCtx) window.Ui.closeDrawer(); });
        return false;
    }

    askDiscard(title) {
        return window.Ui.confirm({ title, body: 'What you typed is not saved.', confirmLabel: 'Discard', cancelLabel: 'Keep editing' });
    }

    // A dialog with a form, which leaves as a drawer's does. `state.saving` is the caller's, while
    // its Save is on its way. The password of now, which a browser may fill in, is no change.
    /** @this {AmneziaApp} */
    formDialog(html) {
        const state = { saving: false };
        const typed = () => [.../** @type {NodeListOf<HTMLInputElement>} */ (form.querySelectorAll('input, select, textarea'))]
            .filter((el) => !('tool' in el.dataset) && el.autocomplete !== 'current-password').map((el) => this.controlValue(el)).join('\n');
        const box = window.Ui.openDialog(html, {
            size: 'max-w-md',
            mayLeave: () => {
                if (state.saving || typed() === opened) return true;
                this.askDiscard('Discard the changes?').then((ok) => { if (ok && form.isConnected) window.Ui.closeDialog(); });
                return false;
            },
        });
        const form = box.querySelector('form');
        const opened = typed();
        return { box, form, state };
    }

    // Sends the form to /api/validate and shows the answer. Resolves the result, or
    // null when the drawer closed or a newer check overtook this one.
    /** @this {AmneziaApp} */
    async runDrawerCheck() {
        const ctx = this.drawerCtx;
        if (!ctx) return null;
        this.syncRestLine();
        const seq = ++this.drawerCheckSeq;
        let result;
        const shown = ctx.shownErrors?.() || 0; // as the form is sent, not as it is when answered
        let folded = 0; // errors in the fields under Advanced
        let unchecked = false; // no answer: that is no fault of the form
        try {
            result = await this.postJson('/api/validate', ctx.validateBody());
            folded = (result.errors || []).length - shown;
        } catch (error) {
            result = { errors: [`Could not check the form: ${error.message}`], warnings: [] };
            unchecked = true;
        }
        if (ctx !== this.drawerCtx || seq !== this.drawerCheckSeq) return null;
        const advanced = /** @type {HTMLDetailsElement | null} */ (document.getElementById('advanced'));
        if (advanced && folded > 0) advanced.open = true;
        result.errors = [...(ctx.localErrors?.() || []), ...(result.errors || [])];
        result.warnings = result.warnings || [];
        const packets = /** @type {HTMLDetailsElement | null} */ (document.getElementById('c-packets'));
        if (packets && result.errors.some((e) => /\bI[1-5]\b/.test(e))) packets.open = true;
        // A new form has no name yet: until one was typed, that is said, not held against it.
        const name = ctx.nameField && this.control(ctx.nameField).value.trim();
        if (name) ctx.named = true;
        const fresh = name === '' && !ctx.named && !unchecked && result.errors.length === 1;

        const box = document.getElementById('checks');
        if (box) box.innerHTML = this.renderChecks(result, fresh);
        const status = document.getElementById('drawerStatus');
        if (status) {
            status.hidden = !result.errors.length || fresh;
            status.textContent = result.errors.length === 1 ? '1 thing to fix' : `${result.errors.length} things to fix`;
        }
        result.unchecked = unchecked;
        ctx.onResult?.(result);
        const primary = this.control('drawerPrimary');
        const dirty = this.isDrawerDirty();
        if (primary) {
            // Without an answer Save stays: it asks again before it saves anything.
            primary.disabled = (result.errors.length > 0 && !unchecked) || !dirty || !!ctx.saving;
            if (ctx.edit) primary.textContent = dirty ? ctx.saveLabel : 'No changes';
        }
        return result;
    }

    /** @this {AmneziaApp} */
    renderChecks({ errors, warnings }, fresh = false) {
        const list = (items) => `<ul class="mt-1 list-disc pl-5 flex flex-col gap-0.5">${items.map((x) => `<li>${this.escapeHtml(x)}</li>`).join('')}</ul>`;
        const quiet = (text) => `<span class="text-xs text-gray-600 dark:text-[#98a6ba]">${text}</span>`;
        let html = '';
        if (errors.length && !fresh) {
            html += `<div class="rounded-lg border px-3 py-2 text-sm callout-red" role="alert">
                <strong class="font-semibold">${errors.length === 1 ? 'One thing to fix' : `${errors.length} things to fix`}</strong>${list(errors)}</div>`;
        }
        if (warnings.length) {
            html += `<div class="rounded-lg border px-3 py-2 text-sm callout-amber">
                <strong class="font-semibold">Worth a look</strong> <span class="text-xs">(saving still works)</span>${list(warnings)}</div>`;
        }
        const state = fresh ? quiet(this.escapeHtml(errors[0].replace(/\.?$/, '.')))
            : html ? '' : `<span class="inline-flex items-center gap-1.5 text-[13px] text-green-700 dark:text-[#4ade80]">${window.Ui.icon('check')}No problems found.</span>`;
        return `${html}<p class="flex flex-wrap items-center gap-x-2">${state}${quiet('Checked by the server as you type.')}</p>`;
    }

    /** @this {AmneziaApp} */
    async submitDrawer() {
        const ctx = this.drawerCtx;
        const primary = this.control('drawerPrimary');
        if (!ctx || !primary || primary.disabled || ctx.saving) return;
        ctx.saving = true; // the check below draws the button again
        primary.disabled = true;
        clearTimeout(this.drawerCheckTimer);
        let failed = false;
        let again = false;
        try {
            await ctx.drawing; // a picked protocol's parameters are still on their way
            const result = await this.runDrawerCheck();
            if (!result || result.errors.length || ctx !== this.drawerCtx) {
                document.getElementById('checks')?.scrollIntoView({ block: 'nearest' });
                again = !!result?.unchecked;
                return;
            }
            // By the answer another drawer may be open: that one stays.
            await ctx.submit(() => { if (ctx === this.drawerCtx) window.Ui.closeDrawer(); });
        } catch (error) {
            failed = true;
            console.error('Saving failed:', error);
            this.showTempMessage(error.message, 'error');
        } finally {
            ctx.saving = false;
            if (again && ctx === this.drawerCtx) primary.disabled = false; // no answer to the check: press it again
        }
        if (failed && ctx === this.drawerCtx) {
            this.markChanged(); // a part of it may be saved
            this.runDrawerCheck();
        }
    }

    // --- new server -----------------------------------------------------------------
    /** @this {AmneziaApp} */
    async openCreateServerModal() {
        const servers = this.lastServers || [];
        const builtIn = window.AppConfig.defaults;
        // The newest server is the template for what a deployment keeps the same: MTU,
        // DNS, NAT and LAN blocking (NAT off where the router routes the tunnel's
        // subnet itself). The built-in values serve only the first server.
        const newest = servers.reduce((a, s) => (!a || (s.created_at || 0) >= (a.created_at || 0) ? s : a), null);
        const newestDns = newest ? [].concat(newest.dns || []).join(', ') : '';
        const base = newest
            ? { mtu: newest.mtu, dns: newestDns || builtIn.dns, enable_nat: newest.enable_nat, block_lan_cidrs: newest.block_lan_cidrs }
            : builtIn;
        const usedPorts = new Set(servers.map((s) => Number(s.port)));
        let port = Number(builtIn.port);
        while (usedPorts.has(port)) port += 1;
        const usedThird = new Set(servers.map((s) => (/^10\.10\.(\d+)\./.exec(s.subnet || '') || [])[1]).filter(Boolean).map(Number));
        let third = 0;
        while (usedThird.has(third) && third < 255) third += 1;

        const protocol = window.Protocols.DEFAULT;
        const mtu = base.mtu;
        // Every server gets its own random parameters (it used to be one fixed set
        // unless Randomize was pressed).
        const generated = await this.fetchGenerated(protocol, mtu).catch(() => null);
        const transport = generated?.transport_params || {};
        const basics = () => ({
            name: (this.control('f-name')?.value || '').trim(),
            port: this.numberOrText('f-port'),
            subnet: (this.control('f-subnet')?.value || '').trim(),
            mtu: this.numberOrText('f-mtu'),
            dns: (this.control('f-dns')?.value || '').trim(),
            endpoint_host: (this.control('f-endpoint_host')?.value || '').trim(),
        });
        const transportParams = () => {
            const { protocol: _protocol, ...rest } = this.collectTransportForm();
            return rest;
        };
        const on = (id) => !!this.control(id)?.checked;
        // What the folded fields will make, as they stand; the MTU, an endpoint host and
        // the switches that start off only when they were touched.
        const restLine = () => {
            const b = basics();
            const mono = (v) => `<span class="font-mono">${this.escapeHtml(v)}</span>`;
            const { RandomTrailers, DisableCookies, ...values } = transportParams();
            const parameters = !Object.values(values).some((v) => v !== null && v !== '') ? 'no obfuscation parameters'
                : this.drawerCtx?.transportEdited ? 'your own parameters' : 'new random parameters';
            const parts = [
                `UDP ${mono(b.port)}`, `subnet ${mono(b.subnet)}`,
                String(b.mtu) !== String(mtu) && `MTU ${mono(b.mtu)}`,
                `DNS ${mono(b.dns)}`,
                b.endpoint_host && `endpoint host ${mono(b.endpoint_host)}`,
                `NAT ${on('f-nat') ? 'on' : 'off'}`, `LAN ${on('f-lan') ? 'blocked' : 'allowed'}`,
                on('f-analyzer') && 'connection analyzer on',
                parameters, RandomTrailers && 'random trailers', DisableCookies && 'cookies disabled',
            ];
            return `${parts.filter(Boolean).join(', ')}. ${on('f-autostart') ? 'It starts right away.' : 'It stays stopped until you start it.'}`;
        };

        this.openFormDrawer({
            title: 'New server',
            sub: newest
                ? `MTU, DNS, NAT and LAN blocking copied from <span class="text-purple-700 dark:text-[#c084fc]">${this.escapeHtml(newest.name)}</span>; clients are added afterwards.`
                : 'Creates an interface and its config; clients are added afterwards.',
            body: this.shortForm(`
                <div class="flex flex-col gap-2">
                    ${this.formField('f-name', 'Name', '', { placeholder: 'e.g. Home NL' })}
                    ${this.protocolFieldHtml(protocol)}
                </div>`, `
                ${this.formSection('Server', `
                    <div class="grid grid-cols-1 sm:grid-cols-2 gap-x-3 gap-y-2">
                        ${this.formField('f-port', 'Port (UDP)', port, { type: 'number', mono: true })}
                        ${this.formField('f-subnet', 'Subnet', `10.10.${third}.0/24`, { mono: true })}
                        ${this.formField('f-mtu', 'MTU', mtu, { type: 'number', mono: true, hint: '1280-1440; 1420 suits most links, 1280 the most restrictive ones.' })}
                        ${this.formField('f-dns', 'DNS servers', base.dns, { mono: true, hint: 'Comma-separated, pushed to clients.' })}
                        ${this.formField('f-endpoint_host', 'Endpoint host', '', { cls: 'sm:col-span-2', mono: true, placeholder: `detected: ${this.currentPublicIp || 'public IP'}`,
                            hint: 'Optional: a DNS name (e.g. dynamic DNS) or IPv4 that clients dial. With a name, a new public IP needs no re-import.' })}
                    </div>`)}
                ${this.formSection('Networking', `
                    <div class="flex flex-col">
                        ${this.formSwitch('f-autostart', 'Start after creating', 'Brings the interface up right away.', true)}
                        ${this.formSwitch('f-nat', 'NAT (masquerade)', 'Clients reach the internet through this host.', base.enable_nat !== false)}
                        ${this.formSwitch('f-lan', 'Block private LAN ranges', 'Clients cannot reach 10/8, 172.16/12 or 192.168/16 behind the server, nor this panel.', base.block_lan_cidrs !== false)}
                        ${this.formSwitch('f-analyzer', 'Connection analyzer (experimental)', 'Detects clients that cannot connect: wrong config or blocked. Uses some CPU.', false)}
                    </div>`)}
                ${this.formSection('Protocol and transport', this.transportFieldsHtml(protocol, transport),
                    '<button type="button" class="btn btn-secondary btn-sm" data-action="randomize">Randomize</button>')}`),
            primaryLabel: 'Create server',
            ctx: {
                nameField: 'f-name',
                mount: () => this.toggleProtocolFields(protocol, 't-'),
                // A new protocol gets a fresh set, unless the fields were typed in.
                onProtocolChange: () => {
                    const ctx = this.drawerCtx;
                    if (ctx && !ctx.transportEdited) ctx.drawing = this.generateRandomParams();
                },
                restLine,
                shownErrors: () => (basics().name ? 0 : 1), // "A server name is required"
                validateBody: () => ({
                    server: { ...basics(), block_lan_cidrs: on('f-lan'), protocol: this.collectTransportForm().protocol, transport_params: transportParams() },
                }),
                submit: async (close) => {
                    const payload = {
                        ...basics(),
                        protocol: this.collectTransportForm().protocol,
                        transport_params: transportParams(),
                        auto_start: on('f-autostart'),
                        enable_nat: on('f-nat'),
                        block_lan_cidrs: on('f-lan'),
                        connection_analyzer: on('f-analyzer'),
                    };
                    const server = await this.postJson('/api/servers', payload);
                    close();
                    if (payload.auto_start && server.status !== 'running') {
                        this.showTempMessage(`${server.name} was created but did not start: see the panel's log`, 'error');
                    } else {
                        this.showTempMessage(`${server.name} created${payload.auto_start ? ' and started' : ''}`, 'success');
                    }
                    this.loadServers();
                },
            },
        });
    }

    /** @this {AmneziaApp} */
    numberOrText(id) {
        const raw = (this.control(id)?.value || '').trim();
        return /^\d+$/.test(raw) ? Number(raw) : raw;
    }

    // Random parameters from the server (POST /api/generate), the one generator:
    // every value it draws passes the validators without a warning. With random
    // trailers on, S1-S4 come back equal (amneziawg-go#186).
    /**
     * @this {AmneziaApp}
     * @param {string} protocol
     * @param {number | string} [mtu] left out: the server's default
     * @param {{randomTrailers?: boolean}} [options]
     */
    async fetchGenerated(protocol, mtu, options = {}) {
        const { randomTrailers = false } = options;
        const n = Number(mtu);
        return this.postJson('/api/generate', {
            protocol,
            ...(n >= 1280 && n <= 1440 ? { mtu: n } : {}),
            ...(randomTrailers ? { random_trailers: true } : {}),
        });
    }

    /** @this {AmneziaApp} */
    fillTransportFields(params, { keepKey = false } = {}) {
        ['S1', 'S2', 'S3', 'S4', 'H1', 'H2', 'H3', 'H4'].forEach((k) => {
            const el = this.control(`t-${k}`);
            if (el && !el.disabled) el.value = params[k] ?? '';
        });
        const key = this.control('t-HeaderProtectionKey');
        if (key && !key.disabled && params.HeaderProtectionKey && !(keepKey && key.value.trim())) {
            key.value = params.HeaderProtectionKey;
        }
    }

    // Randomize: a fresh set for the selected protocol. A header protection key that
    // is already there stays (Generate replaces it). An answer that comes too late is
    // dropped: a newer request, another protocol, or a value typed meanwhile.
    /** @this {AmneziaApp} */
    async generateRandomParams() {
        const ctx = this.drawerCtx;
        const protocol = this.control('t-protocol')?.value || window.Protocols.DEFAULT;
        const mtu = this.control('f-mtu')?.value || ctx?.mtu;
        const randomTrailers = window.Protocols.supportsAwg31(protocol)
            && !!this.control('t-RandomTrailers')?.checked;
        if (!ctx) return;
        const edited = ctx.transportEdited;
        ctx.transportEdited = false; // what is typed from here on counts
        const seq = ctx.drawSeq = (ctx.drawSeq || 0) + 1;
        const late = () => ctx !== this.drawerCtx || seq !== ctx.drawSeq || ctx.transportEdited
            || this.control('t-protocol')?.value !== protocol;
        try {
            const data = await this.fetchGenerated(protocol, mtu, { randomTrailers });
            if (late()) return;
            this.fillTransportFields(data.transport_params, { keepKey: true });
            this.scheduleDrawerCheck();
        } catch (error) {
            if (ctx !== this.drawerCtx || seq !== ctx.drawSeq) return;
            ctx.transportEdited ||= edited;
            this.syncRestLine();
            this.showTempMessage(`Could not generate parameters: ${error.message}`, 'error');
        }
    }

    // Generate: a new 32-byte header protection key, from the server like the rest.
    /** @this {AmneziaApp} */
    async fillHeaderProtectionKey(elementId) {
        const element = this.control(elementId);
        const protocol = this.control('t-protocol')?.value;
        if (!element || !window.Protocols.supportsAwg3(protocol)) return;
        try {
            const data = await this.fetchGenerated(protocol);
            element.value = data.transport_params.HeaderProtectionKey || '';
            element.dispatchEvent(new Event('input', { bubbles: true }));
        } catch (error) {
            this.showTempMessage(`Could not generate a key: ${error.message}`, 'error');
        }
    }

    // --- server settings --------------------------------------------------------------
    /** @this {AmneziaApp} */
    openServerSettings(info) {
        const server = (this.lastServers || []).find((s) => s.id === info.id) || {};
        const safe = (v) => this.escapeHtml(v ?? '');
        const running = info.status === 'running';
        // Live: the Running switch above the form may have changed it.
        const runsNow = () => (this.lastServers || []).find((s) => s.id === info.id)?.status === 'running';
        const clients = server.clients || [];
        const defaultImpact = 'A change here restarts a running server, and every client has to re-import.';
        // A switch being saved, by a drawer closed meanwhile, shows the value on its way.
        const waiting = this.networkingWaiting.get(info.id);
        const networking = (id, title, text, key) => this.formSwitch(id, title, text, waiting?.key === key ? waiting.value : info[key], !!waiting,
            `data-networking="${key}" data-server="${safe(info.id)}"`);
        const row = (k, v, cls = 'font-mono truncate') => `<dt class="text-gray-700 dark:text-[#bac5d4]">${k}</dt><dd class="min-w-0 ${cls} text-gray-900 dark:text-[#e5e7eb]">${v}</dd>`;
        const typed = (id) => (this.control(id)?.value || '').trim();
        const isTransport = (field) => field.startsWith('t-');

        const ctx = {
            edit: true,
            saveLabel: 'Save changes',
            mtu: info.mtu,
            mount: () => this.toggleProtocolFields(info.protocol, 't-'),
            validateBody: () => {
                const { protocol, ...transport } = this.collectTransportForm();
                return { server_id: info.id, protocol, transport_params: transport, endpoint_host: typed('s-endpoint_host'), dns: typed('s-dns') };
            },
            result: null,
            // Stopped or started above the form: whether a save restarts it changes too.
            onStateChange: () => { if (ctx.result) ctx.onResult(ctx.result); },
            onResult: (result) => {
                ctx.result = result;
                const impact = document.getElementById('impact');
                if (!impact) return;
                const changed = result.configs_changed || 0;
                const after = result.outdated_after || 0;
                const now = result.outdated_now || 0;
                const n = clients.length;
                const configs = `${changed} client config${changed === 1 ? '' : 's'}`;
                // An endpoint host or the DNS alone changes client configs without a restart.
                const restart = runsNow() && [...this.changedControls()].some(isTransport) ? ' and restarts the server' : '';
                let text = this.escapeHtml(defaultImpact);
                if (changed && after) {
                    text = `Saving changes ${configs}${restart}. <strong>${after} of ${n} client${n === 1 ? '' : 's'} will need to re-import</strong> (QR code or .conf) and stay marked until then.`;
                } else if (changed && now) {
                    text = `Saving changes ${configs}${restart}. <strong>Every config will match its device again</strong>, so the re-import marks go away.`;
                } else if (changed) {
                    text = `Saving changes ${configs}${restart}.`;
                }
                impact.innerHTML = this.formCallout(text);
            },
            submit: async (close) => {
                const url = `/api/servers/${info.id}`;
                const changed = [...this.changedControls()];
                const values = this.waitingValues();
                // Three requests: what one of them saved is saved, whatever comes of the next.
                let some = false;
                const send = async (path, body, fields) => {
                    const answer = await this.postJson(`${url}/${path}`, body);
                    fields.forEach((field) => ctx.opened.set(field, values.get(field)));
                    some = true;
                    return answer;
                };
                const transport = this.collectTransportForm();
                let restarted = false;
                let down = false;
                try {
                    if (changed.includes('s-endpoint_host')) await send('endpoint-host', { endpoint_host: values.get('s-endpoint_host') }, ['s-endpoint_host']);
                    if (changed.includes('s-dns')) await send('dns', { dns: values.get('s-dns') }, ['s-dns']);
                    if (changed.some(isTransport)) {
                        const answer = await send('transport-params', transport, changed.filter(isTransport));
                        restarted = !!answer.restarted;
                        down = !!answer.was_running && !restarted;
                    }
                } catch (error) {
                    if (some) this.loadServers();
                    throw error;
                }
                close();
                await this.loadServers();
                const fresh = (this.lastServers || []).find((s) => s.id === info.id);
                if (down) {
                    this.showTempMessage(`${info.name} saved, but it did not restart: see the panel's log`, 'error');
                    return;
                }
                const stale = (fresh?.clients || []).filter((c) => c.config_outdated).length;
                this.showTempMessage(`${info.name} saved${restarted ? ' and restarted' : ''}. ${stale
                    ? `${stale} client config${stale === 1 ? '' : 's'} to re-import.`
                    : 'Every client config matches its device.'}`, stale ? 'info' : 'success');
            },
        };

        this.openFormDrawer({
            title: `<span class="text-purple-700 dark:text-[#c084fc]">${safe(info.name)}</span> settings`,
            sub: `${safe(info.protocol)} · <span class="font-mono">${safe(info.interface)}</span> · <span id="d-running">${running ? 'running' : 'stopped'}</span>`,
            body: `
                ${this.stateSection('Running', 'Off stops the server: its clients lose the VPN until you start it.', running,
                    `data-action="toggle-server" data-server="${safe(info.id)}"`)}
                ${this.formSection('Overview', `
                    <dl class="grid grid-cols-[auto_minmax(0,1fr)] items-baseline gap-x-1.5 gap-y-1 text-xs min-[390px]:grid-cols-[auto_auto_auto_auto_auto_minmax(0,1fr)] sm:gap-x-3.5 sm:text-[13px]">
                        ${row('Port', `${safe(info.port)}/udp`)}${row('MTU', safe(info.mtu))}${row('Clients', safe(info.clients_count))}
                        ${row('Subnet', window.ServerUi.addr(info.subnet, safe), 'truncate')}${row('Server IP', window.ServerUi.addr(info.server_ip, safe), 'truncate min-[390px]:col-span-3')}
                        ${row('Public key', `<span id="s-publicKey" class="font-mono truncate">${safe(info.public_key)}</span>
                            <button type="button" class="icon-btn icon-btn-sm -my-1.5" aria-label="Copy public key"
                                data-action="copy-public-key">${window.Ui.icon('copy', 'w-3.5 h-3.5')}</button>`, 'flex items-center gap-1 min-[390px]:col-span-5')}
                    </dl>`)}
                ${this.formSection('Networking', `
                    <div class="flex flex-col">
                        ${networking('s-nat', 'NAT (masquerade)', 'Clients reach the internet through this host.', 'enable_nat')}
                        ${networking('s-lan', 'Block private LAN ranges', 'Clients cannot reach private networks behind the server, nor this panel.', 'block_lan_cidrs')}
                        <div id="s-rules" data-server="${safe(info.id)}">${this.formRow('Firewall rules', this.rowLine('reading…'), '')}</div>
                        ${networking('s-analyzer', 'Connection analyzer (experimental)', 'Detects clients that cannot connect: wrong config or blocked. Uses some CPU.', 'connection_analyzer')}
                    </div>`)}
                ${this.formSection('Endpoint and DNS', `
                    ${this.formField('s-endpoint_host', 'Endpoint host', info.endpoint_host || '', { mono: true, placeholder: `detected: ${info.public_ip || ''}`,
                        hint: 'What client configs dial: a DNS name (e.g. dynamic DNS) or IPv4; empty uses the detected public IP. Changing it means every client re-imports; with a name, a new public IP needs none.'
                            // With a host set the placeholder is hidden: say what the name should resolve to.
                            + (info.endpoint_host && info.public_ip ? ` Detected public IP: ${window.ServerUi.addr(info.public_ip, safe)}.` : '') })}
                    ${this.formField('s-dns', 'DNS servers', (info.dns || []).join(', '), { mono: true, attrs: 'data-list',
                        hint: 'Comma-separated, pushed to clients. Changing it means every client re-imports.' })}`)}
                ${this.formSection('Protocol and transport', `
                    <div id="impact">${this.formCallout(this.escapeHtml(defaultImpact))}</div>
                    ${this.protocolFieldHtml(info.protocol)}
                    ${this.transportFieldsHtml(info.protocol, info.transport_params || {})}`,
                    '<button type="button" class="btn btn-secondary btn-sm" data-action="randomize">Randomize</button>')}`,
            primaryLabel: 'No changes',
            left: `<button type="button" class="btn btn-ghost" data-action="raw-config" data-server="${safe(info.id)}">${window.Ui.icon('code')}Full config</button>`,
            ctx,
        });
        this.rules = this.rulesOpen = null;
        this.readRules(info.id);
    }

    // NAT, Block LAN and the analyzer save themselves, one at a time: each rewrites the
    // server's iptables rules. A refused one goes back. The drawer may have been closed, and
    // opened again, by the time of the answer: whatever shows this server's switches then is
    // set as the server says. Block LAN decides whether the DNS servers can be reached, so the
    // form is checked again.
    /** @this {AmneziaApp} */
    async saveNetworking(el) {
        const { server: id, networking: key } = el.dataset;
        const value = el.checked;
        const name = (this.lastServers || []).find((s) => s.id === id)?.name || 'the server';
        const focused = document.activeElement === el;
        const switches = () => [.../** @type {NodeListOf<HTMLInputElement>} */ (document.querySelectorAll('#drawerBody [data-networking]'))].filter((s) => s.dataset.server === id);
        this.networkingWaiting.set(id, { key, value });
        switches().forEach((s) => { s.disabled = true; });
        let now = { [key]: !value };
        try {
            now = await this.postJson(`/api/servers/${id}/networking`, { [key]: value });
            if (now.iptables === 'failed') this.showTempMessage('Networking saved, but reapplying iptables failed.', 'error');
            else this.showTempMessage(`Networking for ${name} updated`, 'success');
            this.loadServers();
        } catch (error) {
            this.showTempMessage(`Could not change the networking of ${name}: ${error.message}`, 'error');
        }
        this.networkingWaiting.delete(id);
        switches().forEach((s) => {
            s.disabled = false;
            if (s.dataset.networking in now) s.checked = now[s.dataset.networking];
        });
        if (focused && el.isConnected && (!document.activeElement || document.activeElement === document.body)) el.focus({ preventScroll: true });
        if (switches().length) this.runDrawerCheck();
        this.readRules(id);
    }

    // --- add and edit client ------------------------------------------------------------
    /** @this {AmneziaApp} */
    addClient(serverId) {
        const server = (this.lastServers || []).find((s) => String(s.id) === String(serverId));
        if (!server) {
            this.showTempMessage('Server not found', 'error');
            return;
        }
        const safe = (v) => this.escapeHtml(v ?? '');
        const clients = server.clients || [];
        const defaults = server.client_defaults || {};
        const name = () => (this.control('c-name')?.value || '').trim();
        // What the folded fields will save, as they stand. Like add_wireguard_client: an
        // empty junk or AWG 3.x field takes the source's value, or the server's default.
        const restLine = () => {
            const source = clients.find((c) => c.id === this.control('c-copyFrom')?.value);
            const base = { ...defaults, ...(source?.client_params || {}) };
            const typed = this.collectClientForm();
            const saved = { ...base, ...typed };
            Object.keys(typed).forEach((k) => {
                if (typed[k] === '' && !AmneziaApp.I_PARAM_KEYS.includes(k)) saved[k] = base[k] ?? '';
            });
            const ips = this.allowedIps();
            const all = ips.split(',').some((v) => v.trim() === '0.0.0.0/0');
            const mono = `<span class="font-mono">${safe(ips)}</span>`;
            const routes = all ? `all traffic through the VPN (${mono})` : ips ? `only ${mono} through the VPN` : 'nothing through the VPN';
            const timed = window.Protocols.supportsAwg3(server.protocol) && AmneziaApp.AWG3_CLIENT_PARAM_KEYS.some((k) => saved[k]);
            const params = [
                String(saved.Jc) === '0' ? 'no junk packets' : `${safe(saved.Jc)} junk packets of ${safe(saved.Jmin)}–${safe(saved.Jmax)} bytes`,
                AmneziaApp.I_PARAM_KEYS.some((k) => saved[k]) ? 'signature packets set' : 'no signature packets',
                ...(timed ? ['AWG 3.x timing and padding set'] : []),
            ].join(', ');
            const touched = Object.keys(typed).some((k) => String(saved[k] ?? '') !== String(base[k] ?? ''));
            if (touched || ips !== '0.0.0.0/0') return `The rest, as set under Advanced: ${routes}, ${params}.`;
            // A copy takes the parameters, not where the other device's traffic goes.
            return source ? `The rest: ${routes}; copied from ${safe(source.name)}: ${params}.`
                : `The rest follows ${safe(server.name)}'s defaults: ${routes}, ${params}.`;
        };

        this.openFormDrawer({
            title: 'Add client',
            sub: `to <span class="text-purple-700 dark:text-[#c084fc]">${safe(server.name)}</span>`,
            body: this.shortForm(this.formSection('Client', `
                    ${this.formField('c-name', 'Name', '', { placeholder: 'e.g. Phone' })}
                    ${this.formSelect('c-copyFrom', 'Start from', [['', 'Server defaults'], ...clients.map((c) => [c.id, `Copy ${c.name} (${c.client_ip})`])], '')}`), `
                ${this.fromServerHtml(server)}
                ${this.formSection('Routing', this.allowedIpsFieldHtml('0.0.0.0/0'))}
                ${this.formSection('Client-side parameters', this.clientFieldsHtml(server, defaults))}`),
            primaryLabel: 'Create client',
            ctx: {
                serverId,
                nameField: 'c-name',
                restLine,
                localErrors: () => (name() ? [] : ['Enter a client name.']),
                validateBody: () => ({ server_id: serverId, client_params: this.collectClientForm(), allowed_ips: this.allowedIps() }),
                submit: async (close) => {
                    const data = await this.postJson(`/api/servers/${serverId}/clients`, {
                        name: name(),
                        allowed_ips: this.allowedIps(),
                        client_params: this.collectClientForm(),
                        copy_from_client_id: this.control('c-copyFrom')?.value || null,
                    });
                    close();
                    this.showTempMessage(`${data.client?.name || 'The client'} added with ${data.client?.client_ip || 'a new address'}`, 'success');
                    // Its QR next, which counts as handing the config out; not over a form or
                    // a view opened meanwhile (the row's QR button has it).
                    await this.loadServers();
                    if (data.client?.id) await this.showClientQRCode(serverId, data.client.id, { unlessOpen: true });
                },
            },
        });
        this.autosizeClientParamTextareas('c', 200);
    }

    // "Start from" another client: copy its parameters into the fields.
    /** @this {AmneziaApp} */
    fillClientFromCopy(clientId) {
        const serverId = this.drawerCtx?.serverId;
        const server = (this.lastServers || []).find((s) => s.id === serverId);
        const source = (server?.clients || []).find((c) => c.id === clientId);
        const params = source ? source.client_params || {} : server?.client_defaults || {};
        ['Jc', 'Jmin', 'Jmax', ...AmneziaApp.I_PARAM_KEYS, ...AmneziaApp.AWG3_CLIENT_PARAM_KEYS].forEach((k) => {
            const el = this.control(`c-${k}`);
            if (!el) return;
            el.value = params[k] ?? '';
            if (el.tagName === 'TEXTAREA') this.autosizeTextarea(el, 200);
        });
    }

    /** @this {AmneziaApp} */
    showClientParamsModal(serverId, clientId) {
        const server = (this.lastServers || []).find((s) => String(s.id) === String(serverId));
        const client = (server?.clients || []).find((c) => c.id === clientId);
        if (!server || !client) {
            this.showTempMessage('Client not found', 'error');
            return;
        }
        const safe = (v) => this.escapeHtml(v ?? '');
        const traffic = (server.traffic || {})[clientId] || {};
        const age = window.ServerUi.since(traffic.latest_handshake_seconds);
        const seen = traffic.endpoint && age ? `handshake ${safe(age)}` : 'not connected';
        const params = { ...(server.client_defaults || {}), ...(client.client_params || {}) };
        const ctx = {
            serverId,
            edit: true,
            saveLabel: 'Save changes',
            validateBody: () => ({ server_id: serverId, client_params: this.collectClientForm(), allowed_ips: this.allowedIps() }),
            submit: async (close) => {
                const data = await this.postJson(`/api/servers/${serverId}/clients/${clientId}/client-params`, {
                    client_params: this.collectClientForm(),
                    allowed_ips: this.allowedIps(),
                });
                close();
                const saved = data.client || {};
                const issued = !!saved.config_issued_at || saved.config_outdated;
                this.showTempMessage(!issued ? `${client.name} saved.`
                    : saved.config_outdated ? `${client.name} saved. Its config changed: re-import it on the device.`
                        : `${client.name} saved. Its config matches the device again.`, saved.config_outdated ? 'info' : 'success');
                this.loadServers();
            },
        };
        this.openFormDrawer({
            title: `<span class="text-sky-700 dark:text-[#60a5fa]">${safe(client.name)}</span>`,
            sub: `${window.ServerUi.addr(client.client_ip, safe)} · ${safe(server.name)} · ${seen}`,
            body: `
                ${this.stateSection('Enabled', 'Off suspends the client: it cannot connect, its config stays valid.', !client.suspended,
                    `data-action="toggle-client" data-server="${safe(serverId)}" data-client="${safe(clientId)}"`,
                    `<div id="d-countries" class="flex flex-col gap-2" data-server="${safe(serverId)}" data-client="${safe(clientId)}">${this.countryRows(serverId, client)}</div>`)}
                ${this.fromServerHtml(server)}
                ${this.formSection('Routing', this.allowedIpsFieldHtml(client.allowed_ips || '0.0.0.0/0'))}
                ${this.formSection('Client-side parameters', this.clientFieldsHtml(server, params))}
                ${this.formCallout('Only this client changes. Re-import its QR code or .conf on the device afterwards.')}`,
            primaryLabel: 'No changes',
            left: `<button type="button" class="btn btn-ghost" data-action="client-qr" data-server="${safe(serverId)}" data-client="${safe(clientId)}">${window.Ui.icon('qr')}QR code</button>`,
            ctx,
        });
        this.autosizeClientParamTextareas('c', 200);
    }

    // --- a client's country warning (services/countries.py) --------------------------------
    // A client's setting as the panel sends it; an older one (a rollback) sends none.
    static countryWarning(client) {
        return client.country_warning || { on: false, countries: [] };
    }

    // The switch, and while it is on the countries it may connect from. They save themselves,
    // apart from the form under them, and are drawn on their own from the last answer.
    /** @this {AmneziaApp} */
    countryRows(serverId, client) {
        const safe = (v) => this.escapeHtml(v ?? '');
        const S = window.ServerUi;
        const asked = this.countryAsked.get(client.id);
        const stored = FormUi.countryWarning(client);
        const { countries } = stored;
        const on = asked ?? stored.on;
        const own = `data-server="${safe(serverId)}" data-client="${safe(client.id)}"`;
        const rows = [this.formSwitch('d-country', 'Country warning', 'Activity says when it connects from a country you did not pick. Applies at once.',
            on, asked !== undefined, `data-action="toggle-countries" ${own}`)];
        if (on) {
            const named = countries.map((code) => [code, S.countryName(code)]).sort((a, b) => a[1].localeCompare(b[1]));
            rows.push(this.formRow('Countries', [
                this.rowLine(named.map(([code, name]) => `${S.flagHtml(code)}${safe(name)}`).join(', '),
                    { cut: true, title: `No warning from\n${named.map(([, name]) => name).join(', ')}` }),
                !this.geoipOn && this.rowLine('GeoIP is off (⚙ → Privacy), so it cannot warn.', { tone: 'warn' })],
            `<button type="button" id="d-countries-change" class="btn btn-secondary" data-action="change-countries" ${own}>Change</button>`));
        }
        return rows.join('');
    }

    // The open client drawer's rows, when what they show has changed.
    /** @this {AmneziaApp} */
    paintCountries() {
        const box = document.getElementById('d-countries');
        const client = box && this.findClient(box.dataset.server, box.dataset.client);
        if (!client) return;
        const html = this.countryRows(box.dataset.server, client);
        const drawn = document.createElement('template');
        drawn.innerHTML = html;
        const toggle = this.control('d-country');
        if (drawn.innerHTML === box.innerHTML && toggle.checked === toggle.defaultChecked) return;
        const focused = box.contains(document.activeElement) ? document.activeElement.id : '';
        box.innerHTML = html;
        if (focused) document.getElementById(focused)?.focus({ preventScroll: true });
    }

    // On without a list opens the dialog, and the switch moves once that is saved. Off keeps
    // the list. Disabled until the answer; refused, it goes back.
    /** @this {AmneziaApp} */
    async toggleCountryWarning(el) {
        const { server: serverId, client: clientId } = el.dataset;
        const on = el.checked;
        const client = this.findClient(serverId, clientId);
        if (!client) return;
        if (on && !FormUi.countryWarning(client).countries.length) {
            el.checked = false;
            this.openCountriesDialog(serverId, clientId);
            return;
        }
        const focused = document.activeElement === el;
        this.countryAsked.set(clientId, on);
        this.paintCountries();
        let saved = null;
        try {
            saved = await this.postJson(`/api/servers/${serverId}/clients/${clientId}/country-warning`, { on });
        } catch (error) {
            this.showTempMessage(`Could not switch the country warning of ${client.name}: ${error.message}`, 'error');
        }
        this.countryAsked.delete(clientId);
        this.countryWarningSaved(serverId, clientId, saved);
        if (focused && (!document.activeElement || document.activeElement === document.body)) this.control('d-country')?.focus({ preventScroll: true });
    }

    // The answer of a save (null: refused), in the drawer at once.
    /** @this {AmneziaApp} */
    countryWarningSaved(serverId, clientId, saved) {
        const client = this.findClient(serverId, clientId);
        if (saved && client) client.country_warning = saved.client.country_warning;
        this.paintCountries();
        if (!saved) return;
        this.showTempMessage(`Country warning for ${saved.client.name} ${saved.client.country_warning.on ? 'on' : 'off'}`, 'success');
        this.loadServers();
    }

    // When the client was last seen in each country, in ms: Activity's connects, and where it
    // is or was last by the telemetry.
    /** @this {AmneziaApp} */
    countriesSeen(serverId, clientId) {
        const seen = new Map();
        const note = (code, at) => { if (code && at && at > (seen.get(code) || 0)) seen.set(code, at); };
        this.recentActivity.filter((e) => e.client_id === clientId && /^client\.(online|country)$/.test(e.event))
            .forEach((e) => note(e.detail?.country, Date.parse(e.ts)));
        const traffic = (this.lastServers || []).find((s) => s.id === serverId)?.traffic?.[clientId] || {};
        note(traffic.geo_country_code, Number(traffic.latest_handshake_at) * 1000);
        return seen;
    }

    // The countries, over the drawer: the chosen ones on top, then those the client was seen
    // in, then the rest by name, in the order the dialog opened with. Nothing is ticked for
    // the user. The list is one stop for the Tab key; the arrows go through it.
    /** @this {AmneziaApp} */
    openCountriesDialog(serverId, clientId) {
        const client = this.findClient(serverId, clientId);
        if (!client) return;
        const safe = (v) => this.escapeHtml(v ?? '');
        const S = window.ServerUi;
        const stored = FormUi.countryWarning(client);
        const seen = this.countriesSeen(serverId, clientId);
        // Any word's beginning, without its accents: "ger" is Germany, not Algeria; "turkiye" Türkiye.
        const plain = (text) => ` ${text.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z]+/g, ' ').trimStart()}`;
        const group = (code) => (stored.countries.includes(code) ? 0 : seen.has(code) ? 1 : 2);
        const rows = (window.AppConfig.countries || []).map((code) => ({ code, name: S.countryName(code), group: group(code) }))
            .sort((a, b) => a.group - b.group || a.name.localeCompare(b.name));
        const mouse = window.matchMedia('(hover: hover) and (pointer: fine)').matches; // a finger gets no keyboard unasked
        this.settingDialog({
            title: 'Country warning',
            sub: safe(client.name),
            body: `
                ${this.formField('cw-filter', 'Filter', '', { placeholder: 'a name or a code', attrs: `data-tool spellcheck="false" autocomplete="off" ${mouse ? 'data-autofocus' : ''}`,
                    hint: 'Pick the countries it may connect from. Activity warns of any other, once until it is back.' })}
                <div id="cw-list" class="pick-list" role="group" aria-label="Countries">
                    ${rows.map((r, i) => `<label class="pick-row${i && r.group !== rows[i - 1].group ? ' pick-next' : ''}" data-find="${safe(plain(r.name))}">
                        <input type="checkbox" value="${safe(r.code)}" tabindex="${i ? -1 : 0}" ${r.group === 0 ? 'checked' : ''}>
                        <span class="flex-1 min-w-0 truncate">${S.flagHtml(r.code)}${safe(r.name)}</span>
                        ${seen.has(r.code) ? `<span class="flex-none text-xs text-gray-600 dark:text-[#98a6ba]">seen ${safe(S.stamp(seen.get(r.code) / 1000).split(' ').slice(0, 2).join(' '))}</span>` : ''}
                    </label>`).join('')}
                    <p id="cw-none" class="px-2.5 py-2 text-xs text-gray-600 dark:text-[#98a6ba]" hidden>No such country.</p>
                </div>
                <p id="cw-count" class="hint mt-0" role="status" hidden></p>`,
            missing: () => (chosen().length ? '' : 'Pick at least one country.'),
            collect: () => (!chosen().length || (stored.on && chosen().join() === [...stored.countries].sort().join()) ? {} : { on: true, countries: chosen() }),
            check: (warning) => ({ server_id: serverId, client_id: clientId, country_warning: warning }),
            send: (warning) => this.postJson(`/api/servers/${serverId}/clients/${clientId}/country-warning`, warning),
            saved: (answer) => this.countryWarningSaved(serverId, clientId, answer),
        });
        const list = document.getElementById('cw-list');
        const boxes = /** @type {HTMLInputElement[]} */ ([...list.querySelectorAll('input')]);
        const shown = () => boxes.filter((box) => !box.closest('label').hidden);
        const count = () => {
            const line = document.getElementById('cw-count');
            line.textContent = `${chosen().length} chosen`;
            line.hidden = !chosen().length; // the check's line says what is missing
        };
        const stop = (box) => boxes.forEach((b) => { b.tabIndex = b === box ? 0 : -1; });
        const filter = this.control('cw-filter');
        // The filter is no part of what is saved: the dialog's own check does not hear it.
        filter.addEventListener('input', (e) => {
            e.stopPropagation();
            const typed = filter.value.trimStart();
            boxes.forEach((box) => {
                const row = box.closest('label');
                const named = !typed || (plain(typed) !== ' ' && row.dataset.find.includes(plain(typed)));
                row.hidden = !named && box.value !== typed.trim().toUpperCase();
            });
            document.getElementById('cw-none').hidden = shown().length > 0;
            list.scrollTop = 0;
            stop(shown()[0]);
        });
        filter.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') e.preventDefault(); // it would save
            if (e.key === 'ArrowDown') { e.preventDefault(); shown()[0]?.focus(); }
        });
        list.addEventListener('change', count);
        list.addEventListener('focusin', (e) => stop(e.target));
        list.addEventListener('keydown', (e) => {
            const all = shown();
            const at = all.indexOf(/** @type {HTMLInputElement} */ (e.target));
            const to = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: all.length - 1 }[e.key];
            if (to === undefined || at < 0) return;
            e.preventDefault();
            (to < 0 ? filter : all[Math.min(to, all.length - 1)]).focus();
        });
        count();

        // The dialog reads it before the list is found above.
        function chosen() {
            return [.../** @type {NodeListOf<HTMLInputElement>} */ (document.querySelectorAll('#cw-list input:checked'))].map((box) => box.value).sort();
        }
    }

    // --- panel settings (⚙ in the header) -------------------------------------------------
    // Rows: a setting's name, a short line with its state or what it does, one control, and
    // no Save. A switch or a list sends its own key when it changes (saveSetting); what is
    // typed has a dialog over the drawer with its own Save (settingDialog). Each section is
    // drawn on its own from `this.settings`, the last answer of /api/settings, so a save
    // redraws only its section. A setting whose environment variable is set is read-only.
    /** @this {AmneziaApp} */
    async openSettings() {
        try {
            const [settings, { signins }, passkeys] = await Promise.all(['/api/settings', '/api/signins', '/api/passkeys'].map((url) => this.getJson(url)));
            Object.assign(this, { settings, signins });
            this.tookPasskeys(passkeys);
        } catch (error) {
            this.showTempMessage(`Could not load the settings: ${error.message}`, 'error');
            return;
        }
        this.signinsOpen = this.passkeysOpen = false;
        window.Ui.openDrawer({
            title: 'Panel settings',
            sub: 'Changes apply at once; a field set by an environment variable is read-only.',
            body: ['access', 'logging', 'privacy', 'telegram', 'about'].map((name) =>
                `<div id="settings-${name}" data-section="${name}">${this.settingsSection(name)}</div>`).join(''),
            foot: '',
            onClose: () => this.savePending(),
        });
    }

    // Draws a section again. The focus stays on its control, which is a new element.
    /** @this {AmneziaApp} */
    paintSettings(name) {
        this.savePending(); // it would be drawn over
        const box = document.getElementById(`settings-${name}`);
        if (!box) return;
        const focused = box.contains(document.activeElement) ? document.activeElement.id : '';
        box.innerHTML = this.settingsSection(name);
        if (focused) document.getElementById(focused)?.focus({ preventScroll: true });
    }

    /** @this {AmneziaApp} */
    settingsSection(name) {
        const { access, about, geoip_status: geoipStatus } = this.settings;
        const safe = (v) => this.escapeHtml(v ?? '');
        const mono = (v) => `<span class="font-mono">${safe(v)}</span>`;
        const pinned = (key) => this.settingPinned(key);
        const line = (text, options = {}) => this.rowLine(text, options);
        const own = (key, text, options) => (pinned(key) ? this.pinnedLine(key) : line(text, options));
        const now = (key) => this.settingNow(key);
        const off = (key) => pinned(key) || this.settingsWaiting.has(key);
        const list = (key, label, options, text, tip) => this.formRow(label, own(key, text, { title: tip }),
            this.selectHtml(`s-${key}`, options, now(key), { disabled: off(key), cls: 'w-auto', attrs: `data-setting="${key}"` }), { forId: `s-${key}` });
        const rows = (...html) => `<div class="flex flex-col gap-[5px]">${html.join('')}</div>`;
        if (name === 'access') {
            const pins = [access.user_source === 'env' && 'NGINX_USER', access.password_source === 'env' && 'NGINX_PASSWORD'].filter(Boolean).join(', ');
            return this.formSection('Access', rows(
                this.formRow('Sign-in', [line(mono(access.user), { id: 's-user-name' }), pins && this.pinnedLine('', pins), access.removed && line('Passkeys only, no password.')],
                    `<button type="button" id="s-password-change" class="btn btn-secondary" data-action="change-password" ${access.editable ? '' : 'disabled'}>${window.Ui.icon('key', 'w-3.5 h-3.5')}${access.removed ? 'Set a password' : 'Change password'}</button>`),
                this.passkeyRows(),
                this.signinRows(),
                this.formSwitch('s-monitor', 'Monitor sign-in', access.monitor.pinned ? this.pinnedHint('MONITOR_PASSWORD')
                    : `For a dashboard: user ${mono('monitor')} reads ${mono('/api/summary')}, nothing else.`,
                access.monitor.enabled, access.monitor.pinned, 'data-action="toggle-monitor"'),
                this.formRow('Trusted proxies', [line(now('trusted_proxies') ? mono(now('trusted_proxies')) : 'none'),
                    own('trusted_proxies', 'Reverse proxies in front of the panel, so the logs show who connected.')],
                pinned('trusted_proxies') ? '' : '<button type="button" id="s-trusted_proxies-change" class="btn btn-secondary" data-action="change-proxies">Change</button>')));
        }
        if (name === 'logging') {
            return this.formSection('Logging', rows(
                list('awg_log_level', 'AWG daemon', [['off', 'Off'], ['error', 'Errors only'], ['debug', 'Debug']],
                    'Debug logs every handshake: about 100 KB a day for a busy server.',
                    'AWG daemon\nDebug adds every handshake and "unknown type" packets: the trace of a client with outdated parameters.\nIt applies when a server starts.'),
                list('log_level', 'Web panel', [['ERROR', 'Errors'], ['WARNING', 'Warnings'], ['INFO', 'Info'], ['DEBUG', 'Debug']],
                    'Info logs failed requests, Debug every one.',
                    'Web panel\nIt applies at once, to nginx\'s request lines too: Debug logs every request, Info and Warnings the failed ones, Errors only server errors.')));
        }
        if (name === 'privacy') {
            const geoip = this.geoipLine(geoipStatus);
            return this.formSection('Privacy', rows(
                list('ip_check', 'Check IPs and DNS', [['off', 'Off'], ['15m', 'Every 15 minutes'], ['30m', 'Every 30 minutes'],
                    ['1h', 'Every hour'], ['6h', 'Every 6 hours'], ['12h', 'Every 12 hours'], ['1d', 'Every day']],
                'The public IP, and each running server\'s egress and DNS.',
                'Check IPs and DNS\nAsks api.ipify.org, ident.me or icanhazip.com, once for the public IP and once per running server, and each server\'s '
                    + 'DNS for whoami.ds.akahelp.net (Akamai), whose answer names the resolver behind it.\n'
                    + 'A new public IP goes into the client configs at once.\nOff checks at a start and when you press ↻.'),
                this.formSwitch('s-geoip', 'Show each IP\'s country, city and owner', pinned('geoip') ? this.pinnedHint(this.settings.env.geoip)
                    : 'Off hides only these: the IPs are still checked.', now('geoip'), off('geoip'), 'data-setting="geoip"'),
                now('geoip') ? this.formRow('GeoIP provider', [line(safe(geoip.text), { tone: geoip.tone }), pinned('geoip_provider') && this.pinnedLine('geoip_provider')],
                    '<button type="button" id="s-geoip_provider-change" class="btn btn-secondary" data-action="change-geoip">Change</button>') : ''));
        }
        if (name === 'telegram') return this.formSection('Telegram', rows(...this.telegramRows()));
        const fact = (k, v) => `<dt class="text-gray-700 dark:text-[#bac5d4]">${k}</dt><dd class="font-mono text-gray-900 dark:text-[#e5e7eb] min-w-0 break-all">${safe(v || '—')}</dd>`;
        return this.formSection('About', `
            <dl class="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-[3px] text-[13px]">
                ${fact('Panel', about.build_label)}${fact('Daemon', about.daemon)}${fact('Tools', about.tools)}
            </dl>`);
    }

    // A setting as its control shows it: the value just picked while that is being saved.
    /** @this {AmneziaApp} */
    settingNow(key) {
        return this.settingsWaiting.has(key) ? this.settingsWaiting.get(key) : this.settings.values[key];
    }

    /** @this {AmneziaApp} */
    settingPinned(key) {
        return this.settings.sources[key] === 'env';
    }

    // How long a save may take before it is given up (ms): the ones after it wait for it.
    static SAVE_LIMIT = 15000;

    // One save after another, so no answer brings back what a later one changed.
    /** @this {AmneziaApp} */
    postSettings(settings) {
        const turn = this.settingsQueue.then(async () => {
            try {
                return await this.postJson('/api/settings', { settings }, 'POST', { signal: AbortSignal.timeout(FormUi.SAVE_LIMIT) });
            } catch (error) {
                throw error.name === 'TimeoutError' ? new Error('The panel did not answer in time. Open ⚙ again to see what is saved.') : error;
            }
        });
        this.settingsQueue = turn.catch(() => {});
        return turn;
    }

    // A list or a switch changed. On Windows and Linux the arrow keys step a closed list from
    // value to value, a change each: what a key picked is saved when the keys rest, or when
    // the list is left (the drawer closed, its section drawn again).
    /** @this {AmneziaApp} */
    settingPicked(el) {
        clearTimeout(this.settingPending?.timer);
        this.settingPending = null;
        if (!('keyed' in el.dataset)) {
            this.saveSetting(el);
            return;
        }
        this.settingPending = { el, timer: window.setTimeout(() => this.savePending(), 800) };
        el.addEventListener('blur', () => { if (this.settingPending?.el === el) this.savePending(); }, { once: true });
    }

    /** @this {AmneziaApp} */
    savePending() {
        const el = this.settingPending?.el;
        if (!el) return;
        clearTimeout(this.settingPending.timer);
        this.settingPending = null;
        if (el.value !== String(this.settings.values[el.dataset.setting])) this.saveSetting(el);
    }

    // A switch or a list was changed: its key alone is sent. Disabled until the answer; one
    // that is refused goes back to what is stored. The focus stays on it, unless it moved on.
    /** @this {AmneziaApp} */
    async saveSetting(el, key = el.dataset.setting, value = el.type === 'checkbox' ? el.checked : el.value) {
        const { section } = el.closest('[data-section]').dataset;
        const focused = document.activeElement === el;
        this.settingsWaiting.set(key, value);
        el.disabled = true;
        let saved = null;
        try {
            saved = await this.postSettings({ [key]: value });
        } catch (error) {
            this.showTempMessage(error.message, 'error');
        }
        this.settingsWaiting.delete(key);
        if (saved) this.applySettings(saved, section);
        else this.paintSettings(section);
        if (focused && (!document.activeElement || document.activeElement === document.body)) {
            document.getElementById(el.id)?.focus({ preventScroll: true });
        }
        if (saved) await this.settingsSaved(saved);
    }

    // After a save: the drawer's section, and what else of the page follows the settings.
    /** @this {AmneziaApp} */
    applySettings(saved, section) {
        this.settings = saved;
        this.paintSettings(section);
        if ((saved.changed || []).some((key) => key.startsWith('geoip'))) {
            // Every place and flag on the page is the old source's, or not to be shown.
            this.geo.clear();
            this.paintSettings('access');
            this.placeSignins();
            this.currentPublicIpCountryCode = '';
            this.loadServers();
        }
        this.loadPublicIp(); // how often the IPs are checked colours their ↻
    }

    /** @this {AmneziaApp} */
    async settingsSaved(saved) {
        this.showTempMessage(saved.changed.length ? 'Settings saved' : 'Nothing changed', 'success');
        if (saved.changed.includes('geoip_provider') && saved.values.geoip_provider) this.toastGeoipTest(saved.values.geoip_provider);
        if (saved.restart_needed) {
            await window.Ui.dialogsClosed(); // not over what is being typed in another one
            await this.offerDaemonRestart(saved.restart_needed);
        }
    }

    // What is typed, in a dialog over the drawer, checked by the server as typed and saved
    // on its own. `collect` gives the settings a Save would send, {} when nothing changed;
    // `missing` says what is still to be typed (no error: nothing is wrong yet), `note` what a
    // Save would mean. What is not a panel setting (a client's countries) brings its own
    // `check` (the body /api/validate takes), `send` and `saved`.
    /**
     * @this {AmneziaApp}
     * @param {{ title: string, sub?: string, body: string, left?: string, section?: string, collect: () => object, missing?: () => string,
     *   note?: () => string, check?: (settings: any) => object, send?: (settings: any) => Promise<any>, saved?: (answer: any) => any }} options
     */
    settingDialog(options) {
        const {
            title, sub = '', body, left = '', section = '', collect, missing = () => '', note = () => '',
            check: checked = (settings) => ({ settings }),
            send = (settings) => this.postSettings(settings),
            saved: done = async (saved) => {
                this.applySettings(saved, section);
                await this.settingsSaved(saved);
            },
        } = options;
        const { box, form, state } = this.formDialog(`
            ${window.Ui.dialogHeader(title, sub)}
            <form id="setForm" class="px-5 pb-5 flex flex-col gap-3" novalidate>
                ${body}
                <p id="setChecks" class="text-xs" role="status"></p>
                <div class="flex flex-wrap items-center justify-end gap-2">
                    ${left}<span class="flex-1"></span>
                    <button type="button" class="btn btn-secondary" data-close="dialog" data-discard>Cancel</button>
                    <button type="submit" id="setSave" class="btn btn-primary" disabled>Save</button>
                </div>
            </form>`);
        const checks = box.querySelector('#setChecks');
        const save = /** @type {HTMLButtonElement} */ (box.querySelector('#setSave'));
        const say = (text, tone) => {
            checks.className = `text-xs ${this.toneClass(tone)}`;
            checks.textContent = text;
        };
        let asked = 0;
        const check = async () => {
            if (!form.isConnected) return; // closed since the last key
            const ask = ++asked;
            const settings = collect();
            const changed = Object.keys(settings).length > 0;
            let errors = [];
            let unchecked = false; // no answer: no fault of the form, and Save is checked again
            if (changed) {
                try {
                    errors = (await this.postJson('/api/validate', checked(settings))).errors || [];
                } catch (error) {
                    errors = [`Could not check the form: ${error.message}`];
                    unchecked = true;
                }
                if (ask !== asked || !form.isConnected) return;
            }
            say(errors.join(' ') || missing() || (changed ? note() : ''), errors.length ? 'bad' : '');
            save.disabled = !changed || (errors.length > 0 && !unchecked) || !!missing();
        };
        let timer = 0;
        form.addEventListener('input', () => {
            save.disabled = true;
            asked += 1;
            clearTimeout(timer);
            timer = window.setTimeout(check, 300);
        });
        form.addEventListener('submit', async (event) => {
            event.preventDefault();
            if (save.disabled) return;
            save.disabled = true;
            say('Saving…', ''); // it may wait for a save before it
            let saved;
            state.saving = true;
            try {
                saved = await send(collect());
            } catch (error) {
                state.saving = false;
                if (!form.isConnected) {
                    this.showTempMessage(error.message, 'error');
                    return;
                }
                say(error.message, 'bad');
                save.disabled = false; // it may go through the next time
                return;
            }
            if (form.isConnected) window.Ui.closeDialog();
            await done(saved);
        });
        say(missing(), '');
    }

    /** @this {AmneziaApp} */
    openProxiesDialog() {
        const stored = this.settings.values.trusted_proxies;
        const typed = () => this.control('s-trusted_proxies').value.trim();
        this.settingDialog({
            title: 'Trusted proxies',
            section: 'access',
            body: this.formField('s-trusted_proxies', 'Trusted proxies', stored, { mono: true, placeholder: 'none', attrs: 'spellcheck="false" autocomplete="off" data-autofocus',
                hint: 'Reverse proxies in front of the panel, IPs or CIDRs separated by commas. Their X-Forwarded-For names the client, '
                    + 'so the logs and failed sign-ins show who connected, not the proxy.' }),
            collect: () => (typed() === stored ? {} : { trusted_proxies: typed() }),
        });
    }

    /** @this {AmneziaApp} */
    openGeoipDialog() {
        const stored = this.settings.values.geoip_provider;
        const pinned = this.settingPinned('geoip_provider');
        const typed = () => this.control('s-geoip_provider').value.trim();
        const status = this.geoipStatusMessage(this.settings.geoip_status, true);
        this.settingDialog({
            title: 'GeoIP provider',
            section: 'privacy',
            body: `
                ${this.formField('s-geoip_provider', 'GeoIP provider', stored, { mono: true, long: true, placeholder: 'ipapi.co', attrs: `spellcheck="false" autocomplete="off" ${pinned ? 'disabled' : 'data-autofocus'}`,
                    hint: `${pinned ? this.pinnedHint(this.settings.env.geoip_provider) : ''}Empty for ipapi.co, or an https base URL answering <span class="font-mono">&lt;url&gt;/&lt;ip&gt;/json/</span> `
                        + 'in ipapi.co\'s shape, so addresses stay on your network. When it fails, ipapi.co answers instead, and ipinfo.io when that fails too. '
                        + 'Test asks it, as typed, where this server\'s public IP is.' })}
                <p id="s-geoip-status" class="text-xs ${this.toneClass(status.tone)}">${this.escapeHtml(status.text)}</p>
                <p id="s-geoip-test" class="text-xs" role="status" hidden></p>`,
            left: '<button type="button" class="btn btn-secondary" data-action="geoip-test">Test</button>',
            collect: () => (pinned || typed() === stored ? {} : { geoip_provider: typed() }),
        });
    }

    // ⚙ → Telegram: the Activity events sent to a chat (services/telegram.py), behind one
    // switch, which is the level's `off`. The token is never sent to the page.
    /** @this {AmneziaApp} */
    telegramState() {
        const { secrets, telegram_status: status, env } = this.settings;
        const events = this.settingNow('telegram_events');
        const chat = this.settings.values.telegram_chat;
        const stored = !!secrets.telegram_token;
        const [tokenPinned, chatPinned, eventsPinned] = ['token', 'chat', 'events'].map((k) => this.settingPinned(`telegram_${k}`));
        return {
            chat, events, stored, status, env, tokenPinned, chatPinned, eventsPinned,
            // The level is "alerts" before there is any bot: that is not switched on.
            on: events !== 'off' && (stored || eventsPinned),
            configured: stored && !!chat,
        };
    }

    // The switch; when on, what is sent and the bot. A level the environment pins to off
    // still shows a stored bot, so that it can be removed.
    /** @this {AmneziaApp} */
    telegramRows() {
        const state = this.telegramState();
        const waiting = this.settingsWaiting.has('telegram_events');
        const { tone, text } = this.telegramStatusMessage(state);
        const lines = {
            alerts: 'Health, IP changes, Old config, Maybe blocked, country warnings, failed sign-ins.',
            changes: 'The alerts, and what is changed in the panel.',
            all: 'The alerts, the changes, clients online and offline, sign-ins, and a lost exit or DNS.',
        };
        const level = state.events === 'off' ? 'alerts' : state.events;
        const pins = [state.tokenPinned && state.env.telegram_token, state.chatPinned && state.env.telegram_chat].filter(Boolean).join(', ');
        const rows = [this.formSwitch('s-telegram', 'Send Activity events to Telegram',
            state.eventsPinned ? this.pinnedHint(state.env.telegram_events)
                : !state.on && state.stored ? 'Nothing is sent; the bot is kept for the next time.' : 'To one chat, through a bot of your own.',
            state.on, state.eventsPinned || waiting, 'data-action="toggle-telegram"')];
        if (state.on) {
            rows.push(this.formRow('Send', this.rowLine(lines[level], { title: 'What is sent\nAlerts: health problems, a new public or egress IP, Old config, Maybe blocked, country warnings and failed sign-ins, and their end.\n'
                + 'Everything adds clients online and offline, sign-ins with their address, and a lost exit or DNS.\nThe names of your servers and clients, their IPs and what was changed go to Telegram (S and H parameters by name only).\nA panel that is down sends nothing.' }),
            this.selectHtml('s-telegram_events', [['alerts', 'Alerts'], ['changes', 'Alerts and changes'], ['all', 'Everything']], level,
                { disabled: state.eventsPinned || waiting, cls: 'w-auto', attrs: 'data-setting="telegram_events"' }), { forId: 's-telegram_events' }));
        }
        if (state.on || (state.eventsPinned && state.stored)) {
            rows.push(this.formRow('Bot', [this.rowLine(this.escapeHtml(text), { tone, id: 's-telegram-status' }), pins && this.pinnedLine('', pins)],
                (state.on && state.configured ? '<button type="button" id="s-telegram-try" class="btn btn-secondary" data-action="telegram-test">Test</button>' : '')
                    + (state.tokenPinned && state.chatPinned ? '' : '<button type="button" id="s-telegram-change" class="btn btn-secondary" data-action="change-bot">Change</button>')),
            '<div id="s-telegram-test" class="text-xs" role="status" hidden></div>');
        }
        return rows;
    }

    // On without a bot opens its dialog, and the switch moves once that is saved. Off keeps
    // the bot and forgets the level.
    /** @this {AmneziaApp} */
    toggleTelegram(el) {
        if (el.checked && !this.telegramState().configured) {
            el.checked = false;
            this.openBotDialog(true);
            return;
        }
        this.saveSetting(el, 'telegram_events', el.checked ? 'alerts' : 'off');
    }

    // Over the drawer: the token, the chat, Test, and Remove bot. `turnOn`: from the switch.
    /** @this {AmneziaApp} */
    openBotDialog(turnOn = false) {
        const state = this.telegramState();
        const mono = (v) => `<span class="font-mono">${v}</span>`;
        const value = (id) => this.control(id).value.trim();
        const plain = 'spellcheck="false"';
        this.settingDialog({
            title: 'Telegram bot',
            sub: 'The bot only sends; it takes no commands.',
            section: 'telegram',
            body: `
                ${this.formField('s-telegram_token', 'Bot token', '', { type: 'password', mono: true, placeholder: state.stored ? 'stored' : 'none',
                    attrs: `${plain} autocomplete="new-password" ${state.tokenPinned ? 'disabled' : 'data-autofocus'}`,
                    hint: state.tokenPinned ? this.pinnedHint(state.env.telegram_token) : `From ${mono('@BotFather')}. Kept with the servers' keys and never shown again.` })}
                ${this.formField('s-telegram_chat', 'Chat', state.chat, { mono: true, placeholder: 'none',
                    attrs: `${plain} autocomplete="off" ${state.chatPinned ? 'disabled' : state.tokenPinned ? 'data-autofocus' : ''}`,
                    hint: state.chatPinned ? this.pinnedHint(state.env.telegram_chat)
                        : `A number, negative for a group, or a channel's ${mono('@name')}. Don't know it? Write to the bot, leave this empty and press Test.` })}
                <div id="s-telegram-test-typed" class="text-xs" role="status" hidden></div>`,
            left: `${state.stored && !state.tokenPinned ? '<button type="button" class="btn btn-secondary" data-action="telegram-remove">Remove bot</button>' : ''}
                <button type="button" class="btn btn-secondary" data-action="telegram-test">Test</button>`,
            // A chat can be cleared where Remove bot cannot be: the environment holds the token.
            missing: () => (!state.stored && !value('s-telegram_token') ? 'Nothing is saved or sent without a bot token.'
                : !value('s-telegram_chat') && !(state.tokenPinned && state.chat) ? 'Nothing is sent without a chat.' : ''),
            note: () => (value('s-telegram_chat') ? '' : 'Nothing is sent without a chat.'),
            collect: () => ({
                ...(!state.tokenPinned && value('s-telegram_token') ? { telegram_token: value('s-telegram_token') } : {}),
                ...(!state.chatPinned && value('s-telegram_chat') !== state.chat ? { telegram_chat: value('s-telegram_chat') } : {}),
                ...(turnOn && !state.eventsPinned && state.events === 'off' ? { telegram_events: 'alerts' } : {}),
            }),
        });
    }

    /** @this {AmneziaApp} */
    async removeTelegramBot() {
        const { chatPinned } = this.telegramState();
        const ok = await window.Ui.confirm({
            title: 'Remove the bot?',
            body: `Its token${chatPinned ? '' : ' and the chat'} are deleted from the panel, and nothing more is sent to Telegram. The bot itself stays there; @BotFather deletes it.`,
            confirmLabel: 'Remove bot',
        });
        if (!ok) return;
        window.Ui.closeDialog();
        try {
            this.applySettings(await this.postSettings({ telegram_token: '', ...(chatPinned ? {} : { telegram_chat: '' }) }), 'telegram');
            this.showTempMessage('The bot is removed', 'success');
        } catch (error) {
            this.showTempMessage(`Could not remove the bot: ${error.message}`, 'error');
        }
        this.control('s-telegram')?.focus({ preventScroll: true });
    }

    // Test: one message, from the row with what is stored, from the dialog with the fields as
    // typed. Without a chat, the chats that wrote to the bot, each a button that fills the
    // field in. An answer whose place is gone meanwhile is dropped.
    /** @this {AmneziaApp} */
    async testTelegram(button) {
        const typed = !!button.closest('#dialog');
        const focused = document.activeElement === button;
        let box = document.getElementById(typed ? 's-telegram-test-typed' : 's-telegram-test');
        const safe = (v) => this.escapeHtml(v ?? '');
        const show = (tone, html) => {
            box.className = `text-xs ${this.toneClass(tone)}`;
            box.innerHTML = html;
            box.hidden = false;
        };
        show('', 'Sending…');
        button.disabled = true;
        try {
            const { ok, error, chats } = await this.postJson('/api/settings/telegram-test', typed
                ? { token: this.control('s-telegram_token').value.trim() || undefined, chat: this.control('s-telegram_chat').value.trim() } : {});
            if (!ok) {
                show('bad', `Telegram: ${safe(error)}`);
            } else if (!chats) {
                // A Test that passed ends a refusal: the Bot row says how it goes now.
                const status = (await this.getJson('/api/settings').catch(() => null))?.telegram_status;
                const here = box.isConnected;
                if (status) {
                    this.settings.telegram_status = status;
                    this.paintSettings('telegram');
                    if (!typed && here) {
                        box = document.getElementById('s-telegram-test');
                        if (focused) document.getElementById('s-telegram-try')?.focus({ preventScroll: true });
                    }
                }
                show('good', 'Sent. Look in the chat.');
            } else if (!chats.length) {
                show('warn', 'No one has written to this bot of late. Write to it, or add it to the group and write there, then press Test again.');
            } else {
                show('', `Chats that wrote to it: <span class="inline-flex flex-wrap gap-1.5">${chats.map((c) =>
                    `<button type="button" class="btn btn-secondary btn-sm" data-action="telegram-chat" data-chat="${safe(c.id)}">${safe(c.name || c.id)} <span class="font-normal opacity-70">${safe(c.type)}</span></button>`).join('')}</span>`);
            }
        } catch (error) {
            show('bad', safe(error.message));
        } finally {
            button.disabled = false;
        }
    }

    /** @this {AmneziaApp} */
    pickTelegramChat(button) {
        const field = this.control('s-telegram_chat');
        if (!field || field.disabled) return;
        field.value = button.dataset.chat;
        field.dispatchEvent(new Event('input', { bubbles: true }));
    }

    // The Bot row's line, as { tone, text }: how sending has gone (telegram_status).
    /** @this {AmneziaApp} */
    telegramStatusMessage({ status, stored, chat, on }) {
        const ago = (t) => window.ServerUi.ago(t);
        if (!stored) return { tone: 'warn', text: 'No bot yet, so nothing is sent.' };
        if (!on) return { tone: '', text: 'Nothing is sent; the bot is kept.' };
        if (!chat) return { tone: 'warn', text: 'Nothing is sent without a chat.' };
        const waiting = status.waiting ? ` ${status.waiting} event${status.waiting === 1 ? '' : 's'} waiting.` : '';
        if (status.last_error) {
            const error = String(status.last_error).replace(/\.$/, '');
            return { tone: 'bad', text: `Failed ${ago(status.last_error_at)}: ${error}.${
                status.stopped ? ' Nothing more is sent until the token or the chat changes, or Test passes.' : ' It is tried again.'}${waiting}` };
        }
        return status.last_sent ? { tone: 'good', text: `Sends to ${chat} · last message ${ago(status.last_sent)}${waiting && `.${waiting}`}` }
            : { tone: '', text: `Sends to ${chat} · nothing sent yet${waiting && `.${waiting}`}` };
    }

    // "Set by X": a field an environment variable pins, in a colour that stands out.
    /** @this {AmneziaApp} */
    pinnedHint(variable) {
        return `<span class="hint-pinned">${window.Ui.icon('lock', 'inline w-3 h-3 mr-1 -mt-0.5')}Set by <span class="font-mono">${this.escapeHtml(variable)}</span>; `
            + 'remove the variable (and restart) to change it here.</span>';
    }

    // The same on a row: its name alone, the rest in the tip. Not on a switch's row, a label,
    // where a finger gets no tip.
    /** @this {AmneziaApp} */
    pinnedShort(variables) {
        const names = this.escapeHtml(variables);
        return `<span class="hint-pinned" title="Set by ${names}\nRemove the variable (and restart) to change it here">${window.Ui.icon('lock', 'inline w-3 h-3 mr-1 -mt-0.5')}Set by <span class="font-mono">${names}</span></span>`;
    }

    /** @this {AmneziaApp} */
    pinnedLine(key, variables = this.settings.env[key]) {
        return this.rowLine(this.pinnedShort(variables));
    }

    // ⚙ → Access: who is signed in on the page. They fold out, a line each: this browser first,
    // the others with their way out. A phone has no room for since when, which the × dialog says.
    // One that came with the password has no ticket and is not among them.
    /** @this {AmneziaApp} */
    signinRows() {
        if (!this.signins.length) return '';
        const safe = (v) => this.escapeHtml(v ?? '');
        const S = window.ServerUi;
        const others = this.signins.filter((s) => !s.this), own = this.signins.filter((s) => s.this), mine = own.length > 0;
        const open = this.signinsOpen;
        const count = `${others.length} ${mine ? 'other' : 'browser'}${others.length === 1 ? '' : 's'}`;
        const words = !others.length ? 'This browser only' : mine ? `This browser and ${count}` : count;
        const fold = `<button type="button" id="s-signins-fold" class="underline decoration-dotted underline-offset-2" data-action="toggle-signins" aria-expanded="${open}" aria-controls="s-signins">${words}</button>`;
        const quiet = `text-xs whitespace-nowrap ${this.toneClass('')}`;
        const tip = (s) => ` data-tip="signin" data-signin="${safe(s.id)}" title="${safe(s.browser)}"`;
        const rows = [...own, ...others].map((s) => `
            <span class="row-name truncate"${tip(s)}>${safe(s.browser)}</span>
            <span class="text-xs truncate"${S.addrTip(s.address, safe)}>${S.placedAddr(s.address, safe, this.geo.get(S.hostOf(s.address))?.cc)}</span>
            <span class="${quiet} hidden sm:block"${tip(s)}>since ${safe(S.stamp(s.issued))}</span>
            ${s.this ? `<span class="col-span-2 leading-7 text-xs whitespace-nowrap ${this.toneClass('good')}"${tip(s)}>this browser</span>` : `<span class="${quiet}"${tip(s)}>${safe(S.ago(s.used))}</span>
            <button type="button" id="s-end-${safe(s.id)}" class="icon-btn icon-btn-sm" data-action="end-signin" data-signin="${safe(s.id)}" aria-label="End the sign-in of ${safe(s.browser)}" title="End this sign-in">${window.Ui.icon('x', 'w-3.5 h-3.5')}</button>`}`);
        return `${this.formRow('Signed in', this.rowLine(fold, { title: 'Signed in\nA sign-in ends after 30 days, or 14 without use.' }),
            mine ? `<button type="button" id="s-sign-out" class="btn btn-secondary" data-action="sign-out">${window.Ui.icon('signOut', 'w-3.5 h-3.5')}Sign out</button>` : '')}
            <div id="s-signins"${open ? '' : ' hidden'}><div class="grid grid-cols-[auto_minmax(7rem,1fr)_auto_auto] sm:grid-cols-[auto_minmax(7rem,1fr)_auto_auto_auto] items-center gap-x-2 sm:gap-x-3 max-h-72 overflow-y-auto pl-3 border-l-2 border-gray-300 dark:border-[#334155]">${rows.join('')}</div></div>`;
    }

    /** @this {AmneziaApp} */
    toggleSignins() {
        this.signinsOpen = !this.signinsOpen;
        this.paintSettings('access');
        this.placeSignins();
    }

    // The flags of the unfolded lists: an address that nothing on the page placed is asked once.
    /** @this {AmneziaApp} */
    async placeSignins() {
        const S = window.ServerUi;
        const shown = [...(this.signinsOpen ? this.signins : []), ...(this.passkeysOpen ? this.passkeys.list : [])];
        const unknown = [...new Set(shown.filter((s) => s.address && S.addrClass(s.address) === 'addr-net').map((s) => S.hostOf(s.address)))]
            .filter((ip) => !this.geo.has(ip));
        if (!unknown.length) return;
        await Promise.all(unknown.map((ip) => this.lookupGeo(ip)));
        this.paintSettings('access');
    }

    // Somebody signed in or out, or a passkey came or went, while the drawer is open.
    /** @this {AmneziaApp} */
    async reloadSignins() {
        if (!document.getElementById('settings-access')) return;
        try {
            const [{ signins }, passkeys] = await Promise.all(['/api/signins', '/api/passkeys'].map((url) => this.getJson(url)));
            this.signins = signins;
            this.tookPasskeys(passkeys);
        } catch (_) {
            return; // the list stays as it was
        }
        this.paintSettings('access');
        this.placeSignins();
    }

    /** @this {AmneziaApp} */
    async signOut(button) {
        this.savePending();
        button.disabled = true;
        try {
            await this.postJson('/api/logout', {});
        } catch (error) {
            button.disabled = false;
            this.showTempMessage(`Could not sign out: ${error.message}`, 'error');
            return;
        }
        this.api.signInAgain();
    }

    // ⚙ → Access: the passkeys (core/passkeys.py). They fold out as the sign-ins do: where each is kept, or
    // the browser it was added in, where and when it last signed in, and the way to remove it.
    /** @this {AmneziaApp} */
    passkeyRows() {
        const safe = (v) => this.escapeHtml(v ?? '');
        const S = window.ServerUi;
        const { list, here } = this.passkeys, can = here && Passkey.can(), open = this.passkeysOpen;
        const fold = !list.length ? (can ? 'none yet' : 'only at the https address')
            : `<button type="button" id="s-passkeys-fold" class="underline decoration-dotted underline-offset-2" data-action="toggle-passkeys" aria-expanded="${open}" aria-controls="s-passkeys">${list.length} passkey${list.length === 1 ? '' : 's'}</button>`;
        const quiet = `text-xs whitespace-nowrap ${this.toneClass('')}`;
        const tip = (k) => ` data-tip="passkey" data-passkey="${safe(k.id)}" title="${safe(this.passkeyName(k))}"`;
        const rows = list.map((k) => `
            <span class="row-name truncate"${tip(k)}>${safe(this.passkeyName(k))}</span>
            ${k.address ? `<span class="text-xs truncate"${S.addrTip(k.address, safe)}>${S.placedAddr(k.address, safe, this.geo.get(S.hostOf(k.address))?.cc)}</span>` : '<span></span>'}
            <span class="${quiet} hidden sm:block"${tip(k)}>added ${safe(S.stamp(k.added))}</span>
            <span class="${quiet}"${tip(k)}>${k.used ? safe(S.ago(k.used)) : 'unused'}</span>
            <button type="button" id="s-unkey-${safe(k.id)}" class="icon-btn icon-btn-sm" data-action="end-passkey" data-passkey="${safe(k.id)}" aria-label="Remove the passkey of ${safe(this.passkeyName(k))}" title="Remove this passkey">${window.Ui.icon('x', 'w-3.5 h-3.5')}</button>`);
        // Offered where a passkey works, since it is the only way in afterwards.
        const { removed, password_source: source } = this.settings.access;
        const only = !removed && source !== 'env' && this.passkeys.confirms && can && this.rowLine(
            '<button type="button" id="s-password-remove" class="underline decoration-dotted underline-offset-2" data-action="remove-password">Remove the password</button> and sign in with passkeys only.');
        return `${this.formRow('Passkeys', [this.rowLine(fold, { title: 'Passkeys\nFace ID, Touch ID or a PIN instead of the password.\nChanging the password keeps them.' }), only],
            `<button type="button" id="s-passkey-add" class="btn btn-secondary" data-action="add-passkey"${can ? '' : ' disabled title="A passkey needs the https address"'}>${window.Ui.icon('passkey', 'w-3.5 h-3.5')}Add a passkey</button>`)}
            <div id="s-passkeys"${open && list.length ? '' : ' hidden'}><div class="grid grid-cols-[auto_minmax(7rem,1fr)_auto_auto] sm:grid-cols-[auto_minmax(7rem,1fr)_auto_auto_auto] items-center gap-x-2 sm:gap-x-3 max-h-72 overflow-y-auto pl-3 border-l-2 border-gray-300 dark:border-[#334155]">${rows.join('')}</div></div>`;
    }

    // Where it is kept, when its maker is known; else the browser it was added in.
    /** @this {AmneziaApp} */
    passkeyName(passkey) {
        return passkey.kept || passkey.browser;
    }

    // An answer of /api/passkeys. One removed, here or elsewhere, is no longer the one this browser noted.
    /** @this {AmneziaApp} */
    tookPasskeys({ passkeys, here, confirms }) {
        this.passkeys = { list: passkeys, here, confirms };
        if (Passkey.known() && !passkeys.some((k) => k.id === Passkey.known())) Passkey.forget();
    }

    /** @this {AmneziaApp} */
    togglePasskeys() {
        this.passkeysOpen = !this.passkeysOpen;
        this.paintSettings('access');
        this.placeSignins();
    }

    // Over the drawer: asks who is here before `send` does something, so whoever finds this browser open
    // cannot. By the password, or by a passkey made for this address (`confirms`: what for), which comes
    // first then; where one has worked in this browser it stands alone, and "Use the password instead"
    // or a failure brings the password back. `send(proof, steps)` resolves true once it is done. A dialog
    // closed before the last request goes out does nothing more: the steps answer null then.
    // `keyOnly`: a passkey alone will do, as for everything once the password is removed. `more`: HTML
    // under the heading. `agree`: words to tick before the passkey's button works, with `keyOnly`.
    /** @this {AmneziaApp} */
    proofDialog({ title, sub, hint = '', button = '', keyButton, tone = 'primary', confirms, send, keyOnly = this.settings.access.removed, more = '', agree = '' }) {
        const withKey = this.passkeys.confirms && Passkey.can();
        const { box, form } = this.formDialog(`
            ${window.Ui.dialogHeader(title, this.escapeHtml(sub))}
            <form id="proofForm" class="proof px-5 pb-5 flex flex-col gap-3${withKey && Passkey.known() ? ' is-alone' : ''}" novalidate>
                ${more}${withKey && agree ? `<label class="flex items-start gap-2 text-[13px] leading-[18px] cursor-pointer"><input id="proofAgree" type="checkbox" class="mt-px w-4 h-4 shrink-0 accent-purple-600 dark:accent-[#a78bfa] cursor-pointer" data-tool data-autofocus><span>${agree}</span></label>` : ''}
                ${withKey ? `<button type="button" id="proofKey" class="btn btn-${tone} proof-key" ${agree ? 'disabled' : 'data-autofocus'}>${window.Ui.icon('passkey', 'w-[17px] h-[17px]')}${keyButton}</button>
                ${keyOnly ? '' : '<span class="or-line">or with the password</span>'}` : ''}
                ${keyOnly ? `${withKey ? '' : '<p class="text-xs">There is no password, and no passkey works at this address. Open the panel at its https address.</p>'}${hint ? `<p class="hint">${hint}</p>` : ''}`
        : this.formField('proof-current', 'Your password', '', { type: 'password', attrs: `autocomplete="current-password"${withKey ? '' : ' data-autofocus'}`, hint })}
                <p id="proofChecks" class="text-xs text-red-700 dark:text-[#f87171] empty:hidden" role="alert"></p>
                <div class="flex items-center justify-end gap-2">
                    ${withKey && !keyOnly ? '<button type="button" id="proofElse" class="proof-else">Use the password instead</button>' : ''}
                    <button type="button" class="btn btn-secondary" data-close="dialog" data-discard>Cancel</button>
                    ${keyOnly ? '' : `<button type="submit" id="proofSave" class="btn btn-${withKey ? 'secondary' : tone}" disabled>${button}</button>`}
                </div>
            </form>`);
        const checks = box.querySelector('#proofChecks');
        const save = /** @type {HTMLButtonElement | null} */ (box.querySelector('#proofSave'));
        const key = /** @type {HTMLButtonElement | null} */ (box.querySelector('#proofKey'));
        const field = this.control('proof-current');
        const agreed = /** @type {HTMLInputElement | null} */ (box.querySelector('#proofAgree'));
        agreed?.addEventListener('change', () => busy(false));
        const withPassword = () => form.classList.remove('is-alone');
        const busy = (on) => {
            if (key) key.disabled = on || Boolean(agreed && !agreed.checked);
            if (save) save.disabled = on || !field.value;
        };
        const steps = {
            // A request for what the browser is asked next.
            first: async (url, body) => {
                const answer = await this.postJson(url, body);
                return form.isConnected ? answer : null;
            },
            // What the browser asks its owner. Closed meanwhile: a refusal is nobody's any more.
            browser: async (ask) => {
                try {
                    const answer = await ask();
                    return form.isConnected ? answer : null;
                } catch (error) {
                    if (form.isConnected) throw Object.assign(error, { theirs: true });
                    return null;
                }
            },
        };
        const byPasskey = async () => {
            try {
                const asked = await steps.first('/api/passkeys/confirm', confirms);
                const passkey = asked && await steps.browser(() => Passkey.use(asked));
                return passkey && { passkey };
            } catch (error) {
                withPassword();
                throw error;
            }
        };
        const act = async (prove) => {
            checks.textContent = '';
            busy(true);
            try {
                if (await send(prove, steps) && form.isConnected) window.Ui.closeDialog(); // not one opened since
            } catch (error) {
                if (!form.isConnected) {
                    this.showTempMessage(error.message, 'error');
                    return;
                }
                if (!error.theirs) withPassword(); // the server's: the password may do
                checks.textContent = error.message;
                busy(false); // it may go through the next time
                (prove === byPasskey ? key : field).focus();
            }
        };
        form.addEventListener('input', () => { if (save) save.disabled = !field.value; });
        form.addEventListener('submit', (event) => {
            event.preventDefault();
            if (save && !save.disabled) act(async () => ({ password: field.value }));
        });
        key?.addEventListener('click', () => act(byPasskey));
        box.querySelector('#proofElse')?.addEventListener('click', () => {
            withPassword();
            field.focus();
        });
    }

    // Ends another browser's sign-in.
    /** @this {AmneziaApp} */
    openEndSigninDialog(id) {
        const signin = this.signins.find((s) => s.id === id);
        if (!signin) return;
        this.proofDialog({
            title: 'End this sign-in?',
            sub: `${signin.browser}, from ${signin.address}, signed in since ${window.ServerUi.stamp(signin.issued)}. It has to sign in again.`,
            hint: this.settings.access.removed ? 'If it is not yours, also remove any passkey you do not know.'
                : 'If it is not yours, also change the password, which ends every sign-in, and remove any passkey you do not know.',
            button: 'End sign-in',
            keyButton: 'End with a passkey',
            tone: 'danger',
            confirms: { what: 'signin.end', id },
            send: async (prove) => {
                const proof = await prove();
                if (!proof) return false;
                const answer = await this.postJson(proof.passkey ? '/api/passkeys/signin' : '/api/signins/end', { id, ...proof });
                this.signins = answer.signins;
                this.paintSettings('access');
                this.showTempMessage(answer.ended ? 'Sign-in ended' : 'It had ended already', 'success');
                return true;
            },
        });
    }

    // The password or a passkey first, then the browser asks its owner for the new one. What the server
    // answered is kept until it is used: a browser that wants a press for each question gets a second one.
    /** @this {AmneziaApp} */
    openPasskeyDialog() {
        let asked = null, until = 0;
        this.proofDialog({
            title: 'Add a passkey',
            sub: `To sign in here with Face ID, Touch ID or the device's PIN.${this.settings.access.removed ? '' : ' The password keeps working.'}`,
            hint: 'The browser then asks where to keep it.',
            button: 'Add a passkey',
            keyButton: 'Continue with a passkey',
            confirms: { what: 'passkey.add', id: '' },
            send: async (prove, steps) => {
                if (!asked || Date.now() > until) {
                    const proof = await prove();
                    asked = proof && await steps.first('/api/passkeys/ask', proof);
                    if (!asked) return false;
                    until = Date.now() + (asked.seconds - 30) * 1000;
                }
                const made = await steps.browser(() => Passkey.make(asked));
                if (!made) return false;
                asked = null;
                this.tookPasskeys(await this.postJson('/api/passkeys', made));
                Passkey.kept();
                this.passkeysOpen = true;
                this.paintSettings('access');
                this.showTempMessage('Passkey added', 'success');
                return true;
            },
        });
    }

    /** @this {AmneziaApp} */
    openEndPasskeyDialog(id) {
        const passkey = this.passkeys.list.find((k) => k.id === id);
        if (!passkey) return;
        this.proofDialog({
            title: 'Remove this passkey?',
            sub: `${this.passkeyName(passkey)}, added ${window.ServerUi.stamp(passkey.added)}. It signs in no more; who is signed in stays so.`,
            more: '<p class="text-[13px] leading-[18px]"><strong>This does not delete it from your device.</strong> The panel only stops accepting it. '
                + 'Delete it there yourself, in the app that keeps your passwords, or the device goes on offering it.</p>',
            hint: this.settings.access.removed ? 'Use another passkey for this: while there is no password, one that works has to stay.' : '',
            button: 'Remove passkey',
            keyButton: 'Remove with a passkey',
            tone: 'danger',
            confirms: { what: 'passkey.end', id },
            send: async (prove) => {
                const proof = await prove();
                if (!proof) return false;
                const answer = await this.postJson('/api/passkeys/end', { id, ...proof });
                this.tookPasskeys(answer);
                this.paintSettings('access');
                this.showTempMessage(answer.ended ? 'Passkey removed' : 'It was gone already', 'success');
                return true;
            },
        });
    }

    // ⚙ → Access: only passkeys from now on. By a passkey alone: it has to work before it is the one way in.
    /** @this {AmneziaApp} */
    openRemovePasswordDialog() {
        const here = this.escapeHtml(window.location.origin);
        this.proofDialog({
            title: 'Remove the password?',
            sub: 'Then only a passkey signs in. This signs other browsers out; this one keeps working.',
            more: `<div class="callout-red border rounded-lg px-3 py-2.5 text-[13px] leading-[18px]"><p class="font-bold text-sm">⚠\uFE0E You can lock yourself out</p>
                <p class="mt-1"><strong>Signing in over http:// stops working.</strong> You sign in at <span class="break-words">${here}</span>, with a passkey.</p>
                <p class="mt-1">Lose that address or your passkeys, and <strong>nobody can sign in</strong>. The only way back is on the host: set <span class="font-mono">NGINX_PASSWORD</span> and restart the container.</p></div>
                <p class="text-[13px] leading-[18px]">Scripts that send the password <strong>stop working</strong>. The monitor sign-in stays.</p>`,
            agree: 'I can set <span class="font-mono">NGINX_PASSWORD</span> and restart the container.',
            keyButton: 'Remove with a passkey',
            tone: 'danger',
            keyOnly: true,
            confirms: { what: 'password.remove', id: '' },
            send: async (prove) => {
                const proof = await prove();
                if (!proof) return false;
                const saved = await this.postJson('/api/settings', { access: { remove: true, ...proof } });
                this.applySettings(saved, 'access');
                this.reloadSignins();
                this.showTempMessage('Password removed: only passkeys sign in now', 'success');
                return true;
            },
        });
    }

    // What a form with a new password sends to show who is here, once there is no password to type.
    // Null once `form` is closed: then nothing more is asked, said or sent, as in proofDialog.
    /** @this {AmneziaApp} */
    async passkeyProof(what, form) {
        try {
            const asked = await this.postJson('/api/passkeys/confirm', { what, id: '' });
            const passkey = form.isConnected && await Passkey.use(asked);
            return form.isConnected ? { passkey } : null;
        } catch (error) {
            if (form.isConnected) throw error;
            return null;
        }
    }

    // ⚙ → Access: the monitor sign-in (GET /api/summary only). On asks for a password, off
    // removes it.
    /** @this {AmneziaApp} */
    async toggleMonitor(el) {
        const on = el.checked;
        el.checked = !on; // it moves once the server has done it
        if (on) {
            this.openMonitorDialog();
            return;
        }
        const ok = await window.Ui.confirm({
            title: 'Switch the monitor sign-in off?',
            body: 'A dashboard that uses it stops reading at once. Its password is removed; switching it on again sets a new one.',
            confirmLabel: 'Switch off',
        });
        if (!ok) return;
        try {
            const saved = await this.postJson('/api/settings', { monitor: { enabled: false } });
            this.refreshMonitor(saved.access.monitor);
            this.showTempMessage('Monitor sign-in switched off', 'success');
        } catch (error) {
            this.showTempMessage(`Could not switch it off: ${error.message}`, 'error');
        }
    }

    // Over the drawer: the monitor's password, its repeat, and the panel's own.
    /** @this {AmneziaApp} */
    openMonitorDialog() {
        const { removed } = this.settings.access;
        const { box, form, state } = this.formDialog(`
            ${window.Ui.dialogHeader('Monitor password', 'For the user monitor, who can read /api/summary and nothing else.')}
            <form id="monForm" class="px-5 pb-5 flex flex-col gap-3" novalidate>
                ${this.formField('mon-password', 'Monitor password', '', { type: 'password', attrs: 'autocomplete="new-password" data-autofocus',
                    hint: `At least 8 characters${removed ? '' : ', not your own password'}. Only a hash is stored, so give it to the dashboard now.` })}
                ${this.formField('mon-password2', 'Repeat monitor password', '', { type: 'password', attrs: 'autocomplete="new-password"' })}
                ${removed ? '' : this.formField('mon-current', 'Your own password', '', { type: 'password', attrs: 'autocomplete="current-password"',
                    hint: 'The one you sign in to this panel with.' })}
                <p id="monChecks" class="text-xs text-red-700 dark:text-[#f87171]" role="status"></p>
                <div class="flex justify-end gap-2">
                    <button type="button" class="btn btn-secondary" data-close="dialog" data-discard>Cancel</button>
                    <button type="submit" id="monSave" class="btn btn-primary" disabled>${removed ? `${window.Ui.icon('passkey', 'w-3.5 h-3.5')}Switch on with a passkey` : 'Switch on'}</button>
                </div>
            </form>`);
        const value = (id) => this.control(id)?.value || '';
        const checks = box.querySelector('#monChecks');
        const save = /** @type {HTMLButtonElement} */ (box.querySelector('#monSave'));
        let asked = 0;
        const check = async () => {
            const password = value('mon-password');
            const errors = [];
            const ask = ++asked;
            let unchecked = '';
            if (password) {
                try {
                    // The same rule as the panel's own password.
                    const answer = await this.postJson('/api/validate', { access: { password } });
                    if (ask !== asked) return;
                    errors.push(...(answer.errors || []));
                } catch (error) {
                    if (ask !== asked) return;
                    unchecked = `Could not check the form: ${error.message}`; // Save is checked again
                }
            }
            if (value('mon-password2') && password !== value('mon-password2')) errors.push('The password and its repeat differ.');
            checks.textContent = [unchecked, ...errors].filter(Boolean).join(' ');
            save.disabled = errors.length > 0 || !password || !value('mon-password2') || (!removed && !value('mon-current'));
        };
        let timer = 0;
        form.addEventListener('input', () => {
            save.disabled = true;
            asked += 1;
            clearTimeout(timer);
            timer = window.setTimeout(check, 300);
        });
        form.addEventListener('submit', async (event) => {
            event.preventDefault();
            if (save.disabled) return;
            save.disabled = true;
            let saved;
            state.saving = true;
            try {
                const proof = removed ? await this.passkeyProof('monitor.on', form) : { current_password: value('mon-current') };
                if (!proof) return;
                saved = await this.postJson('/api/settings', { monitor: { password: value('mon-password'), ...proof } });
            } catch (error) {
                state.saving = false;
                save.disabled = false; // it may go through the next time
                if (form.isConnected) checks.textContent = error.message;
                else this.showTempMessage(error.message, 'error');
                return;
            }
            if (form.isConnected) window.Ui.closeDialog(); // not one opened since
            this.refreshMonitor(saved.access.monitor);
            this.showTempMessage('Monitor sign-in switched on', 'success');
        });
    }

    /** @this {AmneziaApp} */
    refreshMonitor(monitor) {
        this.settings.access.monitor = monitor;
        this.paintSettings('access');
    }

    // The sign-in in its own dialog, from ⚙'s Change password or the Attention box: the
    // user name, the current password, the new one and its repeat. /api/validate checks it
    // as typed; POST /api/settings saves `access` alone. A field an environment variable
    // pins is read-only, as in the drawer.
    /** @this {AmneziaApp} */
    async openPasswordDialog() {
        let data;
        try {
            data = await this.getJson('/api/settings');
        } catch (error) {
            this.showTempMessage(`Could not load the sign-in: ${error.message}`, 'error');
            return;
        }
        const access = data.access;
        const userPinned = access.user_source === 'env';
        const passwordPinned = access.password_source === 'env';
        const { removed } = access;
        const { box, form, state } = this.formDialog(`
            ${window.Ui.dialogHeader(removed ? 'Set a password' : 'Change password', removed
        ? 'It signs in beside the passkeys, and for scripts. Saving signs other browsers out; this one keeps working.'
        : 'Saving signs other browsers out; this one and the passkeys keep working.')}
            <form id="pwForm" class="px-5 pb-5 flex flex-col gap-3" novalidate>
                ${this.formField('pw-user', 'User name', access.user, { attrs: `autocomplete="username" ${userPinned ? 'disabled' : ''}`,
                    hint: userPinned ? this.pinnedHint('NGINX_USER') : '' })}
                ${removed ? '' : this.formField('pw-current', 'Current password', '', { type: 'password',
                    attrs: `autocomplete="current-password" data-autofocus ${access.editable ? '' : 'disabled'}` })}
                ${this.formField('pw-password', 'New password', '', { type: 'password', attrs: `autocomplete="new-password" ${removed ? 'data-autofocus' : ''} ${passwordPinned ? 'disabled' : ''}`,
                    hint: passwordPinned ? this.pinnedHint('NGINX_PASSWORD') : 'At least 8 characters; longer is better, and a few words are fine.' })}
                ${this.formField('pw-password2', 'Repeat new password', '', { type: 'password', attrs: `autocomplete="new-password" ${passwordPinned ? 'disabled' : ''}` })}
                <p id="pwChecks" class="text-xs text-red-700 dark:text-[#f87171]" role="status"></p>
                <div class="flex justify-end gap-2">
                    <button type="button" class="btn btn-secondary" data-close="dialog" data-discard>Cancel</button>
                    <button type="submit" id="pwSave" class="btn btn-primary" disabled>${removed ? `${window.Ui.icon('passkey', 'w-3.5 h-3.5')}Save with a passkey` : 'Change password'}</button>
                </div>
            </form>`);
        const value = (id) => this.control(id)?.value || '';
        const credential = () => {
            const user = value('pw-user').trim();
            return {
                ...(!userPinned && user !== access.user ? { user } : {}),
                ...(!passwordPinned && value('pw-password') ? { password: value('pw-password') } : {}),
            };
        };
        const checks = box.querySelector('#pwChecks');
        const save = /** @type {HTMLButtonElement} */ (box.querySelector('#pwSave'));
        let asked = 0;
        // What is wrong as typed: the repeat and the current password here, the rest
        // (the length, a user name's characters) by /api/validate.
        const check = async () => {
            const changes = credential();
            const errors = [];
            if (value('pw-password') && value('pw-password') !== value('pw-password2')) errors.push('The new password and its repeat differ.');
            if (!removed && Object.keys(changes).length && !value('pw-current')) errors.push('Enter the current password.');
            const ask = ++asked;
            let unchecked = '';
            if (Object.keys(changes).length && !errors.length) {
                try {
                    const answer = await this.postJson('/api/validate', { access: changes });
                    if (ask !== asked) return;
                    errors.push(...(answer.errors || []));
                } catch (error) {
                    if (ask !== asked) return;
                    unchecked = `Could not check the form: ${error.message}`; // Save is checked again
                }
            }
            checks.textContent = [unchecked, ...errors].filter(Boolean).join(' ');
            save.disabled = !Object.keys(changes).length || errors.length > 0 || (removed && !value('pw-password2'));
        };
        let timer = 0;
        form.addEventListener('input', () => {
            save.disabled = true;
            asked += 1; // an answer on its way is about what was typed before
            clearTimeout(timer);
            timer = window.setTimeout(check, 300);
        });
        form.addEventListener('submit', async (event) => {
            event.preventDefault();
            const changes = credential();
            const current = value('pw-current');
            save.disabled = true;
            let saved;
            state.saving = true;
            try {
                const proof = removed ? await this.passkeyProof('password.change', form) : { current_password: current };
                if (!proof) return;
                saved = await this.postJson('/api/settings', { access: { ...changes, ...proof } });
            } catch (error) {
                state.saving = false;
                save.disabled = false; // it may go through the next time
                if (form.isConnected) checks.textContent = error.message;
                else this.showTempMessage(error.message, 'error');
                return;
            }
            if (form.isConnected) window.Ui.closeDialog(); // not one opened since
            // This browser got a new ticket with the answer. One that still sends the password by
            // itself, as before 2.14.9, has only the old one: at once to the sign-in page, before
            // another request with it brings up the browser's own prompt.
            if (!saved.signed_in) {
                this.api.signInAgain();
                return;
            }
            this.applySettings(saved, 'access');
            this.reloadSignins();
            this.showTempMessage('Sign-in changed. This browser stays signed in; the others have to sign in again.', 'success');
        });
    }

    // amneziawg-go reads its log level once, when it starts.
    /** @this {AmneziaApp} */
    async offerDaemonRestart(count) {
        const ok = await window.Ui.confirm({
            title: `Restart ${count} running server${count === 1 ? '' : 's'} now?`,
            body: 'The VPN daemon reads its log level when it starts. Connected clients reconnect within about 15 seconds. '
                + 'Otherwise the new level applies at each server\'s next start.',
            confirmLabel: 'Restart now',
            cancelLabel: 'Later',
            danger: false,
        });
        if (!ok) return;
        try {
            const result = await this.postJson('/api/settings/restart-servers', {});
            this.showTempMessage(result.failed.length ? `Could not restart ${result.failed.join(', ')}`
                : `Restarted ${result.restarted.length} server${result.restarted.length === 1 ? '' : 's'}`, result.failed.length ? 'error' : 'success');
        } catch (error) {
            this.showTempMessage(`Could not restart the servers: ${error.message}`, 'error');
        }
        this.loadServers();
    }

    // A server's ⚙ → Networking → Firewall rules: its tagged iptables rules as they are now, read as the
    // drawer opens and after what changes them (NAT, Block LAN, a start or a stop). Folded behind their
    // count until clicked; a wrong count opens by itself.
    /** @this {AmneziaApp} */
    async readRules(serverId) {
        const box = () => /** @type {HTMLElement | null} */ (document.querySelector(`#s-rules[data-server="${CSS.escape(serverId)}"]`));
        if (!box()) return;
        const asked = ++this.rulesAsked;
        let rules;
        try {
            const data = await this.getJson(`/api/system/iptables-test?server_id=${encodeURIComponent(serverId)}`);
            // The tag every rule has says only whose it is.
            rules = { ...data, lines: data.rules.map((r) => r.replace(/ -m comment --comment "awg:[^"]+"/, '')) };
        } catch (error) {
            rules = { errors: [error.message], lines: [], running: true, expected: 0 };
        }
        if (asked !== this.rulesAsked || !box()) return; // read again since, or closed
        this.rules = rules;
        this.paintRules();
    }

    /** @this {AmneziaApp} */
    paintRules() {
        const box = document.getElementById('s-rules');
        if (!box || !this.rules) return;
        const { lines, running, expected, errors } = this.rules;
        const n = lines.length, ok = !errors.length && n === (running ? expected : 0);
        const open = n > 0 && (this.rulesOpen ?? !ok);
        const words = errors.length ? errors.join('; ') : !running ? (n ? `${n} left, though the server is stopped` : 'none while the server is stopped')
            : n > expected ? `${n} in place, ${expected} expected` : `${n} of ${expected} in place`;
        const text = this.escapeHtml(words);
        // Folded, its tip is the whole list; open, the list is there.
        const count = !n ? text : `<button type="button" id="s-rules-fold" class="underline decoration-dotted underline-offset-2" data-action="toggle-rules" aria-expanded="${open}" aria-controls="s-rules-list"${open ? '' : ` data-tip="rules" title="${text}"`}>${text}</button>`;
        const focused = document.activeElement?.id === 's-rules-fold';
        box.innerHTML = this.formRow('Firewall rules', [this.rowLine(count, { tone: !ok ? 'bad' : running ? 'good' : '' }),
            !ok && running && !errors.length && this.rowLine('Restart the server to set them again.')], '')
            + `<div id="s-rules-list" class="read-only rules mb-1.5"${open ? '' : ' hidden'}><table><tbody>${lines.map((line, i) => {
                const rule = FormUi.ruleParts(line);
                return `<tr data-tip="rule" data-rule="${i}" title="${this.escapeHtml(line)}">${rule
                    ? `<td>${this.ruleWord(rule.chain)}</td><td>${this.ruleWord(rule.target)}</td><td>${this.ruleHtml(rule.rest)}</td>`
                    : `<td colspan="3">${this.ruleHtml(line)}</td>`}</tr>`;
            }).join('')}</tbody></table></div>`;
        if (focused) document.getElementById('s-rules-fold')?.focus({ preventScroll: true });
    }

    /** @this {AmneziaApp} */
    toggleRules(button) {
        this.rulesOpen = button.getAttribute('aria-expanded') !== 'true';
        this.paintRules();
    }

    // "-A FORWARD -s 10.0.0.0/24 -j DROP" → its chain, its target and what it matches; null for a line
    // of another shape, which is shown as it is.
    static ruleParts(line) {
        const m = /^-A (\S+)((?: \S+)*?) -j (\S+)((?: \S+)*)$/.exec(line);
        return m && { chain: m[1], target: m[3], rest: `${m[2]}${m[4]}`.trim() };
    }

    // A word of a rule in its colour: what becomes of a packet, an address, an option.
    /** @this {AmneziaApp} */
    ruleWord(word) {
        const cls = { DROP: 'rule-drop', ACCEPT: 'rule-accept', MASQUERADE: 'rule-nat' }[word]
            || (/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(word) ? 'addr-lan' : word.startsWith('-') ? 'rule-option' : '');
        return cls ? `<span class="${cls}">${this.escapeHtml(word)}</span>` : this.escapeHtml(word);
    }

    /** @this {AmneziaApp} */
    ruleHtml(line) {
        return line.split(' ').map((word) => this.ruleWord(word)).join(' ');
    }

    // Privacy → Test: ask the provider as typed (saved or not; empty for ipapi.co) where
    // this server's public IP is, once, without a fallback, and say what came
    // back, how fast, or why not (POST /api/settings/geoip-test; it saves nothing).
    /** @this {AmneziaApp} */
    async testGeoipProvider(button) {
        const line = document.getElementById('s-geoip-test');
        if (!line) return;
        const show = (tone, text) => {
            line.className = `text-xs ${this.toneClass(tone)}`;
            line.textContent = text;
            line.hidden = false;
        };
        show('', 'Asking…');
        button.disabled = true;
        try {
            const message = this.geoipTestMessage(await this.postJson('/api/settings/geoip-test',
                { provider: (this.control('s-geoip_provider')?.value || '').trim() }));
            show(message.tone, message.text);
        } catch (error) {
            show('bad', error.message);
        } finally {
            button.disabled = false;
        }
    }

    // After a save that set a new provider: the same test, said in a toast (the drawer
    // has closed), so a provider that cannot answer is known now, not months later.
    /** @this {AmneziaApp} */
    async toastGeoipTest(provider) {
        try {
            const message = this.geoipTestMessage(await this.postJson('/api/settings/geoip-test', { provider }));
            this.showTempMessage(message.text, { good: 'success', warn: 'info' }[message.tone] || 'error');
        } catch (error) {
            this.showTempMessage(`Could not test the GeoIP provider: ${error.message}`, 'error');
        }
    }

    // What the Test found, as { tone, text }.
    /** @this {AmneziaApp} */
    geoipTestMessage(result) {
        const where = `${result.ip}${result.is_public_ip ? ' (this server\'s public IP)' : ''}`;
        const took = `${Number(result.seconds).toFixed(2)} s`;
        if (!result.ok) {
            return { tone: 'bad', text: `${result.source} gave no place for ${where} after ${took}: ${String(result.error).replace(/\.$/, '')}.`
                + ` Lookups would go to ${result.provider ? 'ipapi.co' : 'ipinfo.io'}.` };
        }
        const place = [window.ServerUi.flag(result.country_code), result.label || result.country_code].filter(Boolean).join(' ');
        if (result.slow) {
            return { tone: 'warn', text: `${result.source} answered, but in ${took}: a lookup waits ${result.budget} s for it, so most would `
                + `go to ${result.provider ? 'ipapi.co' : 'ipinfo.io'}. It placed ${where} in ${place}.` };
        }
        return { tone: 'good', text: `${result.source} answered in ${took}: ${where} is in ${place}.` };
    }

    // The provider's row: the same in a few words, the HTTP status without its reason.
    /** @this {AmneziaApp} */
    geoipLine({ source, answers, failures, failing, last_failure: at, last_error: error }) {
        const lookups = (n) => `${n} lookup${n === 1 ? '' : 's'}`;
        const why = `${window.ServerUi.ago(at)}: ${String(error).replace(/^(HTTP \d+).*$/s, '$1').replace(/\.$/, '')}`;
        if (failing) return { tone: 'bad', text: `${source} · the last ${failing === 1 ? 'lookup' : lookups(failing)} failed, ${why}` };
        if (!answers && !failures) return { tone: '', text: `${source} · not asked yet` };
        return { tone: failures ? 'warn' : 'good', text: `${source} · ${lookups(answers)} answered${failures ? `, ${failures} failed ${why}` : ''}` };
    }

    // The dialog's line: how the first source asked (the provider, or ipapi.co
    // without one) has done since the panel started or the provider changed, as
    // { tone, text } (geoip_status in GET /api/settings; cached places are not asks).
    /** @this {AmneziaApp} */
    geoipStatusMessage(status, enabled) {
        const ago = (t) => window.ServerUi.ago(t);
        const span = (t) => (ago(t) === 'just now' ? 'minute' : ago(t).replace(/ ago$/, '')); // "2 h"
        const lookups = (n) => `${n} lookup${n === 1 ? '' : 's'}`;
        const { source, answers, failures, failing } = status;
        const off = enabled ? '' : ' GeoIP is off: nothing is asked.';
        const why = `${ago(status.last_failure)}: ${String(status.last_error).replace(/\.$/, '')}`;
        if (!answers && !failures) {
            return { tone: '', text: `${source} has not been asked in the last ${span(status.since)}.${off}` };
        }
        if (failing) {
            return { tone: 'bad', text: `${source} failed its last ${failing === 1 ? `lookup, ${why}` : `${lookups(failing)}, most recently ${why}`}`
                + `; ${status.provider ? 'ipapi.co' : 'ipinfo.io'} was asked instead. In the last ${span(status.since)}: ${answers} answered, ${failures} failed.${off}` };
        }
        return {
            tone: failures ? 'warn' : 'good',
            text: `${source} answered ${lookups(answers)} in the last ${span(status.since)}, most recently ${ago(status.last_answer)}; `
                + `${failures ? `${failures} failed, most recently ${why}.` : 'none failed.'}${off}`,
        };
    }

    // A line's colour, by how it went.
    /** @this {AmneziaApp} */
    toneClass(tone) {
        return {
            good: 'text-green-700 dark:text-[#4ade80]',
            warn: 'text-amber-700 dark:text-[#fbbf24]',
            bad: 'text-red-700 dark:text-[#f87171]',
        }[tone] || 'text-gray-700 dark:text-[#bac5d4]';
    }

    /** @this {AmneziaApp} */
    async showServerConfig(serverId) {
        try {
            this.openServerSettings(await this.getJson(`/api/servers/${serverId}/info`));
        } catch (error) {
            console.error('Error fetching server info:', error);
            this.showTempMessage(`Could not load the server's settings: ${error.message}`, 'error');
        }
    }
}

// Install onto AmneziaApp, so `this` is the app in every method.
Object.getOwnPropertyNames(FormUi.prototype)
    .filter((name) => name !== 'constructor')
    .forEach((name) => {
        AmneziaApp.prototype[name] = FormUi.prototype[name];
    });

window.FormUi = FormUi;
