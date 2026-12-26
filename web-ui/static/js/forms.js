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
    /** @this {AmneziaApp} */
    formField(id, label, value, { type = 'text', hint = '', cls = '', mono = false, placeholder = '', attrs = '' } = {}) {
        const safe = (v) => this.escapeHtml(v ?? '');
        return `
            <div class="${cls}">
                <label class="label" for="${id}">${label}</label>
                <input id="${id}" type="${type}" class="field ${mono ? 'font-mono' : ''}" value="${safe(value)}" placeholder="${safe(placeholder)}" ${attrs}>
                ${hint ? `<p class="hint">${hint}</p>` : ''}
            </div>`;
    }

    /** @this {AmneziaApp} */
    formSwitch(id, title, description, checked, disabled = false, attrs = '') {
        return `
            <label class="flex items-start justify-between gap-4 py-1.5 ${disabled ? 'opacity-60' : 'cursor-pointer'}" for="${id}">
                <span>
                    <span class="block text-sm font-medium text-gray-900 dark:text-[#e5e7eb]">${title}</span>
                    <span class="block text-xs text-gray-700 dark:text-[#bac5d4]">${description}</span>
                </span>
                <span class="switch mt-0.5"><input id="${id}" type="checkbox" ${checked ? 'checked' : ''} ${disabled ? 'disabled' : ''} ${attrs}><span class="track"></span></span>
            </label>`;
    }

    /** @this {AmneziaApp} */
    formSelect(id, label, options, selected, { hint = '', disabled = false, inline = false } = {}) {
        const safe = (v) => this.escapeHtml(v ?? '');
        const list = `<select id="${id}" class="field${inline ? ' w-auto flex-none' : ''}" ${disabled ? 'disabled' : ''}>${options.map(([value, text]) =>
            `<option value="${safe(value)}"${String(value) === String(selected) ? ' selected' : ''}>${safe(text)}</option>`).join('')}</select>`;
        // `inline`: a row as a switch's (formSwitch), the list in the switch's place, the
        // hint under both.
        if (inline) {
            return `
            <div class="py-1.5">
                <div class="flex items-center justify-between gap-3">
                    <label class="text-sm font-medium text-gray-900 dark:text-[#e5e7eb]" for="${id}">${label}</label>${list}
                </div>
                ${hint ? `<p class="hint">${hint}</p>` : ''}
            </div>`;
        }
        return `
            <div>
                <label class="label" for="${id}">${label}</label>
                ${list}
                ${hint ? `<p class="hint">${hint}</p>` : ''}
            </div>`;
    }

    /** @this {AmneziaApp} */
    formSection(title, inner, extra = '') {
        return `
            <section class="flex flex-col gap-3">
                <div class="flex items-center justify-between gap-3"><h3 class="section-title">${title}</h3>${extra}</div>
                ${inner}
            </section>`;
    }

    // Status, on top of a server's or a client's drawer: its switch, which acts at once
    // (toggleServer, toggleClientSuspend), not with Save. AmneziaApp.syncDrawerState keeps
    // it as the server says.
    /** @this {AmneziaApp} */
    stateSection(title, description, on, attrs) {
        return this.formSection('Status', this.formSwitch('d-state', title, `${description} Applies at once.`, on, false, attrs));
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
                <summary class="font-medium">Advanced</summary>
                <div class="mt-4 flex flex-col gap-6">${rest}</div>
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
            <button type="button" class="btn btn-secondary" data-close="drawer">Cancel</button>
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
                <summary class="font-medium">What these values do</summary>
                <div class="mt-2 flex flex-col gap-1 leading-5">${lines.map((l) => `<p>${this.escapeHtml(l)}</p>`).join('')}</div>
            </details>`;
    }

    /** @this {AmneziaApp} */
    protocolFieldHtml(protocol) {
        return `
            <div>
                <label class="label" for="t-protocol">Protocol</label>
                <select id="t-protocol" class="field">${window.Protocols.optionsHtml(protocol)}</select>
            </div>`;
    }

    /** @this {AmneziaApp} */
    transportFieldsHtml(protocol, t) {
        const num = (k) => this.formField(`t-${k}`, k, t[k] ?? '', { type: 'number', mono: true, attrs: 'min="0" inputmode="numeric"' });
        return `
            <div id="t-Description"></div>
            <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">${num('S1')}${num('S2')}${num('S3')}${num('S4')}</div>
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
                ${['H1', 'H2', 'H3', 'H4'].map((k) => this.formField(`t-${k}`, k, t[k] ?? '', { mono: true })).join('')}
            </div>
            <div id="t-HeaderProtectionKeyRow">
                <label class="label" for="t-HeaderProtectionKey">Header protection key <span class="font-normal text-gray-600 dark:text-[#98a6ba]">optional</span></label>
                <div class="flex gap-2">
                    <input id="t-HeaderProtectionKey" class="field font-mono text-xs" value="${this.escapeHtml(t.HeaderProtectionKey || '')}" placeholder="empty: header protection off">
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

    /** @this {AmneziaApp} */
    clientFieldsHtml(server, params) {
        const P = window.Protocols;
        const protocol = server.protocol || P.DEFAULT;
        const safe = (v) => this.escapeHtml(v ?? '');
        const anySignature = AmneziaApp.I_PARAM_KEYS.some((k) => params[k]);
        return `
            <p class="text-xs text-gray-700 dark:text-[#bac5d4]">From the server, the same for every client:
                <span class="text-gray-900 dark:text-[#e5e7eb]">${safe(protocol)} · ${safe(this.formatTransportParamsSummary(protocol, server.transport_params || {}))}</span></p>
            <div class="flex items-center justify-between gap-3">
                <p class="text-xs font-medium text-gray-900 dark:text-[#e5e7eb]">Junk packets
                    <span class="font-normal text-gray-600 dark:text-[#98a6ba]">random, before every handshake</span></p>
                ${this.clientGroupButton('junk')}
            </div>
            <div class="grid grid-cols-3 gap-3">
                ${this.formField('c-Jc', 'Jc', params.Jc ?? 8, { type: 'number', mono: true, hint: 'junk packets' })}
                ${this.formField('c-Jmin', 'Jmin', params.Jmin ?? 8, { type: 'number', mono: true, hint: 'bytes' })}
                ${this.formField('c-Jmax', 'Jmax', params.Jmax ?? 80, { type: 'number', mono: true, hint: 'bytes' })}
            </div>
            <details class="help text-sm text-gray-900 dark:text-[#e5e7eb]"${anySignature ? ' open' : ''}>
                <summary class="font-medium">Signature packets I1-I5 <span class="font-normal text-gray-600 dark:text-[#98a6ba]">optional</span></summary>
                <div class="mt-3 flex flex-col gap-3">
                    <p class="text-xs text-gray-700 dark:text-[#bac5d4]">Sent before every handshake. Generate fills them with packets shaped like
                        QUIC or DNS, or random ones; Save keeps them. Tags: <span class="font-mono">&lt;b 0x…&gt; &lt;t&gt; &lt;r n&gt; &lt;rc n&gt; &lt;rd n&gt;</span>, checked as you type.
                        For other shapes (TLS, DTLS, SIP) try
                        <a href="https://architect.vai-rice.space" target="_blank" rel="noopener noreferrer" class="text-purple-700 hover:underline dark:text-[#c084fc]">AmneziaWG Architect</a>
                        and paste its I1-I5 here.</p>
                    ${this.signatureGeneratorHtml()}
                    ${AmneziaApp.I_PARAM_KEYS.map((k) => `
                        <div><label class="label" for="c-${k}">${k}</label>
                        <textarea id="c-${k}" rows="1" class="field field-area" placeholder="e.g. &lt;b 0xc6000000010843&gt;&lt;r 16&gt;">${safe(params[k] || '')}</textarea></div>`).join('')}
                </div>
            </details>
            ${P.supportsAwg3(protocol) ? `
            <div class="flex flex-col gap-3">
                <div class="flex items-center justify-between gap-3">
                    <p class="text-xs font-medium text-gray-900 dark:text-[#e5e7eb]">AWG 3.x timing and padding
                        <span class="font-normal text-gray-600 dark:text-[#98a6ba]">a number or a range like 22-30; empty keeps the default</span></p>
                    ${this.clientGroupButton('awg3')}
                </div>
                <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    ${AmneziaApp.AWG3_CLIENT_PARAM_KEYS.map((k) => this.formField(`c-${k}`, k, params[k] || '', { mono: true, placeholder: 'default' })).join('')}
                </div>
            </div>` : ''}`;
    }

    // Generate for one group of client-side fields: the junk row, or the AWG 3.x timers
    // and padding. A group is drawn together (Jmin <= Jmax; the timers keep each other's
    // rules), groups apart, so redrawing one leaves the others as they are.
    /** @this {AmneziaApp} */
    clientGroupButton(group) {
        return `<button type="button" class="btn btn-secondary btn-sm flex-none" data-action="generate-client-group" data-group="${group}">Generate</button>`;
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
            <div class="flex flex-wrap items-end gap-2">
                <div><label class="label" for="c-iProfile">Shape</label>
                    <select id="c-iProfile" class="field">${profiles.map((p) => `<option value="${safe(p.id)}">${safe(p.label)}</option>`).join('')}</select></div>
                <div id="c-iHostBox" class="min-w-0 flex-1"${profiles[0]?.host ? '' : ' hidden'}><label class="label" for="c-iHost">Host</label>
                    <input id="c-iHost" type="text" class="field font-mono" placeholder="empty: a common name"></div>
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
    // ctx: { collect(), validateBody(), submit(), and optionally snapshot (null for an
    //        edit form), saveLabel, localErrors(), onResult(result), mount(), serverId,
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
        });
        // After it: a drawer already open (⚙ clicked twice) closes in there, and its onClose
        // would take this one's.
        this.drawerCtx = ctx;
        this.drawerCheckSeq = 0;
        ctx.mount?.();
        // An edit form remembers where it started, so Save arms only on a change.
        if (ctx.snapshot !== undefined) ctx.snapshot = JSON.stringify(ctx.collect());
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
        // A folded textarea has no height to measure: size it when its section opens
        // (toggle does not bubble, hence the capture).
        body.addEventListener('toggle', (e) => {
            const box = /** @type {HTMLDetailsElement} */ (e.target);
            if (box.open) box.querySelectorAll('textarea').forEach((el) => this.autosizeTextarea(el, 200));
        }, true);
    }

    /** @this {AmneziaApp} */
    scheduleDrawerCheck() {
        const box = document.getElementById('checks');
        if (box) box.innerHTML = '<p class="text-sm text-gray-600 dark:text-[#98a6ba]">Checking…</p>';
        this.syncRestLine();
        clearTimeout(this.drawerCheckTimer);
        this.drawerCheckTimer = setTimeout(() => this.runDrawerCheck(), 280);
    }

    /** @this {AmneziaApp} */
    isDrawerDirty() {
        const ctx = this.drawerCtx;
        return !ctx || !ctx.snapshot || JSON.stringify(ctx.collect()) !== ctx.snapshot;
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
        try {
            result = await this.postJson('/api/validate', ctx.validateBody());
            folded = (result.errors || []).length - shown;
        } catch (error) {
            result = { errors: [`Could not check the form: ${error.message}`], warnings: [] };
        }
        if (ctx !== this.drawerCtx || seq !== this.drawerCheckSeq) return null;
        const advanced = /** @type {HTMLDetailsElement | null} */ (document.getElementById('advanced'));
        if (advanced && folded > 0) advanced.open = true;
        result.errors = [...(ctx.localErrors?.() || []), ...(result.errors || [])];
        result.warnings = result.warnings || [];

        const box = document.getElementById('checks');
        if (box) box.innerHTML = this.renderChecks(result);
        const status = document.getElementById('drawerStatus');
        if (status) {
            status.hidden = !result.errors.length;
            status.textContent = result.errors.length === 1 ? '1 thing to fix' : `${result.errors.length} things to fix`;
        }
        ctx.onResult?.(result);
        const primary = this.control('drawerPrimary');
        const dirty = this.isDrawerDirty();
        if (primary) {
            primary.disabled = result.errors.length > 0 || !dirty;
            if (ctx.snapshot) primary.textContent = dirty ? ctx.saveLabel : 'No changes';
        }
        return result;
    }

    /** @this {AmneziaApp} */
    renderChecks({ errors, warnings }) {
        const list = (items) => `<ul class="mt-1 list-disc pl-5 flex flex-col gap-0.5">${items.map((x) => `<li>${this.escapeHtml(x)}</li>`).join('')}</ul>`;
        let html = '';
        if (errors.length) {
            html += `<div class="rounded-lg border px-3 py-2 text-sm callout-red" role="alert">
                <strong class="font-semibold">${errors.length === 1 ? 'One thing to fix' : `${errors.length} things to fix`}</strong>${list(errors)}</div>`;
        }
        if (warnings.length) {
            html += `<div class="rounded-lg border px-3 py-2 text-sm callout-amber">
                <strong class="font-semibold">Worth a look</strong> <span class="text-xs">(saving still works)</span>${list(warnings)}</div>`;
        }
        if (!html) {
            html = `<p class="flex items-center gap-1.5 text-sm text-green-700 dark:text-[#4ade80]">${window.Ui.icon('check')}No problems found.</p>`;
        }
        return `${html}<p class="text-xs text-gray-600 dark:text-[#98a6ba]">Checked by the server as you type.</p>`;
    }

    /** @this {AmneziaApp} */
    async submitDrawer() {
        const ctx = this.drawerCtx;
        const primary = this.control('drawerPrimary');
        if (!ctx || !primary || primary.disabled) return;
        primary.disabled = true;
        clearTimeout(this.drawerCheckTimer);
        await ctx.drawing; // a picked protocol's parameters are still on their way
        const result = await this.runDrawerCheck();
        if (!result || result.errors.length || ctx !== this.drawerCtx) {
            document.getElementById('checks')?.scrollIntoView({ block: 'nearest' });
            return;
        }
        try {
            await ctx.submit();
        } catch (error) {
            console.error('Saving failed:', error);
            this.showTempMessage(error.message, 'error');
            if (ctx === this.drawerCtx) primary.disabled = false;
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
                <div class="flex flex-col gap-3">
                    ${this.formField('f-name', 'Name', '', { placeholder: 'e.g. Home NL' })}
                    ${this.protocolFieldHtml(protocol)}
                </div>`, `
                ${this.formSection('Server', `
                    <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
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
                mount: () => this.toggleProtocolFields(protocol, 't-'),
                // A new protocol gets a fresh set, unless the fields were typed in.
                onProtocolChange: () => {
                    const ctx = this.drawerCtx;
                    if (ctx && !ctx.transportEdited) ctx.drawing = this.generateRandomParams();
                },
                restLine,
                shownErrors: () => (basics().name ? 0 : 1), // "A server name is required"
                collect: () => ({ ...basics(), ...this.collectTransportForm() }),
                validateBody: () => ({
                    server: { ...basics(), block_lan_cidrs: on('f-lan'), protocol: this.collectTransportForm().protocol, transport_params: transportParams() },
                }),
                submit: async () => {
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
                    window.Ui.closeDrawer();
                    this.showTempMessage(`${server.name} created${payload.auto_start ? ' and started' : ''}`, 'success');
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
        const defaultImpact = 'Changing anything here rewrites every client config, and a running server restarts. '
            + 'Each client then has to re-import its QR code or .conf.';
        const row = (k, v, mono = true) => `<dt class="text-gray-700 dark:text-[#bac5d4]">${k}</dt><dd class="${mono ? 'font-mono' : ''} text-gray-900 dark:text-[#e5e7eb] min-w-0 truncate">${v}</dd>`;
        const endpointHost = () => (this.control('s-endpoint_host')?.value || '').trim();
        const collect = () => ({
            nat: !!this.control('s-nat')?.checked,
            lan: !!this.control('s-lan')?.checked,
            analyzer: !!this.control('s-analyzer')?.checked,
            host: endpointHost(),
            ...this.collectTransportForm(),
        });
        const transportOnly = (state) => { const { nat: _n, lan: _l, analyzer: _a, host: _h, ...rest } = state; return rest; };

        const ctx = {
            snapshot: null,
            saveLabel: 'Save changes',
            mtu: info.mtu,
            mount: () => this.toggleProtocolFields(info.protocol, 't-'),
            collect,
            validateBody: () => {
                const { protocol, ...transport } = this.collectTransportForm();
                return { server_id: info.id, protocol, transport_params: transport, endpoint_host: endpointHost() };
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
                // An endpoint host alone changes client configs without a restart.
                const before = ctx.snapshot ? JSON.parse(ctx.snapshot) : null;
                const transportTouched = !before || JSON.stringify(transportOnly(collect())) !== JSON.stringify(transportOnly(before));
                const restart = runsNow() && transportTouched ? ' and restarts the server' : '';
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
            submit: async () => {
                const now = collect();
                const before = JSON.parse(ctx.snapshot);
                const networkChanged = now.nat !== before.nat || now.lan !== before.lan || now.analyzer !== before.analyzer;
                const transportChanged = JSON.stringify(transportOnly(now)) !== JSON.stringify(transportOnly(before));
                const hostChanged = now.host !== before.host;
                let restarted = false;
                if (hostChanged) {
                    await this.postJson(`/api/servers/${info.id}/endpoint-host`, { endpoint_host: now.host });
                }
                if (networkChanged) {
                    const data = await this.postJson(`/api/servers/${info.id}/networking`, {
                        enable_nat: now.nat, block_lan_cidrs: now.lan, connection_analyzer: now.analyzer,
                    });
                    if (data.iptables === 'failed') this.showTempMessage('Networking saved, but reapplying iptables failed.', 'error');
                }
                if (transportChanged) {
                    const data = await this.postJson(`/api/servers/${info.id}/transport-params`, transportOnly(now));
                    restarted = !!data.restarted;
                }
                window.Ui.closeDrawer();
                await this.loadServers();
                if (transportChanged || hostChanged) {
                    const fresh = (this.lastServers || []).find((s) => s.id === info.id);
                    const stale = (fresh?.clients || []).filter((c) => c.config_outdated).length;
                    this.showTempMessage(`${info.name} saved${restarted ? ' and restarted' : ''}. ${stale
                        ? `${stale} client config${stale === 1 ? '' : 's'} to re-import.`
                        : 'Every client config matches its device.'}`, stale ? 'info' : 'success');
                } else if (networkChanged) {
                    this.showTempMessage(`Networking for ${info.name} updated`, 'success');
                }
            },
        };

        this.openFormDrawer({
            title: `<span class="text-purple-700 dark:text-[#c084fc]">${safe(info.name)}</span> settings`,
            sub: `${safe(info.protocol)} · <span class="font-mono">${safe(info.interface)}</span> · <span id="d-running">${running ? 'running' : 'stopped'}</span>`,
            body: `
                ${this.stateSection('Running', 'Off stops the server: its clients lose the VPN until you start it.', running,
                    `data-action="toggle-server" data-server="${safe(info.id)}"`)}
                ${this.formSection('Overview', `
                    <dl class="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-1.5 text-sm">
                        ${row('Port', `${safe(info.port)}/udp`)}${row('Subnet', window.ServerUi.addr(info.subnet, safe), false)}${row('Server IP', window.ServerUi.addr(info.server_ip, safe), false)}
                        ${row('DNS', safe((info.dns || []).join(', ')))}${row('MTU', safe(info.mtu))}
                        ${row('Clients', safe(info.clients_count), false)}
                        <dt class="text-gray-700 dark:text-[#bac5d4]">Public key</dt>
                        <dd class="flex items-center gap-1 min-w-0"><span id="s-publicKey" class="font-mono text-xs truncate text-gray-900 dark:text-[#e5e7eb]">${safe(info.public_key)}</span>
                            <button type="button" class="icon-btn icon-btn-sm" aria-label="Copy public key"
                                data-action="copy-public-key">${window.Ui.icon('copy', 'w-3.5 h-3.5')}</button></dd>
                    </dl>`)}
                ${this.formSection('Endpoint', `
                    ${this.formField('s-endpoint_host', 'Endpoint host', info.endpoint_host || '', { mono: true, placeholder: `detected: ${info.public_ip || ''}`,
                        hint: 'What client configs dial: a DNS name (e.g. dynamic DNS) or IPv4; empty uses the detected public IP. Changing it means every client re-imports; with a name, a new public IP needs none.'
                            // With a host set the placeholder is hidden: say what the name should resolve to.
                            + (info.endpoint_host && info.public_ip ? ` Detected public IP: ${window.ServerUi.addr(info.public_ip, safe)}.` : '') })}`)}
                ${this.formSection('Networking', `
                    <div class="flex flex-col">
                        ${this.formSwitch('s-nat', 'NAT (masquerade)', 'Clients reach the internet through this host.', info.enable_nat)}
                        ${this.formSwitch('s-lan', 'Block private LAN ranges', 'Clients cannot reach private networks behind the server, nor this panel.', info.block_lan_cidrs)}
                        ${this.formSwitch('s-analyzer', 'Connection analyzer (experimental)', 'Detects clients that cannot connect: wrong config or blocked. Uses some CPU.', info.connection_analyzer)}
                    </div>
                    <p class="hint">NAT and LAN are applied to iptables immediately while the server is running.</p>`)}
                ${this.formSection('Protocol and transport', `
                    <div id="impact">${this.formCallout(this.escapeHtml(defaultImpact))}</div>
                    ${this.protocolFieldHtml(info.protocol)}
                    ${this.transportFieldsHtml(info.protocol, info.transport_params || {})}`,
                    '<button type="button" class="btn btn-secondary btn-sm" data-action="randomize">Randomize</button>')}`,
            primaryLabel: 'No changes',
            left: `<button type="button" class="btn btn-ghost" data-action="raw-config" data-server="${safe(info.id)}">${window.Ui.icon('code')}Full config</button>`,
            ctx,
        });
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
                    <div>
                        <label class="label" for="c-copyFrom">Start from</label>
                        <select id="c-copyFrom" class="field">
                            <option value="">Server defaults</option>
                            ${clients.map((c) => `<option value="${safe(c.id)}">Copy ${safe(c.name)} (${safe(c.client_ip)})</option>`).join('')}
                        </select>
                    </div>`), `
                ${this.formSection('Routing', this.allowedIpsFieldHtml('0.0.0.0/0'))}
                ${this.formSection('Client-side parameters', this.clientFieldsHtml(server, defaults))}`),
            primaryLabel: 'Create client',
            ctx: {
                serverId,
                restLine,
                collect: () => ({ name: name(), allowed_ips: this.allowedIps(), ...this.collectClientForm() }),
                localErrors: () => (name() ? [] : ['Enter a client name.']),
                validateBody: () => ({ server_id: serverId, client_params: this.collectClientForm(), allowed_ips: this.allowedIps() }),
                submit: async () => {
                    const data = await this.postJson(`/api/servers/${serverId}/clients`, {
                        name: name(),
                        allowed_ips: this.allowedIps(),
                        client_params: this.collectClientForm(),
                        copy_from_client_id: this.control('c-copyFrom')?.value || null,
                    });
                    window.Ui.closeDrawer();
                    this.showTempMessage(`${data.client?.name || name()} added with ${data.client?.client_ip || 'a new address'}`, 'success');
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
            snapshot: null,
            saveLabel: 'Save changes',
            collect: () => ({ allowed_ips: this.allowedIps(), ...this.collectClientForm() }),
            validateBody: () => ({ server_id: serverId, client_params: this.collectClientForm(), allowed_ips: this.allowedIps() }),
            submit: async () => {
                const data = await this.postJson(`/api/servers/${serverId}/clients/${clientId}/client-params`, {
                    client_params: this.collectClientForm(),
                    allowed_ips: this.allowedIps(),
                });
                window.Ui.closeDrawer();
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
                    `data-action="toggle-client" data-server="${safe(serverId)}" data-client="${safe(clientId)}"`)}
                ${this.formSection('Routing', this.allowedIpsFieldHtml(client.allowed_ips || '0.0.0.0/0'))}
                ${this.formSection('Client-side parameters', this.clientFieldsHtml(server, params))}
                ${this.formCallout('Only this client changes. Re-import its QR code or .conf on the device afterwards.')}`,
            primaryLabel: 'No changes',
            left: `<button type="button" class="btn btn-ghost" data-action="client-qr" data-server="${safe(serverId)}" data-client="${safe(clientId)}">${window.Ui.icon('qr')}QR code</button>`,
            ctx,
        });
        this.autosizeClientParamTextareas('c', 200);
    }

    // --- panel settings (⚙ in the header) -------------------------------------------------
    // GET /api/settings, checked through /api/validate, saved by POST /api/settings. A
    // field whose environment variable is set is read-only ("set by LOG_LEVEL").
    /** @this {AmneziaApp} */
    async openSettings() {
        let data;
        try {
            data = await this.getJson('/api/settings');
        } catch (error) {
            this.showTempMessage(`Could not load the settings: ${error.message}`, 'error');
            return;
        }
        const values = data.values;
        const access = data.access;
        const banner = document.getElementById('passwordBanner');
        if (banner) banner.hidden = !access.password_is_default;
        this.renderAttention();
        const safe = (v) => this.escapeHtml(v ?? '');
        const pinned = (k) => data.sources[k] === 'env';
        const hint = (k, text = '') => (pinned(k) ? this.pinnedHint(data.env[k]) : text);
        const toggle = (k, title, text) => this.formSwitch(`s-${k}`, title, hint(k, text), values[k], pinned(k));
        const choose = (k, label, options, text, inline = false) => this.formSelect(`s-${k}`, label, options, values[k], { hint: hint(k, text), disabled: pinned(k), inline });
        const userPinned = access.user_source === 'env';
        const passwordPinned = access.password_source === 'env';
        const row = (k, v) => `<dt class="text-gray-700 dark:text-[#bac5d4]">${k}</dt><dd class="font-mono text-xs text-gray-900 dark:text-[#e5e7eb] min-w-0 break-all">${safe(v || '—')}</dd>`;
        const geoipStatus = this.geoipStatusMessage(data.geoip_status, values.geoip);

        const collectSettings = () => {
            const out = {};
            Object.keys(values).forEach((k) => {
                const el = this.control(`s-${k}`);
                if (!el || el.disabled) return;
                out[k] = el.type === 'checkbox' ? el.checked : (el.type === 'number' ? this.numberOrText(el.id) : el.value.trim());
            });
            this.collectTelegram(out);
            return out;
        };
        // The sign-ins are not part of this form: their own dialogs change them
        // (openPasswordDialog, toggleMonitor).
        const ctx = {
            snapshot: null,
            saveLabel: 'Save settings',
            telegram: this.telegramState(data),
            mount: () => this.paintTelegram(),
            collect: () => ({ settings: collectSettings() }),
            validateBody: () => ({ settings: collectSettings() }),
            localErrors: () => [],
            submit: async () => {
                const saved = await this.postJson('/api/settings', { settings: collectSettings() });
                window.Ui.closeDrawer();
                this.applySettings(saved);
                this.showTempMessage(saved.changed.length ? 'Settings saved' : 'Nothing changed', 'success');
                if (saved.changed.includes('geoip_provider') && saved.values.geoip_provider) this.toastGeoipTest(saved.values.geoip_provider);
                if (saved.restart_needed) await this.offerDaemonRestart(saved.restart_needed);
            },
        };

        this.openFormDrawer({
            title: 'Panel settings',
            sub: 'Stored with the servers; a field set by an environment variable is read-only.',
            body: `
                ${this.formSection('Access', `
                    ${access.password_is_default ? this.formCallout(passwordPinned
                        ? 'The password is still <span class="font-mono">changeme</span>, and <span class="font-mono">NGINX_PASSWORD</span> sets it. '
                            + 'Give the variable a new value and restart the container, or remove it, restart, and change the password here.'
                        : 'This panel still signs in with the default password <span class="font-mono">changeme</span>. Change it with Change password.') : ''}
                    <div class="flex flex-wrap items-end justify-between gap-3">
                        <div class="min-w-0">
                            <span class="label">User name</span>
                            <span id="s-user-name" class="block font-mono text-sm text-gray-900 dark:text-[#e5e7eb] break-all">${safe(access.user)}</span>
                        </div>
                        <button type="button" class="btn btn-secondary" data-action="change-password" ${access.editable ? '' : 'disabled'}>${window.Ui.icon('key', 'w-3.5 h-3.5')}Change password</button>
                    </div>
                    ${!access.editable ? '<p class="hint">Nothing to change here: the user name and the password are set by environment variables.</p>'
                        : userPinned ? `<p class="hint">${this.pinnedHint('NGINX_USER')}</p>`
                        : passwordPinned ? `<p class="hint">${this.pinnedHint('NGINX_PASSWORD')}</p>` : ''}
                    <div id="s-monitor-box">${this.monitorHtml(access.monitor)}</div>
                    ${this.formField('s-trusted_proxies', 'Trusted proxies', values.trusted_proxies, { mono: true,
                        placeholder: 'none', attrs: `spellcheck="false" autocomplete="off" ${pinned('trusted_proxies') ? 'disabled' : ''}`,
                        hint: hint('trusted_proxies', 'Reverse proxies in front of the panel, IPs or CIDRs separated by commas. Their X-Forwarded-For names the client, '
                            + 'so the logs and failed sign-ins show who connected, not the proxy.') })}`)}
                ${this.formSection('Logging', `
                    <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        ${choose('awg_log_level', 'AWG daemon', [['off', 'Off'], ['error', 'Errors only'], ['debug', 'Debug']],
                            'Debug adds every handshake and "unknown type" packets: the trace of a client with outdated parameters. Applies when a server starts.')}
                        ${choose('log_level', 'Web panel', [['ERROR', 'Errors'], ['WARNING', 'Warnings'], ['INFO', 'Info'], ['DEBUG', 'Debug']],
                            'Applies at once, to nginx\'s request lines too: Debug logs every request, Info and Warnings the failed ones, Errors only server errors.')}
                    </div>`)}
                ${this.formSection('Privacy', `
                    <div class="flex flex-col">
                        ${toggle('geoip', 'Show each IP\'s country, city and owner', 'Asked at ipapi.co, or at the GeoIP provider below. Off hides only these: the IPs still show and are still checked.')}
                    </div>
                    <div>
                        <label class="label" for="s-geoip_provider">GeoIP provider</label>
                        <div class="flex gap-2">
                            <input id="s-geoip_provider" type="text" class="field font-mono" value="${safe(values.geoip_provider)}" placeholder="ipapi.co"
                                spellcheck="false" autocomplete="off" ${pinned('geoip_provider') || !values.geoip ? 'disabled' : ''}>
                            <button type="button" class="btn btn-secondary" data-action="geoip-test"${values.geoip ? '' : ' disabled'}>Test</button>
                        </div>
                        <p class="hint">${hint('geoip_provider', 'Empty for ipapi.co, or an https base URL answering <span class="font-mono">&lt;url&gt;/&lt;ip&gt;/json/</span> '
                            + 'in ipapi.co\'s shape, so addresses stay on your network. When it fails, ipapi.co answers instead. '
                            + 'Test asks it, as typed, where this server\'s public IP is.')}</p>
                        <p id="s-geoip-status" class="mt-1 text-xs ${this.geoipToneClass(geoipStatus.tone)}"
                            title="Lookups\nCounted since the panel started or the provider changed">${safe(geoipStatus.text)}</p>
                        <p id="s-geoip-test" class="mt-1 text-xs" role="status" hidden></p>
                    </div>
                    ${choose('ip_check', 'Check public and egress IPs', [['off', 'Off'], ['15m', 'Every 15 minutes'], ['30m', 'Every 30 minutes'],
                        ['1h', 'Every hour'], ['6h', 'Every 6 hours'], ['12h', 'Every 12 hours'], ['1d', 'Every day']],
                        'Asks api.ipify.org, ident.me or icanhazip.com, once for the public IP and once per running server, and each server\'s '
                            + 'DNS for whoami.ds.akahelp.net (Akamai), whose answer names the resolver behind it. '
                            + 'A new public IP goes into the client configs at once. Off checks at a start and when you press ↻.', true)}`)}
                ${this.formSection('Telegram', this.telegramHtml(data, ctx.telegram))}
                ${this.formSection('About', `
                    <dl class="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-1.5 text-sm">
                        ${row('Panel', data.about.build_label)}${row('Daemon', data.about.daemon)}${row('Tools', data.about.tools)}
                    </dl>
                    <div class="flex flex-col gap-2">
                        <div class="flex items-center justify-between gap-3">
                            <span class="label mb-0">Firewall rules</span>
                            <button type="button" class="btn btn-ghost btn-sm" data-action="iptables-check">${window.Ui.icon('refresh', 'w-3.5 h-3.5')}Reload</button>
                        </div>
                        <div id="s-iptables" class="flex flex-col gap-3 text-xs"></div>
                    </div>`)}`,
            primaryLabel: 'No changes',
            ctx,
        });
        // With the lookups off the provider is not asked: its field and Test follow the switch.
        const geoip = this.control('s-geoip');
        geoip.addEventListener('change', () => {
            this.control('s-geoip_provider').disabled = !geoip.checked || pinned('geoip_provider');
            /** @type {HTMLButtonElement} */ (document.querySelector('#drawerBody [data-action="geoip-test"]')).disabled = !geoip.checked;
        });
        this.control('s-telegram').addEventListener('change', () => this.paintTelegram());
        ['s-telegram_token', 's-telegram_chat'].forEach((id) => this.control(id).addEventListener('input', () => this.paintTelegramLine()));
        this.checkIptables();
    }

    // ⚙ → Telegram: the Activity events sent to a chat (services/telegram.py), behind one
    // switch, which is the level's `off`. Without a bot it opens the token and the chat; with
    // one, a line says where it sends, and Change bot opens them again. The token is never
    // sent to the page. The state is the drawer's own: `changing` and `removed` until Save,
    // `tests` counts what Test has been asked and `testing` is while it waits for an answer.
    /** @this {AmneziaApp} */
    telegramState(data) {
        const { telegram_chat: chat, telegram_events: events } = data.values;
        const pinned = (k) => data.sources[k] === 'env';
        const stored = !!data.secrets.telegram_token;
        return {
            chat,
            events,
            stored,
            // The level is "alerts" before there is any bot: that is not switched on.
            on: events !== 'off' && (stored || pinned('telegram_events')),
            configured: stored && !!chat,
            status: data.telegram_status,
            tokenPinned: pinned('telegram_token'),
            chatPinned: pinned('telegram_chat'),
            eventsPinned: pinned('telegram_events'),
            changing: false,
            removed: false,
            tests: 0,
            testing: false,
        };
    }

    /** @this {AmneziaApp} */
    telegramHtml(data, state) {
        const safe = (v) => this.escapeHtml(v ?? '');
        const mono = (v) => `<span class="font-mono">${v}</span>`;
        const pinned = (k) => data.sources[k] === 'env';
        const hint = (k, text) => (pinned(k) ? this.pinnedHint(data.env[k]) : text);
        return `
            <div>
                ${this.formSwitch('s-telegram', 'Send Activity events to Telegram',
                    hint('telegram_events', 'To one chat, through a bot of your own, which takes no commands.'), state.on, pinned('telegram_events'))}
                <div role="status"><p id="s-telegram-off" class="hint" hidden></p></div>
                <div id="s-telegram-off-actions"></div>
            </div>
            <div id="s-telegram-on" hidden><div class="flex flex-col gap-3">
                <div id="s-telegram-bot" hidden><div class="flex flex-col gap-3">
                    <div>
                        <label class="label" for="s-telegram_token">Bot token</label>
                        <input id="s-telegram_token" type="password" class="field font-mono" value=""
                            spellcheck="false" autocomplete="new-password" ${state.tokenPinned ? 'disabled' : ''}>
                        <p class="hint">${hint('telegram_token', `From ${mono('@BotFather')}. Kept with the servers' keys and never shown again.`)}</p>
                    </div>
                    <div>
                        <label class="label" for="s-telegram_chat">Chat</label>
                        <input id="s-telegram_chat" type="text" class="field font-mono" value="${safe(state.chat)}" placeholder="none"
                            spellcheck="false" autocomplete="off" ${state.chatPinned ? 'disabled' : ''}>
                        <p class="hint">${hint('telegram_chat', `A number, negative for a group, or a channel's ${mono('@name')}. Don't know it? Write to the bot, leave this empty and press Test.`)}</p>
                    </div>
                </div></div>
                <div>
                    <p id="s-telegram-status" title="Messages\nSince the panel started or the token or the chat changed"></p>
                    ${state.tokenPinned && state.chatPinned ? `<p class="hint">${this.pinnedHint(`${data.env.telegram_token}, ${data.env.telegram_chat}`)}</p>` : ''}
                    <div id="s-telegram-actions" class="mt-2 flex flex-wrap gap-2"></div>
                    <div id="s-telegram-test" class="mt-1 text-xs" role="status" hidden></div>
                </div>
                ${this.formSelect('s-telegram_events', 'Send', [['alerts', 'Alerts'], ['changes', 'Alerts and changes'], ['all', 'Everything']],
                    state.events === 'off' ? 'alerts' : state.events, { disabled: pinned('telegram_events'), inline: true, hint:
                        'Alerts: health problems, a new public or egress IP, Old config, Maybe blocked and failed sign-ins, and their end. Everything adds clients online and offline. '
                        + 'The names of your servers and clients, their IPs and what was changed go to Telegram (S and H parameters by name only); a panel that is down sends nothing.' })}
            </div></div>`;
    }

    // What the switch and the buttons leave on show.
    /** @this {AmneziaApp} */
    paintTelegram() {
        const state = this.drawerCtx.telegram;
        const on = this.control('s-telegram').checked;
        const editing = state.changing || state.removed || !state.configured;
        const removable = state.stored && !state.tokenPinned && !state.removed;
        const remove = '<button type="button" class="btn btn-secondary" data-action="telegram-remove">Remove bot</button>';
        const cancel = '<button type="button" class="btn btn-secondary" data-action="telegram-cancel" aria-label="Cancel the change of bot">Cancel</button>';
        document.getElementById('s-telegram-on').hidden = !on;
        document.getElementById('s-telegram-bot').hidden = !editing;
        const off = document.getElementById('s-telegram-off');
        off.hidden = on || !state.stored;
        off.textContent = state.removed ? 'The bot is removed when you save.' : 'Nothing is sent; the bot is kept for the next time.';
        this.control('s-telegram_token').placeholder = state.removed ? 'removed when you save' : (state.stored ? 'stored' : 'none');
        // Remove bot comes last, so nothing takes its place under a second tap.
        document.getElementById('s-telegram-actions').innerHTML = !on ? '' : [
            `<button type="button" class="btn btn-secondary" data-action="telegram-test"${state.testing ? ' disabled' : ''}>Test</button>`,
            !editing && !(state.tokenPinned && state.chatPinned)
                ? '<button type="button" class="btn btn-secondary" data-action="telegram-change">Change bot</button>' : '',
            state.changing || state.removed ? cancel : '',
            editing && removable ? remove : '',
        ].join('');
        // A switch pinned off never opens the rest, and the stored bot can still go.
        document.getElementById('s-telegram-off-actions').innerHTML = on || !state.eventsPinned ? ''
            : `<div class="mt-2">${state.removed ? cancel : (removable ? remove : '')}</div>`;
        this.paintTelegramLine();
    }

    /** @this {AmneziaApp} */
    paintTelegramLine() {
        const line = document.getElementById('s-telegram-status');
        const { tone, text } = this.telegramStatusMessage(this.drawerCtx.telegram, this.telegramToken(), this.control('s-telegram_chat').value.trim());
        line.className = `text-xs ${this.geoipToneClass(tone)}`;
        line.textContent = text;
    }

    // Change bot opens the fields, Remove bot empties them (Save removes it), Cancel takes
    // either back. The second click of a double one is not for the button that took the
    // first's place, and an answer to a Test before it is not for what is on show now.
    /** @this {AmneziaApp} */
    editTelegram(action, event) {
        if (event.detail > 1) return;
        const state = this.drawerCtx.telegram;
        const token = this.control('s-telegram_token');
        const chat = this.control('s-telegram_chat');
        state.changing = action === 'change';
        state.removed = action === 'remove';
        if (action !== 'change') {
            token.value = '';
            if (!state.chatPinned) chat.value = state.removed ? '' : state.chat;
        }
        state.tests += 1;
        document.getElementById('s-telegram-test').hidden = true;
        this.paintTelegram();
        // The button pressed is gone: the focus goes on, but never to Test, which sends.
        const button = (name) => /** @type {HTMLElement | null} */ (document.querySelector(`#drawerBody [data-action="telegram-${name}"]`));
        const field = state.tokenPinned ? chat : token;
        const next = { change: field, remove: button('cancel'), cancel: button('change') || button('remove') || field }[action];
        next.focus();
        token.dispatchEvent(new Event('input', { bubbles: true }));
    }

    // The section's part of Save, over what the fields say. Switched off, what was typed for
    // a bot stays out: it would start sending. So it does without a token: there is no bot,
    // and the switch would be off again the next time.
    /** @this {AmneziaApp} */
    collectTelegram(out) {
        const state = this.drawerCtx.telegram;
        const on = this.control('s-telegram').checked;
        let token = this.telegramToken();
        if (!on || !(token || (state.stored && !state.removed))) {
            if ('telegram_events' in out) out.telegram_events = !on && state.on ? 'off' : state.events;
            if ('telegram_chat' in out) out.telegram_chat = state.removed ? '' : state.chat;
            token = state.removed ? '' : undefined;
        }
        if (token !== undefined) out.telegram_token = token;
    }

    // The token as the form has it: undefined leaves the stored one alone, '' removes it.
    /** @this {AmneziaApp} */
    telegramToken() {
        const field = this.control('s-telegram_token');
        if (field.disabled) return undefined;
        return field.value.trim() || (this.drawerCtx.telegram.removed ? '' : undefined);
    }

    // Test: one message with the fields as typed (saved or not). Without a chat, the chats
    // that wrote to the bot, each a button that fills the field in.
    /** @this {AmneziaApp} */
    async testTelegram(button) {
        const box = document.getElementById('s-telegram-test');
        const state = this.drawerCtx?.telegram;
        if (!box || !state || state.testing) return;
        const asked = ++state.tests;
        const safe = (v) => this.escapeHtml(v ?? '');
        // Nothing for an answer that comes after Change bot, Remove bot or Cancel.
        const show = (tone, html) => {
            if (asked !== state.tests) return;
            box.className = `mt-1 text-xs ${this.geoipToneClass(tone)}`;
            box.innerHTML = html;
            box.hidden = false;
        };
        show('muted', 'Sending…');
        state.testing = button.disabled = true;
        try {
            const chat = this.control('s-telegram_chat').value.trim();
            const { ok, error, chats } = await this.postJson('/api/settings/telegram-test', { token: this.telegramToken(), chat });
            if (!ok) {
                show('bad', `Telegram: ${safe(error)}`);
            } else if (!chats) {
                show('good', 'Sent. Look in the chat.');
            } else if (!chats.length) {
                show('warn', 'No one has written to this bot of late. Write to it, or add it to the group and write there, then press Test again.');
            } else {
                show('muted', `Chats that wrote to it: <span class="inline-flex flex-wrap gap-1.5">${chats.map((c) =>
                    `<button type="button" class="btn btn-secondary btn-sm" data-action="telegram-chat" data-chat="${safe(c.id)}">${safe(c.name || c.id)} <span class="font-normal opacity-70">${safe(c.type)}</span></button>`).join('')}</span>`);
            }
        } catch (error) {
            show('bad', safe(error.message));
        } finally {
            state.testing = false;
            // Not `button`: the row may have been drawn again meanwhile.
            const test = /** @type {HTMLButtonElement | null} */ (document.querySelector('#s-telegram-actions [data-action="telegram-test"]'));
            if (test && this.drawerCtx?.telegram === state) test.disabled = false;
        }
    }

    /** @this {AmneziaApp} */
    pickTelegramChat(button) {
        const field = this.control('s-telegram_chat');
        if (field.disabled || document.getElementById('s-telegram-bot').hidden) return;
        field.value = button.dataset.chat;
        field.dispatchEvent(new Event('input', { bubbles: true }));
    }

    // The section's line, as { tone, text }: what Save would do with the fields as they are
    // (`token` as telegramToken gives it), and with nothing changed how it has gone
    // (telegram_status in GET /api/settings).
    /** @this {AmneziaApp} */
    telegramStatusMessage(state, token, chat) {
        const ago = (t) => window.ServerUi.ago(t);
        const { status } = state;
        if (token === '') return { tone: 'muted', text: 'The bot is removed when you save.' };
        if (!token && !state.stored) return { tone: 'muted', text: 'Nothing is saved or sent without a bot token.' };
        if (!chat) return { tone: 'muted', text: 'Nothing is sent without a chat.' };
        if (token || chat !== state.chat || !state.on) return { tone: 'muted', text: `Sends to ${chat} once you save.` };
        const waiting = status.waiting ? ` ${status.waiting} event${status.waiting === 1 ? '' : 's'} waiting.` : '';
        if (status.last_error) {
            const error = String(status.last_error).replace(/\.$/, '');
            return { tone: 'bad', text: `Failed ${ago(status.last_error_at)}: ${error}.${
                status.stopped ? ' Nothing more is sent until the token or the chat changes, or Test passes.' : ' It is tried again.'}${waiting}` };
        }
        return status.last_sent ? { tone: 'good', text: `Sends to ${chat} · last message ${ago(status.last_sent)}.${waiting}` }
            : { tone: 'muted', text: `Sends to ${chat} · nothing sent yet.${waiting}` };
    }

    // "Set by X": a field an environment variable pins, in a colour that stands out.
    /** @this {AmneziaApp} */
    pinnedHint(variable) {
        return `<span class="hint-pinned">${window.Ui.icon('lock', 'inline w-3 h-3 mr-1 -mt-0.5')}Set by <span class="font-mono">${this.escapeHtml(variable)}</span>; `
            + 'remove the variable (and restart) to change it here.</span>';
    }

    // ⚙ → Access: the monitor sign-in (GET /api/summary only). Its switch acts at once,
    // not with Save: on asks for a password, off removes it.
    /** @this {AmneziaApp} */
    monitorHtml(monitor) {
        const mono = (v) => `<span class="font-mono">${v}</span>`;
        const text = monitor.pinned ? this.pinnedHint('MONITOR_PASSWORD')
            : `For a dashboard: user ${mono('monitor')} reads ${mono('/api/summary')} and nothing else. `
                + (monitor.enabled ? 'For a new password, switch it off and on.' : 'Switching it on asks for a password.');
        return this.formSwitch('s-monitor', 'Monitor sign-in', text, monitor.enabled, monitor.pinned, 'data-action="toggle-monitor"');
    }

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
        const box = window.Ui.openDialog(`
            ${window.Ui.dialogHeader('Monitor password', 'For the user monitor, who can read /api/summary and nothing else.')}
            <form id="monForm" class="px-5 pb-5 flex flex-col gap-3" novalidate>
                ${this.formField('mon-password', 'Monitor password', '', { type: 'password', attrs: 'autocomplete="new-password" data-autofocus',
                    hint: 'At least 8 characters, not your own password. Only a hash is stored, so give it to the dashboard now.' })}
                ${this.formField('mon-password2', 'Repeat monitor password', '', { type: 'password', attrs: 'autocomplete="new-password"' })}
                ${this.formField('mon-current', 'Your own password', '', { type: 'password', attrs: 'autocomplete="current-password"',
                    hint: 'The one you sign in to this panel with.' })}
                <p id="monChecks" class="text-xs text-red-700 dark:text-[#f87171]" role="status"></p>
                <div class="flex justify-end gap-2">
                    <button type="button" class="btn btn-secondary" data-close="dialog">Cancel</button>
                    <button type="submit" id="monSave" class="btn btn-primary" disabled>Switch on</button>
                </div>
            </form>`, { size: 'max-w-md' });
        const value = (id) => this.control(id)?.value || '';
        const checks = box.querySelector('#monChecks');
        const save = /** @type {HTMLButtonElement} */ (box.querySelector('#monSave'));
        const form = box.querySelector('#monForm');
        let asked = 0;
        const check = async () => {
            const password = value('mon-password');
            const errors = [];
            const ask = ++asked;
            if (password) {
                try {
                    // The same rule as the panel's own password.
                    const answer = await this.postJson('/api/validate', { access: { password } });
                    if (ask !== asked) return;
                    errors.push(...(answer.errors || []));
                } catch (error) {
                    if (ask !== asked) return;
                    errors.push(error.message);
                }
            }
            if (value('mon-password2') && password !== value('mon-password2')) errors.push('The password and its repeat differ.');
            checks.textContent = errors.join(' ');
            save.disabled = errors.length > 0 || !password || !value('mon-password2') || !value('mon-current');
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
            try {
                saved = await this.postJson('/api/settings', { monitor: { password: value('mon-password'), current_password: value('mon-current') } });
            } catch (error) {
                checks.textContent = error.message;
                return;
            }
            window.Ui.closeDialog();
            this.refreshMonitor(saved.access.monitor);
            this.showTempMessage('Monitor sign-in switched on', 'success');
        });
    }

    // The open drawer shows the new state; its other edits stay unsaved.
    /** @this {AmneziaApp} */
    refreshMonitor(monitor) {
        const box = document.getElementById('s-monitor-box');
        if (box) box.innerHTML = this.monitorHtml(monitor);
    }

    // After a save: the banner follows the credential.
    /** @this {AmneziaApp} */
    applySettings(saved) {
        const banner = document.getElementById('passwordBanner');
        if (banner) banner.hidden = !saved.access.password_is_default;
        this.renderAttention();
        this.loadPublicIp(); // how often the IPs are checked colours their ↻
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
        const box = window.Ui.openDialog(`
            ${window.Ui.dialogHeader('Change password', 'Saving signs other browsers out; this one keeps working.')}
            <form id="pwForm" class="px-5 pb-5 flex flex-col gap-3" novalidate>
                ${access.password_is_default && passwordPinned ? this.formCallout('The password is <span class="font-mono">changeme</span>, set by '
                    + '<span class="font-mono">NGINX_PASSWORD</span>. Give the variable a new value and restart the container.') : ''}
                ${this.formField('pw-user', 'User name', access.user, { attrs: `autocomplete="username" ${userPinned ? 'disabled' : ''}`,
                    hint: userPinned ? this.pinnedHint('NGINX_USER') : '' })}
                ${this.formField('pw-current', 'Current password', '', { type: 'password',
                    attrs: `autocomplete="current-password" data-autofocus ${access.editable ? '' : 'disabled'}` })}
                ${this.formField('pw-password', 'New password', '', { type: 'password', attrs: `autocomplete="new-password" ${passwordPinned ? 'disabled' : ''}`,
                    hint: passwordPinned ? this.pinnedHint('NGINX_PASSWORD') : 'At least 8 characters.' })}
                ${this.formField('pw-password2', 'Repeat new password', '', { type: 'password', attrs: `autocomplete="new-password" ${passwordPinned ? 'disabled' : ''}` })}
                <p id="pwChecks" class="text-xs text-red-700 dark:text-[#f87171]" role="status"></p>
                <div class="flex justify-end gap-2">
                    <button type="button" class="btn btn-secondary" data-close="dialog">Cancel</button>
                    <button type="submit" id="pwSave" class="btn btn-primary" disabled>Change password</button>
                </div>
            </form>`, { size: 'max-w-md' });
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
            if (Object.keys(changes).length && !value('pw-current')) errors.push('Enter the current password.');
            const ask = ++asked;
            if (Object.keys(changes).length && !errors.length) {
                try {
                    const answer = await this.postJson('/api/validate', { access: changes });
                    if (ask !== asked) return;
                    errors.push(...(answer.errors || []));
                } catch (error) {
                    if (ask !== asked) return;
                    errors.push(error.message);
                }
            }
            checks.textContent = errors.join(' ');
            save.disabled = !Object.keys(changes).length || errors.length > 0;
        };
        let timer = 0;
        box.querySelector('#pwForm').addEventListener('input', () => {
            save.disabled = true;
            clearTimeout(timer);
            timer = window.setTimeout(check, 300);
        });
        box.querySelector('#pwForm').addEventListener('submit', async (event) => {
            event.preventDefault();
            const changes = credential();
            const current = value('pw-current');
            save.disabled = true;
            let saved;
            try {
                saved = await this.postJson('/api/settings', { access: { ...changes, current_password: current } });
            } catch (error) {
                checks.textContent = error.message;
                return;
            }
            window.Ui.closeDialog();
            this.applySettings(saved);
            const name = document.getElementById('s-user-name');
            if (name) name.textContent = saved.access.user;
            // Hand the new credential to this browser, so it keeps working without a
            // sign-in prompt; other browsers ask for it.
            if (await this.api.rememberCredentials(saved.access.user, changes.password ?? current)) {
                this.showTempMessage('Sign-in changed. This browser uses the new one; others will ask for it.', 'success');
                this.loadServers();
            } else {
                this.showTempMessage('Sign-in changed. Sign in again with the new one.', 'info');
                setTimeout(() => window.location.reload(), 1500);
            }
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
            this.showTempMessage(`Restart failed: ${error.message}`, 'error');
        }
        this.loadServers();
    }

    // About → Firewall rules: each server's tagged iptables rules as they are now.
    /** @this {AmneziaApp} */
    async checkIptables() {
        const box = document.getElementById('s-iptables');
        if (!box) return;
        const servers = this.lastServers || [];
        if (!servers.length) {
            box.innerHTML = '<p class="text-gray-900 dark:text-[#e5e7eb]">No servers yet.</p>';
            return;
        }
        box.innerHTML = '<p class="text-gray-700 dark:text-[#bac5d4]">Reading the rules…</p>';
        const safe = (v) => this.escapeHtml(v ?? '');
        const blocks = await Promise.all(servers.map(async (server) => {
            try {
                const data = await this.getJson(`/api/system/iptables-test?server_id=${encodeURIComponent(server.id)}`);
                const n = data.rules.length;
                // A stopped server has none, by design; a running one should have them all.
                const ok = data.running ? n === data.expected && !data.errors.length : n === 0;
                const state = data.running ? `${n} of ${data.expected} rules` : (n ? `stopped, but ${n} rules left` : 'stopped, no rules');
                const tone = ok ? 'text-green-700 dark:text-[#4ade80]' : 'text-red-700 dark:text-[#f87171]';
                return `<div class="flex flex-col gap-1">
                    <p><span class="font-medium text-gray-900 dark:text-[#f1f5f9]">${safe(server.name)}</span>
                        <span class="font-mono text-gray-700 dark:text-[#bac5d4]">${safe(data.interface)}</span>
                        · <span class="${tone}">${safe(state)}</span>${data.errors.length ? ` · <span class="text-red-700 dark:text-[#f87171]">${safe(data.errors.join('; '))}</span>` : ''}</p>
                    ${n ? this.codeBoxHtml(data.rules.map((r) => r.replace(/ -m comment --comment "awg:[^"]+"/, '')).join('\n'), `rules-${safe(server.id)}`) : ''}
                </div>`;
            } catch (error) {
                return `<p class="text-red-700 dark:text-[#f87171]">${safe(server.name)}: ${safe(error.message)}</p>`;
            }
        }));
        box.innerHTML = blocks.join('');
    }

    // Privacy → Test: ask the provider as typed (saved or not; empty for ipapi.co) where
    // this server's public IP is, once, without the ipapi.co fallback, and say what came
    // back, how fast, or why not (POST /api/settings/geoip-test; it saves nothing).
    /** @this {AmneziaApp} */
    async testGeoipProvider(button) {
        const line = document.getElementById('s-geoip-test');
        if (!line) return;
        const show = (tone, text) => {
            line.className = `mt-1 text-xs ${this.geoipToneClass(tone)}`;
            line.textContent = text;
            line.hidden = false;
        };
        show('muted', 'Asking…');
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
            this.showTempMessage(`GeoIP provider test: ${error.message}`, 'error');
        }
    }

    // What the Test found, as { tone, text }.
    /** @this {AmneziaApp} */
    geoipTestMessage(result) {
        const where = `${result.ip}${result.is_public_ip ? ' (this server\'s public IP)' : ''}`;
        const took = `${Number(result.seconds).toFixed(2)} s`;
        if (!result.ok) {
            return { tone: 'bad', text: `${result.source} gave no place for ${where} after ${took}: ${String(result.error).replace(/\.$/, '')}.`
                + (result.provider ? ' Lookups would go to ipapi.co.' : '') };
        }
        const place = [window.ServerUi.flag(result.country_code), result.label || result.country_code].filter(Boolean).join(' ');
        if (result.slow) {
            return { tone: 'warn', text: `${result.source} answered, but in ${took}: a lookup waits ${result.budget} s for it, so most would `
                + `${result.provider ? 'go to ipapi.co' : 'find no place'}. It placed ${where} in ${place}.` };
        }
        return { tone: 'good', text: `${result.source} answered in ${took}: ${where} is in ${place}.` };
    }

    // The line under the field: how the first source asked (the provider, or ipapi.co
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
            return { tone: 'muted', text: `${source} has not been asked in the last ${span(status.since)}.${off}` };
        }
        if (failing) {
            return { tone: 'bad', text: `${source} failed its last ${failing === 1 ? `lookup, ${why}` : `${lookups(failing)}, most recently ${why}`}`
                + `${status.provider ? '; ipapi.co was asked instead' : ''}. In the last ${span(status.since)}: ${answers} answered, ${failures} failed.${off}` };
        }
        return {
            tone: failures ? 'warn' : 'good',
            text: `${source} answered ${lookups(answers)} in the last ${span(status.since)}, most recently ${ago(status.last_answer)}; `
                + `${failures ? `${failures} failed, most recently ${why}.` : 'none failed.'}${off}`,
        };
    }

    // The GeoIP lines' colours, by how it went.
    /** @this {AmneziaApp} */
    geoipToneClass(tone) {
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
            this.showTempMessage('Error loading server configuration: ' + error.message, 'error');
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
