// AmneziaWG Web UI - interface primitives: icons, toasts, dialogs, the drawer, menus
// and inline rename. They replace the browser's alert/confirm/prompt, which block the
// page, cannot be styled for dark mode and say "this page says" above the question.
//
// Stateless helpers on window.Ui; the page provides the roots they draw into
// (#toasts, #dialogRoot, #askRoot, #drawerRoot, #menu, #tip in index.html). Every value they
// interpolate is escaped here; `body`/`sub` arguments are trusted HTML the caller built.
// Every `title` shows in the page's own tooltip (#tip) rather than the browser's.
const Ui = (() => {
    const $ = (sel, root = document) => root.querySelector(sel);
    const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[c]));
    const reduceMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    // Line icons (Feather style), drawn with currentColor.
    const ICONS = {
        plus: '<path d="M12 5v14M5 12h14"/>',
        x: '<path d="M18 6 6 18M6 6l12 12"/>',
        gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
        dots: '<circle cx="5" cy="12" r="1.6" fill="currentColor" stroke="none"/><circle cx="12" cy="12" r="1.6" fill="currentColor" stroke="none"/><circle cx="19" cy="12" r="1.6" fill="currentColor" stroke="none"/>',
        refresh: '<polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>',
        qr: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM21 14v.01M14 21h.01M17 21h4M21 17v.01"/>',
        edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4z"/>',
        trash: '<polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6M10 11v6M14 11v6M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>',
        activity: '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
        // The Connection analyzer (2.8): a radar, after Lucide's (ISC).
        radar: '<path d="M19.07 4.93A10 10 0 0 0 6.99 3.34"/><path d="M4 6h.01"/><path d="M2.29 9.62A10 10 0 1 0 21.31 8.35"/><path d="M16.24 7.76A6 6 0 1 0 8.23 16.67"/><path d="M12 18h.01"/><path d="M17.99 11.66A6 6 0 0 1 15.77 16.67"/><circle cx="12" cy="12" r="2"/><path d="m13.41 10.59 5.66-5.66"/>',
        logs: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>',
        code: '<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>',
        copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
        download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
        image: '<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/>',
        sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/>',
        moon: '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>',
        check: '<polyline points="20 6 9 17 4 12"/>',
        alert: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
        userPlus: '<path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><line x1="20" y1="8" x2="20" y2="14"/><line x1="23" y1="11" x2="17" y2="11"/>',
        lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
        eye: '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
        key: '<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.78 7.78 5.5 5.5 0 0 1 7.78-7.78zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>',
        passkey: '<circle cx="9" cy="8" r="4"/><path d="M2 20a7 7 0 0 1 11-5.7"/><circle cx="18" cy="13" r="3"/><path d="M18 16v6l2-1.5"/>',
        signOut: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
        history: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l4 2"/>',
        power: '<path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/>',
        joined: '<circle cx="5" cy="12" r="3"/><circle cx="19" cy="12" r="3"/><path d="M8 12h8"/>',
        apart: '<circle cx="5" cy="12" r="3"/><circle cx="19" cy="12" r="3"/>',
        globe: '<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
    };
    const icon = (name, cls = 'w-4 h-4') =>
        `<svg class="${cls} flex-none" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ''}</svg>`;

    // --- toasts: short notes in a corner; errors stay longer ---------------------
    function toast(message, kind = 'success') {
        const root = $('#toasts');
        if (!root) return;
        const tone = {
            success: ['check', 'text-green-400 dark:text-green-600'],
            error: ['alert', 'text-red-400 dark:text-red-600'],
            info: ['alert', 'text-sky-300 dark:text-sky-600'],
        }[kind] || ['check', 'text-green-400 dark:text-green-600'];
        const el = document.createElement('div');
        el.className = 'toast pointer-events-auto flex items-start gap-2.5 w-full sm:w-auto sm:max-w-sm rounded-lg px-4 py-3 text-sm shadow-lg bg-gray-900 text-gray-50 dark:bg-[#f1f5f9] dark:text-gray-900';
        el.setAttribute('role', kind === 'error' ? 'alert' : 'status');
        el.innerHTML = `<span class="mt-0.5 ${tone[1]}">${icon(tone[0])}</span><span class="flex-1">${esc(message)}</span>`
            + `<button type="button" class="-mr-1 opacity-60 hover:opacity-100" aria-label="Dismiss">${icon('x')}</button>`;
        el.querySelector('button').addEventListener('click', () => el.remove());
        root.appendChild(el);
        setTimeout(() => el.remove(), kind === 'error' ? 7000 : 4000);
    }

    // What lies under an open question, dialog or drawer takes no focus: Tab stays in what is open.
    function syncInert() {
        const dialog = isDialogOpen();
        $('#page').inert = dialog || isDrawerOpen();
        $('#drawerRoot').inert = dialog;
        $('#dialogRoot').inert = !$('#askRoot').hidden;
    }

    // --- dialogs: views (QR, logs, config) and short forms --------------------------
    let dialogReturn = null;
    let dialogOnClose = null;
    let dialogMayLeave = null;

    // `mayLeave`: as openDrawer's.
    function openDialog(html, { size = 'max-w-lg', onClose = null, mayLeave = null } = {}) {
        closeMenu();
        untitle();
        closeDialog();
        const root = $('#dialogRoot');
        const box = $('#dialog');
        box.className = `${box.className.replace(/\bmax-w-\S+/g, '').trim()} ${size}`;
        box.innerHTML = html;
        dialogReturn = document.activeElement;
        dialogOnClose = onClose;
        dialogMayLeave = mayLeave;
        root.hidden = false;
        syncInert();
        requestAnimationFrame(() => root.classList.add('is-open'));
        (box.querySelector('[data-autofocus]') || box.querySelector('button, input, select, textarea'))?.focus();
        return box;
    }

    // Closes the dialog, and a question over it unanswered.
    function closeDialog() {
        closeAsk();
        const root = $('#dialogRoot');
        if (!root || root.hidden) return;
        root.classList.remove('is-open');
        root.hidden = true;
        syncInert();
        $('#dialog').innerHTML = '';
        const onClose = dialogOnClose;
        dialogOnClose = null;
        dialogMayLeave = null;
        onClose?.();
        returnFocus(dialogReturn);
        dialogGone.splice(0).forEach((tell) => tell());
    }

    // Resolves once no dialog and no question is open: for a question nobody asked for just now, which must
    // not take the place of what is being typed.
    /** @type {Array<() => void>} */
    const dialogGone = [];
    async function dialogsClosed() {
        while (isDialogOpen()) await /** @type {Promise<void>} */ (new Promise((resolve) => { dialogGone.push(resolve); }));
    }

    const dialogHeader = (title, sub = '') => `
        <div class="flex items-start justify-between gap-3 px-5 pt-4 pb-3">
            <div class="min-w-0">
                <h2 id="dialogTitle" class="text-lg font-semibold text-gray-900 dark:text-[#f1f5f9]">${title}</h2>
                ${sub ? `<p class="mt-0.5 text-[12.5px] text-gray-600 dark:text-[#98a6ba]">${sub}</p>` : ''}
            </div>
            <button type="button" class="icon-btn -mr-2" data-close="dialog" aria-label="Close">${icon('x')}</button>
        </div>`;

    // --- questions -----------------------------------------------------------------
    let askReturn = null;
    let askResolve = null;

    function closeAsk(result = false) {
        const root = $('#askRoot');
        if (!root || root.hidden) return;
        root.classList.remove('is-open');
        root.hidden = true;
        syncInert();
        $('#ask').innerHTML = '';
        returnFocus(askReturn);
        const resolve = askResolve;
        askResolve = null;
        resolve?.(result);
        dialogGone.splice(0).forEach((tell) => tell());
    }

    // An in-app confirm, over the drawer or dialog that is open: whatever the answer, that
    // stays as it is. `title` and `body` are trusted HTML (escape names first).
    // Resolves true only when the confirm button is pressed.
    function confirm({ title, body = '', confirmLabel = 'OK', cancelLabel = 'Cancel', danger = true }) {
        const badge = danger
            ? `<span class="flex-none w-10 h-10 rounded-full flex items-center justify-center bg-red-100 text-red-600 dark:bg-[#3b1219] dark:text-[#fca5a5]">${icon('trash', 'w-5 h-5')}</span>`
            : `<span class="flex-none w-10 h-10 rounded-full flex items-center justify-center bg-amber-100 text-amber-800 dark:bg-[#451a03] dark:text-[#fcd34d]">${icon('alert', 'w-5 h-5')}</span>`;
        closeMenu();
        untitle();
        closeAsk();
        const root = $('#askRoot');
        const box = $('#ask');
        box.innerHTML = `
            <div class="p-5 flex gap-4">
                ${badge}
                <div class="flex flex-col gap-1.5 min-w-0">
                    <h2 id="askTitle" class="text-base font-semibold text-gray-900 dark:text-[#f1f5f9]">${title}</h2>
                    <div class="text-sm text-gray-900 dark:text-[#e5e7eb]">${body}</div>
                </div>
            </div>
            <div class="px-5 py-3 flex flex-wrap justify-end gap-2 border-t border-gray-300 dark:border-[#334155]">
                <button type="button" class="btn btn-secondary" data-close="ask">${esc(cancelLabel)}</button>
                <button type="button" class="btn ${danger ? 'btn-danger' : 'btn-primary'}" data-confirm>${esc(confirmLabel)}</button>
            </div>`;
        box.querySelector('[data-confirm]').addEventListener('click', () => closeAsk(true));
        askReturn = document.activeElement;
        root.hidden = false;
        syncInert();
        requestAnimationFrame(() => root.classList.add('is-open'));
        /** @type {HTMLElement} */ (box.querySelector('[data-close]')).focus();
        return new Promise((resolve) => { askResolve = resolve; });
    }

    // --- drawer: the forms (new server, settings, add/edit client) -----------------
    let drawerReturn = null;
    let drawerOnClose = null;
    let drawerMayLeave = null;

    // `onSubmit` runs for the form's submit (Enter, or the footer's type=submit button).
    // The focus goes to the drawer itself, never to a field: iPadOS lays its keyboard bar over
    // the page for a focused one. Tab goes on to its first control. `mayLeave`: asked before
    // ×, Escape or a click beside the drawer closes it; false keeps it open.
    function openDrawer({ title, sub = '', body, foot, onSubmit = null, onClose = null, mayLeave = null }) {
        closeMenu();
        untitle();
        if (!$('#drawerRoot').hidden) closeDrawer();
        $('#drawerTitle').innerHTML = title;
        $('#drawerSub').innerHTML = sub;
        $('#drawerBody').innerHTML = body;
        $('#drawerFoot').innerHTML = foot;
        $('#drawerForm').onsubmit = (e) => { e.preventDefault(); onSubmit?.(e); };
        drawerOnClose = onClose;
        drawerMayLeave = mayLeave;
        drawerReturn = document.activeElement;
        const root = $('#drawerRoot');
        root.hidden = false;
        syncInert();
        document.body.style.overflow = 'hidden';
        $('#toasts')?.classList.add('lift');
        requestAnimationFrame(() => root.classList.add('is-open'));
        $('#drawer').focus({ preventScroll: true });
    }

    function closeDrawer() {
        const root = $('#drawerRoot');
        if (!root || root.hidden) return;
        root.classList.remove('is-open');
        root.hidden = true;
        syncInert();
        document.body.style.overflow = '';
        $('#toasts')?.classList.remove('lift');
        $('#drawerForm').onsubmit = null;
        $('#drawerBody').innerHTML = '';
        const onClose = drawerOnClose;
        drawerOnClose = null;
        drawerMayLeave = null;
        onClose?.();
        returnFocus(drawerReturn);
    }

    // ×, Escape and a click beside: they close, and what is typed may still be wanted. Cancel
    // (data-discard) says that it is not.
    function leaveDrawer() {
        if (!drawerMayLeave || drawerMayLeave()) closeDrawer();
    }

    function leaveDialog() {
        if (!dialogMayLeave || dialogMayLeave()) closeDialog();
    }

    const isDrawerOpen = () => !$('#drawerRoot').hidden;
    const isDialogOpen = () => !$('#dialogRoot').hidden || !$('#askRoot').hidden;

    // --- menu: the ⋯ buttons -------------------------------------------------------
    let menuAnchor = null;

    // items: [{ label, icon, danger?, run }] or '-' for a separator.
    function openMenu(anchor, items) {
        const reopen = menuAnchor !== anchor;
        closeMenu();
        untitle();
        if (!reopen) return; // a second click on the same button closes it
        const menu = $('#menu');
        menu.innerHTML = items.map((it, i) => (it === '-'
            ? '<div class="my-1 border-t border-gray-300 dark:border-[#334155]" role="separator"></div>'
            : `<button type="button" role="menuitem" data-i="${i}" class="w-full flex items-center gap-2.5 px-3 py-2 text-sm text-left ${it.danger
                ? 'text-red-600 hover:bg-red-50 dark:text-[#fca5a5] dark:hover:bg-[#3b1219]'
                : 'text-gray-800 hover:bg-gray-100 dark:text-[#e5e7eb] dark:hover:bg-[#273449]'} focus:outline-none focus-visible:bg-gray-100 dark:focus-visible:bg-[#273449]">${icon(it.icon)}${esc(it.label)}</button>`)).join('');
        // The focus goes back to the ⋯ first: a dialog the item opens returns it there.
        menu.querySelectorAll('[data-i]').forEach((b) => b.addEventListener('click', () => {
            closeMenu();
            returnFocus(anchor);
            items[Number(b.dataset.i)].run();
        }));
        menu.hidden = false;
        const r = anchor.getBoundingClientRect();
        const w = menu.offsetWidth;
        const h = menu.offsetHeight;
        const left = Math.max(8, Math.min(r.right - w, window.innerWidth - w - 8));
        const top = r.bottom + 4 + h > window.innerHeight - 8 ? r.top - h - 4 : r.bottom + 4;
        menu.style.left = `${left}px`;
        menu.style.top = `${Math.max(8, top)}px`;
        menuAnchor = anchor;
        anchor.setAttribute('aria-expanded', 'true');
        menu.querySelector('button')?.focus();
    }

    function closeMenu() {
        const menu = $('#menu');
        if (!menu || menu.hidden) {
            menuAnchor = null;
            return;
        }
        menu.hidden = true;
        menuAnchor?.setAttribute('aria-expanded', 'false');
        menuAnchor = null;
    }

    // --- inline rename (replaces prompt()) -----------------------------------------
    // Swaps `target` for a text field. Enter or leaving the field saves, Escape
    // cancels. onSave(newName) runs only for a real change and may return a promise;
    // if it rejects, the old name comes back and the error is shown. onKept runs when the
    // name stays as it was (nothing changed, or the save failed).
    function startRename(target, { value, label, onSave, onKept = () => {}, inputClass = 'text-base font-semibold' }) {
        if (!target || !target.isConnected) return;
        const input = document.createElement('input');
        input.type = 'text';
        input.value = value;
        input.className = `field h-8 w-48 sm:w-56 ${inputClass}`;
        input.setAttribute('aria-label', label || `New name for ${value}`);
        input.dataset.rename = '';
        target.replaceWith(input);
        input.focus();
        input.select();
        let done = false;
        const finish = async (save) => {
            if (done) return;
            done = true;
            const name = input.value.trim();
            const changed = save && name && name !== value;
            target.textContent = changed ? name : value;
            if (input.isConnected) input.replaceWith(target);
            if (!changed) { onKept(); return; }
            try {
                await onSave(name);
            } catch (error) {
                target.textContent = value;
                toast(error?.message || String(error), 'error');
                onKept();
            }
        };
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') { e.preventDefault(); finish(true); }
            if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); finish(false); }
        });
        input.addEventListener('blur', () => finish(true));
    }

    // --- the tooltip: every title in #tip, lan-dash's look -----------------------------
    // The mouse: after a 350 ms rest on an element with a title (its own or its nearest
    // ancestor's). Meanwhile its title, and its ancestors', wait in data-title-text, so
    // the browser's own tooltip does not show too; one the page writes again meanwhile (a
    // row's dot every tick) is set aside again and the tip follows it. A keyboard focus
    // shows the focused element's title over it (under it at the top of the window).
    // A touch (no hover on a phone or an iPad; lan-dash's rule): the first tap on a piece
    // of information with a title shows its tip over it; a tap on it again, a tap elsewhere
    // or a scroll hides it. A control (a button, a switch, a field) acts at once, no tip; one
    // with data-tap (a name, a verdict's pill, a card's last line) shows its tip first, whose
    // last line says what a second tap does (data-tap's words), and acts on that one.
    // An element naming a tip in data-tip (registerTip; tips.js) shows that tip's HTML; its
    // title stays the plain words. A plain title gets the same look: its first line the bold
    // head, each "\n" a line.
    const TIP_DELAY = 350;
    const TAP_CONTROL = 'a, button, input, select, textarea, label, summary, [role="button"], [data-action]';
    /** @type {Record<string, (el: HTMLElement) => string>} */
    const tipFns = {};
    /** @type {HTMLElement | null} */
    let held = null; // the element whose title the tip shows (or is about to)
    let heldBy = ''; // 'mouse', 'focus' or 'tap'
    /** @type {HTMLElement[]} */
    let aside = []; // its ancestors whose titles wait meanwhile
    /** @type {HTMLElement | null} */
    let quiet = null; // pressed with the mouse: no tip for it until the pointer leaves it
    let touching = false; // the last press was a finger's (or a pencil's), not a mouse's
    /** @type {HTMLElement | null} */
    let tapShown = null; // the element whose tip a tap had shown when that press began
    let returning = false; // focus going back to the control that opened a view
    let tipTimer = 0;
    let tipCheck = 0;
    const tipBox = () => /** @type {HTMLElement} */ ($('#tip'));
    const menuOpen = () => !$('#menu').hidden;
    const titleText = (/** @type {HTMLElement} */ el) => (heldBy === 'mouse' ? el.dataset.titleText : el.getAttribute('title')) || '';
    const setAside = (/** @type {HTMLElement} */ el) => {
        if (!el.hasAttribute('title')) return;
        el.dataset.titleText = el.getAttribute('title');
        el.removeAttribute('title');
    };
    const titleWatch = new MutationObserver(() => {
        if (!held) return;
        if (heldBy === 'mouse') setAside(held);
        const text = titleText(held);
        if (!text) hideTip(); // a title emptied: no empty box
        else if (!tipBox().hidden) fillTip(held, text);
    });

    // Register a tip built when it shows: `fn(el)` returns its HTML, every value escaped.
    function registerTip(name, fn) {
        tipFns[name] = fn;
    }

    // The tip's content: its registered builder's HTML, else the title.
    function fillTip(/** @type {HTMLElement} */ el, text) {
        const [head, ...lines] = text.split('\n').map(esc);
        tipBox().innerHTML = tipFns[el.dataset?.tip || '']?.(el)
            || `<div class="tip-head"><strong>${head}</strong></div>${lines.map((line) => `<div class="tip-line">${line}</div>`).join('')}`;
        if (heldBy === 'tap' && el.dataset?.tap) tipBox().insertAdjacentHTML('beforeend', `<div class="tip-next">tap again: ${esc(el.dataset.tap)}</div>`);
    }

    // The nearest element with a title, from the one under the pointer (an SVG's
    // parts included: they have a dataset too).
    /** @returns {HTMLElement | null} */
    function titleOf(/** @type {HTMLElement} */ target) {
        for (let el = target; el && el !== document.body; el = el.parentElement) {
            if (el.id === 'tip') return null;
            if (el.getAttribute?.('title') || el.dataset?.titleText) return el;
        }
        return null;
    }

    function hideTip() {
        clearTimeout(tipTimer);
        clearInterval(tipCheck);
        tipTimer = tipCheck = 0;
        const tip = tipBox();
        if (tip) tip.hidden = true;
    }

    // The tip goes and every title set aside comes back.
    function untitle() {
        hideTip();
        titleWatch.disconnect();
        [...(held ? [held] : []), ...aside].forEach((el) => {
            if (el.dataset.titleText === undefined) return;
            if (!el.hasAttribute('title')) el.setAttribute('title', el.dataset.titleText);
            delete el.dataset.titleText;
        });
        held = null;
        heldBy = '';
        aside = [];
    }

    function hold(/** @type {HTMLElement} */ el, by) {
        untitle();
        held = el;
        heldBy = by;
        if (by === 'mouse') {
            setAside(el);
            for (let a = el.parentElement; a && a !== document.body; a = a.parentElement) {
                if (a.hasAttribute('title')) { setAside(a); aside.push(a); }
            }
        }
        titleWatch.observe(el, { attributes: true, attributeFilter: ['title'] });
    }

    // Above the point and to its right, 8 px inside the window; at `below` where there is
    // no room above, and flipped left near the right edge.
    function showTip(x, y, below = y + 18) {
        const tip = tipBox();
        if (!held || !held.isConnected || !tip) { untitle(); return; }
        const text = titleText(held);
        if (!text) return;
        fillTip(held, text);
        lastShow = () => showTip(x, y, below);
        tip.style.left = '0px'; // measured at its full width, wherever it showed last
        tip.hidden = false;
        const w = tip.offsetWidth;
        const h = tip.offsetHeight;
        const left = x + 14 + w > window.innerWidth - 8 ? x - 14 - w : x + 14;
        tip.style.left = `${Math.max(8, Math.min(left, window.innerWidth - 8 - w))}px`;
        tip.style.top = `${y - h - 10 < 8 ? below : y - h - 10}px`;
        // A render may take the element away: then its tip goes too (syncTip after renders).
        clearInterval(tipCheck);
        tipCheck = window.setInterval(syncTip, 1000);
    }

    // A focus's tip: over the element's start, or under it, never on it.
    function showFocusTip() {
        const r = held.getBoundingClientRect();
        showTip(r.left + Math.min(r.width / 2, 40), r.top, r.bottom + 6);
    }

    // Gone with its element: removed by a render, or no longer shown.
    // The shown tip built again where it is: a builder's data arrived (an address's place).
    let lastShow = () => {};
    function refreshTip() {
        if (held && !tipBox().hidden) lastShow();
    }

    function syncTip() {
        if (held && (!held.isConnected || !held.getClientRects().length)) untitle();
    }

    // Focus going back to the control that opened a dialog, drawer or menu, or that a render
    // replaced: no tip for it, and the page does not move.
    function returnFocus(el) {
        returning = true;
        try {
            (el?.isConnected ? el : drawnAgain(el))?.focus?.({ preventScroll: true });
        } finally {
            returning = false;
        }
    }

    // A control that was drawn again meanwhile: by its id, else by what it does and to whom (a
    // card's name, icon and analyzer all open its settings: the one that looks the same).
    function drawnAgain(el) {
        if (!el) return null;
        if (el.id) return document.getElementById(el.id);
        if (!el.dataset?.action) return null;
        const same = [.../** @type {NodeListOf<HTMLElement>} */ (document.querySelectorAll(`[data-action="${CSS.escape(el.dataset.action)}"]`))]
            .filter((b) => b.dataset.server === el.dataset.server && b.dataset.client === el.dataset.client);
        return same.find((b) => b.className === el.className) || same[0] || null;
    }

    document.addEventListener('pointermove', (e) => {
        if (e.pointerType !== 'mouse') return;
        const el = titleOf(/** @type {HTMLElement} */ (e.target));
        if (quiet && el !== quiet) quiet = null; // the pointer left what it pressed
        if (el !== held || heldBy !== 'mouse') {
            untitle();
            if (!el) return;
            hold(el, 'mouse');
        }
        // Not shown yet: the rest starts over where the mouse is now. None over what was
        // just pressed, nor while the ⋯ menu is open (it would sit beside it).
        if (tipBox().hidden && el !== quiet && !menuOpen()) {
            clearTimeout(tipTimer);
            tipTimer = window.setTimeout(() => showTip(e.clientX, e.clientY), TIP_DELAY);
        }
    }, { passive: true });
    // A press hides it (a click opens something); what was pressed stays quiet until
    // the pointer leaves it. A tap on information shows its tip instead (above).
    document.addEventListener('pointerdown', (e) => {
        const target = /** @type {HTMLElement} */ (e.target);
        touching = e.pointerType !== 'mouse';
        tapShown = heldBy === 'tap' && !tipBox().hidden ? held : null;
        if (!touching) {
            hideTip();
            quiet = titleOf(target);
            return;
        }
        const el = target.closest?.(TAP_CONTROL) ? null : titleOf(target);
        const again = el && el === tapShown;
        untitle();
        if (!el || again || menuOpen()) return;
        hold(el, 'tap');
        showFocusTip();
    }, { passive: true });
    // The first tap on a control with data-tap: its tip instead of its action. At the click, so
    // a scroll that starts on one does neither. A mouse's click and a keyboard's (detail 0) act.
    window.addEventListener('click', (e) => {
        if (!touching || e.detail === 0) return;
        const el = /** @type {HTMLElement | null} */ (/** @type {Element} */ (e.target).closest?.('[data-tap]'));
        if (!el || el === tapShown) return;
        e.preventDefault();
        e.stopPropagation();
        closeMenu();
        hold(el, 'tap');
        showFocusTip();
    }, true);
    document.addEventListener('pointerout', (e) => { if (e.pointerType === 'mouse' && !e.relatedTarget) untitle(); });
    document.addEventListener('focusin', (e) => {
        const el = /** @type {HTMLElement} */ (e.target);
        if (returning || !el.matches?.(':focus-visible') || el.matches('input, textarea, select, [contenteditable]')) return;
        if (!el.getAttribute('title') && !el.dataset.titleText) return;
        hold(el, 'focus');
        showFocusTip();
    });
    document.addEventListener('focusout', (e) => { if (heldBy === 'focus' && e.target === held) untitle(); });
    // A focus's tip follows its element (Tab may scroll it into view); a mouse's goes.
    window.addEventListener('scroll', () => {
        if (heldBy === 'focus' && !tipBox().hidden) showFocusTip(); else untitle();
    }, { capture: true, passive: true });
    window.addEventListener('resize', untitle);

    // --- page-wide wiring ------------------------------------------------------------
    document.addEventListener('click', (e) => {
        const target = /** @type {Element} */ (e.target);
        const closer = /** @type {HTMLElement | null} */ (target.closest('[data-close]'));
        if (closer) {
            // The second click of a double one, on the overlay of the dialog the first opened.
            if (e.detail > 1 && closer.classList.contains('dialog-overlay')) return;
            const discard = 'discard' in closer.dataset;
            if (closer.dataset.close === 'ask') closeAsk();
            else if (closer.dataset.close === 'dialog') (discard ? closeDialog : leaveDialog)();
            else (discard ? closeDrawer : leaveDrawer)();
            return;
        }
        if (!target.closest('#menu') && !target.closest('[aria-haspopup="menu"]')) closeMenu();
    });
    document.addEventListener('keydown', (e) => {
        if (e.key !== 'Escape') return;
        untitle(); // and the Escape goes on to close what is open
        if (!$('#menu').hidden) { const anchor = menuAnchor; closeMenu(); returnFocus(anchor); return; }
        if (!$('#askRoot').hidden) { closeAsk(); return; }
        if (!$('#dialogRoot').hidden) { leaveDialog(); return; }
        if (!$('#drawerRoot').hidden) leaveDrawer();
    });
    window.addEventListener('resize', closeMenu);
    window.addEventListener('scroll', closeMenu, true);

    return {
        esc, icon, toast,
        openDialog, closeDialog, dialogsClosed, dialogHeader, confirm,
        openDrawer, closeDrawer, isDrawerOpen, isDialogOpen,
        openMenu, closeMenu, startRename, syncTip, registerTip, refreshTip, returnFocus,
    };
})();

window.Ui = Ui;
