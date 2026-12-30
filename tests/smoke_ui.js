// Frontend smoke test: opens every form (in the side drawer) and view in both
// themes and asserts the fields that matter are present and wired. There is no JS unit-test framework in this
// project on purpose; this script is the frontend safety net.
//
// Needs a running panel with at least one server: tests/demo_server.py (the default
// URL), or a container with the source bind-mounted (pass its URL, user and password).
// Local Node with puppeteer (tests/browser.js finds a global `npm i -g puppeteer`):
//
//   node tests/smoke_ui.js                                   # the demo, http://127.0.0.1:8099
//
//   docker run -d --name awg --cap-add NET_ADMIN --device /dev/net/tun \
//     -e NGINX_USER=admin -e NGINX_PASSWORD=pw -p 18093:80 \
//     -v "$PWD/web-ui":/app/web-ui:ro amneziawg-web-ui:local
//   node tests/smoke_ui.js http://127.0.0.1:18093 admin pw
//
// Exits non-zero if any check fails or the page logs an uncaught error.
const puppeteer = require('./browser');

const BASE = process.argv[2] || 'http://127.0.0.1:8099';
const USER = process.argv[3] || 'admin';
const PASS = process.argv[4] || 'pw';

let failures = 0;
function check(label, condition, detail) {
    const ok = !!condition;
    if (!ok) failures++;
    console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${label}${detail !== undefined ? ' -> ' + JSON.stringify(detail) : ''}`);
}

(async () => {
    const browser = await puppeteer.launch({ args: ['--no-sandbox', '--disable-dev-shm-usage'] });
    const page = await browser.newPage();
    await page.setViewport({ width: 1280, height: 1000 });
    await puppeteer.signIn(page, BASE, USER, PASS);

    const pageErrors = [];
    page.on('pageerror', (e) => pageErrors.push(e.message));
    // The panel has no alert/confirm/prompt any more; one appearing is a failure.
    // nginx sends script-src 'self'; a violation is reported on the console, not as an error.
    const cspViolations = [];
    page.on('console', (m) => { if (/Content Security Policy/i.test(m.text())) cspViolations.push(m.text()); });
    const nativeDialogs = [];
    page.on('dialog', (d) => { nativeDialogs.push(d.message()); d.dismiss(); });
    // Everything is served from the panel itself (no CDN): record every origin asked.
    const foreignRequests = new Set();
    page.on('request', (r) => {
        const url = r.url();
        if (!url.startsWith('data:') && !url.startsWith('blob:') && new URL(url).origin !== new URL(BASE).origin) {
            foreignRequests.add(new URL(url).origin);
        }
    });

    await page.emulateMediaFeatures([{ name: 'prefers-color-scheme', value: 'dark' }]);
    await page.evaluateOnNewDocument(() => localStorage.removeItem('amnezia_theme'));
    await page.goto(BASE + '/', { waitUntil: 'networkidle2', timeout: 60000 });
    await new Promise((r) => setTimeout(r, 3000));

    // Theme: two states. With nothing saved the OS preference picks the first one;
    // the button toggles light/dark and remembers the choice.
    const themeState = () => page.evaluate(() => `${document.body.classList.contains('dark') ? 'dark' : 'light'}:${localStorage.getItem('amnezia_theme')}`);
    check('first visit follows the OS dark preference', await themeState() === 'dark:null', await themeState());
    const toggles = [];
    for (let i = 0; i < 2; i++) {
        await page.click('#themeToggleBtn');
        toggles.push(await themeState());
    }
    check('theme button toggles light/dark and remembers the choice',
        toggles.join(' ') === 'light:light dark:dark', toggles);

    // One request draws the page: the servers carry their clients and traffic; then each
    // running server's last hour, once, for the charts, and the Activity ring, once, for
    // the cards' foot lines and the open health problems. (The live-update stream,
    // /api/events, is opened once too, and loads no data itself.)
    const apiRequests = [];
    const recordApi = (r) => { if (new URL(r.url()).pathname.startsWith('/api/')) apiRequests.push(new URL(r.url()).pathname); };
    page.on('request', recordApi);
    await page.reload({ waitUntil: 'networkidle2', timeout: 60000 });
    await new Promise((r) => setTimeout(r, 1500));
    page.off('request', recordApi);
    const runningIds = await page.evaluate(() => amneziaApp.lastServers.filter((s) => s.status === 'running').map((s) => s.id).sort());
    const historyRequests = apiRequests.filter((u) => /^\/api\/servers\/[^/]+\/traffic$/.test(u)).sort();
    check('a page load asks /api/servers and /api/activity once, and each running server\'s last hour once',
        apiRequests.filter((u) => u === '/api/servers').length === 1 && apiRequests.filter((u) => u === '/api/events').length === 1
            && apiRequests.filter((u) => u === '/api/activity').length === 1
            && JSON.stringify(historyRequests) === JSON.stringify(runningIds.map((id) => `/api/servers/${id}/traffic`))
            && apiRequests.every((u) => ['/api/servers', '/api/system/status', '/api/events', '/api/activity'].includes(u) || historyRequests.includes(u)),
        apiRequests);

    // Telemetry patches the rows in place: buttons, focus and an open menu survive.
    check('a traffic update patches the rows in place', await page.evaluate(() => {
        const server = amneziaApp.lastServers.find((s) => s.status === 'running' && (s.clients || []).some((c) => !c.suspended));
        if (!server) return false;
        const client = server.clients.find((c) => !c.suspended);
        const row = () => document.querySelector(`#clients-${server.id} li[data-client-id="${client.id}"]`);
        const edit = row().querySelector('[data-action="client-edit"]'); // the name
        edit.focus();
        const before = server.traffic[client.id] || {};
        // A live tick since the render leaves its flash on; start from none.
        row().querySelectorAll('.traffic-flash').forEach((a) => a.classList.remove('traffic-flash'));
        amneziaApp.updateServerTraffic(server.id, { ...server.traffic, [client.id]: {
            ...before, endpoint: '198.51.100.99:4242', latest_handshake_seconds: 3, active: true,
            sent_bytes: (before.sent_bytes || 0) + 5 * 1024 * 1024 } });
        // ↓ is the device's download: what the server sent it.
        return edit.isConnected && document.activeElement === edit && /198\.51\.100\.99/.test(row().textContent)
            && row().querySelector('[data-cell="handshake"]').textContent === '3 s ago'
            && row().querySelector('[data-cell="down-arrow"]').classList.contains('traffic-flash')
            && !row().querySelector('[data-cell="up-arrow"]').classList.contains('traffic-flash');
    }));
    await page.evaluate(() => amneziaApp.loadServers());
    await new Promise((r) => setTimeout(r, 500));

    const servers = await page.evaluate(() => (amneziaApp.lastServers || []).map((s) => ({ id: s.id, protocol: s.protocol })));
    check('at least one server exists to test against', servers.length > 0, servers.length);
    if (!servers.length) { await browser.close(); process.exit(1); }

    // A 200 that is not JSON (an SSO page in front of the panel) is a failure: the
    // servers list shows its error, not "No servers yet".
    check('getJson refuses a 200 that is not JSON', await page.evaluate(async () => {
        try { await amneziaApp.getJson('/'); return false; } catch (e) { return /not JSON/.test(e.message); }
    }));
    // Views live in modals.js, forms in forms.js; both install onto AmneziaApp.prototype.
    check('modals.js and forms.js loaded and installed', await page.evaluate(() =>
        typeof window.ModalUi === 'function' && typeof window.FormUi === 'function'
        && typeof amneziaApp.openServerSettings === 'function' && typeof amneziaApp.showServerLogs === 'function'));
    // The page's own tooltip (2.10): the real mouse rests on a titled button and #tip shows
    // its title, which waits in data-title-text meanwhile (so the browser's own does not
    // show too); away, the tip goes and the title is back.
    const tipState = () => page.evaluate(() => {
        const tip = document.getElementById('tip');
        const button = document.getElementById('settingsBtn');
        return { shown: !tip.hidden, text: tip.textContent, title: button.getAttribute('title'), aside: button.dataset.titleText ?? null };
    });
    const gear = await (await page.$('#settingsBtn')).boundingBox();
    await page.mouse.move(gear.x + gear.width / 2 - 2, gear.y + gear.height / 2);
    await page.mouse.move(gear.x + gear.width / 2, gear.y + gear.height / 2, { steps: 2 });
    await new Promise((r) => setTimeout(r, 500));
    const over = await tipState();
    await page.mouse.move(5, 5); // the page's margin: no title there
    await new Promise((r) => setTimeout(r, 100));
    const away = await tipState();
    check('the tooltip: a rest on a titled button shows its title in #tip, set aside meanwhile; away, gone and put back',
        over.shown && over.text === 'Panel settings' && !over.title && over.aside === 'Panel settings'
            && !away.shown && away.title === 'Panel settings' && away.aside === null, { over, away });
    // An address is coloured by its value: private, CGNAT, loopback and link-local teal
    // (a port, a prefix, brackets or a v4-mapped v6 aside), anything else violet.
    const addrTable = {
        '10.0.0.1': 'lan', '172.16.5.4': 'lan', '172.32.0.1': 'net', '192.168.1.5:51820': 'lan', '100.64.1.1': 'lan',
        '100.128.0.1': 'net', '127.0.0.1': 'lan', '169.254.1.1': 'lan', '8.8.8.8': 'net', '[fd00::1]:51820': 'lan',
        'fe80::1': 'lan', '::1': 'lan', '0:0:0:0:0:0:0:1': 'lan', '[::ffff:192.168.1.5]:51820': 'lan', '2001:db8::1': 'net',
        'example.com': 'net', '10.10.0.0/24': 'lan',
    };
    const misread = await page.evaluate((table) => Object.entries(table)
        .filter(([value, kind]) => window.ServerUi.addrClass(value) !== `addr-${kind}`)
        .map(([value]) => `${value}: ${window.ServerUi.addrClass(value)}`), addrTable);
    check('addresses are coloured by their value (ServerUi.addrClass)', misread.length === 0, misread);

    const drawerOpen = () => page.evaluate(() => !document.getElementById('drawerRoot').hidden);
    const visible = (id) => page.evaluate((i) => {
        const el = document.getElementById(i);
        return !!el && getComputedStyle(el).display !== 'none';
    }, id);

    // A stopped server's clients are folded (2.13): shown here, so their rows are checked too.
    await page.evaluate(() => {
        amneziaApp.lastServers.filter((s) => s.status === 'stopped').forEach((s) => amneziaApp.unfolded.add(s.id));
        amneziaApp.renderServers(amneziaApp.lastServers);
    });

    for (const theme of ['light', 'dark']) {
        console.log(`\n[${theme}]`);
        await page.evaluate((t) => document.body.classList.toggle('dark', t === 'dark'), theme);

        // Traffic (step 13): a band on running cards, a sparkline on online rows, the
        // dialog from the band and from ⋯, its ranges, readout, highlight and pin.
        check('a traffic band on running cards only, with a chart', await page.evaluate(() => amneziaApp.lastServers.every((s) => {
            const band = document.querySelector(`article[data-server-id="${s.id}"] .card-graph`);
            return s.status === 'running' ? !!band?.querySelector('[data-band-plot] svg path') : !band;
        })));
        // Beside the graph, per direction the rate and the total since the interface came up; the
        // box's name hides what is inside a button, so the numbers are its description.
        check('the rates and the totals beside the graph on running cards only, and named by its button', await page.evaluate(() => amneziaApp.lastServers.every((s) => {
            const box = document.getElementById(`band-${s.id}`);
            if (s.status !== 'running') return !box;
            const text = box?.textContent.replace(/\s+/g, ' ') || '';
            return /^↓ [\d.]+ Mbit\/s [\d.]+ (B|KiB|MiB|GiB|TiB) ↑ [\d.]+ Mbit\/s [\d.]+ (B|KiB|MiB|GiB|TiB) total since \S/.test(text)
                && box.closest('button').getAttribute('aria-describedby') === box.id;
        })));
        check('a sparkline under Now on online rows only', await page.evaluate(() => amneziaApp.lastServers.every((s) =>
            (s.clients || []).every((c) => {
                const cell = document.querySelector(`li[data-client-id="${c.id}"] [data-cell="spark"]`);
                const online = window.ServerUi.isOnline(s, c, (s.traffic || {})[c.id], (t) => !!t?.active);
                return online ? !!cell?.querySelector('svg') && /bit\/s/.test(cell.textContent) && cell.offsetHeight > 0
                    : !!cell && cell.offsetHeight === 0 && !cell.textContent.trim();
            }))));
        check('the strip shows the traffic now and its last hour', await page.evaluate(() =>
            /^\d/.test(document.getElementById('stripTrafficNow').textContent)
            && !!document.querySelector('#stripTrafficChart svg')));
        const dialog = await page.evaluate(async () => {
            const server = amneziaApp.lastServers.find((s) => s.status === 'running' && (s.clients || []).length);
            const wait = (ms) => new Promise((r) => setTimeout(r, ms));
            document.querySelector(`[data-action="server-traffic"][data-server="${server.id}"]`).click();
            await wait(900);
            const out = { fromBand: /Traffic/.test(document.getElementById('dialogTitle')?.textContent || '') };
            out.rows = document.querySelectorAll('[data-traffic-client]').length === server.clients.length;
            out.chart = !!document.querySelector('#trafficPlot svg path[d]');
            const ranges = {};
            for (const r of ['1h', '6h', '24h', '7d']) {
                document.querySelector(`#dialog [data-range="${r}"]`).click();
                await wait(700);
                ranges[r] = document.querySelector(`#dialog [data-range="${r}"]`).getAttribute('aria-checked') === 'true'
                    && amneziaApp.trafficView?.data?.range === r
                    && new RegExp(`in the last ${r === '7d' ? '7 days' : r.replace('h', ' h')}`).test(document.getElementById('trafficSummary').textContent);
            }
            out.ranges = ranges;
            // The readout at the newest tick, the one point every history has (a fresh
            // container's starts at its boot).
            document.querySelector('#dialog [data-range="1h"]').click();
            await wait(700);
            const plot = document.getElementById('trafficPlot');
            const box = plot.getBoundingClientRect();
            const at = { clientX: box.right - 2, clientY: box.top + 50, bubbles: true, pointerType: 'mouse' };
            plot.dispatchEvent(new PointerEvent('pointermove', at));
            const tip = document.getElementById('trafficTip');
            out.readout = !tip.hidden && !document.getElementById('trafficCross').hidden && /download/.test(tip.textContent);
            const row = document.querySelector('[data-traffic-client]');
            row.dispatchEvent(new PointerEvent('pointerenter', { pointerType: 'mouse' }));
            out.highlight = amneziaApp.trafficView.emph === row.dataset.trafficClient && row.classList.contains('bg-gray-100')
                && document.querySelectorAll('#trafficPlot path').length > 6;
            row.click();
            row.dispatchEvent(new PointerEvent('pointerleave', { pointerType: 'mouse' }));
            out.pinned = amneziaApp.trafficView.pinned === row.dataset.trafficClient && amneziaApp.trafficView.emph === row.dataset.trafficClient;
            plot.dispatchEvent(new PointerEvent('pointerleave', { pointerType: 'mouse', bubbles: true }));
            out.cleared = document.getElementById('trafficTip').hidden;
            window.Ui.closeDialog();
            out.closed = amneziaApp.trafficView === null;
            document.querySelector(`.card-act[data-action="server-traffic"][data-server="${server.id}"]`).click();
            await wait(700);
            out.fromIcon = amneziaApp.trafficView?.serverId === server.id && !!document.querySelector('#trafficPlot svg');
            window.Ui.closeDialog();
            return out;
        });
        check('the Traffic dialog: from the band, every range, the readout, highlight, pin and from the card\'s icon',
            Object.values(dialog).every((v) => (typeof v === 'object' ? Object.values(v).every(Boolean) : v)), dialog);

        // Why a client cannot connect (2.8): rows loaded with a verdict show its pill (the
        // demo has one of each); a tick with a diagnosis tints a row and adds the pill, which
        // opens the evidence; a tick without takes both away; focus survives. Synchronous
        // from each tick to its checks, so a live tick cannot slip in between.
        const diagnosis = await page.evaluate((dark) => {
            const out = {};
            const luminance = (css) => {
                const [r, g, b] = css.match(/[\d.]+/g).map(Number);
                return (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255;
            };
            const cellOf = (c) => document.querySelector(`li[data-client-id="${c.id}"] [data-cell="diagnosis"]`);
            out.rendered = amneziaApp.lastServers.every((s) => (s.clients || []).every((c) => {
                const verdict = s.traffic?.[c.id]?.diagnosis?.verdict || '';
                const cell = cellOf(c);
                return !!cell && cell.dataset.verdict === verdict && !!cell.querySelector('[data-action="client-diagnosis"]') === !!verdict;
            }));
            const server = amneziaApp.lastServers.find((s) => s.status === 'running'
                && (s.clients || []).some((c) => !c.suspended && !s.traffic?.[c.id]?.diagnosis));
            if (!server) return { server: false };
            const client = server.clients.find((c) => !c.suspended && !server.traffic?.[c.id]?.diagnosis);
            const row = () => document.querySelector(`#clients-${server.id} li[data-client-id="${client.id}"]`);
            const pill = () => row().querySelector('[data-action="client-diagnosis"]');
            const now = Math.floor(Date.now() / 1000);
            const tick = (d) => amneziaApp.updateServerTraffic(server.id, { ...server.traffic, [client.id]: { ...(server.traffic[client.id] || {}), diagnosis: d } });
            const evidence = () => document.querySelector('#dialog [data-diagnosis="evidence"]')?.textContent.replace(/\s+/g, ' ') || '';
            const edit = row().querySelector('[data-action="client-edit"]'); // the name
            edit.focus();

            tick({ verdict: 'old_config', since: now - 60, last_attempt: now, attempts: 5, endpoint: '192.0.2.10:31784', country: 'US',
                device: { S1: 31, H1: 500284, trailers: true, key: 'current' }, server: { S1: 40, H1: '100000-100999', trailers: false, key: true },
                mismatch: ['S1', 'H1', 'RandomTrailers'], last_handshake: null, params_changed_at: null });
            out.oldPill = /Old config/.test(pill()?.textContent || '') && row().classList.contains('bg-red-50')
                && edit.isConnected && document.activeElement === edit;
            out.pillReadable = Math.abs(luminance(getComputedStyle(pill()).color) - luminance(getComputedStyle(pill()).backgroundColor)) > 0.4;
            out.rowTinted = getComputedStyle(row()).backgroundColor !== 'rgba(0, 0, 0, 0)';
            pill().click();
            const old = evidence();
            out.oldDialog = /^Old config/.test(document.getElementById('dialogTitle')?.textContent.trim())
                && old.includes('S1 31 (server 40), H1 500284 (server 100000–100999), trailers on (server off)')
                && old.includes('from 192.0.2.10 (') && old.includes('5 handshakes captured name it') && old.includes('never completed')
                && document.querySelectorAll('#dialog [data-diagnosis="params"] tr[data-differs]').length === 3
                && /Re-import its config/.test(document.getElementById('dialog').textContent)
                && !!document.querySelector('#dialog [data-action="client-qr"]');
            window.Ui.closeDialog();

            tick({ verdict: 'maybe_blocked', since: now - 120, last_attempt: now, attempts: 9, endpoint: '[2001:db8::7]:41822', country: 'RU',
                device: { S1: 40, H1: 100500, trailers: false, key: 'current' }, server: { S1: 40, H1: '100000-100999', trailers: false, key: true },
                mismatch: [], last_handshake: now - 1800, params_changed_at: now - 600 });
            out.blockedPill = /Maybe blocked/.test(pill()?.textContent || '') && row().classList.contains('bg-orange-50') && !row().classList.contains('bg-red-50');
            pill().click();
            const blocked = evidence();
            out.blockedDialog = /^Maybe blocked/.test(document.getElementById('dialogTitle')?.textContent.trim())
                && blocked.includes('answered 9 handshakes from 2001:db8::7 (') && blocked.includes('none completed')
                && blocked.includes('Last completed handshake')
                && /parameters changed at .+the device may still have the old config/.test(document.getElementById('dialog').textContent)
                && !document.querySelector('#dialog [data-diagnosis="params"]');
            window.Ui.closeDialog();

            tick(null);
            out.cleared = !pill() && row().className === window.ServerUi.ROW_CLASS && edit.isConnected;
            out.dark = dark === document.body.classList.contains('dark');
            return out;
        }, theme === 'dark');
        await page.evaluate(() => amneziaApp.loadServers());
        check('a verdict: its pill and tint, patched live, opening the evidence; gone with it',
            Object.values(diagnosis).every(Boolean), diagnosis);

        // The Connection analyzer (2.8): an icon on every card, coloured on and grey off,
        // whose tap opens the drawer at its switch; switched there, the card follows (and
        // it is switched back, so a container ends as it was).
        const analyzer = await page.evaluate(async () => {
            const wait = (ms) => new Promise((r) => setTimeout(r, ms));
            const iconOf = (s) => document.querySelector(`article[data-server-id="${s.id}"] [aria-label^="Connection analyzer"]`);
            const shows = (s, on) => {
                const button = iconOf(s);
                if (!button || button.dataset.action !== 'server-settings' || !button.querySelector('svg')) return false;
                const [r, g, b] = getComputedStyle(button).color.match(/\d+/g).map(Number);
                const label = `Connection analyzer ${on ? 'on' : 'off'}`;
                // The title may wait in data-title-text while the tooltip holds it.
                return button.getAttribute('aria-label') === label && (button.getAttribute('title') || button.dataset.titleText) === label
                    && (on ? b - g > 60 : Math.max(r, g, b) - Math.min(r, g, b) < 40);
            };
            const out = { icons: amneziaApp.lastServers.every((s) => shows(s, !!s.connection_analyzer)) };
            const toggle = async (server) => {
                iconOf(server).click();
                await wait(900);
                const box = document.getElementById('s-analyzer');
                const was = !!box?.checked;
                const opened = !document.getElementById('drawerRoot').hidden && was === !!server.connection_analyzer;
                // It saves itself: the drawer stays, and there is nothing for Save.
                box.click();
                await wait(1200);
                const fresh = amneziaApp.lastServers.find((s) => s.id === server.id);
                const stays = !document.getElementById('drawerRoot').hidden && box.checked === !was && !box.disabled
                    && document.getElementById('drawerPrimary').disabled;
                window.Ui.closeDrawer();
                return opened && stays && fresh.connection_analyzer === !was && shows(fresh, !was);
            };
            const server = amneziaApp.lastServers[0];
            out.switched = await toggle(server);
            out.back = await toggle(amneziaApp.lastServers.find((s) => s.id === server.id));
            return out;
        });
        check('the analyzer icon: on or off per server, opening the drawer whose switch the card follows',
            Object.values(analyzer).every(Boolean), analyzer);

        // Activity (2.7): from the header, every filter, a live event shown once, a seq
        // it already has skipped, a reload adding nothing; from ⋯, filtered to that
        // server. A suspend and a resume of a client make the live events (it ends as it was).
        const activity = await page.evaluate(async (dark) => {
            const wait = (ms) => new Promise((r) => setTimeout(r, ms));
            const seqsShown = () => [...document.querySelectorAll('#activityList [data-activity-seq]')].map((r) => Number(r.dataset.activitySeq));
            const luminance = (css) => {
                const [r, g, b] = css.match(/[\d.]+/g).map(Number);
                return (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255;
            };
            const out = {};
            // A client of its own, which never connects: suspending a connected one would
            // end its session as well (the release checker's are all online).
            const server = amneziaApp.lastServers[0];
            const client = (await amneziaApp.postJson(`/api/servers/${server.id}/clients`, { name: 'smoke-activity' })).client;
            await wait(700);
            let ring = (await amneziaApp.getJson('/api/activity')).events;
            document.getElementById('activityBtn').click();
            await wait(700);
            out.fromHeader = document.getElementById('dialogTitle')?.textContent.trim() === 'Activity' && amneziaApp.activityView?.serverId === null;
            out.all = JSON.stringify(seqsShown()) === JSON.stringify(ring.map((e) => e.seq)) && ring.length > 0;
            out.since = /^Kept since \d+ [A-Z][a-z]{2} \d\d:\d\d: the newest 1000 events\. /.test(document.getElementById('activitySince').textContent);
            out.newestFirst = seqsShown().every((s, i, a) => !i || a[i - 1] > s);
            const kinds = {};
            for (const [kind] of window.ModalUi.ACTIVITY_KINDS.slice(1)) {
                const button = document.querySelector(`#dialog [data-activity-kind="${kind}"]`);
                button.click();
                const alerts = ['client.old_config', 'client.maybe_blocked', 'client.recovered', 'client.country']; // Health's too
                const want = ring.filter((e) => e.kind === kind || (kind === 'health' && alerts.includes(e.event))).map((e) => e.seq);
                // A kind may have no events here (the release checker's ring has no health).
                kinds[kind] = JSON.stringify(seqsShown()) === JSON.stringify(want)
                    && button.getAttribute('aria-checked') === 'true';
            }
            out.kinds = kinds;
            document.querySelector('#dialog [data-activity-kind="all"]').click();
            // Each event has its own sentence (an unknown one would show its bare name).
            const rows = [...document.querySelectorAll('#activityList [data-activity-seq]')];
            out.described = rows.every((r) => r.querySelector('p').textContent.trim() !== r.dataset.activityEvent);
            const text = luminance(getComputedStyle(rows[0].querySelector('p')).color);
            const ground = luminance(getComputedStyle(document.getElementById('dialog')).backgroundColor);
            out.readable = dark ? text > 0.75 && ground < 0.25 : text < 0.25 && ground > 0.75;

            const before = seqsShown().length;
            for (let i = 0; i < 2; i++) await amneziaApp.postJson(`/api/servers/${server.id}/clients/${client.id}/suspend`, {});
            await wait(1500);
            const top = amneziaApp.activityView.events.slice(0, 2);
            out.live = seqsShown().length === before + 2 && new Set(seqsShown()).size === seqsShown().length
                && top.map((e) => e.event).join() === 'client.resume,client.suspend'
                && top.every((e) => e.client_id === client.id);
            amneziaApp.receiveActivity(amneziaApp.activityView.events[0]);
            amneziaApp.receiveActivity(amneziaApp.activityView.events[3]);
            out.repeatSkipped = seqsShown().length === before + 2;
            await amneziaApp.loadActivity();
            out.reloadAddsNothing = seqsShown().length === before + 2;
            window.Ui.closeDialog();
            out.closed = amneziaApp.activityView === null;

            ring = (await amneziaApp.getJson('/api/activity')).events;
            document.querySelector(`.card-act[data-action="server-activity"][data-server="${server.id}"]`).click();
            await wait(700);
            const mine = ring.filter((e) => e.server_id === server.id).map((e) => e.seq);
            out.fromIcon = document.getElementById('activityServer').value === server.id && mine.length > 0
                && JSON.stringify(seqsShown()) === JSON.stringify(mine);
            const select = document.getElementById('activityServer');
            select.value = '';
            select.dispatchEvent(new Event('change', { bubbles: true }));
            out.allServers = seqsShown().length === ring.length;
            window.Ui.closeDialog();
            await amneziaApp.postJson(`/api/servers/${server.id}/clients/${client.id}`, {}, 'DELETE');
            return out;
        }, theme === 'dark');
        check('the Activity dialog: from the header, every filter, readable, live once, from ⋯ for its server',
            Object.values(activity).every((v) => (typeof v === 'object' ? Object.values(v).every(Boolean) : v)), activity);

        for (const server of servers) {
            const { id, protocol } = server;
            const awg3 = protocol === 'AWG 3.0' || protocol === 'AWG 3.1';
            const awg31 = protocol === 'AWG 3.1';

            await page.evaluate((s) => amneziaApp.showServerConfig(s), id);
            await new Promise((r) => setTimeout(r, 1200));
            check(`${protocol} settings drawer opens`, await drawerOpen());
            check(`${protocol} protocol select present`, await page.evaluate((p) =>
                document.getElementById('t-protocol')?.value === p, protocol));
            check(`${protocol} header protection key ${awg3 ? 'visible' : 'hidden'}`, await visible('t-HeaderProtectionKeyRow') === awg3);
            check(`${protocol} 3.1 options ${awg31 ? 'visible' : 'hidden'}`, await visible('t-Awg31OptionsRow') === awg31);
            check(`${protocol} help is collapsed by default`,
                await page.evaluate(() => [...document.querySelectorAll('#drawerBody details.help')].every((d) => !d.open)));
            // Help text must be readable in both themes (the /60 opacity bug).
            check(`${protocol} help text has non-transparent colour`,
                await page.evaluate(() => {
                    const s = document.querySelector('#drawerBody details.help summary');
                    return s ? !getComputedStyle(s).color.includes('rgba(0, 0, 0, 0)') : false;
                }));
            check(`${protocol} settings start with nothing to save`, await page.evaluate(() => {
                const b = document.getElementById('drawerPrimary');
                return b.disabled && /No changes/.test(b.textContent);
            }));
            await page.evaluate(() => window.Ui.closeDrawer());
            check(`${protocol} closing the drawer hides it`, !(await drawerOpen()));

            await page.evaluate((s) => amneziaApp.addClient(s), id);
            await new Promise((r) => setTimeout(r, 600));
            check(`${protocol} add-client Jc field`, await page.evaluate(() => !!document.getElementById('c-Jc')));
            check(`${protocol} add-client AWG3 timings ${awg3 ? 'present' : 'absent'}`,
                await page.evaluate((want) => !!document.getElementById('c-KeepaliveTimeout') === want, awg3));
            await page.evaluate(() => window.Ui.closeDrawer());

            const clientId = await page.evaluate(async (s) => {
                await amneziaApp.loadServers();
                const c = (amneziaApp.lastServers.find((x) => x.id === s) || {}).clients || [];
                return c[0] && c[0].id;
            }, id);
            if (!clientId) { check(`${protocol} has a client to inspect`, false); continue; }

            await page.evaluate((s, c) => amneziaApp.showClientParamsModal(s, c), id, clientId);
            await new Promise((r) => setTimeout(r, 1200));
            check(`${protocol} client params Jc field`, await page.evaluate(() => !!document.getElementById('c-Jc')));
            check(`${protocol} client AWG3 fields ${awg3 ? 'present' : 'absent'}`,
                await page.evaluate((want) => !!document.getElementById('c-RekeyAfterTime') === want, awg3));
            await page.evaluate(() => {
                const input = document.getElementById('c-Jc');
                input.value = String(Number(input.value || 8) + 1);
                input.dispatchEvent(new Event('input', { bubbles: true }));
            });
            await new Promise((r) => setTimeout(r, 1000));  // the server checks the change
            check(`${protocol} editing a field arms the save button`, await page.evaluate(() => {
                const b = document.getElementById('drawerPrimary');
                return !b.disabled && /Save changes/.test(b.textContent);
            }));
            // Generate for I1-I5: QUIC first (no host), then DNS for a host.
            check(`${protocol} I1-I5 generator starts on QUIC without a host`, await page.evaluate(() =>
                document.getElementById('c-iProfile')?.value === 'quic' && document.getElementById('c-iHostBox').hidden));
            await page.evaluate(() => document.querySelector('[data-action="generate-signatures"]').click());
            await new Promise((r) => setTimeout(r, 1200));
            check(`${protocol} Generate fills I1-I5 with QUIC packets`, await page.evaluate(() =>
                /^<b 0xc[0-3]00000001/.test(document.getElementById('c-I1').value)
                && /^<b 0x[4-7]/.test(document.getElementById('c-I5').value)));
            await page.evaluate(() => {
                const select = document.getElementById('c-iProfile');
                select.value = 'dns';
                select.dispatchEvent(new Event('change', { bubbles: true }));
                document.getElementById('c-iHost').value = 'ya.ru';
                document.querySelector('[data-action="generate-signatures"]').click();
            });
            await new Promise((r) => setTimeout(r, 1200));
            check(`${protocol} DNS shows the host and asks for it`, await page.evaluate(() =>
                !document.getElementById('c-iHostBox').hidden
                && document.getElementById('c-I1').value.includes('02796102727500')  // ya.ru as labels
                && document.getElementById('c-I3').value === ''));
            check(`${protocol} the port hint shows off port 53`, await page.evaluate(() =>
                !document.getElementById('c-iNote').hidden && /UDP 53/.test(document.getElementById('c-iNote').textContent)));
            check(`${protocol} generated packets pass the check and can be saved`, await page.evaluate(() =>
                !document.getElementById('drawerPrimary').disabled));
            // Generate per group: the junk row, and on AWG 3.x the timers and padding;
            // each fills its own fields only.
            const groups = await page.evaluate(async (want3) => {
                const wait = (ms) => new Promise((r) => setTimeout(r, ms));
                const val = (k) => document.getElementById(`c-${k}`)?.value ?? null;
                const button = (g) => document.querySelector(`[data-action="generate-client-group"][data-group="${g}"]`);
                const i1 = val('I1');
                const timers = val('RekeyAfterTime');
                button('junk').click();
                await wait(1200);
                const [jc, jmin, jmax] = ['Jc', 'Jmin', 'Jmax'].map((k) => Number(val(k)));
                const out = {
                    junk: jc >= 4 && jc <= 12 && jmax - jmin >= 64 && jmax <= 160,
                    junkOnly: val('I1') === i1 && val('RekeyAfterTime') === timers,
                    awg3Button: !!button('awg3') === want3,
                };
                if (want3) {
                    button('awg3').click();
                    await wait(1200);
                    out.awg3 = /^\d+-\d+$/.test(val('RejectAfterTime')) && /^\d+-\d+$/.test(val('ContentPaddingAddition'))
                        && Number(val('RekeyAfterTime').split('-')[1]) < Number(val('RejectAfterTime').split('-')[0]);
                    out.awg3Only = Number(val('Jc')) === jc && val('I1') === i1;
                }
                out.saveable = !document.getElementById('drawerPrimary').disabled;
                return out;
            }, awg3);
            check(`${protocol} Generate per group fills its own fields, and they pass the check`,
                Object.values(groups).every(Boolean), groups);
            await page.evaluate(() => window.Ui.closeDrawer());

            await page.evaluate((s, c) => amneziaApp.showClientQRCode(s, c), id, clientId);
            await new Promise((r) => setTimeout(r, 1500));
            check(`${protocol} QR code rendered`, await page.evaluate(() => !!document.querySelector('#qrModal canvas, #qrModal img')));
            // Under it, the app version that reads this protocol; AWG 1.5 needs none in particular.
            const scan = await page.evaluate((p) => ({
                line: document.getElementById('qrModal').textContent.match(/Scan with.*?(?= The code)/)?.[0],
                version: window.AppConfig.protocols.supported.find((x) => x.id === p).minAppVersion,
            }), protocol);
            check(`${protocol} the QR says which app reads it`, scan.line === (protocol === 'AWG 1.5' ? 'Scan with the AmneziaVPN or AmneziaWG app.'
                : `Scan with AmneziaVPN ${scan.version} or newer, or an AmneziaWG app that supports ${protocol}.`), scan);
            // The import link, shown and copied, is the clean config byte for byte.
            const link = await page.evaluate(async (s, c) => {
                const r = await amneziaApp.apiFetch(`/api/servers/${s}/clients/${c}/config-both`);
                const { clean_config: clean } = await r.json();
                const shown = document.getElementById('vpnLinkText')?.textContent || '';
                const real = amneziaApp.copyText;
                let copied = '';
                amneziaApp.copyText = async (text) => { copied = text; };
                document.querySelector('#qrModal [data-qr="copy-link"]')?.click();
                amneziaApp.copyText = real;
                // Show opens each text under its row, and Hide folds it again.
                const folds = ['config', 'link'].every((what) => {
                    const show = /** @type {HTMLElement} */ (document.querySelector(`#qrModal [data-qr="show-${what}"]`));
                    const text = document.getElementById(what === 'config' ? 'configText' : 'vpnLinkText');
                    const seen = [text.offsetHeight > 0];
                    show.click();
                    seen.push(text.offsetHeight > 0 && show.getAttribute('aria-expanded') === 'true');
                    show.click();
                    return !seen[0] && seen[1] && text.offsetHeight === 0;
                });
                // The buttons stand in columns: one left edge per kind.
                const columns = ['show', 'copy', 'download'].every((act) =>
                    new Set([...document.querySelectorAll(`#qrModal .give-${act}`)].map((b) => Math.round(b.getBoundingClientRect().left))).size === 1);
                return { shown, copied, clean, folds, columns, config: document.getElementById('configText').textContent };
            }, id, clientId);
            check(`${protocol} the QR dialog's rows: the buttons in columns, each text shown and folded`, link.folds && link.columns && link.config === link.clean);
            check(`${protocol} vpn:// link decodes to the clean config`, /^vpn:\/\/[\w-]+$/.test(link.shown)
                && link.copied === link.shown
                && Buffer.from(link.shown.slice(6), 'base64url').toString('utf8') === link.clean);
            // Showing the QR hands the config out, which the server records.
            check(`${protocol} showing the QR records the config as issued`, await page.evaluate(async (s, c) => {
                const r = await amneziaApp.apiFetch('/api/servers');
                const client = ((await r.json()).find((x) => x.id === s)?.clients || []).find((x) => x.id === c);
                return !!client && client.config_issued_at !== null && client.config_outdated === false;
            }, id, clientId));
            await page.evaluate(() => window.Ui.closeDialog());

            await page.evaluate((s) => amneziaApp.showServerLogs(s), id);
            await new Promise((r) => setTimeout(r, 1200));
            check(`${protocol} logs view renders`, await page.evaluate(() => !!document.getElementById('serverLogContent')));
            // The code box follows the theme (it used to stay dark on a light page).
            check(`${protocol} log box matches the ${theme} theme`, await page.evaluate((t) => {
                const [r, g, b] = getComputedStyle(document.getElementById('serverLogContent')).backgroundColor.match(/\d+/g).map(Number);
                return (r + g + b > 384) === (t === 'light');
            }, theme));
            await page.evaluate(() => window.Ui.closeDialog());

            await page.evaluate((s) => amneziaApp.showRawServerConfig(s), id);
            await new Promise((r) => setTimeout(r, 800));
            check(`${protocol} full config view shows the .conf`, await page.evaluate(() =>
                /\[Interface\]/.test(document.getElementById('rawConfigText')?.textContent || '')));
            await page.evaluate(() => window.Ui.closeDialog());
            check(`${protocol} closing a view hides it`, await page.evaluate(() => document.getElementById('dialogRoot').hidden));
        }

        await page.evaluate(() => amneziaApp.openCreateServerModal());
        await new Promise((r) => setTimeout(r, 600));
        const startsFrom = await page.evaluate(() => {
            const servers = amneziaApp.lastServers;
            const newest = servers.reduce((a, s) => (s.created_at >= a.created_at ? s : a));
            const form = {
                mtu: Number(document.getElementById('f-mtu').value), dns: document.getElementById('f-dns').value,
                nat: document.getElementById('f-nat').checked, lan: document.getElementById('f-lan').checked,
            };
            const want = { mtu: newest.mtu, dns: [].concat(newest.dns).join(', '), nat: newest.enable_nat, lan: newest.block_lan_cidrs };
            const sub = document.getElementById('drawerSub').textContent;
            return { ok: JSON.stringify(form) === JSON.stringify(want) && sub.includes(`copied from ${newest.name}`), form, want, newest: newest.name };
        });
        check('create form starts from the newest server (MTU, DNS, NAT, LAN) and says so', startsFrom.ok, startsFrom);
        check('create form starts with the Connection analyzer off, whatever the newest has', await page.evaluate(() =>
            document.getElementById('f-analyzer')?.checked === false));
        check('create form offers all four protocols', await page.evaluate(() =>
            [...document.getElementById('t-protocol').options].map((o) => o.value).join(',') === 'AWG 1.5,AWG 2.0,AWG 3.0,AWG 3.1'));
        check('create form opens with generated parameters, not a fixed set', await page.evaluate(() => {
            const v = (k) => document.getElementById('t-' + k).value;
            return /^\d+$/.test(v('S1')) && v('S1') !== '50' && Number(v('H1')) > 4000 && Number(v('H4')) > Number(v('H1'));
        }));
        check('AWG 3.0 random params respect the S >= 12 floor and bring a key', await page.evaluate(async () => {
            const select = document.getElementById('t-protocol');
            select.value = 'AWG 3.0';
            select.dispatchEvent(new Event('change', { bubbles: true })); // regenerates: nothing was typed
            await new Promise((r) => setTimeout(r, 500));
            return ['S1', 'S2', 'S3', 'S4'].every((k) => Number(document.getElementById('t-' + k).value) >= 12)
                && /^[A-Za-z0-9+/]{43}=$/.test(document.getElementById('t-HeaderProtectionKey').value)
                && /^\d+-\d+$/.test(document.getElementById('t-H1').value);
        }));
        check('Randomize keeps a header protection key that is already there', await page.evaluate(async () => {
            const key = document.getElementById('t-HeaderProtectionKey').value;
            const h1 = document.getElementById('t-H1').value;
            await amneziaApp.generateRandomParams();
            return document.getElementById('t-HeaderProtectionKey').value === key && document.getElementById('t-H1').value !== h1;
        }));
        check('AWG 3.1 options become visible', await page.evaluate(() => {
            document.getElementById('t-protocol').value = 'AWG 3.1';
            amneziaApp.toggleProtocolFields('AWG 3.1', 't-');
            return getComputedStyle(document.getElementById('t-Awg31OptionsRow')).display !== 'none';
        }));
        check('Randomize with random trailers on draws S1-S4 equal (amneziawg-go#186)', await page.evaluate(async () => {
            const trailers = document.getElementById('t-RandomTrailers');
            trailers.checked = true;
            await amneziaApp.generateRandomParams();
            const sizes = ['S1', 'S2', 'S3', 'S4'].map((k) => document.getElementById('t-' + k).value);
            trailers.checked = false; // the create check below sends trailers off
            return sizes[0] !== '' && sizes.every((v) => v === sizes[0]);
        }));
        const createSubmission = await page.evaluate(async () => {
            const originalApiFetch = amneziaApp.apiFetch;
            const originalLoadServers = amneziaApp.loadServers;
            let request = null;

            const name = document.getElementById('f-name');
            name.value = 'Smoke Test Server';
            name.dispatchEvent(new Event('input', { bubbles: true }));
            // Validation still goes to the server; only the create call is caught.
            amneziaApp.apiFetch = async (url, options) => {
                if (url !== '/api/servers') return originalApiFetch.call(amneziaApp, url, options);
                request = { url, method: options?.method, payload: JSON.parse(options?.body || '{}') };
                return { ok: true, status: 200, json: async () => ({ name: 'Smoke Test Server' }) };
            };
            amneziaApp.loadServers = async () => {};

            try {
                await new Promise((resolve) => setTimeout(resolve, 900));
                document.getElementById('drawerForm').requestSubmit();
                await new Promise((resolve) => setTimeout(resolve, 900));
                return request;
            } finally {
                amneziaApp.apiFetch = originalApiFetch;
                amneziaApp.loadServers = originalLoadServers;
            }
        });
        check('create form submits the selected AWG 3.1 payload',
            createSubmission?.url === '/api/servers'
                && createSubmission?.method === 'POST'
                && createSubmission?.payload?.protocol === 'AWG 3.1'
                && createSubmission?.payload?.transport_params?.RandomTrailers === false
                && createSubmission?.payload?.transport_params?.DisableCookies === false,
            createSubmission);
        await page.evaluate(() => window.Ui.closeDrawer());
    }

    const wait = (ms) => new Promise((r) => setTimeout(r, ms));
    // Nothing scrolls sideways at any of the three layouts: the page, the Traffic or the
    // Activity dialog.
    const widths = {};
    for (const width of [390, 820, 1280]) {
        await page.setViewport({ width, height: 1000 });
        await new Promise((r) => setTimeout(r, 400));
        widths[width] = await page.evaluate(async () => {
            const wide = () => document.documentElement.scrollWidth;
            const page = wide();
            const server = amneziaApp.lastServers.find((s) => s.status === 'running');
            amneziaApp.showServerTraffic(server.id);
            await new Promise((r) => setTimeout(r, 900));
            const dialog = wide();
            window.Ui.closeDialog();
            amneziaApp.showActivity();
            await new Promise((r) => setTimeout(r, 700));
            const activity = wide();
            window.Ui.closeDialog();
            return { page, dialog, activity };
        });
    }
    check('no horizontal scroll at 390, 820 and 1280 px, with a dialog open too',
        Object.entries(widths).every(([w, seen]) => Object.values(seen).every((v) => v <= Number(w))), widths);

    // The longest things a card holds stay inside its box, on both sides of each layout's edge.
    const spills = {};
    const rows = {}; // a client with a long name and place
    const lines = {}; // the Egress and DNS lines, long
    for (const width of [390, 719, 720, 744, 820, 900, 999, 1000, 1069, 1129, 1130, 1280]) {
        await page.setViewport({ width, height: 1000 });
        await wait(150);
        spills[width] = await page.evaluate(() => {
            const GiB = 1024 ** 3;
            const long = structuredClone(amneziaApp.lastServers).map((s) => ({
                ...s,
                totals: { since: Date.now() / 1000 - 3 * 86400, sent_bytes: 119.15 * GiB, received_bytes: 113.87 * GiB },
                egress_probe: { external_ip: '198.51.100.161', external_ip_geo: 'United States / Scottsdale, Arizona', external_ip_geo_country_code: 'US', service_name: 'ident.me', checked_at: Date.now() / 1000 - 3000 },
                dns_probe: { server: '192.0.2.101', resolver: '198.51.100.53', leak: true, resolver_geo_country_code: 'US', resolver_geo_owner: 'Example Cable Communications of North Carolina' },
            }));
            document.getElementById('serversList').innerHTML = long.map((server) => window.ServerUi.serverCardHtml({
                server, escapeHtml: (v) => amneziaApp.escapeHtml(v), renderServerClients: () => window.ServerUi.renderServerClientsHtml({
                    server, clients: [{ id: 'long', name: 'Grandma living room tablet', client_ip: '10.10.100.107' }],
                    traffic: { long: { endpoint: '203.0.113.212:61544', geo: 'United States / Winston-Salem, North Carolina', geo_country_code: 'US', latest_handshake_seconds: 3599, sent_bytes: 1006.94 * GiB, received_bytes: 771.7 * GiB } },
                    escapeHtml: (v) => amneziaApp.escapeHtml(v), isClientActiveFromTraffic: () => false,
                }),
                verdictOf: (x) => amneziaApp.serverVerdict(x), footOf: () => '',
            })).join('');
            const over = [...document.querySelectorAll('.card-side, .card-graph')].map((box) => Math.ceil(
                Math.max(...[...box.querySelectorAll('*')].map((el) => el.getBoundingClientRect().right)) - box.getBoundingClientRect().right));
            return over.length ? Math.max(...over) : null;
        });
        rows[width] = await page.evaluate(() => {
            const row = document.querySelector('li[data-client-id="long"]');
            const cut = (el) => el.scrollWidth > el.clientWidth;
            return { height: row.offsetHeight, name: cut(row.querySelector('.name-link')), place: cut(row.querySelector('[data-cell="place"]').lastElementChild),
                over: Math.ceil(row.querySelector('.cl-total').getBoundingClientRect().right - row.getBoundingClientRect().right) };
        });
        lines[width] = await page.evaluate(() => {
            const side = document.querySelector('.card-side');
            const [egress, dns] = side.querySelectorAll('.card-line');
            const [place, owner] = side.querySelectorAll('.card-place');
            // The parts on the first line: one that does not fit wraps under it, out of sight.
            const shown = [...place.children].filter((el) => el.offsetTop === place.children[0].offsetTop);
            const again = side.querySelector('.card-again').getBoundingClientRect();
            const pill = side.querySelector('.pill').getBoundingClientRect();
            return { place: shown.map((el) => el.textContent).join(''), whole: shown.every((el) => el.scrollWidth <= el.clientWidth
                && el.getBoundingClientRect().right <= place.getBoundingClientRect().right + 1), one: Math.max(egress.offsetHeight, dns.offsetHeight) <= 24,
                tips: [place, owner].map((el) => el.dataset.addr).join(), pill: pill.width > 30 && pill.right <= again.left,
                plot: document.querySelector('[data-band-plot]').clientWidth };
        });
    }
    await page.evaluate(() => amneziaApp.loadServers());
    await page.setViewport({ width: 1280, height: 1000 });
    await wait(400);
    check('Egress and DNS: a line each at every width, of the place first the country and then the region gone, never half a word; the owner cut before its pill, both with the address\'s tip',
        lines[1280].place === 'Scottsdale, Arizona, United States' && lines[1000].place === 'Scottsdale, Arizona' && lines[820].place === 'Scottsdale' && lines[390].place === 'Scottsdale'
            && Object.values(lines).every((l) => 'Scottsdale, Arizona, United States'.startsWith(l.place) && l.whole && l.one && l.pill && l.plot >= 55 && l.tips === '198.51.100.161,198.51.100.53'), lines);
    check('a client\'s long place shows in full, its long name too on a desktop; the table\'s rows are 44 px from 1000 px',
        [1000, 1069, 1130, 1280].every((w) => rows[w].height === 44) && rows[999].height > 44 && !rows[1130].name
            && Object.entries(rows).every(([w, r]) => r.over <= 0 && (!r.place || (Number(w) >= 1000 && Number(w) < 1130))), rows);
    // The table at its narrowest: a row to re-import keeps its address, the pill its icon.
    await page.setViewport({ width: 1000, height: 1000 });
    const tight = await page.evaluate(() => {
        const server = { id: 's', status: 'running' };
        const list = document.getElementById('serversList');
        list.innerHTML = `<article class="${window.ServerUi.cardClass('ok')}">${window.ServerUi.renderServerClientsHtml({ server, clients: [{ id: 'c', name: 'MacBook', client_ip: '10.10.0.3', config_outdated: true }],
            traffic: { c: { endpoint: '203.0.113.188:61022', geo: 'Berlin', geo_country_code: 'DE', latest_handshake_seconds: 30, active: true } },
            escapeHtml: (v) => amneziaApp.escapeHtml(v), isClientActiveFromTraffic: () => true })}</article>`;
        const place = list.querySelector('[data-cell="place"]');
        const pill = list.querySelector('.cl-from [data-action="client-qr"]');
        return { whole: place.scrollWidth <= place.clientWidth, icon: pill.querySelector('svg').getClientRects().length > 0, word: pill.querySelector('.pill-word').offsetWidth, name: pill.getAttribute('aria-label') };
    });
    check('at 1000 px a row to re-import shows its whole address, the pill its icon', tight.whole && tight.icon && !tight.word && tight.name === 'Re-import', tight);
    await page.evaluate(() => amneziaApp.loadServers());
    await page.setViewport({ width: 1280, height: 1000 });
    await wait(400);
    check('the numbers, Egress and DNS stay inside their boxes at every layout\'s edge', Object.values(spills).every((v) => v !== null && v <= 0), spills);
    check('a name, which may be cut, has the whole of it in its tip', await page.evaluate(() =>
        [...document.querySelectorAll('.name-link')].length > 0
        && [...document.querySelectorAll('.name-link')].every((el) => (el.title || el.dataset.titleText) === el.textContent)));

    // The main page: no switch on it, a last line only where there was an event, and a name
    // opens the drawer the card's Settings (a client's ⋯ menu) opens.
    check('no switch on the page, and a last line only with an event', await page.evaluate(() =>
        !document.querySelector('#serversList input')
        && amneziaApp.lastServers.every((s) => {
            const foot = document.querySelector(`[data-foot="${s.id}"]`);
            return (foot.offsetHeight > 0) === !!amneziaApp.serverFootHtml(s.id);
        })));
    // Since 2.13 the last line is the newest event of any kind and, beside it, the last alert
    // when that is older; a client's comings and goings never push the alert off.
    const line = await page.evaluate(() => {
        const server = amneziaApp.lastServers[0];
        const was = amneziaApp.recentActivity;
        const at = (min) => new Date(Date.now() - min * 60000).toISOString();
        const of = { server_id: server.id, server: server.name, client_id: 'x', client: '<b>phone</b>' };
        const event = (seq, min, kind, name, detail) => ({ seq, ts: at(min), kind, event: name, detail, ...of });
        const online = event(9, 1, 'session', 'client.online', { endpoint: '198.51.100.7:5000', country: 'NL' });
        const alert = event(8, 5, 'health', 'health.problem', { problem: `${server.name}: the daemon has 1 peer, the panel 2` });
        const seen = (events) => {
            amneziaApp.recentActivity = events;
            amneziaApp.patchServerHead(server);
            const foot = document.querySelector(`[data-foot="${server.id}"]`);
            return { last: foot.querySelector('.foot-last')?.textContent.replace(/\s+/g, ' ') ?? null, alert: foot.querySelector('.foot-alert')?.textContent.replace(/\s+/g, ' ') ?? null, tall: foot.offsetHeight > 0 };
        };
        const out = { both: seen([online, alert]), one: seen([alert]), none: seen([]) };
        amneziaApp.recentActivity = was;
        amneziaApp.refreshVerdicts();
        return out;
    });
    check('a card\'s last line: the newest event, the last alert beside it, once when they are one, nothing without',
        /<b>phone<\/b> came online · .* · from .*198\.51\.100\.7:5000 NL$/.test(line.both.last) && /Health check failing · .*: the daemon has 1 peer, the panel 2$/.test(line.both.alert)
            && /the daemon has 1 peer/.test(line.one.last) && line.one.alert === null && line.none.last === null && !line.none.tall, line);

    // The card's last line and its tip repeat Activity: the same time, words and icon, for every
    // event of the server the log has.
    const said = await page.evaluate(() => {
        const text = (html) => { const el = document.createElement('div'); el.innerHTML = html; return el.textContent.replace(/\s+/g, ' ').trim(); };
        const icon = (html) => { const el = document.createElement('div'); el.innerHTML = html; return el.querySelector('svg').innerHTML; };
        const differ = [];
        let events = 0;
        for (const s of amneziaApp.lastServers) {
            const own = amneziaApp.recentActivity.filter((e) => e.server_id === s.id);
            const el = document.createElement('div');
            el.innerHTML = amneziaApp.eventsTip({ dataset: { foot: s.id } });
            const tipRows = [...el.querySelectorAll('tr')];
            own.forEach((e, i) => {
                events += 1;
                const row = document.createElement('ol');
                row.innerHTML = amneziaApp.activityRowHtml(e, new Date(e.ts));
                const [title, detail = ''] = [...row.querySelectorAll('p')].map((p) => text(p.innerHTML));
                const clock = row.querySelector('time').textContent;
                const line = amneziaApp.footPartHtml(e, 'foot-last');
                const words = detail ? `${title} · ${detail}` : title;
                if (!text(line).endsWith(`${clock}${words}`) || icon(line) !== icon(row.innerHTML)) differ.push(text(line));
                if (i >= 7) return;
                const cells = [...tipRows[i].cells].map((td) => text(td.innerHTML));
                if (!cells[1].endsWith(clock) || cells[2] !== words || icon(tipRows[i].innerHTML) !== icon(row.innerHTML)) differ.push(cells.join('|'));
            });
        }
        return { events, differ };
    });
    check('a card\'s last line and its tip say each event as Activity does', said.differ.length === 0, said);

    // An exit or a DNS server lost and back (2.14.5), in the card's own words; no mark on the
    // graph, and not the alert a card's last line keeps.
    const lost = await page.evaluate(() => {
        const text = (html) => { const el = document.createElement('div'); el.innerHTML = html; return el.textContent.replace(/\s+/g, ' ').trim(); };
        const say = (event, detail) => {
            const [icon, tone, title, more] = amneziaApp.activityText({ event, server: '<i>home</i>', detail });
            return `${icon} ${tone} ${text(title)} | ${text(more)}`;
        };
        return {
            said: [
                say('check.fail', { check: 'egress', error: 'https://ident.me: <b>timed out</b>' }),
                say('check.ok', { check: 'egress', ip: '198.51.100.9', label: 'Latvia / Riga', country: 'LV' }),
                say('check.fail', { check: 'dns', error: '192.0.2.1 did not answer' }),
                say('check.ok', { check: 'dns', ip: '192.0.2.1' }),
            ],
            quiet: ['check.fail', 'check.ok'].every((name) => !window.ModalUi.MARKS.includes(name) && !window.ModalUi.FOOT_EVENTS.has(name)),
            health: window.ModalUi.isOfKind({ kind: 'health', event: 'check.fail' }, 'health'),
        };
    });
    check('an exit or a DNS server lost and back, said as the card says it', lost.quiet && lost.health
        && lost.said[0] === 'alert pill-warn No external access from <i>home</i> | https://ident.me: <b>timed out</b>'
        && /^check pill-ok <i>home<\/i> has external access again \| \S*198\.51\.100\.9 · Latvia \/ Riga$/u.test(lost.said[1].replace('🇱🇻 ', '🇱🇻'))
        && lost.said[2] === 'alert pill-warn No DNS answer for <i>home</i> | 192.0.2.1 did not answer'
        && lost.said[3] === 'check pill-ok DNS answers <i>home</i> again | 192.0.2.1', lost);

    // A client seen in a country not on its list: an alert, as Maybe blocked, on the card's last
    // line and in Health too. Its list is the panel's alone, so changing it is no reason to
    // re-import and no mark on the graph.
    const country = await page.evaluate(() => {
        const text = (html) => { const el = document.createElement('div'); el.innerHTML = html; return el.textContent.replace(/\s+/g, ' ').trim(); };
        const say = (code) => {
            const [icon, tone, title, more] = amneziaApp.activityText({ event: 'client.country', server: 'home', client: '<i>x</i>', detail: { country: code, endpoint: '198.51.100.9:4500' } });
            return `${icon} ${tone} ${text(title)} | ${text(more)}`;
        };
        const params = (...fields) => ({ seq: 1, ts: new Date().toISOString(), kind: 'change', event: 'client.params', server_id: 's', client_id: 'c', detail: { changes: fields.map((field) => ({ field })) } });
        const ring = amneziaApp.recentActivity;
        const reason = (e) => {
            amneziaApp.recentActivity = [e];
            return amneziaApp.reimportChanges({ id: 's' }, { id: 'c', config_issued_at: Date.now() / 1000 - 60 }).length;
        };
        const out = { said: [say('FR'), say('<b>')], foot: window.ModalUi.FOOT_EVENTS.has('client.country'),
            health: window.ModalUi.isOfKind({ kind: 'session', event: 'client.country' }, 'health'),
            reasons: [reason(params('Country warning', 'Countries')), reason(params('Countries')), reason(params('Jc', 'Countries')), reason(params('Jc'))],
            mark: window.ModalUi.isPanelOnly(params('Countries')) };
        amneziaApp.recentActivity = ring;
        return out;
    });
    check('a country not on a client\'s list: said as an alert; its list is no reason to re-import', country.foot && country.health && country.mark
        && country.reasons.join() === '0,0,1,1' && /^alert pill-warn <i>x<\/i> connected from France, not on its list · home \| from \S*198\.51\.100\.9:4500 FR$/u.test(country.said[0].replace('🇫🇷 ', '🇫🇷'))
        && /connected from <b>, not on its list/.test(country.said[1]), country);

    // ipinfo.io stands in for ipapi.co: ⚙ says so, and its country, a code alone, gets its name.
    const standIn = await page.evaluate(() => {
        const now = Date.now() / 1000;
        const status = (source, provider) => amneziaApp.geoipStatusMessage({ source, provider, answers: 2, failures: 1, failing: 1, since: now - 7200,
            last_answer: now - 3600, last_failure: now - 60, last_error: 'HTTP 429' }, true).text;
        const el = document.createElement('div');
        el.innerHTML = window.ServerUi.placeHtml('8.8.8.8', (v) => v, { place: 'US / Mountain View, California', owner: 'Google LLC' });
        const test = (provider) => amneziaApp.geoipTestMessage({ ok: false, source: 'x', provider, ip: '8.8.8.8', seconds: 1, error: 'HTTP 429' }).text;
        return { own: status('lan.example', true), none: status('ipapi.co', false), place: el.textContent, tests: [test(true), test(false)] };
    });
    check('GeoIP: which service answers instead, and a country named by its code alone', /; ipapi\.co was asked instead\./.test(standIn.own)
        && /; ipinfo\.io was asked instead\./.test(standIn.none) && standIn.place === 'Google LLC · Mountain View, California, United States'
        && /go to ipapi\.co\.$/.test(standIn.tests[0]) && /go to ipinfo\.io\.$/.test(standIn.tests[1]), standIn);

    // A section's title in a drawer is a heading, over the names of its settings; on a card it is
    // a small label beside a value.
    const headings = await page.evaluate(async () => {
        const server = amneziaApp.lastServers.find((s) => s.clients.length);
        const look = (el) => { const c = getComputedStyle(el); return `${c.fontSize} ${c.fontWeight} ${c.textTransform} ${c.color}`; };
        const card = document.querySelector('.card-line .section-title');
        const out = { card: look(card), drawers: {} };
        for (const [name, open] of Object.entries({
            settings: () => amneziaApp.openSettings(), server: () => amneziaApp.showServerConfig(server.id), create: () => amneziaApp.openCreateServerModal(),
            client: () => amneziaApp.showClientParamsModal(server.id, server.clients[0].id), add: () => amneziaApp.addClient(server.id),
        })) {
            await open();
            const advanced = document.getElementById('advanced');
            if (advanced) advanced.open = true;
            const titles = [...document.querySelectorAll('#drawerBody .section-title'), ...document.querySelectorAll('#advanced > summary')];
            out.drawers[name] = [titles.length, [...new Set(titles.map(look))].join(' and ')];
            window.Ui.closeDrawer();
        }
        const ink = document.createElement('span');
        ink.className = 'text-gray-900 dark:text-[#f1f5f9]';
        document.body.append(ink);
        out.want = `13px 600 uppercase ${getComputedStyle(ink).color}`;
        ink.remove();
        return out;
    });
    check('a section\'s title in every drawer is a heading, Advanced too, and on a card a small label', /^11\.5px /.test(headings.card)
        && Object.values(headings.drawers).every(([n, look]) => n >= 3 && look === headings.want), headings);

    // The last handshake's symbol: joined and green to 180 s, joined and yellow to 300, apart after.
    const seen = await page.evaluate(() => {
        const cells = (seconds, since) => window.ServerUi.liveCells({ server: { id: 's', status: 'running' }, client: { id: 'c' }, safe: (v) => v,
            clientTraffic: { endpoint: '198.51.100.7:5000', latest_handshake_seconds: seconds, online_since: since }, isClientActiveFromTraffic: () => seconds !== null && seconds <= 300 });
        const now = Date.now() / 1000;
        return [[0, null], [180, now - 3900], [181, now - 3900], [300, now - 3900], [301, null], [null, null]].map(([s, since]) => {
            const c = cells(s, since);
            return `${c.level}/${c.online}/${(window.ServerUi.handshakeIcon(c.level).match(/M8 12h8/) || [''])[0] && 'joined'}`;
        });
    });
    check('Last seen: how long a client is online, and its handshake fresh, late or old', seen.join(' ') === ['fresh/just online/joined',
        'fresh/online 1 h 5 min/joined', 'late/online 1 h 5 min/joined', 'late/online 1 h 5 min/joined', 'old//', '//'].join(' '), seen);

    // A card's actions are icons on its line; on a phone they are in ⋯, before Rename and Delete.
    const places2 = {};
    for (const width of [390, 744, 1280]) {
        await page.setViewport({ width, height: 1000 });
        await wait(200);
        places2[width] = await page.evaluate(() => {
            const card = document.querySelector('article[data-server-id]');
            const shown = [...card.querySelectorAll('.card-act')].filter((b) => b.offsetParent).length;
            card.querySelector('[data-action="server-menu"]').click();
            const menu = [...document.querySelectorAll('#menu button')].map((b) => b.textContent).join();
            window.Ui.closeMenu();
            const strip = new Set([...document.querySelectorAll('.strip-cell')].map((c) => Math.round(c.getBoundingClientRect().top)));
            const band = card.querySelector('.card-band');
            return { shown, menu, stripRows: strip.size, side: !band || band.children[0].offsetTop === band.children[1].offsetTop };
        });
    }
    const all = 'Settings,Traffic,Activity,AWG Logs,Full config,Rename,Delete server';
    check('the card\'s icons on its line, in ⋯ on a phone; the strip in one row and the two boxes side by side from a tablet up',
        places2[390].shown === 0 && places2[390].menu === all && places2[390].stripRows === 2
            && [744, 1280].every((w) => places2[w].shown === 5 && places2[w].menu === 'Rename,Delete server' && places2[w].stripRows === 1 && places2[w].side), places2);

    // Each IP's ↻ in the colour of its last check (2.13), the egress's and the public one's.
    const checks = await page.evaluate(() => {
        const level = window.ServerUi.ipCheckLevel;
        const now = 1e6;
        const rule = [[now, true, 3600], [now - 4200, true, 3600], [now - 4201, true, 3600], [now - 9e5, true, 0], [now, false, 3600], [null, false, 3600]]
            .map(([at, ok, every]) => level(at, ok, every, now)).join();
        const { ipCheckSeconds, publicIpCheck } = amneziaApp;
        const server = amneziaApp.lastServers.find((s) => s.status === 'running');
        const egress = document.querySelector(`[data-tip="egress"][data-server="${server.id}"]`);
        const publicIp = document.getElementById('refreshIpBtn');
        [egress, publicIp].forEach((b) => { b.style.transition = 'none'; }); // its colour, not one on the way
        const seen = [];
        const probe = server.egress_probe;
        amneziaApp.ipCheckSeconds = 3600;
        [[60, true], [9000, true], [60, false]].forEach(([age, ok]) => {
            const at = Date.now() / 1000 - age;
            server.egress_probe = { checked_at: at, external_ip: ok ? '198.51.100.7' : null, error: ok ? null : 'timed out' };
            amneziaApp.publicIpCheck = { at, ok };
            amneziaApp.patchIpChecks();
            seen.push(`${egress.dataset.level}/${publicIp.dataset.level}/${getComputedStyle(egress).color === getComputedStyle(publicIp).color}`);
        });
        const colours = new Set(['ok', 'late', 'bad', 'never', ''].map((l) => { egress.dataset.level = l; return getComputedStyle(egress).color; })).size;
        server.egress_probe = probe;
        Object.assign(amneziaApp, { ipCheckSeconds, publicIpCheck });
        amneziaApp.patchIpChecks();
        return { rule, seen: seen.join(' '), colours, text: /IP checked/.test(document.getElementById('serversList').textContent) };
    });
    check('each IP\'s ↻ says how its last check went, in five looks, and no line on the card does',
        checks.rule === 'ok,ok,late,,bad,never' && checks.seen === 'ok/ok/true late/late/true bad/bad/true' && checks.colours === 5 && !checks.text, checks);

    // The DNS line: the address the clients are given, then who answers it, or a pill whose tip
    // says what it means. Only a server cut off by Block LAN makes the mark ⚠, with a row in the
    // Attention box. The ↻ checks both, so its tip says how both went, without an owner.
    const dns = await page.evaluate(() => {
        const server = amneziaApp.lastServers.find((s) => s.status === 'running');
        const { dns_probe: was, dns: wasDns, egress_probe: wasEgress } = server;
        // The exit's place too is given here: GeoIP may refuse the real one (ipapi.co's 429).
        server.egress_probe = { ...wasEgress, external_ip: '198.51.100.7', external_ip_geo: 'Latvia / Riga', external_ip_geo_country_code: 'LV', external_ip_geo_owner: 'Example Hosting' };
        const { clients, recentActivity } = { clients: server.clients, recentActivity: amneziaApp.recentActivity };
        Object.assign(server, { clients: [], dns: ['192.0.2.7', '192.0.2.8'] }); // nothing else to look at
        amneziaApp.recentActivity = [];
        const card = () => document.querySelector(`article[data-server-id="${server.id}"]`);
        const text = (html) => { const el = document.createElement('div'); el.innerHTML = html; return el.textContent.replace(/\s+/g, ' ').trim(); };
        const look = (probe) => {
            server.dns_probe = probe;
            amneziaApp.renderServers(amneziaApp.lastServers);
            const line = card().querySelectorAll('.card-line')[1];
            const own = line.querySelector('[data-tip="dns"]');
            return { line: text(line.innerHTML), pill: line.querySelector('.pill')?.textContent || '', tip: own ? text(amneziaApp.dnsTip(own)) : '',
                again: text(amneziaApp.egressTip(card().querySelector('[data-tip="egress"]'))), words: ['egress-part', 'dns-part'].map((name) => text(amneziaApp[name === 'dns-part' ? 'dnsPart' : 'egressPart'](card().querySelector(`[data-tip="${name}"]`)))), mark: card().querySelector('[data-mark]').textContent[0],
                server: text(amneziaApp.serverTip(card().querySelector('[data-mark]'))),
                row: [...document.querySelectorAll('#attentionRows .attn-row')].filter((r) => /^⚠.*DNS cut off/.test(text(r.innerHTML))).map((r) => r.querySelector('button').dataset.action).join() };
        };
        const base = { server: '192.0.2.1', resolver: '198.51.100.53', blocked: false, answered: true, error: null, leak: false,
            resolver_geo: 'Netherlands / Amsterdam, North Holland', resolver_geo_country_code: 'NL', resolver_geo_owner: 'Example <DNS>', server_geo_country_code: 'US' };
        const none = { ...base, resolver: null, answered: false, resolver_geo: null, resolver_geo_country_code: null, resolver_geo_owner: null };
        const out = {
            fine: look(base), place: look({ ...base, resolver_geo_owner: null }), bare: look({ ...none, answered: true, resolver: '2001:db8::53' }),
            leak: look({ ...base, leak: true }), blocked: look({ ...none, server: '192.168.1.4', server_geo_country_code: null, blocked: true }),
            failed: look({ ...none, error: '192.0.2.1 did not answer' }), unknown: look({ ...none, answered: true, error: 'the DNS server answered REFUSED' }), never: look(undefined),
        };
        Object.assign(server, { dns_probe: was, dns: wasDns, egress_probe: wasEgress, clients });
        amneziaApp.recentActivity = recentActivity;
        amneziaApp.renderServers(amneziaApp.lastServers);
        return out;
    });
    const quiet = Object.entries(dns).filter(([key]) => key !== 'blocked').map(([, seen]) => seen);
    check('the DNS line: who answers by owner and place, or address; Leak, Cut off, No answer, unknown and not checked yet',
        dns.fine.line === 'DNS🇺🇸192.0.2.1→🇳🇱Example <DNS> · Amsterdam, North Holland, Netherlands' && /→🇳🇱Amsterdam, North Holland, Netherlands$/u.test(dns.place.line)
        && /→2001:db8::53$/.test(dns.bare.line) && dns.leak.pill === 'Leak' && /→🇳🇱Example <DNS>Leak$/u.test(dns.leak.line)
        && dns.blocked.line === 'DNS192.168.1.4Cut offLAN is blocked' && dns.failed.line === 'DNS🇺🇸192.0.2.1No answer'
        && dns.unknown.line === 'DNS🇺🇸192.0.2.1→ unknown' && !dns.unknown.pill && dns.never.line === 'DNS192.0.2.7not checked yet' && !dns.fine.tip, dns);
    check('its tips say what it means for the clients, and the ↻\'s what both checks found, each address with its flag, place and owner',
        /exits elsewhere/.test(dns.leak.tip) && /names do not resolve/.test(dns.blocked.tip) && /may not resolve.*did not answer/.test(dns.failed.tip)
        && /may well resolve.*REFUSED/.test(dns.unknown.tip)
        // The words Egress and DNS: the same text, each its own part, without when it was checked.
        && Object.values(dns).every(({ again, words: [out, answer] }) => /^Egress/.test(out) && /^DNS/.test(answer) && again.startsWith(out + answer) && /^Checked/.test(again.slice((out + answer).length)))
        && Object.values(dns).every((seen) => /^Egress via \S+? ?🇱🇻198\.51\.100\.7 · Latvia \/ Riga.*DNS.*Checked \d/u.test(seen.again) && !/undefined|null/.test(seen.again))
        && /DNS via 🇺🇸192\.0\.2\.1🇳🇱198\.51\.100\.53 · Netherlands \/ Amsterdam, North HollandExample <DNS>Checked/u.test(dns.fine.again)
        && /DNS via 192\.168\.1\.4Cut off: LAN is blocked/.test(dns.blocked.again) && /192\.0\.2\.1No answer/.test(dns.failed.again)
        && /192\.0\.2\.1Resolver unknown/.test(dns.unknown.again) && /DNSnot checked yet/.test(dns.never.again), dns);
    check('a DNS server cut off makes the mark ⚠ and a row with Settings in the Attention box; nothing else the check finds does',
        dns.blocked.mark === '⚠' && /DNS 192\.168\.1\.4 is cut off: LAN is blocked/.test(dns.blocked.server) && dns.blocked.row === 'server-settings'
        && quiet.every((seen) => seen.mark === '✓' && !seen.row), dns);

    // The ↻'s notice names both checks: a real one, then each answer the DNS check can give, and
    // the egress alone when the servers could not be loaded again.
    const notices = await page.evaluate(async () => {
        const app = amneziaApp;
        const server = app.lastServers.find((s) => s.status === 'running');
        const { postJson, loadServers, showTempMessage } = app;
        const { egress_probe: wasOut, dns_probe: wasDns } = server;
        const out = {};
        let key = 'real';
        app.showTempMessage = (text, type) => { out[key] = `${type}: ${text}`; };
        await app.probeServerEgressIp(server.id);
        const base = { server: '192.0.2.1', resolver: '198.51.100.53', resolver_geo_owner: 'Example DNS', blocked: false, answered: true, leak: false };
        const none = { ...base, resolver: null, resolver_geo_owner: null, answered: false };
        const at = 2e9;
        for (const [name, dns, ip = '198.51.100.17', seen = at] of [
            ['fine', base], ['bare', { ...base, resolver_geo_owner: null }], ['leak', { ...base, leak: true }], ['blocked', { ...none, blocked: true }],
            ['failed', none], ['unknown', { ...none, answered: true }], ['never', undefined], ['old', base, '198.51.100.17', at - 60], ['noExit', none, null]]) {
            key = name;
            app.postJson = async () => ({ external_ip: ip, error: ip ? null : 'timed out', checked_at: at });
            app.loadServers = async () => { Object.assign(app.lastServers.find((s) => s.id === server.id), { egress_probe: { checked_at: seen }, dns_probe: dns }); };
            await app.probeServerEgressIp(server.id);
        }
        Object.assign(app, { postJson, loadServers, showTempMessage });
        Object.assign(app.lastServers.find((s) => s.id === server.id), { egress_probe: wasOut, dns_probe: wasDns });
        await app.loadServers();
        return { name: server.name, ...out };
    });
    const wentOut = `${notices.name} reaches the internet as 198.51.100.17`;
    check('the ↻\'s notice says how both checks went, the egress and the DNS',
        /^\w+: .+ reaches the internet as \S+\. DNS \S+ (is answered by|leaks to) \S/.test(notices.real)
        && notices.fine === `success: ${wentOut}. DNS 192.0.2.1 is answered by Example DNS` && notices.bare === `success: ${wentOut}. DNS 192.0.2.1 is answered by 198.51.100.53`
        && notices.leak === `info: ${wentOut}. DNS 192.0.2.1 leaks to Example DNS` && notices.blocked === `info: ${wentOut}. DNS 192.0.2.1 is cut off: LAN is blocked`
        && notices.failed === `info: ${wentOut}. DNS 192.0.2.1: no answer` && notices.unknown === `success: ${wentOut}. DNS 192.0.2.1 answers, resolver unknown`
        && notices.never === `success: ${wentOut}` && notices.old === `success: ${wentOut}`
        && notices.noExit === `error: ${notices.name}: no external access (timed out). DNS 192.0.2.1: no answer`, notices);

    // Every tip of the page: a bold head first, nothing undefined; a client's and a server's
    // with the last 24 hours, asked once.
    const tips = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const tip = document.getElementById('tip');
        const real = amneziaApp.getJson;
        let asked = 0;
        amneziaApp.dayTraffic.clear();
        amneziaApp.getJson = (url) => { if (/range=24h/.test(url)) asked += 1; return real.call(amneziaApp, url); };
        const show = async (el, ms = 420) => {
            el.scrollIntoView({ block: 'center' });
            await wait(60);
            el.dispatchEvent(new PointerEvent('pointermove', { bubbles: true, pointerType: 'mouse', clientX: 300, clientY: 400 }));
            await wait(ms);
            return tip.hidden ? null : { head: tip.querySelector('.tip-head')?.textContent.trim() || '', text: tip.innerText, graph: tip.querySelectorAll('.tip-day svg').length };
        };
        const server = amneziaApp.lastServers.find((s) => s.status === 'running' && (s.clients || []).some((c) => (s.traffic || {})[c.id]?.endpoint));
        if (!server) return { skipped: true };
        const card = document.querySelector(`article[data-server-id="${server.id}"]`);
        const online = server.clients.find((c) => (server.traffic || {})[c.id]?.active) || server.clients.find((c) => server.traffic[c.id]?.endpoint);
        const name = card.querySelector(`[data-name="${online.id}"]`);
        const out = { client: await show(name, 1100), clientName: online.name, server: await show(card.querySelector('h3 .name-link')), serverName: server.name, asked: 0, others: {} };
        out.asked = asked;
        const row = name.closest('li');
        for (const [key, el] of Object.entries({ handshake: row.querySelector('[data-tip="handshake"]'), egress: card.querySelector('[data-tip="egress"]'),
            egressWord: card.querySelector('[data-tip="egress-part"]'), dnsWord: card.querySelector('[data-tip="dns-part"]'),
            graph: card.querySelector('[data-tip="band"]'), city: card.querySelector('.card-place'), from: row.querySelector('[data-cell="place"] > [data-tip="addr"]'),
            publicIp: document.getElementById('refreshIpBtn'), address: row.querySelector('[data-tip="addr"]'), servers: document.querySelector('[data-tip="servers"]'),
            clients: document.querySelector('[data-tip="clients"]'), traffic: document.querySelector('[data-tip="traffic"]'), events: card.querySelector('.card-foot') })) {
            out.others[key] = el && el.getClientRects().length ? await show(el) : 'not here';
        }
        // Their colours: the arrows, the handshake's symbol as in the row.
        const { ServerUi } = window;
        const el = document.createElement('div');
        el.className = 'tip';
        document.body.append(el);
        const colour = (sel, prop) => { const hit = el.querySelector(sel); return hit ? getComputedStyle(hit)[prop] : ''; };
        const hs = row.querySelector('[data-tip="handshake"]');
        el.innerHTML = amneziaApp.handshakeTip(hs);
        out.symbol = !!el.querySelector('.tip-hs svg') && el.querySelector('.tip-hs').dataset.level === ServerUi.handshakeLevel(server.traffic[online.id].latest_handshake_seconds, server.traffic[online.id].active);
        el.innerHTML = amneziaApp.trafficTip();
        out.arrows = new Set(['.arrow-down', '.arrow-up', 'td:nth-child(2)'].map((sel) => colour(sel, 'color'))).size;
        out.numbers = el.querySelectorAll('td.num').length;
        el.remove();
        amneziaApp.getJson = real;
        document.body.dispatchEvent(new PointerEvent('pointermove', { bubbles: true, pointerType: 'mouse', clientX: 2, clientY: 2 }));
        return out;
    });
    check('the tips\' colours: ↓ and ↑ their own, the handshake\'s symbol',
        tips.skipped || (tips.symbol && tips.arrows === 3 && tips.numbers >= 2), tips);
    check('the tips: a client\'s and a server\'s with the last 24 hours, asked for once; every other with its head',
        tips.skipped || (tips.client?.head.startsWith(tips.clientName) && tips.client.graph === 2 && / in 24 h| since /.test(tips.client.text)
            && tips.server?.head.startsWith(tips.serverName) && tips.server.graph === 1 && tips.asked === 1
            && Object.values(tips.others).every((t) => t === 'not here' || (t?.head && !/undefined|NaN|null/.test(t.text)))), tips);

    // Last seen and place from before the server started (the demo's Work laptop): shown as an
    // offline client's, also when the kept handshake is younger than the online threshold.
    const keptSeen = await page.evaluate(() => {
        const { ServerUi } = window;
        const server = (amneziaApp.lastServers || []).find((s) => s.clients.some((c) => c.name === 'Work laptop'));
        if (!server) return { skipped: true };
        const client = server.clients.find((c) => c.name === 'Work laptop');
        const row = document.querySelector(`[data-name="${client.id}"]`).closest('li');
        const cell = (name) => row.querySelector(`[data-cell="${name}"]`);
        const entry = server.traffic[client.id];
        const cells = (traffic) => ServerUi.liveCells({ server, client, clientTraffic: traffic, safe: (v) => amneziaApp.escapeHtml(v ?? ''),
            isClientActiveFromTraffic: (t) => amneziaApp.isClientActiveFromTraffic(t) });
        const quick = cells({ ...entry, latest_handshake_seconds: 40 });
        const handshake = entry.latest_handshake_seconds;
        entry.latest_handshake_seconds = 40;
        const tip = amneziaApp.handshakeTip(row.querySelector('[data-tip="handshake"]'));
        entry.latest_handshake_seconds = handshake;
        return { place: cell('place').textContent.trim(), seen: cell('handshake').textContent.trim(),
            dot: quick.dotTitle, online: quick.online, level: quick.level, spark: quick.spark, tip: tip.replace(/<[^>]*>/g, ' ') };
    });
    check('a client not seen since the server started: its last place and time, and offline however young',
        keptSeen.skipped || (/203\.0\.113\.88/.test(keptSeen.place) && /Berlin/.test(keptSeen.place) && /^9 h \d+ min ago$/.test(keptSeen.seen)
            && keptSeen.dot === 'Offline' && !keptSeen.online && keptSeen.level === 'old' && !keptSeen.spark
            && /Offline: the server has no session of it/.test(keptSeen.tip)), keptSeen);

    {
        // A finger, on a page of its own at an iPad's size: a name, a verdict's pill and a card's
        // last line show their tip on the first tap, which says what the second does; any other
        // control acts at once, and so do a mouse and a keyboard.
        const pad = await browser.newPage();
        await puppeteer.signIn(pad, BASE, USER, PASS);
        pad.on('pageerror', (e) => pageErrors.push(e.message));
        await pad.setViewport({ width: 820, height: 1180, hasTouch: true });
        await pad.goto(BASE + '/', { waitUntil: 'load', timeout: 60000 });
        await pad.waitForFunction(() => document.querySelector('.card-foot .foot-last') && document.querySelector('li[data-client-id]'), { timeout: 15000 });
        const spot = (selector) => pad.evaluate((sel) => {
            const el = [...document.querySelectorAll(sel)].find((x) => x.getClientRects().length);
            if (!el) return null;
            el.scrollIntoView({ block: 'center' });
            const r = el.getBoundingClientRect();
            return { x: r.left + Math.min(r.width / 2, 30), y: r.top + r.height / 2 };
        }, selector);
        const seenAfter = async (act) => {
            await act();
            await wait(350);
            return pad.evaluate(() => {
                const tip = document.getElementById('tip');
                const open = (id) => !document.getElementById(id).hidden;
                return { tip: tip.hidden ? '' : tip.querySelector('.tip-head').textContent.trim(), next: tip.hidden ? '' : tip.querySelector('.tip-next')?.textContent || '',
                    open: [open('drawerRoot') && 'drawer', open('dialogRoot') && 'dialog', open('menu') && 'menu'].filter(Boolean).join() };
            });
        };
        const shut = async () => {
            await pad.evaluate(() => { window.Ui.closeDrawer(); window.Ui.closeDialog(false); window.Ui.closeMenu(); });
            await wait(350);
        };
        const tapAt = (at) => pad.touchscreen.tap(at.x, at.y);
        const twice = {};
        for (const [key, selector, next, opens] of [
            ['server', 'h3 .name-link', 'settings', 'drawer'], ['client', 'li .name-link', 'settings', 'drawer'],
            ['diagnosis', '[data-action="client-diagnosis"][data-tip]', 'evidence', 'dialog'], ['reimport', '[data-tip="reimport"]', 'QR code', 'dialog'],
            ['total', '.band-nums [data-num="down"]', 'Traffic', 'dialog'], ['its date', '.band-since', 'Traffic', 'dialog'],
            ['line', '.card-foot', 'Activity', 'dialog'], ['address in the line', '.card-foot [data-tip="addr"]', 'Activity', 'dialog']]) {
            await wait(400); // the scroll of the one before is over
            const at = await spot(selector);
            if (!at) { twice[key] = 'not here'; continue; }
            await wait(100);
            const first = await seenAfter(() => tapAt(at));
            // A tick between the two: the numbers change under the tip, and it stays.
            await pad.evaluate(() => amneziaApp.drawTraffic());
            const second = await seenAfter(() => tapAt(at));
            twice[key] = first.tip && first.next === `tap again: ${next}` && !first.open && !second.tip && second.open === opens ? 'ok' : { first, second };
            await shut();
        }
        check('a touch: a name, a pill, a total and the last line show their tip first, then act, a tick between them too; an address in the line is the line\'s',
            Object.values(twice).every((v) => v === 'ok' || v === 'not here') && [twice.server, twice.client, twice.line, twice.total, twice['its date']].every((v) => v === 'ok'), twice);

        const once = {};
        const name = 'li .name-link';
        const qr = await spot('li [data-action="client-qr"].btn');
        await wait(100);
        once.qr = (await seenAfter(() => tapAt(qr))).open === 'dialog';
        await shut();
        for (const [key, selector] of [['graph', '[data-band-plot]'], ['rate', '[data-num="rate-down"]']]) {
            const on = await spot(selector);
            await wait(100);
            const opened = await seenAfter(() => tapAt(on));
            once[key] = opened.open === 'dialog' && !opened.tip;
            await shut();
        }
        const dots = await spot('li [data-action="client-menu"]');
        await wait(100);
        once.menu = (await seenAfter(() => tapAt(dots))).open === 'menu';
        const beside = await pad.evaluate((sel) => { const r = document.querySelector(sel).getBoundingClientRect(); return { x: r.left + 10, y: r.top + r.height / 2 }; }, name);
        const overMenu = await seenAfter(() => tapAt(beside)); // the menu goes, the tip shows
        once.menuGoes = !overMenu.open && !!overMenu.next;
        const away2 = await seenAfter(() => pad.touchscreen.tap(4, 600));
        once.elsewhere = !away2.tip && !away2.open;
        await pad.evaluate(() => { window.__probed = 0; amneziaApp.probeServerEgressIp = () => { window.__probed += 1; }; });
        const again = await spot('[data-action="probe-egress"]');
        await wait(100);
        const probed = await seenAfter(() => tapAt(again));
        once.refresh = !probed.tip && await pad.evaluate(() => window.__probed === 1);
        // A finger that scrolls from a name neither opens it nor leaves a tip.
        const from = await spot(name);
        await wait(100);
        const dragged = await seenAfter(async () => {
            const finger = await pad.touchscreen.touchStart(from.x, from.y);
            for (let i = 1; i <= 6; i += 1) { await finger.move(from.x, from.y - i * 25); await wait(16); }
            await finger.end();
        });
        once.scroll = !dragged.tip && !dragged.open;
        await wait(400);
        // After a touch, a mouse's click and Enter still act at once, and a mouse's tip has no hint.
        const at = await spot(name);
        await wait(100);
        await tapAt(at);
        await pad.mouse.move(at.x + 3, at.y);
        await wait(600);
        const rested = await seenAfter(() => pad.mouse.move(at.x + 4, at.y));
        once.mouseTip = !!rested.tip && !rested.next;
        once.mouse = (await seenAfter(() => pad.mouse.click(at.x + 4, at.y))).open === 'drawer';
        await shut();
        const foot = await spot('.card-foot');
        await wait(100);
        await tapAt(foot);
        await pad.focus(name);
        once.keyboard = (await seenAfter(() => pad.keyboard.press('Enter'))).open === 'drawer';
        await shut();
        check('a touch: QR, the graph, a rate, ⋯ and ↻ act at once, a scroll from a name does nothing; a mouse and Enter act at once', Object.values(once).every(Boolean), once);
        // A drawer opens with no field focused (iPadOS shows its keyboard bar for one): it has the
        // focus itself, and Tab goes to its first control.
        const focused = await pad.evaluate(async () => {
            const server = amneziaApp.lastServers[0];
            const out = {};
            for (const [key, open] of Object.entries({ client: () => amneziaApp.showClientParamsModal(server.id, server.clients[0].id),
                server: () => amneziaApp.showServerConfig(server.id), panel: () => amneziaApp.openSettings(),
                add: () => amneziaApp.addClient(server.id), create: () => document.getElementById('showCreateServerBtn').click() })) {
                await open();
                await new Promise((r) => setTimeout(r, 400));
                out[key] = window.Ui.isDrawerOpen() ? document.activeElement.id || document.activeElement.tagName : 'not open';
                if (key !== 'create') window.Ui.closeDrawer();
            }
            return out;
        });
        await pad.keyboard.press('Tab');
        focused.tab = await pad.evaluate(() => document.activeElement !== document.getElementById('drawer') && !!document.activeElement.closest('#drawer'));
        await shut();
        check('a drawer opens with no field focused, and Tab goes into it', focused.tab && ['client', 'server', 'panel', 'add', 'create'].every((k) => focused[k] === 'drawer'), focused);
        await pad.close();
    }

    // Event marks on the traffic graph (2.14): each at its time, those of one transport save
    // together, a picked client's own only while it is picked, none out of the range or from
    // another server; the readout beside a mark says what happened, and a live one is added.
    const marks = await page.evaluate(async () => {
        const pause = (ms) => new Promise((r) => setTimeout(r, ms));
        const out = {};
        const server = amneziaApp.lastServers.find((s) => s.status === 'running' && (s.clients || []).length);
        const client = server.clients[0];
        const { recentActivity: ring } = amneziaApp;
        amneziaApp.showServerTraffic(server.id, '1h');
        await pause(900);
        const view = amneziaApp.trafficView;
        const plot = document.getElementById('trafficPlot');
        const now = view.data.now;
        const event = (seq, name, minutes, of = {}) => ({ seq, ts: new Date((now - minutes * 60) * 1000).toISOString(), kind: 'change',
            event: name, server_id: server.id, server: server.name, client_id: null, client: null, detail: { changes: [] }, ...of });
        const own = { client_id: client.id, client: client.name };
        amneziaApp.recentActivity = [
            event(20, 'client.online', 5, { ...own, kind: 'session' }),
            event(19, 'public_ip.change', 10, { server_id: null, server: null, kind: 'health', detail: { old: '198.51.100.1', new: '198.51.100.2' } }),
            event(18, 'server.start', 20), event(17, 'server.stop', 20.05), event(16, 'server.transport', 20.1),
            event(15, 'server.networking', 25, { server_id: 'other', server: 'other' }),
            event(14, 'client.params', 40, own), event(13, 'client.params', 45, { client_id: 'other', client: 'other' }),
            event(12, 'server.start', 50), event(11, 'server.stop', 70),
        ];
        const shown = () => [...document.querySelectorAll('#trafficPlot [data-traffic-mark]')].map((m) => m.dataset.trafficMark).join('|');
        const at = (seqs) => parseFloat(/** @type {HTMLElement} */ (document.querySelector(`[data-traffic-mark="${seqs}"]`)).style.left);
        const hover = (x) => {
            const box = plot.getBoundingClientRect();
            plot.dispatchEvent(new PointerEvent('pointermove', { clientX: box.left + x, clientY: box.top + 80, bubbles: true, pointerType: 'mouse' }));
            const tip = document.getElementById('trafficTip');
            return tip.hidden ? '' : tip.querySelector('[data-traffic-events]')?.textContent.replace(/\s+/g, ' ') || '';
        };
        amneziaApp.drawTrafficPlot(view);
        out.shown = shown() === '12|16 17 18|19' || shown();
        const [t0, t1] = amneziaApp.trafficSpan(view);
        out.atItsTime = Math.abs(at('12') - ((now - 3000 - t0) / (t1 - t0)) * plot.clientWidth) < 1;
        const badge = document.querySelector('[data-traffic-mark="16 17 18"] .event-badge');
        const holder = document.createElement('div');
        holder.innerHTML = amneziaApp.activityLine(amneziaApp.recentActivity[4]).badge;
        out.badge = badge.outerHTML === holder.innerHTML && badge.getBoundingClientRect().height > 0;
        const words = hover(at('16 17 18') + 3);
        out.readout = /Transport parameters of .+ changed/.test(words) && /stopped/.test(words) && /started/.test(words) && !document.getElementById('trafficTip').hidden;
        out.elsewhere = hover(at('12') + 40) === '' && !document.getElementById('trafficTip').hidden;
        document.querySelector(`[data-traffic-client="${client.id}"]`).click();
        out.picked = shown() === '12|14|16 17 18|19' || shown();
        document.querySelector(`[data-traffic-client="${client.id}"]`).click();
        view.emph = null;
        amneziaApp.noteActivity(event(21, 'server.networking', -0.05));
        out.live = shown() === '12|16 17 18|19|21' && at('21') <= plot.clientWidth || shown();
        // A stopped server's empty hour: the mark still says what it is.
        const data = view.data;
        view.data = { ...data, t: [], clients: {} };
        amneziaApp.drawTrafficPlot(view);
        out.since = /^Kept since \d+ [A-Z][a-z]{2} \d\d:\d\d: /.test(document.getElementById('trafficSince').textContent);
        out.noPoints = /started/.test(hover(at('12'))) && /No data/.test(document.getElementById('trafficTip').textContent) && hover(5) === '';
        view.data = data;
        amneziaApp.drawTrafficPlot(view);
        // Events unticked: no mark and none in the readout, also when opened again; ticked: back.
        const events = () => /** @type {HTMLInputElement} */ (document.getElementById('trafficEvents'));
        const x = at('16 17 18');
        out.onByDefault = events().checked && localStorage.getItem('amnezia_traffic_events') === null;
        events().click();
        out.unticked = shown() === '' && hover(x) === '';
        window.Ui.closeDialog();
        amneziaApp.showServerTraffic(server.id, '1h');
        await pause(900);
        out.remembered = !events().checked && shown() === '';
        events().click();
        out.tickedAgain = shown() !== '' && localStorage.getItem('amnezia_traffic_events') === 'on';
        localStorage.removeItem('amnezia_traffic_events');
        amneziaApp.recentActivity = ring;
        window.Ui.closeDialog();
        return out;
    });
    check('event marks on the traffic graph: at their time, grouped, a picked client\'s, the readout, a live one',
        Object.values(marks).every((v) => v === true), marks);

    // A stopped server: a Start button, its clients folded until their line is pressed.
    const stopped = await page.evaluate(() => {
        const was = amneziaApp.lastServers;
        const server = { ...structuredClone(was.find((s) => (s.clients || []).length)), status: 'stopped', traffic: {} };
        amneziaApp.lastServers = [server];
        amneziaApp.renderServers(amneziaApp.lastServers);
        const fold = () => document.querySelector('[data-action="fold-clients"]');
        const state = () => `${document.querySelectorAll('#serversList li').length}/${fold().getAttribute('aria-expanded')}/${fold().textContent.trim().slice(-4)}`;
        const out = { start: !!document.querySelector('[data-action="start-server"]'), closed: state() };
        fold().click();
        out.open = state();
        out.focus = document.activeElement === fold();
        fold().click();
        out.again = state();
        out.want = server.clients.length;
        amneziaApp.lastServers = was;
        amneziaApp.renderServers(was);
        return out;
    });
    check('a stopped server: Start on its card, its clients folded, shown and folded again', stopped.start && stopped.focus
        && stopped.closed === '0/false/Show' && stopped.open === `${stopped.want}/true/Hide` && stopped.again === '0/false/Show', stopped);
    const names = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const server = amneziaApp.lastServers.find((s) => (s.clients || []).length);
        const client = server.clients[0];
        const opened = async (act) => {
            act();
            await wait(700);
            const seen = `${document.getElementById('drawerTitle').textContent} / ${document.getElementById('d-state')?.dataset.action}`;
            window.Ui.closeDrawer();
            return seen;
        };
        const byMenu = (selector, label) => () => {
            document.querySelector(selector).click();
            const first = document.querySelector('#menu button');
            if (first.textContent === label) first.click();
        };
        return {
            server: [await opened(() => document.querySelector(`h3 [data-name="${server.id}"]`).click()),
                await opened(() => document.querySelector(`.card-act[data-action="server-settings"][data-server="${server.id}"]`).click()), `${server.name} settings / toggle-server`],
            client: [await opened(() => document.querySelector(`[data-name="${client.id}"]`).click()),
                await opened(byMenu(`[data-action="client-menu"][data-client="${client.id}"]`, 'Settings')), `${client.name} / toggle-client`],
        };
    });
    check('a name opens the drawer the card\'s icon or the client\'s ⋯ opens: settings, parameters',
        Object.values(names).every((seen) => seen.every((v) => v === seen[2])), names);
    // Rename swaps the name's button for a field, which fits its column.
    check('Rename from ⋯: a field in the name\'s place, inside its column; Escape puts the name back', await page.evaluate(() => {
        const server = amneziaApp.lastServers.find((s) => (s.clients || []).length);
        const client = server.clients[0];
        document.querySelector(`[data-action="client-menu"][data-client="${client.id}"]`).click();
        [...document.querySelectorAll('#menu button')].find((b) => b.textContent === 'Rename').click();
        const cell = document.querySelector(`li[data-client-id="${client.id}"] .cl-name`);
        const field = cell.querySelector('input');
        const fits = document.activeElement === field && field.offsetWidth >= 100
            && field.getBoundingClientRect().right <= cell.getBoundingClientRect().right + 1;
        field.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
        return fits && cell.querySelector(`[data-name="${client.id}"]`)?.textContent === client.name;
    }));
    // A render that comes by itself (a scheduled IP check) leaves an open field alone, saves
    // nothing, and is made up for when the field closes.
    const held = await page.evaluate(async () => {
        const server = amneziaApp.lastServers.find((s) => (s.clients || []).length);
        const client = server.clients[0];
        const name = () => document.querySelector(`[data-name="${client.id}"]`);
        const saved = [];
        const real = amneziaApp.postJson;
        amneziaApp.postJson = async (url) => { saved.push(url); return {}; };
        const before = name();
        amneziaApp.renameClient(server.id, client.id, before);
        const field = /** @type {HTMLInputElement} */ (document.querySelector('[data-rename]'));
        field.value = 'half a na';
        await amneziaApp.loadServers();
        const kept = field.isConnected && document.activeElement === field && field.value === 'half a na';
        field.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
        amneziaApp.postJson = real;
        return { kept, saved: saved.length, drawn: name() !== before && name().textContent === client.name, waits: amneziaApp.renderWaits };
    });
    check('a render that comes by itself waits for an open rename field', held.kept && !held.saved && held.drawn && !held.waits, held);
    // To re-import names only what a client config holds.
    const reasons = await page.evaluate(() => {
        const server = amneziaApp.lastServers.find((s) => (s.clients || []).length);
        const client = server.clients[0];
        const row = document.querySelector(`li[data-client-id="${client.id}"]`);
        const was = { ring: amneziaApp.recentActivity, host: server.endpoint_host, at: client.config_issued_at, outdated: client.config_outdated };
        const event = (seq, name, detail, of = {}) => ({ seq, ts: new Date().toISOString(), kind: 'change', event: name, detail, ...of });
        const of = { server_id: server.id, server: server.name };
        amneziaApp.recentActivity = [
            event(3, 'public_ip.change', { old: '198.51.100.1', new: '198.51.100.2' }),
            event(2, 'server.networking', { changes: [{ field: 'NAT', old: true, new: false }] }, of),
            event(1, 'server.transport', { changes: [{ field: 'S1', old: 20, new: 30 }] }, of),
        ];
        client.config_issued_at = Date.now() / 1000 - 60;
        const text = (host) => { server.endpoint_host = host; const el = document.createElement('div'); el.innerHTML = amneziaApp.reimportTip(row); return el.textContent; };
        const out = { ip: text(null), host: text('vpn.example.com') };

        // Its row in the Attention box names the newest of them.
        client.config_outdated = true;
        const said = (events, host = null) => {
            amneziaApp.recentActivity = events;
            server.endpoint_host = host;
            amneziaApp.renderAttention();
            const at = [...document.querySelectorAll('#attentionRows .attn-row')]
                .find((el) => el.textContent.includes(`${client.name} on ${server.name}`) && /To re-import/.test(el.textContent));
            return at?.querySelector('.min-w-0').textContent.split(`${client.name} on ${server.name}: `)[1];
        };
        const move = (seq, from, to) => event(seq, 'public_ip.change', { old: from, new: to });
        const transport = event(1, 'server.transport', { changes: [{ field: 'S1', old: 20, new: 30 }] }, of);
        const [a, b, c] = ['198.51.100.1', '198.51.100.2', '198.51.100.3'];
        out.rowIp = said([move(1, a, b)]);
        out.rowMoves = said([move(3, b, c), move(2, a, b), transport]);
        out.rowBack = said([move(3, b, a), move(2, a, b), transport]);
        out.rowHost = said([move(2, a, b), transport], 'vpn.example.com');
        out.rowKeys = said([event(1, 'client.keys', {}, { ...of, client_id: client.id })]);
        out.rowOld = said([{ ...move(1, a, b), ts: '2020-01-02T12:00:00Z' }]);
        client.config_issued_at = Date.parse('2020-01-01T12:00:00Z') / 1000;
        out.rowDay = said([{ ...move(1, a, b), ts: '2020-01-02T12:00:00Z' }]);
        client.config_issued_at = Date.now() / 1000 - 60;
        // One that comes by the stream is named at once.
        said([]);
        amneziaApp.noteActivity(move(1, a, b));
        out.rowLive = document.getElementById('attentionRows').textContent.includes(`public IP changed ${a} → ${b}`);

        amneziaApp.recentActivity = was.ring;
        server.endpoint_host = was.host;
        client.config_issued_at = was.at;
        client.config_outdated = was.outdated;
        amneziaApp.renderAttention();
        return out;
    });
    check('To re-import names what changed in the config, not NAT, nor the public IP beside an endpoint host',
        /public IP/.test(reasons.ip) && /S1/.test(reasons.ip) && /S1/.test(reasons.host) && !/public IP/.test(reasons.host) && !/NAT/.test(reasons.ip + reasons.host), reasons);
    const handed = String.raw`(at|on \d+ \w+) \d\d:\d\d, after its config was handed out`; // "on" when the run crosses midnight
    const says = (row, start, end = '') => new RegExp(`^${start} ${handed}${end}\\.$`).test(row || '');
    check('a To re-import row says why: the public IP from the address handed out to today\'s, or the change that is left',
        says(reasons.rowIp, 'public IP changed 198.51.100.1 → 198.51.100.2')
            && says(reasons.rowMoves, 'public IP changed 198.51.100.1 → 198.51.100.3', ' \\(and 1 more change\\)')
            && says(reasons.rowBack, 'transport parameters changed') && says(reasons.rowHost, 'transport parameters changed')
            && says(reasons.rowKeys, 'it got new keys') && / on 2 Jan \d\d:\d\d, after/.test(reasons.rowDay || '')
            && /^its config changed after it was handed out on /.test(reasons.rowOld || '') && reasons.rowLive, reasons);

    // The short forms (2.12): the name and one choice, a line saying what the rest will be,
    // the rest folded until the server finds an error in it. Real input: a select fires
    // input before change, which once counted as typing over the parameters.
    const shortForm = () => page.evaluate(() => ({
        line: document.getElementById('restLine').textContent,
        open: /** @type {HTMLDetailsElement} */ (document.getElementById('advanced')).open,
        shown: [...document.querySelectorAll('#drawerBody input, #drawerBody select, #drawerBody textarea')]
            .filter((el) => el.checkVisibility()).map((el) => el.id).join(),
    }));
    const setField = (id, value) => page.evaluate((i, v) => {
        const el = document.getElementById(i);
        if (el.type === 'checkbox') el.checked = v; else el.value = v;
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
    }, id, value);
    const host = await page.evaluate(() => {
        const server = amneziaApp.lastServers.find((s) => s.status === 'running' && (s.clients || []).length);
        const { id, name } = server.clients[0];
        return { id: server.id, name: server.name, client: { id, name } };
    });

    await page.evaluate((s) => amneziaApp.addClient(s), host.id);
    await wait(700);
    const addForm = await shortForm();
    check('Add client shows Name and Start from, with a line for the rest', !addForm.open && addForm.shown === 'c-name,c-copyFrom'
        && addForm.line.startsWith(`The rest follows ${host.name}'s defaults: all traffic through the VPN (0.0.0.0/0), `), addForm);
    await page.select('#c-copyFrom', host.client.id);
    const copied = await shortForm();
    await setField('c-Jc', '3');
    await setField('c-allowed_ips', '192.168.1.0/24');
    const typed = await shortForm();
    check('its line follows Start from and what is typed under Advanced', copied.line.includes(`copied from ${host.client.name}: `)
        && typed.line.startsWith('The rest, as set under Advanced: only 192.168.1.0/24 through the VPN, 3 junk packets of '), { copied, typed });
    await wait(900);
    const fine = await shortForm();
    await setField('c-Jmin', '900');
    await wait(900);
    const refused = await shortForm();
    check('Advanced opens by itself on an error in it, not for a missing name', !fine.open && refused.open, { fine: fine.open, refused: refused.open });
    await page.evaluate(() => window.Ui.closeDrawer());

    await page.evaluate((s) => amneziaApp.addClient(s), host.id);
    await wait(500);
    await page.type('#c-name', 'Smoke QR');
    await wait(900);
    await page.click('#drawerPrimary');
    await page.waitForSelector('#qrModal canvas, #qrModal img', { timeout: 8000 }).catch(() => null);
    await wait(700);
    const created = await page.evaluate(async (s) => {
        const title = document.getElementById('dialogTitle')?.textContent;
        const drawer = window.Ui.isDrawerOpen();
        window.Ui.closeDialog();
        await amneziaApp.loadServers();
        const client = amneziaApp.lastServers.find((x) => x.id === s).clients.find((c) => c.name === 'Smoke QR');
        if (client) await amneziaApp.postJson(`/api/servers/${s}/clients/${client.id}`, {}, 'DELETE');
        await amneziaApp.loadServers();
        return { title, drawer, issued: !!client?.config_issued_at };
    }, host.id);
    check('Create client ends at its QR, which counts as handing it out', created.title === 'Smoke QR' && !created.drawer && created.issued, created);

    await page.evaluate(() => amneziaApp.openCreateServerModal());
    await wait(800);
    const newForm = await shortForm();
    check('New server shows Name and Protocol, with a line for the rest', !newForm.open && newForm.shown === 'f-name,t-protocol'
        && /^UDP \d+, subnet [\d./]+, DNS .+, NAT (on|off), LAN (blocked|allowed), new random parameters\. It starts right away\.$/.test(newForm.line), newForm);
    await page.select('#t-protocol', 'AWG 3.1');
    await wait(900);
    const picked = await page.evaluate(() => ['S3', 'S4', 'HeaderProtectionKey'].every((k) => document.getElementById(`t-${k}`).value !== ''));
    const drawn = await shortForm();
    check('picking a protocol draws its parameters', picked && !drawn.open && drawn.line === newForm.line, { picked, drawn });
    await setField('t-DisableCookies', true);
    await setField('f-autostart', false);
    await setField('f-endpoint_host', 'vpn.example.com');
    const switched = await shortForm();
    await setField('t-H1', '5');
    const own = await shortForm();
    check('its line follows the switches, the endpoint host and typed parameters',
        /endpoint host vpn\.example\.com, .*new random parameters, cookies disabled\. It stays stopped until you start it\.$/.test(switched.line)
        && own.line.includes(', your own parameters, '), { switched, own });
    // A private DNS server behind Block LAN (2.14) warns, and the switch takes it back.
    await setField('f-dns', '192.168.1.4');
    const checksText = () => page.evaluate(() => document.getElementById('checks').textContent);
    await page.evaluate(() => { const lan = /** @type {HTMLInputElement} */ (document.getElementById('f-lan')); if (!lan.checked) lan.click(); });
    await wait(900);
    const cutOff = await checksText();
    await page.evaluate(() => document.getElementById('f-lan').click());
    await wait(900);
    const reached = await checksText();
    check('a private DNS server warns while the LAN is blocked', /DNS 192\.168\.1\.4 is a private address/.test(cutOff) && !/192\.168\.1\.4/.test(reached), { cutOff, reached });
    await setField('f-port', await page.evaluate(() => String(amneziaApp.lastServers[0].port)));
    await wait(900);
    check('a port already taken opens its Advanced', (await shortForm()).open);
    await page.evaluate(() => window.Ui.closeDrawer());

    // Slow answers. `slow(pattern, ms…)` holds back each matching request in turn.
    const slow = (pattern, ...delays) => page.evaluate((source, ms) => {
        const { apiFetch } = AmneziaApp.prototype;
        const matches = new RegExp(source);
        amneziaApp.apiFetch = async (url, options) => {
            if (matches.test(url) && ms.length) await new Promise((r) => setTimeout(r, ms.length > 1 ? ms.shift() : ms[0]));
            return apiFetch.call(amneziaApp, url, options);
        };
    }, pattern, delays);
    const field = (id) => page.evaluate((i) => document.getElementById(i).value, id);

    await slow('/api/validate$', 500);
    await page.evaluate(() => amneziaApp.openCreateServerModal());
    await wait(350); // typed late enough that the next check (280 ms on) has not replaced the first
    await setField('f-name', 'Typed at once');
    const neverOpened = [];
    for (let i = 0; i < 8; i += 1) { await wait(200); neverOpened.push((await shortForm()).open); }
    check('Advanced stays closed for a name typed before the first check is back', neverOpened.every((open) => !open), neverOpened);

    await slow('/api/generate$', 700);
    await page.select('#t-protocol', 'AWG 3.1');
    await setField('t-S1', '77');
    await wait(1000);
    const keptTyped = await field('t-S1');
    await page.evaluate(() => window.Ui.closeDrawer());
    await page.evaluate(() => amneziaApp.openCreateServerModal());
    await page.waitForSelector('#f-name');
    await slow('/api/generate$', 800, 50);
    await page.select('#t-protocol', 'AWG 3.1');
    await page.select('#t-protocol', 'AWG 1.5');
    await wait(1200);
    const lastPicked = { h1: await field('t-H1'), line: (await shortForm()).line };
    check('late parameters: a typed value stays, and the last protocol picked wins',
        keptTyped === '77' && /^\d+$/.test(lastPicked.h1) && / new random parameters/.test(lastPicked.line), { keptTyped, lastPicked });
    await page.evaluate(() => window.Ui.closeDrawer());

    await slow('/config-both$', 900);
    await page.evaluate((s) => amneziaApp.addClient(s), host.id);
    await wait(500);
    await page.type('#c-name', 'Smoke late QR');
    await wait(900);
    await page.click('#drawerPrimary');
    await page.waitForFunction(() => !window.Ui.isDrawerOpen(), { timeout: 8000 });
    await page.evaluate((s) => amneziaApp.addClient(s), host.id);
    await wait(1600);
    const notCovered = await page.evaluate(async (s) => {
        const seen = { drawer: window.Ui.isDrawerOpen(), dialog: window.Ui.isDialogOpen(), focus: document.activeElement?.id };
        window.Ui.closeDrawer();
        delete amneziaApp.apiFetch;
        await amneziaApp.loadServers();
        const client = amneziaApp.lastServers.find((x) => x.id === s).clients.find((c) => c.name === 'Smoke late QR');
        await amneziaApp.postJson(`/api/servers/${s}/clients/${client.id}`, {}, 'DELETE');
        await amneziaApp.loadServers();
        return seen;
    }, host.id);
    check('a late QR does not open over the next form', notCovered.drawer && !notCovered.dialog && notCovered.focus === 'drawer', notCovered);

    // AllowedIPs edits arm Save without a warning; an endpoint host counts every
    // client config it changes, without the restart a transport change needs.
    check('AllowedIPs edit arms Save, no warning', await page.evaluate(async () => {
        const server = amneziaApp.lastServers.find((s) => (s.clients || []).length);
        const client = server.clients[0];
        amneziaApp.showClientParamsModal(server.id, client.id);
        await new Promise((r) => setTimeout(r, 700));
        const field = document.getElementById('c-allowed_ips');
        field.value = field.value.includes('::/0') ? '0.0.0.0/0' : '0.0.0.0/0, ::/0';
        field.dispatchEvent(new Event('input', { bubbles: true }));
        await new Promise((r) => setTimeout(r, 900));
        const warned = /IPv6/.test(document.getElementById('checks').textContent);
        const armed = !document.getElementById('drawerPrimary').disabled;
        window.Ui.closeDrawer();
        return armed && !warned;
    }));
    check('switching the protocol re-checks the whole form', await page.evaluate(async () => {
        const server = amneziaApp.lastServers.find((s) => s.protocol === 'AWG 2.0');
        amneziaApp.showServerConfig(server.id);
        await new Promise((r) => setTimeout(r, 900));
        const set = (id, v) => { const el = document.getElementById(id); el.value = v; el.dispatchEvent(new Event('input', { bubbles: true })); };
        const select = document.getElementById('t-protocol');
        select.value = 'AWG 2.0';
        select.dispatchEvent(new Event('change', { bubbles: true }));
        set('t-S4', '1');
        await new Promise((r) => setTimeout(r, 900));
        select.value = 'AWG 3.0';
        select.dispatchEvent(new Event('change', { bubbles: true }));
        await new Promise((r) => setTimeout(r, 900));
        const off = /header protection is off.*S4 \(1\) is below/.test(document.getElementById('checks').textContent);
        await amneziaApp.fillHeaderProtectionKey('t-HeaderProtectionKey');
        await new Promise((r) => setTimeout(r, 900));
        const refused = /S4 must be at least 12/.test(document.getElementById('checks').textContent)
            && document.getElementById('drawerPrimary').disabled;
        window.Ui.closeDrawer();
        return off && refused;
    }));
    // The client forms (2.14.5): what comes from the server on top, read-only; I1-I5 folded with
    // their count, opened by an error in one; what a Save would change marked. A new form says its
    // name is missing without an alert, until one was typed.
    const clientForms = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const el = (id) => /** @type {HTMLInputElement} */ (document.getElementById(id));
        const type = async (field, text) => { el(field).value = text; el(field).dispatchEvent(new Event('input', { bubbles: true })); await wait(700); };
        const packets = () => /** @type {HTMLDetailsElement} */ (document.getElementById('c-packets'));
        const count = () => document.getElementById('c-packetsSet').textContent;
        const marked = () => [...document.querySelectorAll('#drawerBody .is-changed')].map((e) => e.querySelector('input, select, textarea')?.id || e.id || 'summary').join();
        const armed = () => !el('drawerPrimary').disabled;
        const alarmed = () => !!document.querySelector('#checks .callout-red') || !el('drawerStatus').hidden;
        const server = amneziaApp.lastServers.find((s) => (s.clients || []).length);
        const [client] = server.clients;
        const box = () => document.querySelector('#drawerBody .read-only');
        const out = {};
        amneziaApp.showClientParamsModal(server.id, client.id);
        await wait(700);
        const { S1, H1 } = server.transport_params;
        out.fromServer = box().previousElementSibling === document.querySelector('#drawerBody > section') && !box().querySelector('input')
            && box().textContent.includes(`S1=${S1}`) && box().textContent.includes(`H1=${H1}`) && box().textContent.includes(server.protocol)
            && (!server.transport_params.HeaderProtectionKey || !box().textContent.includes(server.transport_params.HeaderProtectionKey));
        const set = ['I1', 'I2', 'I3', 'I4', 'I5'].filter((k) => (client.client_params || {})[k]).length;
        out.folded = !packets().open && count() === (set ? `optional · ${set} set` : 'optional') && !marked() && !armed();
        const jc = el('c-Jc').value;
        await type('c-Jc', String((Number(jc) % 9) + 1));
        out.marked = marked() === 'c-Jc' && armed();
        await type('c-Jc', jc);
        out.typedBack = !marked() && !armed();
        const i1 = el('c-I1').value;
        await type('c-I1', '<zz 1>');
        out.opens = packets().open && /I1/.test(el('checks').textContent) && marked() === 'summary,c-I1' && !armed();
        await type('c-I1', '<r 16>');
        out.counts = count() === `optional · ${Math.max(set, 1)} set`;
        await type('c-I1', i1);
        const profile = el('c-iProfile');
        profile.value = 'dns';
        profile.dispatchEvent(new Event('change', { bubbles: true }));
        await wait(700);
        out.tools = !marked() && !armed();
        window.Ui.closeDrawer();

        for (const [form, open, field] of [['add', () => amneziaApp.addClient(server.id), 'c-name'], ['new', () => amneziaApp.openCreateServerModal(), 'f-name']]) {
            await open();
            await wait(700);
            const said = /name/.test(el('checks').textContent) && !alarmed() && !armed();
            await type(field, 'Smoke');
            const named = armed() && !alarmed() && !marked();
            await type(field, '');
            out[form] = said && named && alarmed() && !armed();
            window.Ui.closeDrawer();
        }
        return out;
    });
    check('the client forms: the server\'s values on top, I1-I5 folded and counted, an error in one opens them, a missing name said quietly at first',
        Object.values(clientForms).every(Boolean), clientForms);
    // A server that does not come up is no "created and started", nor "saved".
    const downAfter = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const el = (id) => /** @type {HTMLInputElement} */ (document.getElementById(id));
        const { postJson, showTempMessage } = amneziaApp;
        const said = [];
        const answers = [
            [/\/api\/servers$/, { name: 'Smoke', status: 'stopped' }],
            [/transport-params$/, { was_running: true, restarted: false }],
        ];
        amneziaApp.postJson = (url, ...rest) => {
            const found = answers.find(([match]) => match.test(url));
            return found ? Promise.resolve(found[1]) : postJson.call(amneziaApp, url, ...rest);
        };
        amneziaApp.showTempMessage = (text, kind) => { said.push(`${kind}: ${text}`); };
        const type = async (field, text) => { el(field).value = text; el(field).dispatchEvent(new Event('input', { bubbles: true })); await wait(700); };
        await amneziaApp.openCreateServerModal();
        await wait(700);
        await type('f-name', 'Smoke');
        el('drawerForm').requestSubmit();
        await wait(900);
        await amneziaApp.showServerConfig(amneziaApp.lastServers.find((s) => s.status === 'running').id);
        await wait(700);
        await type('t-S1', String(Number(el('t-S1').value) + 1));
        el('drawerForm').requestSubmit();
        await wait(900);
        const closed = !window.Ui.isDrawerOpen();
        window.Ui.closeDrawer();
        delete amneziaApp.postJson;
        delete amneziaApp.showTempMessage;
        return { said, closed };
    });
    check('a server that does not start after Create or Save is said to be down', downAfter.closed && downAfter.said.length === 2
        && /^error: Smoke was created but did not start/.test(downAfter.said[0]) && /^error: .* saved, but it did not restart/.test(downAfter.said[1]), downAfter);
    // What a review of 2.14.5 found in the forms: a Save that fails half way, a switch answered
    // after its drawer was opened again, Create pressed twice, a check without an answer.
    const formFaults = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const el = (id) => /** @type {HTMLInputElement} */ (document.getElementById(id));
        const { postJson } = amneziaApp;
        const stub = (match, answer) => { amneziaApp.postJson = (url, ...rest) => (match.test(url) ? answer(url, ...rest) : postJson.call(amneziaApp, url, ...rest)); };
        const type = async (field, text) => { el(field).value = text; el(field).dispatchEvent(new Event('input', { bubbles: true })); await wait(700); };
        const marked = () => [...document.querySelectorAll('#drawerBody .is-changed')].map((e) => e.querySelector('input, select, textarea')?.id || e.id || 'summary').join();
        const armed = () => !el('drawerPrimary').disabled;
        const find = (id) => amneziaApp.lastServers.find((s) => s.id === id);
        const { id } = amneziaApp.lastServers.find((s) => s.status === 'running' && (s.clients || []).length);
        const dns = find(id).dns.join(', ');
        const nat = find(id).enable_nat;
        const out = {};

        await amneziaApp.showServerConfig(id);
        await wait(700);
        await type('s-dns', '192.0.2.77');
        await type('t-S1', String(Number(el('t-S1').value) + 1));
        stub(/transport-params$/, () => Promise.reject(new Error('no, said the test')));
        el('drawerForm').requestSubmit();
        await wait(1500);
        out.halfSaved = window.Ui.isDrawerOpen() && marked() === 't-S1' && armed() && find(id).dns.join() === '192.0.2.77';
        await type('s-dns', dns);
        out.halfBack = marked() === 's-dns,t-S1';
        window.Ui.closeDrawer();
        delete amneziaApp.postJson;
        await postJson.call(amneziaApp, `/api/servers/${id}/dns`, { dns });

        let release;
        stub(/networking$/, async (...args) => { await new Promise((r) => { release = r; }); return postJson.apply(amneziaApp, args); });
        await amneziaApp.showServerConfig(id);
        await wait(500);
        el('s-nat').click();
        await wait(100);
        window.Ui.closeDrawer();
        await amneziaApp.showServerConfig(id);
        await wait(500);
        out.onItsWay = el('s-nat').disabled && el('s-nat').checked === !nat;
        release();
        await wait(900);
        delete amneziaApp.postJson;
        out.answered = !el('s-nat').disabled && el('s-nat').checked === !nat && find(id).enable_nat === !nat;
        el('s-nat').click();
        await wait(900);
        out.natBack = find(id).enable_nat === nat;
        // 08 is 8, and a list is the same whatever its spaces: neither purple nor a change.
        const s1 = el('t-S1').value;
        await type('t-S1', `0${s1}`);
        await type('s-dns', dns.split(', ').join(' ,'));
        out.same = !marked() && !armed();
        stub(/validate$/, () => Promise.reject(new Error('no, said the test')));
        await type('t-S1', String(Number(s1) + 1));
        out.uncheckedEdit = armed() && /Could not check the form/.test(el('checks').textContent);
        window.Ui.closeDrawer();
        await amneziaApp.openCreateServerModal();
        await wait(700);
        out.uncheckedNew = !!document.querySelector('#checks .callout-red') && !el('drawerStatus').hidden;
        window.Ui.closeDrawer();
        delete amneziaApp.postJson;

        let created = 0;
        stub(/\/clients$/, async () => { created += 1; await wait(500); throw new Error('no, said the test'); });
        amneziaApp.addClient(id);
        await wait(500);
        await type('c-name', 'Twice');
        el('drawerPrimary').click();
        await wait(250);
        el('drawerPrimary').disabled = false; // as the check that ends just before the save did
        el('drawerPrimary').click();
        await wait(1200);
        out.once = created === 1 && armed();
        window.Ui.closeDrawer();
        delete amneziaApp.postJson;
        await amneziaApp.loadServers();
        return out;
    });
    check('a Save that fails half way keeps what it saved, a switch follows its answer into a reopened drawer, Create goes once, no answer is no fault',
        Object.values(formFaults).every(Boolean), formFaults);
    // The Overview's facts are whole on narrow phones, the longest subnet and a busy server's count.
    const factsFit = [];
    for (const width of [320, 360, 375, 390]) {
        await page.setViewport({ width, height: 800 });
        factsFit.push(await page.evaluate(async (w) => {
            const info = await amneziaApp.getJson(`/api/servers/${amneziaApp.lastServers[0].id}/info`);
            amneziaApp.openServerSettings({ ...info, port: 51820, subnet: '192.168.100.0/24', server_ip: '192.168.100.1', clients_count: 120 });
            await new Promise((r) => setTimeout(r, 200));
            const cut = [...document.querySelectorAll('#drawerBody dl dd')].slice(0, 5).filter((dd) => dd.scrollWidth > dd.clientWidth).map((dd) => dd.textContent);
            window.Ui.closeDrawer();
            return `${w}: ${cut.join() || 'whole'}`;
        }, width));
    }
    await page.setViewport({ width: 1280, height: 1000 });
    check('the Overview cuts nothing off on narrow phones', factsFit.every((line) => / whole$/.test(line)), factsFit);
    check('an endpoint host previews its re-imports without a restart', await page.evaluate(async () => {
        const server = amneziaApp.lastServers.find((s) => s.status === 'running' && (s.clients || []).length);
        amneziaApp.showServerConfig(server.id);
        await new Promise((r) => setTimeout(r, 900));
        const host = document.getElementById('s-endpoint_host');
        host.value = 'vpn.example.com';
        host.dispatchEvent(new Event('input', { bubbles: true }));
        await new Promise((r) => setTimeout(r, 900));
        const impact = document.getElementById('impact').textContent;
        window.Ui.closeDrawer();
        return /client config/.test(impact) && !/restarts/.test(impact);
    }));
    // The server drawer (2.14.5): NAT, Block LAN and the analyzer save themselves and go back when
    // refused, with what is typed below them kept; the DNS is checked against Block LAN as it is,
    // and one Save takes it with the endpoint host. What a Save would change is marked.
    const serverDrawer = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const el = (id) => /** @type {HTMLInputElement} */ (document.getElementById(id));
        const { postJson } = amneziaApp;
        const find = (id) => amneziaApp.lastServers.find((s) => s.id === id);
        const { id } = amneziaApp.lastServers.find((s) => s.status === 'running' && (s.clients || []).length);
        const before = structuredClone(find(id));
        const type = async (field, text) => { el(field).value = text; el(field).dispatchEvent(new Event('input', { bubbles: true })); await wait(700); };
        const checks = () => el('checks').textContent;
        const armed = () => !el('drawerPrimary').disabled;
        const marked = () => [...document.querySelectorAll('#drawerBody .is-changed')].map((e) => e.querySelector('input, select, textarea')?.id || e.id || 'summary').join();
        const flip = async (field) => { el(field).focus(); el(field).click(); await wait(900); };
        const dns = before.dns.join(', ');
        const out = {};
        await amneziaApp.showServerConfig(id);
        await wait(700);
        out.order = [...document.querySelectorAll('#drawerBody h3')].map((h) => h.textContent).join() === 'Status,Overview,Networking,Endpoint and DNS,Protocol and transport';
        out.opens = el('s-dns').value === dns && !armed() && !marked();
        if (!before.block_lan_cidrs) await flip('s-lan');
        await type('s-dns', '192.168.77.53');
        out.cutOff = /192\.168\.77\.53 is a private address/.test(checks()) && armed() && marked() === 's-dns' && !/restarts/.test(el('impact').textContent);
        await flip('s-lan');
        out.lanSaves = find(id).block_lan_cidrs === false && !/private address/.test(checks()) && el('s-dns').value === '192.168.77.53'
            && marked() === 's-dns' && document.activeElement === el('s-lan') && find(id).dns.join(', ') === dns;
        amneziaApp.postJson = (url, ...rest) => (/networking$/.test(url) ? Promise.reject(new Error('no, said the test')) : postJson.call(amneziaApp, url, ...rest));
        await flip('s-nat');
        delete amneziaApp.postJson;
        out.refused = el('s-nat').checked === before.enable_nat && !el('s-nat').disabled && /no, said the test/.test(el('toasts').textContent);
        if (before.block_lan_cidrs) await flip('s-lan');
        await type('s-dns', '');
        out.empty = /at least one DNS server/.test(checks()) && !armed();
        await type('s-dns', 'dns.example');
        out.name = /Invalid DNS server IP/.test(checks()) && !armed();
        await type('s-dns', dns);
        out.typedBack = !armed() && !marked();
        await type('s-dns', '192.0.2.53, 192.0.2.54');
        const host = el('s-endpoint_host').value;
        await type('s-endpoint_host', 'dns.vpn.example');
        el('drawerForm').requestSubmit();
        await wait(1200);
        out.saved = !window.Ui.isDrawerOpen() && find(id).dns.join() === '192.0.2.53,192.0.2.54' && find(id).endpoint_host === 'dns.vpn.example' && find(id).status === 'running';
        const told = amneziaApp.recentActivity.find((e) => e.event === 'server.dns' && e.server_id === id);
        const [, , title, detail] = told ? amneziaApp.activityText(told) : [];
        out.told = /^DNS of .+ changed$/.test((title || '').replace(/<[^>]+>/g, '')) && /192\.0\.2\.53, 192\.0\.2\.54/.test(detail);
        const client = find(id).clients.find((c) => c.config_outdated);
        out.why = !client || amneziaApp.reimportChanges(find(id), client).some((e) => e.event === 'server.dns');

        await amneziaApp.showServerConfig(id);
        await wait(700);
        el('t-S1').closest('section').querySelector('[data-action="randomize"]').click();
        await wait(900);
        out.randomized = marked().includes('t-H1') && !marked().includes('t-protocol') && /restarts/.test(el('impact').textContent);
        window.Ui.closeDrawer();
        // As it was, for the checks that follow.
        await postJson.call(amneziaApp, `/api/servers/${id}/dns`, { dns });
        await postJson.call(amneziaApp, `/api/servers/${id}/endpoint-host`, { endpoint_host: host });
        await amneziaApp.loadServers();
        out.back = find(id).dns.join(', ') === dns && find(id).block_lan_cidrs === before.block_lan_cidrs && find(id).endpoint_host === before.endpoint_host;
        return out;
    });
    check('the server drawer: switches that save themselves, the DNS with the endpoint host in one Save, and what a Save would change marked',
        Object.values(serverDrawer).every(Boolean), serverDrawer);

    // Panel settings (2.14.5): rows without a Save. What the environment pins is read-only.
    // The sign-in is the user name and Change password, which opens its own dialog; there the
    // credential's fields follow `access` (NGINX_USER / NGINX_PASSWORD), not `sources`: with
    // both variables set, the current password is read-only too.
    const settingsPinned = await page.evaluate(async () => {
        const data = await amneziaApp.getJson('/api/settings');
        await amneziaApp.openSettings();
        await new Promise((r) => setTimeout(r, 800));
        const pin = (k) => data.sources[k] === 'env';
        // The bot's rows and the monitor's switch are checked below.
        const disabled = [...document.querySelectorAll('#drawerBody :is(input, select):disabled')].map((e) => e.id)
            .filter((id) => !['s-monitor', 's-telegram_events'].includes(id)).sort();
        const pinned = [...['awg_log_level', 'log_level', 'ip_check', 'geoip'].filter(pin).map((k) => `s-${k}`), ...(pin('telegram_events') ? ['s-telegram'] : [])].sort();
        const proxies = !document.getElementById('s-trusted_proxies-change') === pin('trusted_proxies');
        const noSave = !document.getElementById('drawerFoot').getClientRects().length && amneziaApp.drawerCtx === null;
        const a = data.access;
        const button = document.querySelector('#drawerBody [data-action="change-password"]');
        const drawer = document.getElementById('s-user-name')?.textContent === a.user && button.disabled === !a.editable;
        let dialog = !a.editable; // nothing to change: the button is off and opens nothing
        if (a.editable) {
            button.click();
            await new Promise((r) => setTimeout(r, 800));
            const off = (id) => document.getElementById(id)?.disabled;
            dialog = off('pw-current') === false && off('pw-user') === (a.user_source === 'env')
                && off('pw-password') === (a.password_source === 'env') && document.getElementById('pwSave').disabled;
            window.Ui.closeDialog();
        }
        return { disabled, pinned, proxies, noSave, drawer, dialog };
    });
    check('⚙ has no Save, exactly the env-pinned settings are read-only, and the sign-in opens the password dialog',
        JSON.stringify(settingsPinned.disabled) === JSON.stringify(settingsPinned.pinned) && settingsPinned.proxies && settingsPinned.noSave
            && settingsPinned.drawer && settingsPinned.dialog, settingsPinned);
    // The password dialog checks as typed: the repeat here, the length on the server.
    const passwordChecks = await page.evaluate(async () => {
        const data = await amneziaApp.getJson('/api/settings');
        if (data.access.password_source === 'env') return 'pinned';
        await amneziaApp.openPasswordDialog();
        await new Promise((r) => setTimeout(r, 500));
        const type = async (id, v) => {
            const el = document.getElementById(id);
            el.value = v;
            el.dispatchEvent(new Event('input', { bubbles: true }));
            await new Promise((r) => setTimeout(r, 700));
        };
        await type('pw-current', 'whatever');
        await type('pw-password', 'short');
        await type('pw-password2', 'short');
        const tooShort = document.getElementById('pwChecks').textContent;
        await type('pw-password2', 'shorter');
        const differ = document.getElementById('pwChecks').textContent;
        const saveOff = document.getElementById('pwSave').disabled;
        window.Ui.closeDialog();
        return /at least 8/.test(tooShort) && /differ/.test(differ) && saveOff ? 'checked' : JSON.stringify({ tooShort, differ, saveOff });
    });
    check('the password dialog checks the length (server) and the repeat as typed, and holds Save', ['checked', 'pinned'].includes(passwordChecks), passwordChecks);
    // A list and a switch save themselves: the key alone is sent, the drawer stays, the control
    // keeps the focus. Two in one section at once both hold; a refused one goes back.
    const settingsSaved = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const el = (id) => /** @type {HTMLInputElement} */ (document.getElementById(id));
        await amneziaApp.openSettings();
        await wait(500);
        if (['s-log_level', 's-ip_check', 's-geoip'].some((id) => el(id).disabled)) return { skipped: true };
        const stored = async (k) => (await amneziaApp.getJson('/api/settings')).values[k];
        const pick = (id, value) => { el(id).focus(); el(id).value = value; el(id).dispatchEvent(new Event('change', { bubbles: true })); };
        const { postJson } = amneziaApp;
        const sent = [];
        amneziaApp.postJson = (url, body, ...rest) => { if (url === '/api/settings') sent.push(body); return postJson.call(amneziaApp, url, body, ...rest); };
        const seen = {};
        const level = el('s-log_level').value;
        const other = level === 'WARNING' ? 'INFO' : 'WARNING';
        pick('s-log_level', other);
        seen.waits = el('s-log_level').disabled;
        await wait(700);
        seen.saved = await stored('log_level') === other && JSON.stringify(sent) === JSON.stringify([{ settings: { log_level: other } }]);
        seen.stays = window.Ui.isDrawerOpen() && !el('s-log_level').disabled && el('s-log_level').value === other && document.activeElement === el('s-log_level');
        const every = el('s-ip_check').value;
        const geoip = el('s-geoip').checked;
        pick('s-ip_check', every === '1h' ? '12h' : '1h');
        el('s-geoip').click();
        await wait(900);
        seen.both = await stored('ip_check') === el('s-ip_check').value && el('s-ip_check').value !== every && await stored('geoip') === !geoip && el('s-geoip').checked === !geoip;
        el('s-geoip').click();
        await wait(500);
        pick('s-ip_check', every);
        await wait(700);
        amneziaApp.postJson = (url, ...rest) => (url === '/api/settings' ? Promise.reject(new Error('no, said the test')) : postJson.call(amneziaApp, url, ...rest));
        pick('s-log_level', level);
        await wait(300);
        el('s-geoip').click();
        await wait(300);
        seen.refused = el('s-log_level').value === other && !el('s-log_level').disabled && el('s-geoip').checked === geoip && /no, said the test/.test(document.getElementById('toasts').textContent);
        delete amneziaApp.postJson;
        pick('s-log_level', level);
        await wait(700);
        seen.back = await stored('log_level') === level && await stored('ip_check') === every;
        window.Ui.closeDrawer();
        return seen;
    });
    check('⚙ a list and a switch save themselves, keep the focus, hold two at once, and go back when refused',
        settingsSaved.skipped || Object.values(settingsSaved).every(Boolean), settingsSaved);
    // What the review found in ⚙: a save without an answer, the restart question over an open
    // dialog, the keys on a closed list, a double click, the focus after a redraw.
    const settingsFaults = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const el = (id) => /** @type {HTMLInputElement} */ (document.getElementById(id));
        await amneziaApp.openSettings();
        await wait(500);
        if (!el('s-trusted_proxies-change') || !el('s-geoip_provider-change') || ['s-log_level', 's-ip_check'].some((id) => el(id).disabled)) {
            window.Ui.closeDrawer();
            return { skipped: true };
        }
        const { postJson, apiFetch } = amneziaApp;
        const pick = (id, value, keyed = false) => {
            el(id).focus();
            el(id).dispatchEvent(new (keyed ? KeyboardEvent : PointerEvent)(keyed ? 'keydown' : 'pointerdown', { bubbles: true }));
            el(id).value = value;
            el(id).dispatchEvent(new Event('change', { bubbles: true }));
        };
        const level = el('s-log_level').value;
        const every = el('s-ip_check').value;
        const out = {};
        let sent = [];
        const record = () => { sent = []; amneziaApp.postJson = (url, body, ...rest) => { if (url === '/api/settings') sent.push(JSON.stringify(body.settings)); return postJson.call(amneziaApp, url, body, ...rest); }; };

        // Arrow keys step a closed list: one save, of where they stopped; at once when it is left.
        record();
        ['off', '15m', '30m'].forEach((v) => pick('s-ip_check', v, true));
        await wait(300);
        out.keysWait = !sent.length && !el('s-ip_check').disabled;
        await wait(1100);
        out.keysOnce = sent.join() === '{"ip_check":"30m"}';
        pick('s-ip_check', '1h', true);
        window.Ui.closeDrawer();
        await wait(500);
        out.keysOnClose = sent.at(-1) === '{"ip_check":"1h"}';
        await amneziaApp.openSettings();
        await wait(400);
        pick('s-ip_check', '15m', true);
        pick('s-ip_check', '1h', true);
        await wait(1000);
        out.keysBack = sent.length === 2; // where it was: nothing to save

        // A request that never ends is given up, says so, and the next save goes through.
        const limit = window.FormUi.SAVE_LIMIT;
        window.FormUi.SAVE_LIMIT = 600;
        let hang = true;
        amneziaApp.apiFetch = (url, init) => {
            if (url !== '/api/settings' || init?.method !== 'POST' || !hang) return apiFetch.call(amneziaApp, url, init);
            hang = false;
            return new Promise((_, reject) => { init.signal.addEventListener('abort', () => reject(init.signal.reason)); });
        };
        pick('s-log_level', level === 'WARNING' ? 'INFO' : 'WARNING');
        pick('s-ip_check', every);
        await wait(1600);
        out.givenUp = /did not answer in time/.test(el('toasts').textContent) && el('s-log_level').value === level && !el('s-log_level').disabled;
        out.nextSaved = (await amneziaApp.getJson('/api/settings')).values.ip_check === every;
        delete amneziaApp.apiFetch;
        window.FormUi.SAVE_LIMIT = limit;

        // The answer comes while a dialog is open: its section is drawn again under it, and the
        // restart question waits. The focus finds the button again.
        let release;
        amneziaApp.postJson = async (url, ...rest) => {
            const saved = await postJson.call(amneziaApp, url, ...rest);
            if (url !== '/api/settings') return saved;
            await new Promise((r) => { release = r; });
            return { ...saved, restart_needed: 1 };
        };
        pick('s-ip_check', every === '1h' ? '12h' : '1h');
        await wait(300);
        const opener = el('s-geoip_provider-change');
        opener.focus();
        opener.click();
        el('s-geoip_provider').value = 'https://typed.example';
        release();
        await wait(500);
        out.asksLater = el('s-geoip_provider')?.value === 'https://typed.example' && !opener.isConnected;
        document.querySelector('#dialog [data-discard]').click(); // Cancel: Escape would ask about what is typed
        await wait(300);
        out.asksThen = /Restart 1 running server now/.test(el('ask').textContent);
        delete amneziaApp.postJson;
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
        await wait(200);
        out.focusBack = document.activeElement === el('s-geoip_provider-change');
        pick('s-ip_check', every);
        await wait(700);

        // The second click of a double one falls on the overlay of the dialog the first opened.
        el('s-trusted_proxies-change').click();
        const overlay = document.querySelector('.dialog-overlay');
        overlay.dispatchEvent(new MouseEvent('click', { bubbles: true, detail: 2 }));
        out.doubleClick = window.Ui.isDialogOpen();
        overlay.dispatchEvent(new MouseEvent('click', { bubbles: true, detail: 1 }));
        out.oneClick = !window.Ui.isDialogOpen();
        const values = (await amneziaApp.getJson('/api/settings')).values;
        out.asBefore = values.log_level === level && values.ip_check === every;
        window.Ui.closeDrawer();
        return out;
    });
    check('⚙ keys on a list save once, a save without an answer is given up, the restart question waits for a dialog, a double click opens it',
        settingsFaults.skipped || Object.values(settingsFaults).every(Boolean), settingsFaults);
    // Trusted proxies (2.7.2), in a dialog: checked by the server as typed, saved normalized.
    const proxiesSaved = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        await amneziaApp.openSettings();
        await wait(500);
        const button = document.getElementById('s-trusted_proxies-change');
        if (!button) return 'pinned';
        button.focus(); // as a real click does
        button.click();
        const type = async (text) => {
            const field = /** @type {HTMLInputElement} */ (document.getElementById('s-trusted_proxies'));
            field.value = text;
            field.dispatchEvent(new Event('input', { bubbles: true }));
            await wait(800);
        };
        const held = () => /** @type {HTMLButtonElement} */ (document.getElementById('setSave')).disabled;
        if (!held()) return 'Save is armed with nothing changed';
        await type('0.0.0.0/0');
        if (!held()) return 'a /0 armed Save';
        if (!/every address/.test(document.getElementById('setChecks').textContent)) return 'no error for a /0';
        // Closed right after a key: its check finds no field, and says nothing.
        /** @type {HTMLInputElement} */ (document.getElementById('s-trusted_proxies')).dispatchEvent(new Event('input', { bubbles: true }));
        window.Ui.closeDialog();
        await wait(500);
        button.focus();
        button.click();
        await type('192.0.2.10/32, 198.51.100.0/24');
        if (held()) return `save not armed: ${document.getElementById('setChecks').textContent}`;
        /** @type {HTMLFormElement} */ (document.getElementById('setForm')).requestSubmit();
        await wait(800);
        if (window.Ui.isDialogOpen() || !window.Ui.isDrawerOpen()) return 'the dialog is still there, or the drawer is gone';
        if (document.activeElement.id !== 's-trusted_proxies-change') return `the focus is on ${document.activeElement.id || document.activeElement.tagName}`;
        const row = document.getElementById('settings-access').textContent;
        const saved = await amneziaApp.getJson('/api/settings');
        return saved.values.trusted_proxies === '192.0.2.10, 198.51.100.0/24' && row.includes(saved.values.trusted_proxies) ? 'saved' : `stored ${saved.values.trusted_proxies}`;
    });
    check('trusted proxies: a /0 is refused as typed, a list is saved normalized and shown on its row', ['saved', 'pinned'].includes(proxiesSaved), proxiesSaved);
    // The monitor sign-in (2.11): switching on opens its dialog, which checks as typed,
    // and Cancel leaves it off; off asks first, and Cancel leaves it on. smoke_signin.js
    // saves both. MONITOR_PASSWORD makes the switch read-only.
    const monitorSwitch = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        await amneziaApp.openSettings();
        await wait(600);
        const { monitor } = (await amneziaApp.getJson('/api/settings')).access;
        const box = document.getElementById('s-monitor');
        if (!box || box.checked !== monitor.enabled || box.disabled !== monitor.pinned) return 'the switch does not show the state';
        if (monitor.pinned) { window.Ui.closeDrawer(); return 'ok'; }
        amneziaApp.refreshMonitor({ enabled: true, pinned: false });
        document.getElementById('s-monitor').click();
        await wait(600);
        const asks = /Switch the monitor sign-in off/.test(document.body.innerText);
        window.Ui.closeDialog();
        await wait(300);
        const stillOn = document.getElementById('s-monitor').checked;
        amneziaApp.refreshMonitor({ enabled: false, pinned: false });
        document.getElementById('s-monitor').click();
        await wait(800);
        const text = () => document.getElementById('monChecks').textContent;
        const held = () => document.getElementById('monSave').disabled;
        const type = async (id, v) => {
            const el = document.getElementById(id);
            el.value = v;
            el.dispatchEvent(new Event('input', { bubbles: true }));
            await wait(700);
        };
        await type('mon-password', 'short');
        const tooShort = /at least 8/.test(text());
        await type('mon-password', 'plum-harbor-tuesday');
        await type('mon-password2', 'plum-harbor-tuesdya');
        const differ = /differ/.test(text());
        await type('mon-password2', 'plum-harbor-tuesday');
        const needsOwn = held();
        await type('mon-current', 'whatever');
        const armed = !held();
        window.Ui.closeDialog();
        const stillOff = !document.getElementById('s-monitor').checked;
        window.Ui.closeDrawer();
        const seen = { asks, stillOn, tooShort, differ, needsOwn, armed, stillOff };
        return Object.values(seen).every(Boolean) ? 'ok' : JSON.stringify(seen);
    });
    check('the monitor switch: on opens its password dialog (checked as typed), off asks, Cancel changes nothing', monitorSwitch === 'ok', monitorSwitch);
    // Telegram (2.14; rows and a dialog since 2.14.5): on without a bot opens its dialog, and the
    // switch moves once that is saved. Test needs a token and offers the chats that wrote to the
    // bot. The token never comes back to the page. Off keeps the bot; Remove bot asks. What would
    // send (the level, Test) is stubbed, so nothing goes anywhere.
    const telegram = await page.evaluate(async () => {
        const pause = (ms) => new Promise((r) => setTimeout(r, ms));
        const token = '123456789:AAE-smoke_test_tokenABCDEFGHIJKLMNOPQ';
        const el = (id) => /** @type {HTMLInputElement} */ (document.getElementById(id));
        const type = async (id, text) => {
            el(id).value = text;
            el(id).dispatchEvent(new Event('input', { bubbles: true }));
            await pause(800);
        };
        const armed = () => !el('setSave').disabled;
        const press = async (where, action) => { document.querySelector(`${where} [data-action="${action}"]`).click(); await pause(400); };
        const turn = async () => { el('s-telegram').click(); await pause(700); };
        const confirmed = async () => { document.querySelector('#ask [data-confirm]').click(); await pause(700); };
        await amneziaApp.openSettings();
        await pause(500);
        const before = await amneziaApp.getJson('/api/settings');
        if (before.secrets.telegram_token || ['token', 'chat', 'events'].some((k) => before.sources[`telegram_${k}`] === 'env')) {
            window.Ui.closeDrawer();
            return { skipped: true };
        }
        const out = {};
        const { postJson } = amneziaApp;
        const asked = [];
        const sent = [];
        let answer = { ok: true, error: null, chats: [{ id: '-100555', name: '<b>Home</b>', type: 'group' }] };
        // The level the page asked for is what it is told; the server keeps `off`.
        let level = before.values.telegram_events;
        amneziaApp.postJson = async (url, body, ...rest) => {
            if (/telegram-test$/.test(url) && (body.token || body.token === undefined && amneziaApp.settings.secrets.telegram_token)) { asked.push(body); return answer; }
            if (url !== '/api/settings') return postJson.call(amneziaApp, url, body, ...rest);
            sent.push(body.settings);
            level = body.settings.telegram_events ?? level;
            const saved = await postJson.call(amneziaApp, url, { settings: { ...body.settings, telegram_events: 'off' } }, ...rest);
            saved.values.telegram_events = level;
            return saved;
        };
        out.off = !el('s-telegram').checked && !el('s-telegram_events') && !el('s-telegram-status');
        await turn();
        out.asks = window.Ui.isDialogOpen() && !el('s-telegram').checked && el('s-telegram_token').type === 'password' && el('s-telegram_token').value === ''
            && document.activeElement === el('s-telegram_token') && !armed() && /without a bot token/.test(el('setChecks').textContent)
            && !document.querySelector('#dialog [data-action="telegram-remove"]');
        await press('#dialog', 'telegram-test');
        out.needsToken = /token first/.test(el('s-telegram-test-typed').textContent);
        await type('s-telegram_chat', 'my chat');
        out.badChat = !armed() && /a number/.test(el('setChecks').textContent);
        await type('s-telegram_chat', '');
        await type('s-telegram_token', token);
        out.needsChat = !armed() && /Nothing is sent without a chat/.test(el('setChecks').textContent);
        await press('#dialog', 'telegram-test');
        out.chats = /<b>Home<\/b>/.test(el('s-telegram-test-typed').textContent) && asked[0].token === token && asked[0].chat === '';
        await press('#dialog', 'telegram-chat');
        await pause(500);
        out.picked = el('s-telegram_chat').value === '-100555' && armed();
        answer = { ok: false, error: 'Forbidden: bot was blocked by the user', chats: null };
        await press('#dialog', 'telegram-test');
        out.refused = /bot was blocked/.test(el('s-telegram-test-typed').textContent) && asked[1].chat === '-100555';
        window.Ui.closeDialog();
        out.cancelled = !el('s-telegram').checked && !sent.length;

        await turn();
        await type('s-telegram_token', token);
        await type('s-telegram_chat', '-100555');
        document.querySelector('#setForm').requestSubmit();
        await pause(800);
        out.saves = sent.length === 1 && sent[0].telegram_token === token && sent[0].telegram_chat === '-100555' && !window.Ui.isDialogOpen();
        out.on = el('s-telegram').checked && el('s-telegram_events').value === 'alerts' && /Sends to -100555/.test(el('s-telegram-status').textContent)
            && !document.documentElement.outerHTML.includes('smoke_test_token');
        const stored = await amneziaApp.getJson('/api/settings');
        out.stored = stored.secrets.telegram_token === true && stored.values.telegram_chat === '-100555' && !JSON.stringify(stored).includes('smoke_test_token');
        answer = { ok: true, error: null, chats: null };
        await press('#settings-telegram', 'telegram-test');
        out.rowTest = /Sent/.test(el('s-telegram-test').textContent) && JSON.stringify(asked.at(-1)) === '{}';
        el('s-telegram_events').value = 'all';
        el('s-telegram_events').dispatchEvent(new Event('change', { bubbles: true }));
        await pause(700);
        out.level = JSON.stringify(sent.at(-1)) === '{"telegram_events":"all"}' && /online and offline/.test(el('settings-telegram').textContent);
        await turn();
        out.kept = JSON.stringify(sent.at(-1)) === '{"telegram_events":"off"}' && !el('s-telegram').checked && !el('s-telegram-status') && /the bot is kept/.test(el('settings-telegram').textContent);
        await turn();
        out.again = JSON.stringify(sent.at(-1)) === '{"telegram_events":"alerts"}' && el('s-telegram').checked && !window.Ui.isDialogOpen();
        await press('#settings-telegram', 'change-bot');
        out.change = el('s-telegram_token').value === '' && el('s-telegram_token').placeholder === 'stored' && el('s-telegram_chat').value === '-100555' && !armed();
        await type('s-telegram_chat', '-100777');
        out.newChat = armed();
        const saves = sent.length;
        await press('#dialog', 'telegram-remove');
        out.removeAsks = /Remove the bot/.test(el('ask').textContent);
        window.Ui.closeDialog();
        await pause(300);
        out.removeKept = sent.length === saves && !!el('s-telegram-status');
        await press('#settings-telegram', 'change-bot');
        await press('#dialog', 'telegram-remove');
        await confirmed();
        const after = await amneziaApp.getJson('/api/settings');
        out.removed = after.secrets.telegram_token === false && after.values.telegram_chat === '' && !el('s-telegram').checked && !el('s-telegram-status')
            && document.activeElement === el('s-telegram');
        delete amneziaApp.postJson;
        await postJson.call(amneziaApp, '/api/settings', { settings: { telegram_events: before.values.telegram_events } });
        window.Ui.closeDrawer();
        return out;
    });
    check('Telegram: the switch opens the bot\'s dialog, Test offers chats, the token never comes back, off keeps the bot, Remove bot asks',
        telegram.skipped || Object.values(telegram).every(Boolean), telegram);
    // The same rows in the states a demo does not have: GET /api/settings is stubbed. What the
    // environment pins; a refusal; Test's answer after the dialog closed; ⚙ clicked twice.
    const telegramStates = await page.evaluate(async () => {
        const pause = (ms) => new Promise((r) => setTimeout(r, ms));
        const el = (id) => /** @type {HTMLInputElement} */ (document.getElementById(id));
        const has = (where, action) => /** @type {HTMLButtonElement} */ (document.querySelector(`${where} [data-action="${action}"]`));
        const row = (action) => has('#settings-telegram', action);
        const line = () => el('s-telegram-status')?.textContent || '';
        const { getJson, postJson } = amneziaApp;
        const real = await getJson.call(amneziaApp, '/api/settings');
        const open = async ({ stored = true, chat = '-100555', events = 'alerts', pinned = [], status = {} }) => {
            const data = structuredClone(real);
            Object.assign(data.values, { telegram_chat: chat, telegram_events: events });
            ['token', 'chat', 'events'].forEach((k) => { data.sources[`telegram_${k}`] = pinned.includes(k) ? 'env' : 'panel'; });
            data.secrets.telegram_token = stored;
            data.telegram_status = { configured: stored && !!chat, last_sent: null, last_error: null, last_error_at: null, stopped: false, waiting: 0, ...status };
            amneziaApp.getJson = async (url, ...rest) => (url === '/api/settings' ? data : getJson.call(amneziaApp, url, ...rest));
            await amneziaApp.openSettings();
            delete amneziaApp.getJson;
        };
        const out = {};
        await open({ events: 'off', pinned: ['events'] });
        out.pinnedOff = el('s-telegram').disabled && !el('s-telegram').checked && !el('s-telegram_events') && /kept/.test(line()) && !row('telegram-test');
        row('change-bot').click();
        out.pinnedOffRemoves = !!has('#dialog', 'telegram-remove');
        window.Ui.closeDialog();
        await open({ pinned: ['token', 'chat'] });
        out.pinnedBot = !!row('telegram-test') && !row('change-bot') && /TELEGRAM_TOKEN, TELEGRAM_CHAT/.test(el('settings-telegram').textContent) && /Sends to -100555/.test(line());
        await open({ pinned: ['token'] });
        row('change-bot').click();
        out.pinnedToken = el('s-telegram_token').disabled && document.activeElement === el('s-telegram_chat') && !has('#dialog', 'telegram-remove');
        window.Ui.closeDialog();
        await open({ stored: false, chat: '-100555', pinned: ['chat'] });
        out.pinnedChatAlone = !el('s-telegram').checked && !line();
        await open({ stored: false, chat: '', pinned: ['events'] });
        out.pinnedLevelAlone = el('s-telegram').checked && el('s-telegram').disabled && /No bot yet/.test(line()) && !!row('change-bot');
        await open({ status: { last_error: 'Forbidden: bot was blocked by the user', last_error_at: Date.now() / 1000, stopped: true } });
        out.refused = /Failed .*bot was blocked by the user\. Nothing more is sent/.test(line());
        await open({ status: { last_sent: Date.now() / 1000 - 300 } });
        out.sentAgo = /Sends to -100555 · last message 5 min ago$/.test(line());

        // A Test that passed ends the refusal its row shows. A chat can be cleared where the
        // environment holds the token (there is no Remove bot). A pinned switch says how to unpin it.
        const stopped = { last_error: 'Forbidden: bot was blocked by the user', last_error_at: Date.now() / 1000, stopped: true };
        await open({ status: stopped });
        amneziaApp.postJson = async (url, ...rest) => (/telegram-test$/.test(url) ? { ok: true, error: null, chats: null } : postJson.call(amneziaApp, url, ...rest));
        amneziaApp.getJson = async (url, ...rest) => (url === '/api/settings' ? { ...real, telegram_status: { ...stopped, last_error: null, stopped: false, last_sent: Date.now() / 1000 } } : getJson.call(amneziaApp, url, ...rest));
        row('telegram-test').click();
        await pause(400);
        delete amneziaApp.postJson;
        delete amneziaApp.getJson;
        out.testClears = /last message just now/.test(line()) && /Sent/.test(el('s-telegram-test').textContent);
        await open({ pinned: ['token'] });
        row('change-bot').click();
        el('s-telegram_chat').value = '';
        el('s-telegram_chat').dispatchEvent(new Event('input', { bubbles: true }));
        await pause(800);
        out.clearChat = !el('setSave').disabled && /Nothing is sent without a chat/.test(el('setChecks').textContent);
        window.Ui.closeDialog();
        await open({ events: 'off', pinned: ['events'] });
        out.unpin = /remove the variable/.test(el('s-telegram').closest('label').textContent);

        // An answer to a Test from a dialog that is gone is shown nowhere.
        await open({});
        let reply;
        amneziaApp.postJson = (url, ...rest) => (/telegram-test$/.test(url) ? new Promise((r) => { reply = r; }) : postJson.call(amneziaApp, url, ...rest));
        row('change-bot').click();
        has('#dialog', 'telegram-test').click();
        window.Ui.closeDialog();
        row('change-bot').click();
        reply({ ok: true, error: null, chats: [{ id: '-100999', name: 'Late', type: 'group' }] });
        await pause(300);
        out.late = !has('#dialog', 'telegram-chat') && !has('#dialog', 'telegram-test').disabled && el('s-telegram_chat').value === '-100555';
        window.Ui.closeDialog();
        delete amneziaApp.postJson;

        await Promise.all([amneziaApp.openSettings(), amneziaApp.openSettings()]);
        await pause(700);
        out.settingsTwice = window.Ui.isDrawerOpen() && !el('s-telegram').checked && document.querySelectorAll('#settings-access').length === 1;
        window.Ui.closeDrawer();
        return out;
    });
    check('Telegram: what the environment pins, a refusal, a late answer, and ⚙ clicked twice',
        Object.values(telegramStates).every(Boolean), telegramStates);
    // GeoIP provider (2.9): its row says how the source has done; the dialog's Test asks the URL
    // as typed, unsaved (the demo answers from its table; a container asks the real one). With the
    // lookups off there is no provider's row, and the IP checks stay.
    const geoipTest = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        await amneziaApp.openSettings();
        await wait(500);
        const button = () => document.getElementById('s-geoip_provider-change');
        const box = () => /** @type {HTMLInputElement} */ (document.getElementById('s-geoip'));
        if (!button()) return box().checked ? 'no provider row' : 'answered in (off)';
        if (!/ · /.test(document.getElementById('settings-privacy').textContent)) return 'the row does not say how it has done';
        button().click();
        const field = /** @type {HTMLInputElement} */ (document.getElementById('s-geoip_provider'));
        const line = document.getElementById('s-geoip-test');
        if (!/ipapi\.co|\./.test(document.getElementById('s-geoip-status').textContent)) return 'no status line';
        const test = async () => {
            /** @type {HTMLElement} */ (document.querySelector('#dialog [data-action="geoip-test"]')).click();
            for (let i = 0; i < 80 && (line.hidden || /Asking/.test(line.textContent)); i += 1) await wait(100);
            return line.textContent;
        };
        if (!field.disabled) {
            const typed = field.value;
            field.value = 'http://geo.example/api';
            const refused = await test();
            field.value = typed;
            if (!/https:\/\//.test(refused)) return `an http URL was not refused: ${refused}`;
        }
        const answer = await test();
        window.Ui.closeDialog();
        if (!box().disabled) {
            box().click();
            await wait(700);
            const off = !button() && !(/** @type {HTMLInputElement} */ (document.getElementById('s-ip_check')).disabled);
            box().click();
            await wait(700);
            if (!off || !button()) return `off left the provider's row, or on did not bring it back: ${off}`;
        }
        window.Ui.closeDrawer();
        return answer;
    });
    check('GeoIP: the provider\'s row, Test refusing an http URL and asking the typed one, and no row with the lookups off',
        /answered in|gave no place/.test(geoipTest), geoipTest);
    // How often the IPs are checked (2.13): one list, and the page follows it.
    const ipCheck = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        await amneziaApp.openSettings();
        await wait(500);
        const list = () => /** @type {HTMLSelectElement} */ (document.getElementById('s-ip_check'));
        const seen = { was: list().value, options: [...list().options].map((o) => o.value).join(), pinned: list().disabled };
        const choose = async (value) => { list().value = value; list().dispatchEvent(new Event('change', { bubbles: true })); await wait(900); };
        if (!seen.pinned) {
            await choose('1h');
            seen.hour = amneziaApp.ipCheckSeconds;
            await choose(seen.was);
            seen.back = (await amneziaApp.getJson('/api/settings')).values.ip_check;
        }
        window.Ui.closeDrawer();
        return seen;
    });
    check('⚙ how often the IPs are checked: one list, and the page follows', ipCheck.options === 'off,15m,30m,1h,6h,12h,1d'
        && (ipCheck.pinned || (ipCheck.hour === 3600 && ipCheck.back === ipCheck.was)), ipCheck);
    // A server's firewall rules: folded behind their count, read again after a switch; a wrong count
    // opens by itself, and a stopped server has none.
    const rules = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const { getJson } = amneziaApp;
        const server = amneziaApp.lastServers.find((s) => s.status === 'running') || amneziaApp.lastServers[0];
        let answer = { running: true, expected: 2, errors: [], rules: ['-A FORWARD -s 10.9.0.0/24 -d 10.0.0.0/8 -m comment --comment "awg:x" -j DROP', '-A INPUT -i <b> -m comment --comment "awg:x" -j ACCEPT'] };
        amneziaApp.getJson = async (url, ...rest) => (url.includes('iptables-test?server_id=') ? answer : getJson.call(amneziaApp, url, ...rest));
        const row = () => document.getElementById('s-rules'), list = () => document.getElementById('s-rules-list'), fold = () => document.getElementById('s-rules-fold');
        const read = async (next) => { answer = { ...answer, ...next }; await amneziaApp.readRules(server.id); await wait(50); };
        amneziaApp.openServerSettings(await getJson.call(amneziaApp, `/api/servers/${server.id}/info`));
        await wait(500);
        const seen = { folded: /2 of 2 in place/.test(row().textContent) && list().hidden && fold().dataset.tip === 'rules' };
        const all = amneziaApp.rulesTip();
        seen.all = /-A<\/span> FORWARD/.test(all) && !/awg:x|<b>/.test(all);
        fold().click();
        const cells = [...list().querySelectorAll('tr')].map((tr) => [...tr.children].map((td) => td.textContent).join('|'));
        seen.open = !list().hidden && !fold().dataset.tip && cells.join('\n') === 'FORWARD|DROP|-s 10.9.0.0/24 -d 10.0.0.0/8\nINPUT|ACCEPT|-i <b>';
        seen.line = amneziaApp.ruleTip(list().querySelector('tr')).replace(/<[^>]+>/g, '') === '-A FORWARD -s 10.9.0.0/24 -d 10.0.0.0/8 -j DROP';
        await read({});
        seen.kept = !list().hidden;
        fold().click();
        seen.hide = list().hidden;
        amneziaApp.rulesOpen = null;
        await read({ expected: 5 });
        seen.wrong = !list().hidden && /2 of 5 in place/.test(row().textContent) && /Restart the server/.test(row().textContent);
        await read({ expected: 1 });
        seen.more = /2 in place, 1 expected/.test(row().textContent);
        await read({ running: false, rules: [] });
        seen.stopped = /none while the server is stopped/.test(row().textContent) && !fold();
        await read({ running: true, errors: ['could not list the nat table'] });
        seen.failed = /could not list the nat table/.test(row().textContent);
        delete amneziaApp.getJson;
        window.Ui.closeDrawer();
        return seen;
    });
    check('a server\'s firewall rules: folded behind their count, in columns, the real lines in the tips, a wrong count open by itself', Object.values(rules).every(Boolean), rules);
    // With NGINX_PASSWORD set (the container command in CLAUDE.md) there is nothing to
    // type into: the field must be read-only instead.
    const passwordPinned = await page.evaluate(async () => (await amneziaApp.getJson('/api/settings')).access.password_source === 'env');
    if (passwordPinned) check('a password set by NGINX_PASSWORD is read-only in the password dialog', await page.evaluate(async () => {
        await amneziaApp.openPasswordDialog();
        await new Promise((r) => setTimeout(r, 600));
        const readOnly = document.getElementById('pw-password').disabled && document.getElementById('pw-password2').disabled;
        window.Ui.closeDialog();
        return readOnly;
    }));
    else check('the credential needs its repeat and the current password', await page.evaluate(async () => {
        await amneziaApp.openPasswordDialog();
        await new Promise((r) => setTimeout(r, 600));
        const password = document.getElementById('pw-password');
        password.value = 'plum-harbor-tuesday';
        password.dispatchEvent(new Event('input', { bubbles: true }));
        await new Promise((r) => setTimeout(r, 900));
        const text = document.getElementById('pwChecks').textContent;
        const blocked = document.getElementById('pwSave').disabled;
        window.Ui.closeDialog();
        return blocked && /repeat differ/.test(text) && /current password/.test(text);
    }));

    // The switches live in the drawers (2.12) and act at once: a client of its own is
    // suspended and resumed while a typed field stays unsaved in the form.
    const enabled = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const server = amneziaApp.lastServers[0];
        const { client } = await amneziaApp.postJson(`/api/servers/${server.id}/clients`, { name: 'smoke-switch' });
        await amneziaApp.loadServers();
        amneziaApp.showClientParamsModal(server.id, client.id);
        await wait(600);
        const box = document.getElementById('d-state');
        const jc = document.getElementById('c-Jc');
        jc.value = '3'; // never drawn: the generator's Jc is 4 to 12
        jc.dispatchEvent(new Event('input', { bubbles: true }));
        const now = () => amneziaApp.findClient(server.id, client.id);
        const row = () => document.querySelector(`li[data-client-id="${client.id}"]`).textContent;
        const out = { on: box.checked };
        box.click();
        await wait(900);
        out.suspended = !box.checked && now().suspended === true && /Suspended/.test(row()) && !/Not connected/.test(row());
        box.click();
        await wait(900);
        out.resumed = box.checked && !now().suspended && !/Suspended/.test(row());
        out.typedKept = jc.isConnected && jc.value === '3' && now().client_params?.Jc !== 3
            && !document.getElementById('drawerPrimary').disabled;
        const { apiFetch } = amneziaApp;
        amneziaApp.apiFetch = async (url, options) => (/\/suspend$/.test(url)
            ? { ok: false, status: 500, json: async () => ({ error: 'smoke' }) } : apiFetch.call(amneziaApp, url, options));
        box.click();
        await wait(700);
        amneziaApp.apiFetch = apiFetch;
        out.backOnFailure = box.checked && !now().suspended;
        window.Ui.closeDrawer();
        await amneziaApp.postJson(`/api/servers/${server.id}/clients/${client.id}`, {}, 'DELETE');
        await amneziaApp.loadServers();
        return out;
    });
    check('a client\'s Enabled switch: suspends and resumes at once, a typed field kept, back when it fails',
        Object.values(enabled).every(Boolean), enabled);
    // A switch still being answered holds up no other, and says so when flipped again itself.
    const apart = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const { id } = amneziaApp.lastServers[0];
        const add = async (name) => (await amneziaApp.postJson(`/api/servers/${id}/clients`, { name })).client.id;
        const [a, b] = [await add('smoke-slow'), await add('smoke-other')];
        await amneziaApp.loadServers();
        const { apiFetch } = amneziaApp;
        amneziaApp.apiFetch = async (url, options) => {
            if (url.endsWith(`/${a}/suspend`)) await wait(1500);
            return apiFetch.call(amneziaApp, url, options);
        };
        const box = () => document.getElementById('d-state');
        const suspended = (c) => amneziaApp.findClient(id, c).suspended === true;
        const out = {};
        amneziaApp.showClientParamsModal(id, a);
        box().click();
        box().click(); // again, before the answer
        out.saidSo = !box().checked && /still being made/.test(document.getElementById('toasts').textContent);
        amneziaApp.showClientParamsModal(id, b);
        box().click();
        await wait(700);
        out.otherDone = !box().checked && suspended(b) && !suspended(a);
        amneziaApp.showClientParamsModal(id, a);
        out.reopenedAsAsked = !box().checked;
        await wait(1500);
        out.firstDone = !box().checked && suspended(a);
        amneziaApp.apiFetch = apiFetch;
        window.Ui.closeDrawer();
        for (const c of [a, b]) await amneziaApp.postJson(`/api/servers/${id}/clients/${c}`, {}, 'DELETE');
        await amneziaApp.loadServers();
        return out;
    });
    check('two switches answered at once: neither holds up the other', Object.values(apart).every(Boolean), apart);

    // The country warning (2.14.6) in a client's drawer, on a client of its own: on without a
    // list opens the dialog and moves once that is saved, Cancel leaves it off; nothing ticked
    // for the user, the countries it was seen in first; Change, off and on keeps the list.
    const countries = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const until = async (ok) => { for (let i = 0; i < 60 && !ok(); i++) await wait(50); return ok(); };
        const el = (id) => document.getElementById(id);
        const server = amneziaApp.lastServers[0];
        const { client } = await amneziaApp.postJson(`/api/servers/${server.id}/clients`, { name: 'smoke-country' });
        await amneziaApp.loadServers();
        const url = `/api/servers/${server.id}/clients/${client.id}`;
        const stored = async () => (await amneziaApp.getJson('/api/servers')).find((s) => s.id === server.id).clients.find((c) => c.id === client.id).country_warning;
        const names = (n) => [...document.querySelectorAll('#cw-list label:not([hidden])')].slice(0, n).map((row) => row.textContent.replace(/[^\p{L}\d ]/gu, '').replace(/\s+/g, ' ').trim());
        const type = async (text) => { el('cw-filter').value = text; el('cw-filter').dispatchEvent(new Event('input', { bubbles: true })); await wait(20); };
        const pick = (code) => document.querySelector(`#cw-list input[value="${code}"]`).click();
        const key = (name) => document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: name, bubbles: true, cancelable: true }));
        const out = {};
        const ring = amneziaApp.recentActivity;
        const event = (country, days) => ({ seq: 1, ts: new Date(Date.now() - days * 86400000).toISOString(), kind: 'session', event: 'client.online', server_id: server.id, client_id: client.id, detail: { country } });
        amneziaApp.recentActivity = [event('PT', 1), event('PT', 9), event('CH', 40), event(null, 41), ...ring];
        amneziaApp.showClientParamsModal(server.id, client.id);
        out.off = el('d-country').checked === false && !el('d-countries-change');
        el('d-country').focus();
        el('d-country').click();
        await until(() => el('cw-list'));
        const day = (days) => window.ServerUi.stamp(Date.now() / 1000 - days * 86400).split(' ').slice(0, 2).join(' ');
        out.top = JSON.stringify(names(3)) === JSON.stringify([`Portugal seen ${day(1)}`, `Switzerland seen ${day(40)}`, 'Afghanistan'])
            || JSON.stringify(names(3));
        out.dialog = el('dialogTitle').textContent === 'Country warning' && /smoke-country/.test(el('dialog').textContent) && document.activeElement === el('cw-filter')
            && !document.querySelector('#cw-list input:checked') && el('setSave').disabled && el('setChecks').textContent === 'Pick at least one country.'
            && document.querySelectorAll('#cw-list input').length === window.AppConfig.countries.length;
        window.Ui.closeDialog();
        await wait(50);
        out.cancel = el('d-country').checked === false && (await stored()).on === false && document.activeElement === el('d-country');
        el('d-country').click();
        await until(() => el('cw-list'));
        // By the beginning of a word, without its accents, and by code; the filter is no change to save.
        await type('turkiye');
        out.name = names(9).join() === 'Türkiye';
        await type('de');
        out.code = names(9).join() === 'Denmark,Germany' || names(9).join();
        await type('ger');
        out.start = names(9).join() === 'Germany' || names(9).join();
        await type('states');
        out.word = names(9).join() === 'United States' || names(9).join();
        await type('7');
        out.digits = names(9).length === 0;
        await type('zzz');
        out.none = names(9).length === 0 && !el('cw-none').hidden;
        await type('');
        out.unsaved = el('setSave').disabled;
        // The keyboard: the arrows go through the list, which is one stop for Tab.
        key('ArrowDown');
        const first = document.activeElement;
        key('ArrowDown');
        out.keys = first.value === 'PT' && document.activeElement.value === 'CH' && document.querySelectorAll('#cw-list input[tabindex="0"]').length === 1
            && document.activeElement.tabIndex === 0;
        key('ArrowUp'); key('ArrowUp');
        out.keysBack = document.activeElement === el('cw-filter');
        pick('PT');
        pick('NL');
        out.count = el('cw-count').textContent === '2 chosen' && !el('cw-count').hidden;
        await until(() => !el('setSave').disabled);
        out.ready = el('setChecks').textContent === '';
        el('setSave').click();
        await until(() => el('d-countries-change'));
        out.saved = el('dialogRoot').hidden && el('d-country').checked && JSON.stringify(await stored()) === '{"countries":["NL","PT"],"on":true}';
        const line = document.querySelector('#d-countries .truncate');
        out.row = /Netherlands, .*Portugal/.test(line.textContent) && /Netherlands, Portugal/.test(line.title || line.dataset.titleText);
        out.form = el('drawerPrimary').disabled && !document.querySelector('#drawerBody .is-changed'); // apart from the drawer's Save
        el('d-countries-change').click();
        await until(() => el('cw-list'));
        out.chosenFirst = names(2).join().startsWith('Netherlands,Portugal seen') && document.querySelectorAll('#cw-list input:checked').length === 2 && el('setSave').disabled;
        pick('PT');
        pick('NL');
        await wait(700);
        out.empty = el('setSave').disabled && el('setChecks').textContent === 'Pick at least one country.' && el('cw-count').hidden;
        pick('NL');
        await until(() => !el('setSave').disabled);
        el('setSave').click();
        await until(() => el('dialogRoot').hidden);
        await wait(400);
        out.changed = (await stored()).countries.join() === 'NL';
        el('d-country').click();
        await until(() => !el('d-countries-change') && !el('d-country').disabled);
        out.offKeeps = JSON.stringify(await stored()) === '{"countries":["NL"],"on":false}';
        el('d-country').click();
        await until(() => el('d-countries-change') && !el('d-country').disabled);
        out.onAgain = el('dialogRoot').hidden && (await stored()).on === true;
        // Refused: it goes back and says why.
        const post = amneziaApp.postJson;
        amneziaApp.postJson = async () => { throw new Error('no'); };
        el('d-country').click();
        await wait(100);
        amneziaApp.postJson = post;
        out.refused = el('d-country').checked && !el('d-country').disabled && /Could not switch the country warning/.test(el('toasts').textContent);
        // An older panel's answer (a rollback under an open page) has no such field.
        const own = amneziaApp.findClient(server.id, client.id);
        const { country_warning: kept } = own;
        delete own.country_warning;
        amneziaApp.paintCountries();
        out.older = !el('d-country').checked;
        el('d-country').click();
        out.older = out.older && !!el('cw-list');
        window.Ui.closeDialog();
        own.country_warning = kept;
        amneziaApp.paintCountries();
        // Without GeoIP nothing can warn, and the row says so.
        const says = () => /GeoIP is off/.test(el('d-countries').textContent);
        const before = says();
        const geoip = amneziaApp.geoipOn;
        amneziaApp.geoipOn = false;
        amneziaApp.paintCountries();
        out.geoip = !before && says();
        amneziaApp.geoipOn = geoip;
        out.status = typeof (await amneziaApp.getJson('/api/system/status')).geoip === 'boolean';
        // Many of them: one line, cut.
        const held = amneziaApp.findClient(server.id, client.id);
        held.country_warning = { on: true, countries: window.AppConfig.countries.slice(0, 40) };
        amneziaApp.paintCountries();
        const long = document.querySelector('#d-countries .truncate');
        out.cut = long.scrollWidth > long.clientWidth && long.offsetHeight < 20 && el('drawerBody').scrollWidth <= el('drawerBody').clientWidth;
        window.Ui.closeDrawer();
        amneziaApp.addClient(server.id);
        out.notInAdd = !el('d-country') && !/Country warning/.test(el('drawerBody').textContent);
        window.Ui.closeDrawer();
        amneziaApp.recentActivity = ring;
        await amneziaApp.postJson(url, {}, 'DELETE');
        await amneziaApp.loadServers();
        return out;
    });
    check('the country warning: its switch and dialog, Cancel, Save, Change, off and on, the filter, the keys, GeoIP off, a refusal',
        Object.values(countries).every((v) => v === true), countries);

    // By touch: no field focused, rows of 44 px, and nothing wider than the screen.
    {
        const seen = {};
        for (const [width, height] of [[390, 844], [820, 1180]]) {
            const pad = await browser.newPage();
            await puppeteer.signIn(pad, BASE, USER, PASS);
            pad.on('pageerror', (e) => pageErrors.push(e.message));
            await pad.setViewport({ width, height, hasTouch: true, isMobile: true });
            await pad.goto(BASE, { waitUntil: 'domcontentloaded' });
            await pad.waitForFunction(() => typeof amneziaApp !== 'undefined' && amneziaApp.lastServers?.some((s) => s.clients.length), { timeout: 15000 });
            seen[width] = await pad.evaluate(async () => {
                const server = amneziaApp.lastServers.find((s) => s.clients.length);
                amneziaApp.showClientParamsModal(server.id, server.clients[0].id);
                amneziaApp.openCountriesDialog(server.id, server.clients[0].id);
                await new Promise((r) => setTimeout(r, 300));
                const list = document.getElementById('cw-list');
                const box = document.getElementById('dialog').getBoundingClientRect();
                return { focus: document.activeElement.id !== 'cw-filter', rows: [...list.querySelectorAll('label')].every((row) => row.offsetHeight >= 44),
                    fits: document.documentElement.scrollWidth <= innerWidth && list.scrollWidth <= list.clientWidth && box.top >= 0 && box.bottom <= innerHeight,
                    scrolls: list.scrollHeight > list.clientHeight };
            });
            await pad.close();
        }
        check('the countries by touch: no keyboard, rows of 44 px, no sideways scroll', Object.values(seen).every((v) => Object.values(v).every(Boolean)), seen);
    }

    // New keys (2.14), on a client of its own: from its ⋯ menu, asked first, Cancel changes
    // nothing; then the QR of a new config, handed out, at the same address. A daemon that
    // refused them is an error and opens nothing.
    const newKeys = await page.evaluate(async () => {
        const pause = (ms) => new Promise((r) => setTimeout(r, ms));
        const out = {};
        const { id } = amneziaApp.lastServers.find((s) => s.status === 'running');
        const made = (await amneziaApp.postJson(`/api/servers/${id}/clients`, { name: 'smoke-keys' })).client;
        await amneziaApp.postJson(`/api/servers/${id}/clients/${made.id}/issued`, {});
        await amneziaApp.loadServers();
        const client = () => amneziaApp.findClient(id, made.id);
        const config = async () => (await amneziaApp.getJson(`/api/servers/${id}/clients/${made.id}/config-both`)).clean_config;
        const key = (text) => text.match(/^PrivateKey = (.+)$/m)[1];
        const before = await config();
        const ask = async () => {
            document.querySelector(`[data-action="client-menu"][data-client="${made.id}"]`).click();
            await pause(100);
            [...document.querySelectorAll('[role="menuitem"]')].find((b) => b.textContent.trim() === 'New keys')?.click();
            await pause(200);
        };
        await ask();
        const body = document.getElementById('ask').textContent;
        out.asks = /New keys for smoke-keys\?/.test(body) && /every device/.test(body) && /transport parameters/.test(body);
        window.Ui.closeDialog();
        await pause(300);
        out.cancelled = await config() === before && !window.Ui.isDialogOpen();

        await ask();
        document.querySelector('#ask [data-confirm]').click();
        for (let i = 0; i < 40 && !document.querySelector('#qrModal canvas, #qrModal img'); i += 1) await pause(100);
        const after = await config();
        out.shown = document.getElementById('configText')?.textContent === after && /This replaces the config/.test(document.getElementById('qrModal')?.textContent || '');
        out.changed = key(after) !== key(before) && after.match(/^Address = .+$/m)[0] === before.match(/^Address = .+$/m)[0];
        await pause(700);
        out.issued = client().config_outdated === false && client().name === 'smoke-keys';
        const event = amneziaApp.recentActivity.find((e) => e.event === 'client.keys' && e.client_id === made.id);
        out.activity = !!event && /smoke-keys got new keys/.test(amneziaApp.activityText(event)[2].replace(/<[^>]+>/g, ''));
        window.Ui.closeDialog();

        client().config_issued_at = Date.parse(event?.ts) / 1000 - 5;
        const tip = document.createElement('div');
        tip.innerHTML = amneziaApp.reimportTip(document.querySelector(`li[data-client-id="${made.id}"]`));
        out.tip = /Changed: new keys/.test(tip.textContent);

        const { postJson } = amneziaApp;
        amneziaApp.postJson = async (url, ...rest) => (/new-keys$/.test(url) ? { applied: false } : postJson.call(amneziaApp, url, ...rest));
        await ask();
        document.querySelector('#ask [data-confirm]').click();
        await pause(900);
        delete amneziaApp.postJson;
        out.refused = !window.Ui.isDialogOpen() && /the old config still works/.test(document.body.textContent);
        await amneziaApp.postJson(`/api/servers/${id}/clients/${made.id}`, {}, 'DELETE');
        await amneziaApp.loadServers();
        return out;
    });
    check('New keys: asked first, then the QR of a new config at the same address; a refusal is an error',
        Object.values(newKeys).every(Boolean), newKeys);

    // Last: it stops a server, so its clients (the release checker's are real) drop.
    const stopping = await page.evaluate(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const active = (t) => amneziaApp.isClientActiveFromTraffic(t);
        const onlineOf = (s) => (s.clients || []).filter((c) => window.ServerUi.isOnline(s, c, s.traffic?.[c.id], active));
        const running = amneziaApp.lastServers.filter((s) => s.status === 'running');
        const { id } = running.find((s) => onlineOf(s).length) || running[0];
        const server = () => amneziaApp.lastServers.find((s) => s.id === id);
        await amneziaApp.showServerConfig(id);
        await wait(600);
        const box = document.getElementById('d-state');
        const host = document.getElementById('s-endpoint_host');
        host.value = 'vpn.example.org';
        host.dispatchEvent(new Event('input', { bubbles: true }));
        const says = (word) => document.getElementById('d-running').textContent === word;
        const out = { on: box.checked && says('running') };
        const online = onlineOf(server());
        box.click();
        await wait(200);
        const text = document.getElementById('ask').textContent;
        out.asks = /^\s*Stop .+\?/.test(text) && (online.length ? online.every((c) => text.includes(c.name)) : /No client is online/.test(text));
        out.onUntilAnswered = box.checked;
        window.Ui.closeDialog();
        await wait(300);
        out.cancelled = box.checked && server().status === 'running';

        const { apiFetch } = amneziaApp;
        amneziaApp.apiFetch = async (url, options) => (/\/stop$/.test(url)
            ? { ok: false, status: 500, json: async () => ({ error: 'smoke' }) } : apiFetch.call(amneziaApp, url, options));
        box.click();
        await wait(200);
        document.querySelector('#ask [data-confirm]').click();
        await wait(700);
        amneziaApp.apiFetch = apiFetch;
        out.backOnFailure = box.checked && says('running') && server().status === 'running';

        const until = async (test) => { for (let i = 0; i < 50 && !test(); i += 1) await wait(200); return test(); };
        const card = () => document.querySelector(`article[data-server-id="${id}"]`);
        box.click();
        await wait(200);
        document.querySelector('#ask [data-confirm]').click();
        out.stopped = await until(() => !box.checked && says('stopped') && server().status !== 'running')
            && /Stopped/.test(card().textContent) && !card().querySelector('.card-band');
        box.click();
        await wait(100);
        out.startAsksNothing = !window.Ui.isDialogOpen();
        out.started = await until(() => box.checked && says('running') && server().status === 'running')
            && !!card().querySelector('.card-band');
        out.typedKept = host.isConnected && host.value === 'vpn.example.org' && server().endpoint_host !== host.value;
        window.Ui.closeDrawer();
        return out;
    });
    check('a server\'s Running switch: stop asks and names who is online, Cancel and a failure leave it on, then off and on, a typed field kept',
        Object.values(stopping).every(Boolean), stopping);

    console.log('');
    check('no request left the panel\'s origin', foreignRequests.size === 0, [...foreignRequests]);
    check('no uncaught page errors', pageErrors.length === 0, pageErrors);
    check('no Content-Security-Policy violation', cspViolations.length === 0, cspViolations);
    check('no alert/confirm/prompt appeared', nativeDialogs.length === 0, nativeDialogs);
    await browser.close();

    console.log(`\n${failures === 0 ? 'OK' : failures + ' FAILURE(S)'}`);
    process.exit(failures === 0 ? 0 : 1);
})().catch((e) => {
    console.error('smoke test crashed:', e);
    process.exit(1);
});
