// Frontend smoke test: answers that come late, out of order or not at all. The other scripts
// run against a panel that answers at once, where none of this shows.
//
// Each scenario has its own page, all at the same time (~20 s). A hook in front of the page's
// fetch delays, fails or replaces one answer; nothing is changed on the panel. Same
// invocation as smoke_ui.js:
//
//   node tests/smoke_faults.js                                   # the demo, http://127.0.0.1:8099
//   node tests/smoke_faults.js http://127.0.0.1:18093 admin pw   # a container
//
// It needs a running server with a client. Exits non-zero if any check fails or a page logs an
// uncaught error.
const puppeteer = require('./browser');

const BASE = (process.argv[2] || 'http://127.0.0.1:8099').replace(/\/$/, '');
const USER = process.argv[3] || 'admin';
const PASS = process.argv[4] || 'pw';

let failures = 0;
function check(label, condition, detail) {
    if (!condition) failures += 1;
    console.log(`  ${condition ? 'PASS' : 'FAIL'}  ${label}${detail !== undefined ? ' -> ' + JSON.stringify(detail) : ''}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// In every page, before its own scripts. A rule is about the next request (`times`) whose URL
// has `match` in it: {fail} never arrives, {status, body} is answered here, {change(body)}
// alters the panel's answer; {before} and {delay} are waits, before it is asked and after.
function inPage() {
    const real = window.fetch.bind(window);
    window.wait = (ms) => new Promise((r) => setTimeout(r, ms));
    window.el = (id) => document.getElementById(id);
    window.type = (id, text) => { window.el(id).value = text; window.el(id).dispatchEvent(new Event('input', { bubbles: true })); };
    window.said = () => window.el('toasts').innerText.replace(/\s*\n+\s*/g, ' | ').trim();
    window.running = () => amneziaApp.lastServers.find((s) => s.status === 'running' && s.clients.length);
    window.rules = [];
    window.asked = [];
    window.rule = (match, does) => { window.rules.push({ match, times: 1, ...does }); };
    window.fetch = async (url, init = {}) => {
        const method = init.method || 'GET';
        window.asked.push(`${method} ${url}`);
        const found = window.rules.find((r) => r.times > 0 && String(url).includes(r.match) && (r.method || 'GET') === method);
        if (!found) return real(url, init);
        found.times -= 1;
        if (found.fail) throw new TypeError('Failed to fetch');
        if (found.before) await window.wait(found.before);
        const answer = found.status ? new Response(JSON.stringify(found.body ?? { error: 'no, said the test' }), { status: found.status }) : await real(url, init);
        if (found.delay) await window.wait(found.delay);
        return found.change ? new Response(JSON.stringify(found.change(await answer.json())), { status: answer.status }) : answer;
    };
}

const scenarios = {
    // --- the page itself -----------------------------------------------------------------
    'one request lost on the way is no refused sign-in: the page and what is typed stay': async (page) => {
        const out = await page.evaluate(async () => {
            amneziaApp.addClient(running().id);
            await wait(600);
            rule('/api/validate', { method: 'POST', fail: true });
            type('c-name', 'typed by hand');
            await wait(2600);
            return { typed: el('c-name')?.value, signingIn: !!amneziaApp.api.signingIn, said: said() };
        });
        return [out.typed === 'typed by hand' && !out.signingIn && !out.said, out];
    },
    'a sign-in that has ended leads to its page, once': async (page) => {
        const asked = [];
        page.on('request', (r) => { if (new URL(r.url()).pathname === '/login') asked.push(r.url()); });
        await page.evaluate(() => {
            rule('/api/', { status: 401, times: 99 });
            amneziaApp.loadPublicIp();
            amneziaApp.loadServers();
        });
        await sleep(1500);
        return [asked.length === 1, asked];
    },
    'a server list that fails leaves the cards, says so once and is asked again': async (page) => {
        const out = await page.evaluate(async () => {
            const cards = () => document.querySelectorAll('article').length;
            const before = cards();
            rule('/api/servers', { status: 500, times: 99 });
            await amneziaApp.loadServers();
            await amneziaApp.loadServers();
            const kept = cards();
            const words = said();
            rules = [];
            asked = [];
            await wait(6500);
            return { before, kept, words, again: asked.filter((a) => a === 'GET /api/servers').length, after: cards() };
        });
        return [out.before > 0 && out.kept === out.before && out.after === out.before && out.again >= 1
            && out.words.match(/Could not load the servers/g)?.length === 1, out];
    },
    'the first server list fails: the page says so, and has the cards a moment later': {
        early: () => { window.rule('/api/servers', { status: 500, times: 99 }); }, // an IP check may ask too
        run: async (page) => {
            const at = () => page.evaluate(() => ({ cards: document.querySelectorAll('article').length, list: el('serversList').innerText.slice(0, 45) }));
            const first = await at();
            await page.evaluate(() => { rules = []; });
            await sleep(6000);
            const then = await at();
            return [first.cards === 0 && /Trying again/.test(first.list) && then.cards > 0, { first, then: then.cards }];
        },
    },
    'an older server list that comes after a newer one is dropped': async (page) => {
        const out = await page.evaluate(async () => {
            const { id } = running();
            const name = () => amneziaApp.lastServers.find((s) => s.id === id).name;
            const now = name();
            rule('/api/servers', { delay: 900, change: (list) => list.map((s) => ({ ...s, name: 'As it was' })) });
            const older = amneziaApp.loadServers();
            await wait(100);
            await amneziaApp.loadServers();
            await older;
            await wait(100);
            return { now, shown: name(), onCard: document.querySelector(`[data-name="${id}"]`).textContent };
        });
        return [out.shown === out.now && out.onCard === out.now, out];
    },
    'an error from /api/system/status leaves the public IP and the check\'s schedule': async (page) => {
        const out = await page.evaluate(async () => {
            const state = () => `${el('publicIp').innerText} ${amneziaApp.ipCheckSeconds}`;
            const before = state();
            rule('/api/system/status', { status: 500 });
            await amneziaApp.loadPublicIp();
            return { before, after: state() };
        });
        return [out.before === out.after, out];
    },
    'an event that comes while the Activity ring loads is kept': async (page) => {
        const out = await page.evaluate(async () => {
            const server = running();
            const has = () => amneziaApp.healthProblems().some((p) => p.line === 'said the test');
            rule('/api/activity', { delay: 500 });
            const loading = amneziaApp.loadRecentActivity();
            await wait(150);
            const seq = (amneziaApp.recentActivity[0]?.seq || 0) + 1000;
            amneziaApp.noteActivity({ seq, ts: new Date().toISOString(), kind: 'health', event: 'health.problem', server_id: server.id, server: server.name, detail: { problem: 'said the test' } });
            const at = has();
            await loading;
            const ring = amneziaApp.recentActivity;
            return { at, after: has(), once: ring.filter((e) => e.seq === seq).length, ordered: ring.every((e, i) => !i || e.seq < ring[i - 1].seq) };
        });
        return [out.at && out.after && out.once === 1 && out.ordered, out];
    },
    'a stream closed and opened again within 2 s loads what it missed': async (page) => {
        const out = await page.evaluate(async () => {
            await wait(2100);
            amneziaApp.resyncAppState();
            await wait(300);
            asked = [];
            amneziaApp.closeEvents(); // a tab hidden
            await wait(200);
            amneziaApp.openEvents(); // and shown
            await wait(1200);
            return asked.filter((a) => a === 'GET /api/servers').length;
        });
        return [out >= 1, out];
    },
    'the server\'s clock set back half an hour: the graphs go on from there, before a resync and after it': async (page) => {
        const out = await page.evaluate(async () => {
            const server = running();
            const history = () => amneziaApp.trafficHistory[server.id];
            const tick = (at) => {
                amneziaApp.updateServerTraffic(server.id, server.traffic, at, server.totals);
                const { t, clients } = history();
                return t[t.length - 1] === at && amneziaApp.trafficAt === at && t.every((x, i) => !i || x > t[i - 1])
                    && Object.values(clients).every((c) => c.down.length === t.length && c.up.length === t.length);
            };
            await amneziaApp.loadTrafficHistory(true);
            const now = Math.max(amneziaApp.trafficAt, ...history().t.slice(-1));
            const forward = tick(now + 7);
            const known = history().t.length;
            const twice = tick(now + 7) && history().t.length === known;
            const back = tick(now - 1800) && tick(now - 1793);
            tick(now + 14); // the old clock's again, as a page that has not heard of it yet
            const { t } = history();
            const was = t[t.length - 1];
            rule('range=1h', { times: 9, change: (d) => ({ ...d, t: d.t.map((x) => x - 1800), now: d.now - 1800 }) });
            await amneziaApp.loadTrafficHistory(true);
            const resynced = history().t.every((x) => x < was) && tick(amneziaApp.trafficAt + 7);
            return { forward, twice, back, resynced };
        });
        return [Object.values(out).every(Boolean), out];
    },

    // --- the dialogs -----------------------------------------------------------------------
    'Traffic: a range switch that a tick\'s answer overtakes still names its range': async (page) => {
        const out = await page.evaluate(async () => {
            const { id } = running();
            const heads = () => [...document.querySelectorAll('#trafficBlock span')].map((s) => s.textContent.trim()).filter((s) => /^in \d+ h$/.test(s)).join();
            amneziaApp.showServerTraffic(id);
            await wait(900);
            const day = heads();
            rule('range=1h', { delay: 700 });
            document.querySelector('#dialog [data-range="1h"]').click();
            await wait(150);
            amneziaApp.redrawServerTraffic(id, 'tick');
            await wait(1200);
            return { day, hour: heads(), summary: /in the last 1 h/.test(el('trafficSummary').innerText) };
        });
        return [out.day === 'in 24 h' && out.hour === 'in 1 h' && out.summary, out];
    },
    'Traffic: after a first load that failed, the next one draws the chart': async (page) => {
        const out = await page.evaluate(async () => {
            rule('range=24h', { status: 500 });
            amneziaApp.showServerTraffic(running().id);
            await wait(600);
            const failed = /Could not load/.test(el('trafficSummary').innerText);
            await amneziaApp.loadServerTraffic(amneziaApp.trafficView); // the minute's
            return { failed, drawn: !!document.querySelector('#trafficPlot svg'), rows: document.querySelectorAll('[data-traffic-client]').length };
        });
        return [out.failed && out.drawn && out.rows > 0, out];
    },
    'Activity says that it is loading, not that nothing was recorded': async (page) => {
        const out = await page.evaluate(async () => {
            rule('/api/activity', { before: 600 });
            amneziaApp.showActivity();
            await wait(150);
            const at = `${el('activitySub').textContent} ${el('activityList').innerText}`.trim();
            await wait(900);
            return { at, then: el('activitySub').textContent };
        });
        return [out.at === 'loading…' && /newest first/.test(out.then), out];
    },
    'the log stays where it is read, goes on at its end, and Reload goes there': {
        early: () => { // its 10 s are 0.4
            const real = window.setInterval;
            window.setInterval = (fn, ms, ...rest) => real(fn, ms === 10000 ? 400 : ms, ...rest);
        },
        run: async (page) => {
            const out = await page.evaluate(async () => {
                let n = 0;
                rule('/api/system/awg-log', { times: 999, status: 200, body: { get lines() { n += 1; return Array.from({ length: 300 }, (_, i) => `line ${i + n}`); } } });
                const server = running();
                amneziaApp.showServerLogs(server.id, server.interface);
                await wait(300);
                const box = el('serverLogContent');
                const end = () => box.scrollHeight - box.scrollTop - box.clientHeight < 2;
                const opened = end();
                box.scrollTop = 400;
                await wait(500);
                const read = box.textContent;
                await wait(1000);
                const kept = box.scrollTop === 400 && box.textContent === read;
                const told = el('logsLastUpdate').textContent;
                el('logsManualRefresh').click();
                await wait(300);
                const reload = end() && box.textContent !== read;
                const last = box.textContent;
                await wait(1000);
                return { opened, kept, told: /paused/.test(told), reload, goesOn: end() && box.textContent !== last };
            });
            return [Object.values(out).every(Boolean), out];
        },
    },
    'the firewall rules read twice: the later answer stays, and a switch reads them again': async (page) => {
        const out = await page.evaluate(async () => {
            const { id } = running(), words = () => el('s-rules').innerText;
            amneziaApp.openServerSettings(await amneziaApp.getJson(`/api/servers/${id}/info`));
            await wait(500);
            rule('iptables-test', { delay: 900, change: (b) => ({ ...b, running: true, errors: ['the old one'] }) });
            const old = amneziaApp.readRules(id);
            await wait(100);
            await amneziaApp.readRules(id);
            await old;
            const late = words();
            const before = asked.filter((a) => a.includes('iptables-test')).length;
            rule('/networking', { method: 'POST', status: 200, body: { iptables: 'applied' } });
            el('s-nat').click();
            await wait(800);
            return { late, again: asked.filter((a) => a.includes('iptables-test')).length - before };
        });
        return [!/the old one/.test(out.late) && out.again === 1, out];
    },
    'the password dialog: an answer about what was typed before does not arm it': async (page) => {
        const out = await page.evaluate(async () => {
            await amneziaApp.openPasswordDialog();
            if (el('pw-password').disabled) return { pinned: true };
            rule('/api/validate', { method: 'POST', status: 200, body: { errors: [] }, delay: 250, times: 9 });
            type('pw-current', 'whatever');
            type('pw-password', 'plum-harbor-tuesday');
            type('pw-password2', 'plum-harbor-tuesday');
            await wait(400); // the question is out
            type('pw-password2', 'plum-harbor-tuesdayX');
            let armed = false;
            for (let i = 0; i < 28; i += 1) { await wait(10); armed ||= !el('pwSave').disabled; }
            type('pw-password2', 'plum-harbor-tuesday');
            await wait(900);
            return { armed, armedWhenRight: !el('pwSave').disabled };
        });
        return [out.pinned || (!out.armed && out.armedWhenRight), out];
    },

    // --- a Save answered after its form was closed ---------------------------------------------
    'a Save answered late leaves the drawer opened since': async (page) => {
        const out = await page.evaluate(async () => {
            const server = running();
            const client = server.clients[0];
            const later = async (match, body, open, change) => {
                window.rule(match, { method: 'POST', before: 900, status: 200, body });
                await open();
                await wait(500);
                change();
                await wait(700);
                el('drawerForm').requestSubmit();
                await wait(300);
                window.Ui.closeDrawer();
                amneziaApp.addClient(server.id);
                await wait(200);
                type('c-name', 'half typed');
                await wait(1300);
                const kept = window.Ui.isDrawerOpen() && el('c-name')?.value === 'half typed';
                const qr = window.Ui.isDialogOpen();
                window.Ui.closeDialog();
                window.Ui.closeDrawer();
                return kept && !qr;
            };
            const more = (id) => () => type(id, String(Number(el(id).value) + 1));
            return {
                client: await later('/client-params', { client: {} }, async () => amneziaApp.showClientParamsModal(server.id, client.id), more('c-Jc')),
                server: await later('/transport-params', { was_running: true, restarted: true }, () => amneziaApp.showServerConfig(server.id), more('t-S1')),
                addClient: await later(`/api/servers/${server.id}/clients`, { client: { id: client.id, name: 'Late', client_ip: '192.0.2.9' } }, async () => amneziaApp.addClient(server.id), () => type('c-name', 'Late')),
                newServer: await later('/api/servers', { name: 'Late', status: 'running' }, () => amneziaApp.openCreateServerModal(), () => type('f-name', 'Late')),
                said: said(),
            };
        });
        const { said, ...kept } = out;
        return [Object.values(kept).every(Boolean) && /Late added with 192\.0\.2\.9/.test(said), out];
    },
    'a password dialog answered late leaves the dialog opened since, and a failure is said': async (page) => {
        const out = await page.evaluate(async () => {
            await amneziaApp.openSettings();
            const later = async (answer) => {
                amneziaApp.openMonitorDialog();
                window.rule('/api/validate', { method: 'POST', status: 200, body: { errors: [] } });
                ['mon-password', 'mon-password2', 'mon-current'].forEach((id) => type(id, 'plum-harbor-tuesday'));
                await wait(500);
                window.rule('/api/settings', { method: 'POST', before: 500, ...answer });
                el('monForm').requestSubmit();
                await wait(100);
                window.Ui.closeDialog();
                amneziaApp.showActivity();
                await wait(900);
                const kept = !!el('activityList');
                window.Ui.closeDialog();
                return kept;
            };
            const { monitor } = amneziaApp.settings.access;
            return { saved: await later({ status: 200, body: { access: { monitor } } }), failed: await later({ status: 400 }), said: said() };
        });
        return [out.saved && out.failed && /no, said the test/.test(out.said), out];
    },

    // --- what is typed and not saved ------------------------------------------------------------
    'unsaved changes: ×, Escape and a click beside the drawer ask first, Cancel and an untouched form do not': async (page) => {
        const open = (what) => page.evaluate(async (form) => {
            const server = running();
            if (form === 'client') amneziaApp.showClientParamsModal(server.id, server.clients[0].id);
            if (form === 'add') amneziaApp.addClient(server.id);
            if (form === 'server') await amneziaApp.openCreateServerModal();
            await wait(500);
        }, what);
        const at = () => page.evaluate(() => `${window.Ui.isDrawerOpen() ? 'drawer' : ''}${window.Ui.isDialogOpen() ? `+${el('askTitle').textContent}` : ''}`);
        const escape = async () => { await page.keyboard.press('Escape'); await sleep(150); return at(); };
        const beside = async () => { await page.mouse.click(200, 500); await sleep(150); return at(); };
        const press = async (selector) => { await page.click(selector); await sleep(150); return at(); };
        const edit = (id, text) => page.evaluate((...args) => type(...args), id, text);
        const out = {};
        for (const form of ['client', 'add', 'server']) {
            await open(form);
            out[`${form}Untouched`] = await escape() === '';
        }
        await open('client');
        await edit('c-allowed_ips', '192.168.50.0/24');
        out.escapeAsks = await escape() === 'drawer+Discard the changes?';
        out.escapeAgainKeeps = await escape() === 'drawer';
        out.besideAsks = await beside() === 'drawer+Discard the changes?';
        out.keep = await press('#ask .btn[data-close]') === 'drawer' && await page.evaluate(() => el('c-allowed_ips').value) === '192.168.50.0/24';
        out.crossAsks = await press('#drawer header [data-close]') === 'drawer+Discard the changes?';
        out.discard = await press('#ask [data-confirm]') === '';
        await open('client');
        await edit('c-allowed_ips', '192.168.50.0/24');
        out.cancel = await press('#drawerFoot [data-close="drawer"]') === '';
        await open('client');
        out.crossUntouched = await press('#drawer header [data-close]') === '';
        await open('add');
        await edit('c-name', 'Phone');
        out.newFormAsks = await escape() === 'drawer+Discard this form?';
        out.newFormGoes = await press('#ask [data-confirm]') === '';
        return [Object.values(out).every(Boolean), out];
    },
    'the dialogs with a form leave as the drawers do: ×, Escape and a click beside ask, Cancel does not': async (page) => {
        await page.evaluate(() => amneziaApp.openSettings());
        const at = () => page.evaluate(() => `${el('dialogRoot').hidden ? '' : 'dialog'}${el('askRoot').hidden ? '' : '+ask'}`);
        const press = async (selector) => { await page.click(selector); await sleep(120); return at(); };
        const escape = async () => { await page.keyboard.press('Escape'); await sleep(120); return at(); };
        const beside = async () => { await page.mouse.click(60, 900); await sleep(120); return at(); };
        const out = {};
        const forms = { // how it opens, and an edit
            proxies: [() => amneziaApp.openProxiesDialog(), () => type('s-trusted_proxies', '192.0.2.1')],
            geoip: [() => amneziaApp.openGeoipDialog(), () => type('s-geoip_provider', 'https://geo.example')],
            bot: [() => amneziaApp.openBotDialog(true), () => type('s-telegram_chat', '-100555')],
            monitor: [() => amneziaApp.openMonitorDialog(), () => type('mon-password', 'plum-harbor-tuesday')],
            password: [() => amneziaApp.openPasswordDialog(), () => type('pw-password', 'plum-harbor-tuesday')],
            countries: [() => amneziaApp.openCountriesDialog(running().id, running().clients[0].id), () => { document.querySelector('#cw-list input').click(); }],
        };
        for (const [name, [open, edit]] of Object.entries(forms)) {
            const seen = [];
            await page.evaluate(open);
            seen.push(await escape() === ''); // untouched
            await page.evaluate(open);
            if (name === 'countries') await page.evaluate(() => type('cw-filter', 'ger')); // the filter is not saved
            if (name === 'password') await page.evaluate(() => type('pw-current', 'filled in by the browser'));
            seen.push(await escape() === '');
            await page.evaluate(open);
            await page.evaluate(edit);
            const kept = await page.evaluate(() => [...document.querySelectorAll('#dialog input')].map((i) => (i.type === 'checkbox' ? i.checked : i.value)).join());
            seen.push(await press('#dialog [aria-label="Close"]') === 'dialog+ask');
            seen.push(await press('#ask .btn[data-close]') === 'dialog');
            seen.push(await escape() === 'dialog+ask', await escape() === 'dialog');
            seen.push(await beside() === 'dialog+ask');
            await escape();
            seen.push(await page.evaluate(() => [...document.querySelectorAll('#dialog input')].map((i) => (i.type === 'checkbox' ? i.checked : i.value)).join()) === kept);
            await escape();
            seen.push(await press('#ask [data-confirm]') === '');
            await page.evaluate(open);
            await page.evaluate(edit);
            seen.push(await press('#dialog [data-discard]') === '');
            out[name] = seen.every(Boolean) || seen.join();
        }
        out.drawerStays = await page.evaluate(() => window.Ui.isDrawerOpen());
        return [Object.values(out).every((v) => v === true), out];
    },
    'a question over a dialog leaves it as it was: Remove bot?, Cancel': async (page) => {
        const out = await page.evaluate(async () => {
            await amneziaApp.openSettings();
            amneziaApp.openBotDialog();
            type('s-telegram_chat', '-100555');
            amneziaApp.removeTelegramBot();
            const asks = !el('askRoot').hidden && /Remove the bot/.test(el('ask').textContent);
            document.querySelector('#ask .btn[data-close]').click();
            await wait(100);
            return { asks, kept: el('s-telegram_chat')?.value === '-100555' && el('askRoot').hidden };
        });
        return [out.asks && out.kept, out];
    },
    'switching off a client that is online asks first, an offline one is suspended at once': async (page) => {
        const out = await page.evaluate(async () => {
            const server = running();
            const [client] = server.clients;
            const as = (active, suspended = false) => { client.suspended = suspended; server.traffic = { ...server.traffic, [client.id]: { ...server.traffic[client.id], active } }; };
            const box = () => el('d-state');
            const asks = () => !el('askRoot').hidden && el('ask').textContent.includes(`Suspend ${client.name}?`);
            const sent = () => asked.filter((a) => a.endsWith('/suspend')).length;
            rule('/suspend', { method: 'POST', status: 200, times: 9, body: { suspended: true, client: { name: client.name } } });
            const flip = async () => { asked = []; box().click(); await wait(80); };
            const res = {};
            amneziaApp.loadServers = async () => {}; // the state stays as this test sets it
            amneziaApp.updateServerTraffic = () => {};
            as(true);
            amneziaApp.showClientParamsModal(server.id, client.id);
            await wait(300);
            await flip();
            res.asks = asks() && box().checked && sent() === 0;
            document.querySelector('#ask .btn[data-close]').click();
            await wait(80);
            res.cancelled = box().checked && sent() === 0;
            await flip();
            document.querySelector('#ask [data-confirm]').click();
            await wait(200);
            res.suspended = sent() === 1;
            as(true);
            await flip();
            as(true, true); // suspended in another tab meanwhile: a flip would switch it on
            document.querySelector('#ask [data-confirm]').click();
            await wait(200);
            res.elsewhere = sent() === 0 && !box().checked;
            await flip(); // on again: nothing to ask
            res.onAtOnce = !asks() && sent() === 1;
            await wait(200);
            as(false);
            amneziaApp.syncDrawerState();
            await flip();
            res.offlineAtOnce = !asks() && sent() === 1;
            return res;
        });
        return [Object.values(out).every(Boolean), out];
    },
    'the dialogs with a form: no answer to the check, or a refused Save, leaves the button on': async (page) => {
        const out = await page.evaluate(async () => {
            await amneziaApp.openSettings();
            const res = {};
            const forms = {
                set: [() => amneziaApp.openProxiesDialog(), () => type('s-trusted_proxies', '192.0.2.1')],
                mon: [() => amneziaApp.openMonitorDialog(), () => ['mon-password', 'mon-password2', 'mon-current'].forEach((id) => type(id, 'plum-harbor-tuesday'))],
                pw: [() => amneziaApp.openPasswordDialog(), () => ['pw-current', 'pw-password', 'pw-password2'].forEach((id) => type(id, 'plum-harbor-tuesday'))],
            };
            for (const [key, [open, edit]] of Object.entries(forms)) {
                await open();
                rules = [];
                rule('/api/validate', { method: 'POST', status: 500 });
                edit();
                await wait(500);
                const on = () => !el(`${key}Save`).disabled;
                const says = () => el(`${key}Checks`).textContent;
                const unchecked = on() && /Could not check the form/.test(says());
                rule('/api/settings', { method: 'POST', status: 400 });
                el(`${key}Form`).requestSubmit();
                await wait(300);
                res[key] = unchecked && on() && says() === 'no, said the test';
                window.Ui.closeDialog();
            }
            return res;
        });
        return [Object.values(out).every(Boolean), out];
    },
    'a client\'s QR code waits for its changes to be saved or undone': async (page) => {
        const out = await page.evaluate(async () => {
            const server = running();
            amneziaApp.showClientParamsModal(server.id, server.clients[0].id);
            await wait(500);
            const off = () => document.querySelector('#drawerFoot [data-action="client-qr"]').disabled;
            const was = el('c-allowed_ips').value;
            const states = [off()];
            type('c-allowed_ips', '192.168.50.0/24');
            states.push(off());
            type('c-allowed_ips', was);
            states.push(off());
            return states.join();
        });
        return [out === 'false,true,false', out];
    },

    // --- the keyboard ------------------------------------------------------------------------------
    'Tab stays in an open dialog and drawer': async (page) => {
        const out = {};
        const tab = async (root, times) => {
            let left = 0;
            for (let i = 0; i < times; i += 1) {
                await page.keyboard.press('Tab');
                // The browser's own controls come after the last one: then nothing on the page has it.
                left += await page.evaluate((r) => (document.activeElement === document.body || document.activeElement.closest(r) ? 0 : 1), root);
            }
            return left;
        };
        await page.evaluate(() => { amneziaApp.addClient(running().id); });
        await sleep(400);
        out.drawer = await tab('#drawerRoot', 12);
        await page.evaluate(() => { window.Ui.confirm({ title: 'Sure?' }); });
        out.dialog = await tab('#ask', 6);
        await page.evaluate(() => { window.Ui.closeDialog(); window.Ui.closeDrawer(); });
        out.free = await page.evaluate(() => !el('page').inert && !el('drawerRoot').inert);
        return [out.drawer === 0 && out.dialog === 0 && out.free, out];
    },
    'the focus comes back to the ⋯ whose dialog closes, and to a control drawn again': async (page) => {
        const out = await page.evaluate(async () => {
            const server = running();
            const dots = () => document.querySelector(`[data-action="client-menu"][data-client="${server.clients[0].id}"]`);
            const item = async (words) => { dots().focus(); dots().click(); [...document.querySelectorAll('#menu button')].find((b) => b.textContent.includes(words)).click(); await wait(200); };
            const res = {};
            await item('Delete client');
            document.querySelector('#ask .btn[data-close]').click();
            res.cancelled = document.activeElement === dots();
            await item('Settings');
            await amneziaApp.loadServers(); // draws every card again
            window.Ui.closeDrawer();
            res.drawnUnder = document.activeElement === dots();
            await amneziaApp.loadServers();
            res.drawnWhileFocused = document.activeElement === dots();
            const gear = () => document.querySelector(`.card-act[data-action="server-settings"][data-server="${server.id}"]`);
            gear().focus();
            await amneziaApp.loadServers();
            res.sameOfThree = document.activeElement === gear();
            return res;
        });
        return [Object.values(out).every(Boolean), out];
    },
};

(async () => {
    const browser = await puppeteer.launch({ args: ['--no-sandbox', '--disable-dev-shm-usage'], protocolTimeout: 60000 });
    const run = async ([label, scenario]) => {
        const { early = null, run: steps } = typeof scenario === 'function' ? { run: scenario } : scenario;
        const context = await browser.createBrowserContext(); // of its own: a page behind another one is slowed
        const page = await context.newPage();
        const errors = [];
        page.on('pageerror', (e) => errors.push(e.message));
        try {
            await page.setViewport({ width: 1280, height: 1000 });
            await puppeteer.signIn(page, BASE, USER, PASS);
            await page.evaluateOnNewDocument(inPage);
            if (early) await page.evaluateOnNewDocument(early);
            await page.goto(BASE + '/', { waitUntil: 'networkidle2', timeout: 40000 });
            await sleep(500);
            const [ok, detail] = await steps(page);
            check(label, ok && !errors.length, ok && !errors.length ? undefined : { ...(typeof detail === 'object' ? detail : { got: detail }), errors });
        } catch (error) {
            check(label, false, error.message);
        }
        await context.close();
    };
    // Six at a time: more only wait for each other.
    const waiting = Object.entries(scenarios).filter(([label]) => !process.env.ONLY || label.includes(process.env.ONLY));
    await Promise.all(Array.from({ length: 6 }, async () => { while (waiting.length) await run(waiting.shift()); }));
    await browser.close();
    console.log(`\n${failures === 0 ? 'OK' : failures + ' FAILURE(S)'}`);
    process.exit(failures === 0 ? 0 : 1);
})().catch((e) => {
    console.error('smoke test crashed:', e);
    process.exit(1);
});
