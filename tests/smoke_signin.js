// Signing in, in a real browser: the page and its own script, the first password, a changed
// one, the list of sign-ins, passkeys (Chrome's own software authenticator, at localhost, where browsers
// make them over http), the password removed and set again, the monitor sign-in and the way out. At no point may
// an answer carry a challenge: that is what brings up the browser's own prompt.
//
// It CHANGES THE PASSWORD, twice: run it against a throwaway container on a fresh volume, which
// has no password yet.
//
//   docker run -d --name awgpw --cap-add NET_ADMIN --device /dev/net/tun -p 18080:80 amneziawg-web-ui:local
//   node tests/smoke_signin.js http://127.0.0.1:18080
//
// What the gate does with every route and every kind of ticket is tests/gate_check.py's.
const puppeteer = require('./browser');

const BASE = (process.argv[2] || 'http://127.0.0.1:18080').replace(/\/$/, '');
const USER = process.argv[3] || 'admin';
const FIRST = 'plum-harbor-tuesday';
const SECOND = 'another-harbor-friday';
const MONITOR = 'wall-screen-in-the-hall';
const PHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 27_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3 Mobile/15E148 Safari/604.1';

let failures = 0;
function check(label, ok, detail) {
    if (!ok) failures += 1;
    console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${label}${!ok && detail !== undefined ? ` -> ${JSON.stringify(detail)}` : ''}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const path = (page) => new URL(page.url()).pathname;
const note = (page) => page.evaluate(() => document.querySelector('.lg-note')?.textContent.trim() || '');
const live = (page) => page.waitForFunction(() => typeof amneziaApp !== 'undefined' && amneziaApp.events?.readyState === EventSource.OPEN, { timeout: 15000 });
const arrives = (page, at) => page.waitForFunction((p) => location.pathname === p, { timeout: 15000 }, at).then(() => true, () => false);

(async () => {
    const browser = await puppeteer.launch({ headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
    const challenged = [], errors = [];
    const open = async (context) => {
        const page = await context.newPage();
        page.on('response', (r) => { if (r.headers()['www-authenticate']) challenged.push(r.url()); });
        page.on('pageerror', (e) => errors.push(e.message));
        page.on('console', (m) => { if (/Content Security Policy/i.test(m.text())) errors.push(m.text()); });
        page.loads = [];
        page.on('framenavigated', (f) => { if (f === page.mainFrame()) page.loads.push(new URL(f.url()).pathname); });
        return page;
    };
    // As a person does it. nginx takes 5 tries at once and 10 a minute: over that, wait as told.
    const signIn = async (page, password) => {
        for (;;) {
            await page.$eval('#user', (e) => { /** @type {HTMLInputElement} */ (e).value = ''; });
            await page.type('#user', USER);
            await page.type('#password', password);
            await Promise.all([page.waitForNavigation({ waitUntil: 'load' }), page.click('.btn-primary:not([type="button"])')]);
            if (!/Too many tries/.test(await note(page))) return;
            await sleep(6500);
            await page.goto(new URL('/login', page.url()).href);
        }
    };

    // --- the page ----------------------------------------------------------------------------
    const mine = await browser.createBrowserContext();
    const page = await open(mine);
    await page.emulateMediaFeatures([{ name: 'prefers-color-scheme', value: 'dark' }]);
    await page.goto(`${BASE}/`);
    check('a new panel leads to its first page, which asks for a password and says for whom', path(page) === '/login'
        && /has no password yet.*You will sign in as admin\./.test(await note(page)) && await page.title() === 'Choose a password · AmneziaWG Web UI', await note(page));
    const theme = () => page.evaluate(() => `${document.body.classList.contains('dark')}:${localStorage.getItem('amnezia_theme')}`);
    const themes = [await theme()];
    await page.click('#theme');
    themes.push(await theme());
    await page.reload();
    themes.push(await theme());
    check('the theme is the system\'s, then the one picked, as in the panel', themes.join(' ') === 'true:null false:light false:light', themes);
    await page.type('#password', 'seen');
    const type = () => page.$eval('#password', (e) => /** @type {HTMLInputElement} */ (e).type);
    await page.click('[data-eye]');
    const shown = await type();
    await page.click('[data-eye]');
    check('the eye shows the password and hides it', shown === 'text' && await type() === 'password');
    const picture = (p) => p.$eval('#digits', (c) => /** @type {HTMLCanvasElement} */ (c).toDataURL());
    const moves = async (p) => { await sleep(400); const was = await picture(p); await sleep(700); return was !== await picture(p); };
    const calm = await open(mine);
    await calm.emulateMediaFeatures([{ name: 'prefers-reduced-motion', value: 'reduce' }]);
    await calm.goto(`${BASE}/login`);
    const still = !(await moves(calm)) && (await picture(calm)).length > 5000;
    await calm.close();
    await page.bringToFront();
    check('the digits move, and stand still for whoever asks for less motion', still && await moves(page), { still });

    // --- the first password ------------------------------------------------------------------
    const changeme = `Basic ${Buffer.from(`${USER}:changeme`).toString('base64')}`;
    const opened = [];
    for (const at of ['/', '/api/servers']) opened.push((await fetch(BASE + at, { redirect: 'manual', headers: { Authorization: changeme } })).status);
    check('changeme opens nothing', opened.join(' ') === '303 403', opened);
    // A form on another site, sent by this very browser.
    const elsewhere = await open(mine);
    await elsewhere.setContent(`<form method="post" action="${BASE}/login"><input name="password" value="${SECOND}"><input name="repeat" value="${SECOND}"><button>x</button></form>`);
    await Promise.all([elsewhere.waitForNavigation({ waitUntil: 'load' }), elsewhere.click('button')]);
    check('a form on another site chooses nothing', path(elsewhere) === '/login' && /has no password yet/.test(await note(elsewhere)), await note(elsewhere));
    await elsewhere.close();
    await page.bringToFront();
    await page.reload(); // what was typed goes
    const choose = async (password, repeat = password) => {
        for (;;) {
            await page.type('#password', password);
            await page.type('#repeat', repeat);
            await Promise.all([page.waitForNavigation({ waitUntil: 'load' }), page.click('.btn-primary')]);
            if (!/Too many tries/.test(await note(page))) return note(page);
            await sleep(6500);
        }
    };
    const refused = [await choose('short'), await choose('password123'), await choose(FIRST, `${FIRST}x`)];
    check('a short one, one tried first and a wrong repeat are refused, each with why',
        [/8 characters/, /anybody tries/, /differ/].every((why, i) => why.test(refused[i])), refused);
    await choose(FIRST);
    await live(page);
    check('a good one opens the panel', path(page) === '/' && await page.title() === 'AmneziaWG Web UI');

    // --- a second browser, first without its script -------------------------------------------
    const theirs = await browser.createBrowserContext();
    const other = await open(theirs);
    await other.setUserAgent(PHONE);
    await other.setJavaScriptEnabled(false);
    await other.goto(`${BASE}/`);
    check('there is a password now: a sign-in page like any', path(other) === '/login' && await other.title() === 'Sign in · AmneziaWG Web UI' && !await note(other), await note(other));
    await signIn(other, 'not-the-password');
    check('a wrong password: said, the name kept, the password not', path(other) === '/login' && /Wrong user name or password/.test(await note(other))
        && await other.$eval('#user', (e) => /** @type {HTMLInputElement} */ (e).value) !== '' && await other.$eval('#password', (e) => /** @type {HTMLInputElement} */ (e).value) === '', await note(other));
    await signIn(other, FIRST);
    check('signing in works without the script', path(other) === '/' && await other.title() === 'AmneziaWG Web UI', other.url());
    await other.setJavaScriptEnabled(true);
    await other.reload();
    await live(other);

    // --- a changed password --------------------------------------------------------------------
    const fill = async (values) => { for (const [id, value] of Object.entries(values)) await page.type(`#${id}`, value); };
    const settings = async () => {
        if (!await page.$('#settings-access')) await page.click('#settingsBtn');
        await page.waitForSelector('#s-sign-out');
        await sleep(300);
    };
    await settings();
    await page.click('[data-action="change-password"]');
    await page.waitForSelector('#pw-current');
    await fill({ 'pw-current': FIRST, 'pw-password': SECOND, 'pw-password2': SECOND });
    await page.waitForSelector('#pwSave:not([disabled])');
    page.loads.length = 0;
    other.loads.length = 0;
    // Over a slow link: a request sent with the old ticket meets its end on the way.
    const net = await page.createCDPSession();
    await net.send('Network.enable');
    await net.send('Network.emulateNetworkConditions', { offline: false, latency: 250, downloadThroughput: -1, uploadThroughput: -1 });
    await page.click('#pwSave');
    await page.waitForFunction(() => /stays signed in/.test(document.getElementById('toasts').textContent), { timeout: 10000 });
    await sleep(1500);
    await net.detach();
    await live(page);
    check('the tab that changed the password goes on', page.loads.length === 0 && await page.evaluate(async () => (await fetch('/api/servers')).status) === 200, page.loads);
    check('the other browser is led to the sign-in page', await arrives(other, '/login'), other.url());
    check('which says that the sign-in ended', /sign-in has ended/.test(await note(other)), await note(other));
    const landed = other.loads.length;
    await sleep(2500);
    check('once, not in a loop', other.loads.length === landed && landed === 1, other.loads);

    // --- the list ------------------------------------------------------------------------------
    await signIn(other, SECOND);
    await live(other);
    const folded = () => page.$eval('#s-signins', (e) => /** @type {HTMLElement} */ (e).hidden);
    const counted = await page.waitForFunction(() => /This browser and 1 other/.test(document.getElementById('settings-access').textContent), { timeout: 10000 }).then(() => true, () => false);
    check('the open drawer counts the other browser, folded', counted && await folded());
    await page.click('#s-signins-fold');
    const rows = await page.$$eval('#s-signins .row-name', (all) => all.map((e) => e.textContent));
    check('a click unfolds it, the focus stays', !await folded() && rows.length === 2 && rows[1] === 'Safari on iPhone' && await page.$eval('#s-signins', (e) => /this browser/.test(e.textContent)) && await page.evaluate(() => document.activeElement.id) === 's-signins-fold', rows);
    await page.click('[data-action="end-signin"]');
    await page.waitForSelector('#proof-current');
    check('ending one waits for a password', await page.$eval('#proofSave', (e) => /** @type {HTMLButtonElement} */ (e).disabled));
    await fill({ 'proof-current': 'not-the-password' });
    await page.click('#proofSave');
    await page.waitForFunction(() => document.getElementById('proofChecks').textContent, { timeout: 5000 });
    const said = await page.$eval('#proofChecks', (e) => e.textContent);
    await page.$eval('#proof-current', (e) => { /** @type {HTMLInputElement} */ (e).value = ''; });
    await fill({ 'proof-current': SECOND });
    await page.click('#proofSave');
    check('a wrong one is said, the right one ends it, and that browser is told', /password is wrong/.test(said) && await arrives(other, '/login') && /sign-in has ended/.test(await note(other)), said);
    check('and gone from the list', await page.waitForFunction(() => /This browser only/.test(document.getElementById('settings-access').textContent), { timeout: 5000 }).then(() => true, () => false));

    // --- the monitor sign-in -------------------------------------------------------------------
    await page.waitForFunction(() => !document.getElementById('dialog')?.innerHTML || document.getElementById('dialogRoot').hidden, { timeout: 5000 });
    const flip = () => page.$eval('#s-monitor', (e) => /** @type {HTMLElement} */ (e).click());
    const on = () => page.$eval('#s-monitor', (e) => /** @type {HTMLInputElement} */ (e).checked);
    const asMonitor = async (at) => (await fetch(BASE + at, { redirect: 'manual', headers: { Authorization: `Basic ${Buffer.from(`monitor:${MONITOR}`).toString('base64')}` } })).status;
    await flip();
    await page.waitForSelector('#mon-password');
    await fill({ 'mon-password': MONITOR, 'mon-password2': MONITOR, 'mon-current': SECOND });
    await page.waitForSelector('#monSave:not([disabled])');
    await page.click('#monSave');
    await page.waitForFunction(() => document.getElementById('s-monitor').checked, { timeout: 5000 });
    const codes = [await asMonitor('/api/summary'), await asMonitor('/api/servers'), await asMonitor('/')];
    check('the monitor sign-in reads the summary and nothing else, and this browser stays in',
        codes.join(' ') === '200 401 303' && await page.evaluate(async () => (await fetch('/api/servers')).status) === 200, codes);
    await flip();
    await page.waitForFunction(() => [...document.querySelectorAll('#ask button')].some((b) => b.textContent.trim() === 'Switch off'), { timeout: 5000 });
    await page.click('#ask [data-confirm]');
    await page.waitForFunction(() => !document.getElementById('s-monitor').checked, { timeout: 5000 });
    check('switched off it opens nothing', !await on() && await asMonitor('/api/summary') === 403);

    // --- a passkey -----------------------------------------------------------------------------
    const HOME = BASE.replace('127.0.0.1', 'localhost');
    const own = await open(await browser.createBrowserContext());
    own.setDefaultTimeout(10000);
    await own.setViewport({ width: 1280, height: 860 });
    const cdp = await own.createCDPSession();
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
    const verified = (isUserVerified) => cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified });
    const button = async () => { await own.goto(`${HOME}/login`); return Boolean(await own.$('#passkey button')); };
    const access = async () => {
        await live(own);
        await own.click('#settingsBtn');
        await own.waitForSelector('#s-passkey-add');
        await sleep(300);
    };
    // What the dialog and the list say, once the last request is answered.
    const now = async () => {
        await sleep(200);
        await own.waitForFunction(() => { const save = document.getElementById('proofSave'), key = document.getElementById('proofKey'); return !save || !(key || save).disabled || document.getElementById('proofChecks').textContent; });
        return own.evaluate(() => ({ dialog: !document.getElementById('dialogRoot').hidden, error: document.getElementById('proofChecks')?.textContent || '',
            alone: Boolean(document.querySelector('.proof.is-alone')), shown: [...document.querySelectorAll('#proofForm :is(button, .field-box, .or-line)')].filter((e) => /** @type {HTMLElement} */ (e).offsetParent).map((e) => e.textContent.trim()).join(),
            off: [...document.querySelectorAll('#proofForm button:disabled')].map((e) => e.id).join(), said: [...document.querySelectorAll('#toasts .flex-1')].pop()?.textContent || '',
            rows: [...document.querySelectorAll('#s-passkeys .row-name')].map((e) => e.textContent), text: document.getElementById('s-passkeys')?.textContent || '',
            title: document.getElementById('dialogTitle')?.textContent || '', signins: document.querySelectorAll('#s-signins .row-name').length, noted: localStorage.getItem('passkey') }));
    };
    const byPassword = async (password) => {
        if (await own.$('.proof.is-alone')) await own.click('#proofElse');
        await own.$eval('#proof-current', (e) => { /** @type {HTMLInputElement} */ (e).value = ''; });
        await own.type('#proof-current', password);
        await own.keyboard.press('Enter');
        return now();
    };
    // Its button on the page: '' once inside, else what the page says. Too many tries are waited out.
    const enter = async () => {
        for (;;) {
            await own.click('#passkey button');
            await own.waitForFunction(() => location.pathname === '/' || !document.getElementById('passkeySays')?.hidden);
            if (path(own) === '/') return '';
            const says = await own.$eval('#passkeySays span', (e) => e.textContent);
            if (!/Too many tries/.test(says)) return says;
            await sleep(6500);
        }
    };
    const none = await button();
    await signIn(own, SECOND);
    await access();
    await own.click('#s-passkey-add');
    const mistaken = await byPassword('not-the-password');
    // The device has made it, and the server keeps none.
    await own.evaluate(() => {
        const real = window.fetch;
        window.fetch = (url, init) => {
            if (url !== '/api/passkeys' || init?.method !== 'POST') return real(url, init);
            window.fetch = real;
            return Promise.resolve(new Response('{"error": "It could not be saved"}', { status: 500, headers: { 'Content-Type': 'application/json' } }));
        };
    });
    const unsaved = await byPassword(SECOND);
    check('a wrong password adds no passkey, and one the server refuses is said and not noted', /password is wrong/.test(mistaken.error) && unsaved.dialog
        && unsaved.error === 'It could not be saved' && !unsaved.off && !unsaved.noted, { mistaken, unsaved });
    const added = await byPassword(SECOND);
    check('a passkey is added with the password', !added.dialog && added.said === 'Passkey added' && added.rows.length === 1 && /unused/.test(added.text) && Boolean(added.noted), added);
    await own.click('#s-passkey-add');
    await own.click('#proofKey');
    const twice = await now();
    check('a dialog has the passkey alone; the same device a second time is told so', twice.alone && twice.shown === 'Continue with a passkey,Use the password instead,Cancel'
        && twice.error === 'This device has a passkey for here already.', twice);
    await own.keyboard.press('Escape');
    await cdp.send('Network.clearBrowserCookies'); // its sign-in stays in the list
    const there = await button();
    const form = () => own.evaluate(() => ({ alone: document.querySelector('.lg-form').classList.contains('lg-alone'), fields: document.querySelectorAll('.lg-form .field-box').length, focus: document.activeElement.id }));
    const alone = await form();
    await own.click('.lg-else');
    const linked = await form();
    check('the page then asks for it alone, the password behind a link', !none && there && alone.alone && alone.fields === 0 && !linked.alone && linked.fields === 2 && linked.focus === 'user', { none, there, alone, linked });
    await signIn(own, 'not-the-password');
    const mistyped = await form();
    check('after a wrong password it asks for the password again', !mistyped.alone && mistyped.fields === 2 && /Wrong user name or password/.test(await note(own)), mistyped);
    await button();
    await verified(false);
    const cancelled = await enter();
    check('a refused finger is said, and the password is back', cancelled === 'No passkey was used.' && (await form()).fields === 2, cancelled);
    await verified(true);
    check('the passkey signs in', await enter() === '' && path(own) === '/', own.url());
    await access();
    await own.click('#s-passkeys-fold');
    await own.click('#s-signins-fold');
    const listed = await now();
    check('its row says from where and when', /\d+\.\d+\.\d+\.\d+|::/.test(listed.text) && /just now/.test(listed.text), listed.text);
    const tip = async (at) => {
        await own.mouse.move(5, 5);
        await sleep(200);
        await own.hover(at);
        await sleep(900);
        return own.$$eval('.tx-facts tr', (all) => all.map((e) => e.textContent).join(' | '));
    };
    const tips = [await tip('#s-passkeys .row-name'), await tip('#s-signins .row-name')];
    check('the tips say the site and the addresses', /^made forlocalhost \| added.* in Chrome on .* \| last used.*, from /.test(tips[0]) && /^signed in.*, from .* \| last usednow \| ends/.test(tips[1]), tips);
    // Closed while the server still answers: the browser is asked nothing, and nothing is done.
    await own.evaluate(() => {
        const real = window.fetch;
        window.fetch = async (url, init) => {
            const answer = await real(url, init);
            if (String(url).startsWith('/api/passkeys/')) { window.fetch = real; await new Promise((r) => { setTimeout(r, 500); }); }
            return answer;
        };
        const get = navigator.credentials.get.bind(navigator.credentials);
        window['asked'] = 0;
        navigator.credentials.get = (what) => { window['asked'] += 1; return get(what); };
    });
    // This browser's own sign-in from before its cookies went: the newest but this one.
    const ends = `#s-end-${await own.evaluate(async () => (await (await fetch('/api/signins')).json()).signins.filter((s) => !s.this).sort((a, b) => b.issued - a.issued)[0].id)}`;
    await own.click(ends);
    await own.click('#proofKey');
    await own.keyboard.press('Escape');
    await own.click('#s-password-change');
    await own.waitForSelector('#pw-current');
    await sleep(900);
    const left = await now();
    check('a dialog closed meanwhile asks for no passkey, ends nothing and leaves the next one open', left.title === 'Change password' && left.signins === listed.signins
        && await own.evaluate(() => window['asked']) === 0, left);
    await own.keyboard.press('Escape');
    await verified(false);
    await own.click(ends);
    await own.click('#proofKey');
    const unverified = await now();
    await verified(true);
    await own.click('#proofKey');
    const endedBy = await now();
    check('a refused finger in a dialog brings the password back; then the passkey ends a sign-in', unverified.error === 'No passkey was used.' && !unverified.alone && unverified.off === 'proofSave'
        && unverified.signins === listed.signins && endedBy.said === 'Sign-in ended' && endedBy.signins === listed.signins - 1, { unverified, endedBy });
    // Nothing noted: the browser offers one in the name's field, which this authenticator takes at once.
    await own.evaluate(() => localStorage.removeItem('passkey'));
    await cdp.send('Network.clearBrowserCookies');
    await sleep(6500); // a try for it: nobody presses again
    await own.goto(`${HOME}/login`);
    check('elsewhere the browser offers it in the name\'s field', await arrives(own, '/') && Boolean((await now()).noted), own.url());
    await access();

    // --- no password -----------------------------------------------------------------------------
    const bySecond = async () => (await fetch(`${BASE}/api/servers`, { headers: { Authorization: `Basic ${Buffer.from(`${USER}:${SECOND}`).toString('base64')}` } })).status;
    const accessSays = () => own.$eval('#settings-access', (e) => /** @type {HTMLElement} */ (e).innerText);
    const before = await bySecond();
    await own.click('#s-password-remove');
    const locked = await now();
    const warned = /lock yourself out/.test(await own.$eval('#proofForm', (e) => e.textContent));
    await own.click('#proofAgree');
    await own.click('#proofKey');
    await own.waitForFunction(() => document.getElementById('s-password-change')?.textContent.includes('Set a password'));
    await now();
    check('the password is removed by a passkey, once the warning is ticked; a script with it is refused', before === 200 && locked.off === 'proofKey'
        && warned && /Passkeys only/.test(await accessSays()) && !await own.$('#s-password-remove') && await bySecond() === 401, { before, locked });
    check('the other browser is out, and its page at a plain address asks for nothing', await arrives(page, '/login') && !await page.$('.field') && !await page.$('.lg-form button')
        && /Open its https address/.test(await page.$eval('.lg-form', (e) => e.textContent)), page.url());
    await own.click('#s-passkeys-fold');
    await own.click('[data-action="end-passkey"]');
    await own.click('#proofKey');
    const last = await now();
    check('the last passkey stays, and no dialog asks for a password', /The last passkey for this address stays/.test(last.error) && last.shown === 'Remove with a passkey,Cancel'
        && /Use another passkey for this/.test(await own.$eval('#proofForm', (e) => /** @type {HTMLElement} */ (e).innerText)), last);
    await own.keyboard.press('Escape');
    await cdp.send('Network.clearBrowserCookies');
    await button();
    const keyed = await own.evaluate(() => ({ fields: document.querySelectorAll('.lg-form .field-box').length, buttons: [...document.querySelectorAll('.lg-form button')].map((e) => e.textContent.trim()).join(), none: Boolean(document.getElementById('passkeyNone')) }));
    check('the page has the passkey alone, and it signs in', keyed.fields === 0 && keyed.buttons === 'Sign in with a passkey' && !keyed.none && await enter() === '', keyed);
    await access();
    // Both forms with a new password, closed while the server still answers: no passkey is asked for, nothing is saved.
    const closed = [];
    for (const [opener, field, save] of [['#s-password-change', '#pw-password', '#pwSave'], ['#s-monitor', '#mon-password', '#monSave']]) {
        await own.evaluate(() => {
            const real = window.fetch, get = navigator.credentials.get.bind(navigator.credentials);
            window['asked'] = [];
            window.fetch = async (url, init) => {
                if (init?.method === 'POST' && url !== '/api/validate') window['asked'].push(String(url));
                const answer = await real(url, init);
                if (url === '/api/passkeys/confirm') { window.fetch = real; await new Promise((r) => { setTimeout(r, 500); }); }
                return answer;
            };
            navigator.credentials.get = (what) => { window['asked'].push('a passkey'); return get(what); };
        });
        await own.$eval(opener, (e) => /** @type {HTMLElement} */ (e).click());
        await own.waitForSelector(field);
        await own.type(field, SECOND);
        await own.type(`${field}2`, SECOND);
        await own.waitForSelector(`${save}:not([disabled])`);
        await own.click(save);
        await own.click('#dialog [data-discard]');
        await sleep(1200);
        closed.push(await own.evaluate(() => window['asked'].join()));
    }
    check('without a password too, a form closed meanwhile asks for no passkey and saves nothing', closed.every((asked) => asked === '/api/passkeys/confirm')
        && /Passkeys only/.test(await accessSays()) && await bySecond() === 401 && !await own.$eval('#s-monitor', (e) => /** @type {HTMLInputElement} */ (e).checked), closed);
    await own.click('#s-password-change');
    await own.waitForSelector('#pw-password');
    const asksCurrent = Boolean(await own.$('#pw-current'));
    await own.type('#pw-password', SECOND);
    await own.type('#pw-password2', SECOND);
    await own.waitForSelector('#pwSave:not([disabled])');
    await own.click('#pwSave');
    await own.waitForFunction(() => document.getElementById('s-password-change')?.textContent.includes('Change password'));
    check('a password is set again by the passkey, and opens the panel to a script', !asksCurrent && await bySecond() === 200);

    if (await own.$eval('#s-passkeys', (e) => /** @type {HTMLElement} */ (e).hidden)) await own.click('#s-passkeys-fold');
    await own.click('[data-action="end-passkey"]');
    await own.click('#proofKey');
    const gone = await now();
    check('it removes itself, and is forgotten', gone.said === 'Passkey removed' && gone.rows.length === 0 && !gone.noted, gone);
    await cdp.send('Network.clearBrowserCookies');
    check('no button without a passkey', !(await button()));
    await own.close();
    await page.bringToFront();
    await page.goto(`${BASE}/login`);
    await signIn(page, SECOND);

    // --- the way out ---------------------------------------------------------------------------
    const second = await open(mine); // another tab of the same browser
    await second.goto(`${BASE}/`);
    await live(second);
    await page.bringToFront();
    await settings();
    await page.click('#s-sign-out');
    check('signing out leads to the sign-in page', await arrives(page, '/login') && !await note(page), page.url());
    await second.bringToFront();
    check('the other tab of this browser follows', await arrives(second, '/login'), second.url());
    await page.bringToFront();
    await page.goto(`${BASE}/`);
    check('and the panel stays shut', path(page) === '/login');
    const cookies = (await mine.cookies()).filter((c) => /awg_ticket/.test(c.name));
    check('no cookie is left', cookies.length === 0, cookies.map((c) => c.name));

    check('no answer asked for the browser\'s own prompt', challenged.length === 0, challenged);
    check('no error on any page', errors.length === 0, errors);
    await browser.close();
    console.log(`\n${failures === 0 ? 'OK' : `${failures} FAILURE(S)`}`);
    process.exit(failures === 0 ? 0 : 1);
})().catch((e) => {
    console.error('smoke test crashed:', e);
    process.exit(1);
});
