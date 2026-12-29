// Signing in, in a real browser: the page and its own script, the first password, a changed
// one, the list of sign-ins, the monitor sign-in and the way out. At no point may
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
            await Promise.all([page.waitForNavigation({ waitUntil: 'load' }), page.click('.btn-primary')]);
            if (!/Too many tries/.test(await note(page))) return;
            await sleep(6500);
            await page.goto(`${BASE}/login`);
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
    await page.waitForSelector('#end-current');
    check('ending one waits for a password', await page.$eval('#endSave', (e) => /** @type {HTMLButtonElement} */ (e).disabled));
    await fill({ 'end-current': 'not-the-password' });
    await page.click('#endSave');
    await page.waitForFunction(() => document.getElementById('endChecks').textContent, { timeout: 5000 });
    const said = await page.$eval('#endChecks', (e) => e.textContent);
    await page.$eval('#end-current', (e) => { /** @type {HTMLInputElement} */ (e).value = ''; });
    await fill({ 'end-current': SECOND });
    await page.click('#endSave');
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
