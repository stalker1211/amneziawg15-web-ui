// The README's screenshots: the main page, the sign-in page and ⚙'s passkeys in both themes, from
// tests/demo_server.py's example data (documentation-range addresses, random keys: nothing real can show).
// --day-time 21:30 plays the demo's invented day at an evening video, whatever the clock
// says, so every run shows the same kind of traffic (at lunch it is nearly idle).
//
//   uv run --no-project --python 3.14 --with-requirements web-ui/requirements.txt tests/demo_server.py --day-time 21:30 &
//   node tests/screenshot.js            # puppeteer: tests/browser.js (npm i -g puppeteer)
//
// Writes screenshot.png (dark) and screenshot-light.png, 1280 px wide at 2x, the full page,
// and screenshot-login(-light).png and screenshot-passkeys(-light).png, a window of 1000 x 640, in the current
// directory (an optional second argument names another). Each in its own browser context, so
// the page follows the emulated OS preference as a first visit does. The main page is taken
// once there is live traffic in the header's tile (the demo's loop ticks every 5 s; a rate
// needs two readings), the sign-in page as over https, with a passkey made for it first (by Chrome's
// software authenticator, at localhost, where browsers make them over http). It checks the theme after, and exits
// non-zero without writing a file when anything is off.
const path = require('path');
const puppeteer = require('./browser');

const BASE = process.argv[2] || 'http://localhost:8099';
const OUT = process.argv[3] || '.';
const SHOTS = [
    ['dark', '/', 'screenshot.png'], ['light', '/', 'screenshot-light.png'],
    ['dark', 'passkeys', 'screenshot-passkeys.png'], ['light', 'passkeys', 'screenshot-passkeys-light.png'], // before one is made
    ['dark', '/login', 'screenshot-login.png'], ['light', '/login', 'screenshot-login-light.png'],
];
const TRAFFIC_TIMEOUT_MS = 60000;

// Signs in (any password will do in the demo) and opens ⚙ with the passkeys folded out.
async function openPasskeys(page) {
    await page.goto(`${BASE}/login`);
    await page.type('#user', 'admin');
    await page.type('#password', 'any');
    await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), page.keyboard.press('Enter')]);
    await page.click('#settingsBtn');
    await page.waitForSelector('#s-passkeys-fold');
    await new Promise((r) => setTimeout(r, 500)); // the drawer slides in
    await page.click('#s-passkeys-fold');
    await page.mouse.move(5, 5);
}

// A passkey for this address, so the sign-in page has its button.
async function makePasskey(browser) {
    const page = await (await browser.createBrowserContext()).newPage();
    const cdp = await page.createCDPSession();
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
    await openPasskeys(page);
    await page.click('#s-passkey-add');
    await page.type('#proof-current', 'any');
    await page.keyboard.press('Enter');
    await page.waitForFunction(() => localStorage.getItem('passkey'), { timeout: 10000 });
    await page.browserContext().close();
}

(async () => {
    const browser = await puppeteer.launch({ args: ['--no-sandbox', '--disable-dev-shm-usage'] });
    let failed = false;
    try {
        for (const [theme, where, file] of SHOTS) {
            const context = await browser.createBrowserContext();
            const page = await context.newPage();
            const login = where === '/login', passkeys = where === 'passkeys';
            if (file === 'screenshot-login.png') await makePasskey(browser);
            await page.setViewport({ ...(login || passkeys ? { width: 1000, height: 640 } : { width: 1280, height: 900 }), deviceScaleFactor: 2 });
            await page.emulateMediaFeatures([{ name: 'prefers-color-scheme', value: theme }]);
            if (login) await page.setExtraHTTPHeaders({ 'X-Forwarded-Proto': 'https' });
            if (passkeys) await openPasskeys(page);
            else await page.goto(BASE + where, { waitUntil: 'networkidle2' });

            if (!login && !passkeys) {
                await page.waitForFunction(
                    () => parseFloat(document.getElementById('stripTrafficNow')?.textContent) > 0,
                    { timeout: TRAFFIC_TIMEOUT_MS, polling: 500 },
                );
            }
            await new Promise((r) => setTimeout(r, 1000)); // the tick's redraw, the page's script

            const state = await page.evaluate(() => ({
                dark: document.body.classList.contains('dark'),
                traffic: document.getElementById('stripTrafficNow')?.textContent,
                form: Boolean(document.querySelector('input[type=password]')),
                passkeys: document.querySelectorAll('#passkey button, #s-passkeys:not([hidden]) .row-name').length,
            }));
            const ok = state.dark === (theme === 'dark') && state.form === login && state.passkeys === (login ? 2 : passkeys ? 3 : 0);
            console.log(`  ${ok ? 'OK  ' : 'FAIL'}  ${file}: ${JSON.stringify(state)}`);
            if (ok) {
                await page.screenshot({ path: path.join(OUT, file), fullPage: !login && !passkeys });
            } else {
                failed = true;
            }
            await context.close();
        }
    } catch (error) {
        console.error(`  FAIL  ${error.message}`);
        failed = true;
    } finally {
        await browser.close();
    }
    process.exit(failed ? 1 : 0);
})();
