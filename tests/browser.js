// puppeteer for the browser scripts (smoke_*.js, screenshot.js), so each runs as plain
// `node tests/<script>.js` with local Node: Node's own lookup first (a NODE_PATH, or a
// node_modules beside the tree), else the global install (`npm i -g puppeteer`, found
// through `npm root -g`, which Node never searches by itself).
const path = require('path');
const { execFileSync } = require('child_process');

function load() {
    try {
        return require('puppeteer');
    } catch (error) {
        if (error.code !== 'MODULE_NOT_FOUND') throw error;
    }
    let root = '';
    try {
        root = execFileSync('npm', ['root', '-g'], { encoding: 'utf8' }).trim();
        return require(path.join(root, 'puppeteer'));
    } catch (error) {
        if (error.code && error.code !== 'MODULE_NOT_FOUND' && error.code !== 'ENOENT') throw error;
    }
    console.error(`puppeteer not found (nor in ${root || "npm's global root"}): npm i -g puppeteer`);
    process.exit(2);
}

const puppeteer = load();

// Signs a page's browser in, for the scripts that are not about signing in: one ticket for the
// whole run, asked for as the page's form does, so any number of tabs is one of nginx's 10 tries
// a minute. The demo (tests/demo_server.py) has no gate and needs none.
let ticket;
async function signIn(page, base, user, password) {
    ticket ??= (async () => {
        if (new URL((await fetch(base)).url).pathname !== '/login') return null;
        const answer = await fetch(new URL('/login', base), { method: 'POST', redirect: 'manual', body: new URLSearchParams({ user, password }) });
        const [, name, value] = /^((?:__Host-)?awg_ticket_\w+)=([^;]+)/.exec(answer.headers.get('set-cookie') || '') || [];
        if (!value) throw new Error(`signing in as ${user} was refused: ${answer.status}`);
        return { name, value, url: base, httpOnly: true, sameSite: 'Lax' };
    })();
    const cookie = await ticket;
    if (cookie) await page.setCookie(cookie);
}

module.exports = { launch: (options) => puppeteer.launch(options), signIn };
