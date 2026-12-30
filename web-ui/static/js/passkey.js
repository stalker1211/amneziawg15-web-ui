// Passkeys in the browser (lan-dash's item 417): the sign-in page's button, and for Options making a
// new one (Passkey.make) and
// using one in place of the password (Passkey.use). Written to be copied to the AmneziaWG panel as it is. What the server checks
// of it is core/passkeys.py's.
const Passkey = (() => {
    const bytes = (/** @type {string} */ text) => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
    const text = (/** @type {ArrayBuffer} */ data) => btoa(String.fromCharCode(...new Uint8Array(data))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    // Whether this browser can, here: not over http, but for localhost.
    const can = () => Boolean(window.isSecureContext && window.PublicKeyCredential && navigator.credentials);

    // The passkey that last worked in this browser, by its id (item 423): no page may ask whether there is
    // one here, so it is noted. Not one of a phone's or a stick's: that may be elsewhere next time.
    const NOTED = 'passkey';
    const known = () => { try { return localStorage.getItem(NOTED) || ''; } catch (_) { return ''; } };
    const forget = () => { try { localStorage.removeItem(NOTED); } catch (_) { /* nothing noted */ } };
    const note = (/** @type {PublicKeyCredential} */ got) => {
        if (got.authenticatorAttachment === 'cross-platform') return;
        try { localStorage.setItem(NOTED, got.id); } catch (_) { /* asked again next time */ }
    };
    let fresh = null; // the one made last: noted once the server has it
    const kept = () => {
        if (fresh) note(fresh);
        fresh = null;
    };

    // What a refusal of the browser's says. It tells "cancelled" from "none here" to nobody.
    const words = (/** @type {Error} */ err, /** @type {string} */ none) => (err.name === 'NotAllowedError' || err.name === 'AbortError' ? none
        : err.name === 'InvalidStateError' ? 'This device has a passkey for here already.' : err.message);

    /** A new passkey, from what POST /api/passkeys/ask answered: the body for POST /api/passkeys, and after that kept(). */
    async function make(asked) {
        let made;
        try {
            made = await navigator.credentials.create({ publicKey: {
                challenge: bytes(asked.challenge),
                rp: { id: asked.name, name: asked.title },
                user: { id: bytes(btoa(asked.owner)), name: asked.user, displayName: `${asked.user}, ${asked.title}` },
                pubKeyCredParams: asked.kinds.map((alg) => ({ type: 'public-key', alg })),
                excludeCredentials: asked.known.map((id) => ({ type: 'public-key', id: bytes(id) })),
                authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
                attestation: 'none',
                timeout: asked.seconds * 1000,
            } });
        } catch (err) {
            throw new Error(words(err, 'No passkey was made.'));
        }
        fresh = made;
        const { response } = made;
        return { id: made.id, client: text(response.clientDataJSON), auth: text(response.getAuthenticatorData()), key: text(response.getPublicKey()) };
    }

    const post = async (/** @type {string} */ url, /** @type {object} */ body) => {
        let res;
        try {
            res = await fetch(url, { method: 'POST', headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        } catch (_) {
            throw new Error('No answer. Try again.');
        }
        if (res.status === 429) throw new Error('Too many tries. Wait a minute, then try again.');
        const got = await res.json().catch(() => ({}));
        if (!res.ok) throw Object.assign(new Error(got.error || `It did not work (HTTP ${res.status}).`), { refused: res.status === 403 });
        return got;
    };

    /** A passkey's answer to a challenge of the server's. `asked.ids`: which will do; without it, any for this address.
     * `waits`: a signal that ends it, for one offered in a field and not asked at once. */
    async function use(asked, waits = null) {
        let got;
        try {
            got = await navigator.credentials.get({ ...(waits ? { mediation: 'conditional', signal: waits } : {}), publicKey: { challenge: bytes(asked.challenge), rpId: asked.name, userVerification: 'required', timeout: asked.seconds * 1000,
                allowCredentials: (asked.ids || []).map((id) => ({ type: 'public-key', id: bytes(id) })) } });
        } catch (err) {
            throw new Error(words(err, 'No passkey was used.'));
        }
        note(got);
        const { response } = got;
        return { id: got.id, client: text(response.clientDataJSON), auth: text(response.authenticatorData), signature: text(response.signature) };
    }

    // The sign-in page: #passkey is the button and what is under it, #passkeySays what went wrong.
    const box = document.getElementById('passkey');
    if (box && !can()) box.remove();
    else if (box) {
        document.getElementById('passkeyNone')?.remove(); // said where there is no password either
        page();
    }
    function page() {
        const form = box.closest('form'), button = box.querySelector('button'), says = document.getElementById('passkeySays');
        const redraw = () => window.dispatchEvent(new Event('resize')); // login.js: the digits behind go by what is there
        let offered = null; // the question that waits in the name's field
        let apart = null; // what the password needs, while it is out of the page

        const enter = async (/** @type {() => Promise<object>} */ ask) => {
            says.hidden = true;
            try {
                await post('/login/passkey', await ask());
                window.location.replace('/');
                return true;
            } catch (err) {
                if (err.refused) forget();
                says.querySelector('span').textContent = err.message;
                says.hidden = false;
            }
            withPassword();
            redraw();
            return false;
        };
        button.addEventListener('click', async () => {
            button.disabled = true;
            if (offered) offered.abort(); // a browser asks one thing at a time
            if (!await enter(async () => use(await post('/login/passkey/ask', {})))) button.disabled = false;
        });

        // Where one has worked (known): it alone, and the password by the link under it or when it fails.
        function withPassword() {
            form.classList.remove('lg-alone');
            if (apart) box.after(...apart);
            apart = null;
        }
        const other = box.querySelector('.lg-else'); // not there when the password was removed
        other?.addEventListener('click', () => {
            withPassword();
            redraw();
            document.getElementById('user').focus();
        });

        // Elsewhere the browser offers one in the name's field, if it has any. The question is good for
        // some minutes: a new one before that, once the page is looked at. By the clock: a timer stands
        // still while the computer sleeps.
        async function offer() {
            const mine = new AbortController(), since = Date.now();
            offered = mine; // before the first wait: the button may be pressed in any of them
            try {
                if (!await window.PublicKeyCredential.isConditionalMediationAvailable?.() || mine.signal.aborted) return;
                const asked = await post('/login/passkey/ask', {});
                if (mine.signal.aborted) return;
                const over = setInterval(() => {
                    if (Date.now() - since < (asked.seconds - 30) * 1000) return;
                    mine.abort();
                    if (!document.hidden) offer();
                    else document.addEventListener('visibilitychange', () => offer(), { once: true });
                }, 5000);
                const answer = await use(asked, mine.signal).finally(() => clearInterval(over));
                await enter(async () => answer);
            } catch (_) {
                // nobody asked for it, so nothing is said
            }
        }
        const typed = 'typed' in box.dataset; // a password, a moment ago: it was wrong, or one too many
        if (!other) return;
        if (known() && !typed) {
            form.classList.add('lg-alone');
            // Out of the page once login.js has seen to its eye: a hidden field would spoil the digits.
            document.addEventListener('DOMContentLoaded', () => {
                if (!form.classList.contains('lg-alone')) return;
                apart = [...form.children].filter((el) => el !== box && el !== says && !el.matches('.lg-note, .lg-quiet'));
                apart.forEach((el) => el.remove());
                redraw();
            });
        } else if (!typed) offer();
    }
    return { can, make, kept, use, known, forget };
})();
