// The sign-in page's own script (templates/login.html): the theme, the eye in a password field and
// the digits behind the dialog. Signing in works without it.
(() => {
    const SVG = (path) => `<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${path}</svg>`;
    const SUN = SVG('<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>');
    const MOON = SVG('<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>');

    // Where the app keeps its theme: login.html names it, as lan-dash has this file too.
    const THEME_KEY = document.body.dataset.themeKey || '';
    // The app's own choice (app.js getPreferredTheme), or else the system's.
    const prefersDark = () => {
        try {
            const saved = localStorage.getItem(THEME_KEY);
            if (saved === 'dark' || saved === 'light') return saved === 'dark';
        } catch (_) {
            // ignore
        }
        return window.matchMedia('(prefers-color-scheme: dark)').matches;
    };
    const isDark = () => document.body.classList.contains('dark');
    const setDark = (/** @type {boolean} */ dark) => {
        document.body.classList.toggle('dark', dark);
        document.documentElement.dataset.theme = dark ? 'dark' : 'light'; // lan-dash's styles go by this
    };
    // Now, as the body begins: nothing has been drawn.
    document.documentElement.classList.add('has-script');
    setDark(prefersDark());

    const stillness = window.matchMedia('(prefers-reduced-motion: reduce)');
    // Each row's colour where a run of brighter digits passes, and the rest: dark theme, light theme.
    const REST = ['#b79cf7', '#7e22ce'], LEFT = ['#6cb0ff', '#1d5fae'], RIGHT = ['#f08a5d', '#c2410c'];
    // Seconds per digit, pixels per second, and how strong: around the logo, behind the form.
    const DIGITS = { glide: [3, 5], runs: [13, 24], every: [5, 12], fade: 0.9, lit: 0.5, top: 0.55, below: 0.25 };
    let drawing = 0;

    // Rows of hex digits gliding behind the dialog's content, fainter behind the form. Along each
    // row two brighter runs travel, as packets do; a digit now and then fades into another.
    const drawDigits = () => {
        const mine = ++drawing;
        const canvas = /** @type {HTMLCanvasElement} */ (document.getElementById('digits'));
        const card = canvas.parentElement;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;
        const box = card.getBoundingClientRect();
        const width = card.clientWidth, height = card.clientHeight, scale = Math.min(window.devicePixelRatio || 1, 2);
        canvas.width = width * scale;
        canvas.height = height * scale;
        ctx.scale(scale, scale);
        const place = (/** @type {Element} */ el) => {
            const r = el.getBoundingClientRect();
            return { x: r.left - box.left, y: r.top - box.top, w: r.width, h: r.height };
        };
        const title = place(card.querySelector('.lg-title')), logo = place(card.querySelector('.lg-mark'));
        const formTop = place(card.querySelector('.lg-form')).y;
        const cx = logo.x + logo.w / 2, cy = logo.y + logo.h / 2, cellWidth = 10, rowHeight = 16;
        const cols = Math.ceil(width / cellWidth) + 2, span = width + 260;

        // The rows: about 16 px apart, one in the middle of each gap between the fields, none cut in half.
        const solid = [...card.querySelectorAll('.lg-note, .field-box, .btn-primary, .lg-quiet')].map(place);
        const last = solid[solid.length - 1];
        const gaps = [solid[0].y - 9, ...solid.slice(1).map((next, i) => (solid[i].y + solid[i].h + next.y) / 2), last.y + last.h + 12];
        const rows = [];
        for (let y = gaps[0] - rowHeight; y > 6; y -= rowHeight) rows.unshift(y);
        gaps.forEach((gap, i) => {
            rows.push(gap);
            if (i === gaps.length - 1) return;
            const n = Math.round((gaps[i + 1] - gap) / rowHeight);
            for (let j = 1; j < n; j++) rows.push(gap + (gaps[i + 1] - gap) * j / n);
        });

        const pick = () => '0123456789abcdef'[Math.random() * 16 | 0];
        const from = (/** @type {number[]} */ [low, high]) => low + Math.random() * (high - low);
        const cells = rows.map(() => Array.from({ length: cols }, () => ({ digit: pick(), tint: Math.random(), every: from(DIGITS.every), at: Math.random() * 16, turn: -1 })));
        const lanes = rows.map((_, r) => {
            const way = r % 2 ? 1 : -1, first = Math.random();
            return { way, glide: way * from(DIGITS.glide), speed: way * from(DIGITS.runs),
                runs: [0, 0.5].map((k) => ({ at: (first + k + Math.random() * 0.2) * span, length: 60 + Math.random() * 80 })) };
        });
        const smooth = (a, b, v) => {
            const t = Math.min(1, Math.max(0, (v - a) / (b - a)));
            return t * t * (3 - 2 * t);
        };
        ctx.font = '600 12.5px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';

        let before = 0;
        // About 30 times a second, and never in a hidden tab, where the browser asks for no frame.
        const frame = (/** @type {number} */ now) => {
            if (mine !== drawing) return;
            const still = stillness.matches;
            if (!still) requestAnimationFrame(frame);
            if (before && now - before < 33) return;
            before = now;
            const t = now / 1000, theme = isDark() ? 0 : 1;
            ctx.clearRect(0, 0, width, height);
            rows.forEach((y, r) => {
                const lane = lanes[r], strength = DIGITS.top - (DIGITS.top - DIGITS.below) * smooth(formTop - 70, formTop + 40, y);
                const gone = t * lane.glide, step = Math.floor(gone / cellWidth), shift = gone - step * cellWidth;
                const heads = lane.runs.map((run) => ({ x: ((run.at + t * lane.speed) % span + span) % span - 200, length: run.length }));
                for (let c = 0; c < cols; c++) {
                    const cell = cells[r][((c - step) % cols + cols) % cols], x = (c - 0.5) * cellWidth + shift;
                    const life = (t + cell.at) / cell.every, turn = Math.floor(life), age = (life - turn) * cell.every;
                    if (cell.turn !== turn) {
                        cell.turn = turn;
                        cell.digit = pick();
                    }
                    const seen = still ? 1 : smooth(0, DIGITS.fade, age) * (1 - smooth(cell.every - DIGITS.fade, cell.every, age));
                    const halo = Math.exp(-Math.pow(Math.hypot((x - cx) / 1.4, y - cy) / 100, 2));
                    let lit = 0;
                    for (const head of heads) {
                        if (x > head.x && x < head.x + head.length) lit = Math.max(lit, Math.pow(Math.sin(Math.PI * (x - head.x) / head.length), 1.3));
                    }
                    // Room around the title.
                    const room = 1 - 0.97 * Math.exp(-Math.pow((x - cx) / (title.w / 2 + 14), 6) - Math.pow((y - title.y - title.h / 2) / (title.h / 2 + 9), 4));
                    const alpha = (0.07 + 0.07 * halo + 0.05 * cell.tint + DIGITS.lit * lit) * seen * strength * room * (theme ? 1 : 1.1);
                    if (alpha < 0.015) continue;
                    ctx.fillStyle = (lit > 0.12 ? (lane.way > 0 ? RIGHT : LEFT) : REST)[theme];
                    ctx.globalAlpha = Math.min(1, alpha);
                    ctx.fillText(cell.digit, x, y);
                }
            });
        };
        requestAnimationFrame(frame);
    };

    document.addEventListener('DOMContentLoaded', () => {
        const button = document.getElementById('theme');
        const label = () => {
            button.innerHTML = isDark() ? SUN : MOON;
            button.title = isDark() ? 'Switch to light theme' : 'Switch to dark theme';
            button.setAttribute('aria-label', button.title);
        };
        label();
        button.addEventListener('click', () => {
            setDark(!isDark());
            try {
                localStorage.setItem(THEME_KEY, isDark() ? 'dark' : 'light');
            } catch (_) {
                // ignore
            }
            label();
            if (stillness.matches) drawDigits(); // it draws once: again, in the other colours
        });

        const show = (/** @type {HTMLElement} */ eye, /** @type {boolean} */ shown) => {
            const field = /** @type {HTMLInputElement} */ (document.getElementById(eye.dataset.eye));
            field.type = shown ? 'text' : 'password';
            eye.setAttribute('aria-pressed', String(shown));
            eye.title = shown ? 'Hide the password' : 'Show the password';
            eye.setAttribute('aria-label', eye.title);
        };
        const eyes = /** @type {HTMLElement[]} */ ([...document.querySelectorAll('[data-eye]')]);
        for (const eye of eyes) eye.addEventListener('click', () => show(eye, eye.getAttribute('aria-pressed') !== 'true'));
        // Sent hidden again: a password manager looks for a password field, and Back shows the page as it was.
        document.addEventListener('submit', () => eyes.forEach((eye) => show(eye, false)));

        drawDigits();
        window.addEventListener('resize', drawDigits);
        stillness.addEventListener('change', drawDigits);
    });
})();
