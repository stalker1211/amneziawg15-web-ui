"""Static checks on the frontend: it is self-contained, and dark mode cannot be forgotten.

The page loads nothing from other hosts (Tailwind is compiled by build_css.sh, the two
libraries live in static/vendor/ with pinned hashes), and every colour utility in the
markup either carries a `dark:` partner in the same class string or is on the short
list of colours that deliberately look the same in both themes.
"""

import base64
import hashlib
import re
import unittest
from pathlib import Path

from tests.support import WEB_UI_DIR

from services.history import TrafficHistory  # isort: skip -- after tests.support

WEB_UI = Path(WEB_UI_DIR)
INDEX = WEB_UI / "templates" / "index.html"
LOGIN = WEB_UI / "templates" / "login.html"
PAGES = (INDEX, LOGIN)
MARKUP = [*PAGES, *sorted((WEB_UI / "static" / "js").glob("*.js"))]

# Unmodified release files; the hashes are the ones cdnjs publishes. (socket.io.js went
# in 2.5: live updates are the browser's own EventSource.)
VENDORED = {
    "qrcode-1.0.0.min.js": "sha512-CNgIRecGo7nphbeZ04Sc13ka07paqdeTu0WR1IM4kNcpmBAUSHSQX0FslNhTDadL4O5SAGapGt4FodqL8My0mA==",
}

PALETTE = (
    "slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|"
    "violet|purple|fuchsia|pink|rose"
)
COLOUR = re.compile(rf"(?P<kind>bg|text|border)-(?:white|black|(?:{PALETTE})-\d{{2,3}})(?:/\d+)?")

# A new colour class must get a dark: partner or be added here on purpose. These look
# right on both backgrounds: status dots (suspended and reconnecting are lan-dash's
# warn-dot in both themes, connecting grey), the traffic arrows' mid-grey, and the QR
# code's white frame (a QR needs a light quiet zone to scan).
THEME_NEUTRAL = {"bg-amber-500", "bg-gray-400", "bg-white", "text-gray-400"}
ALLOWED_UNPAIRED = THEME_NEUTRAL

# The components in tailwind.input.css follow the same rule, per CSS rule: white text
# on the purple and red buttons reads the same in both themes.
SERVER_UI = WEB_UI / "static" / "js" / "server-ui.js"
COMPONENT_CSS = WEB_UI.parent / "tailwind.input.css"
COMPONENT_UNPAIRED = {"text-white"}


def class_units():
    """Every class list in the markup: class="..." attributes and quoted JS strings."""
    units = []
    for path in MARKUP:
        text = path.read_text(encoding="utf-8")
        units += re.findall(r'class="([^"]*)"', text)
        units += re.findall(r"className\s*=\s*[`'\"]([^`'\"]*)", text)
        units += re.findall(r"'([^'\n]*)'", text)
    return units


class SelfContainedTests(unittest.TestCase):
    def test_page_loads_nothing_from_another_host(self):
        for page in PAGES:
            html = page.read_text(encoding="utf-8")
            refs = re.findall(r'<(?:script|link|img)\b[^>]*\b(?:src|href)="([^"]+)"', html)
            self.assertTrue(refs)
            self.assertEqual([r for r in refs if re.match(r"(https?:)?//", r)], [], page.name)

    def test_vendored_libraries_match_their_release_hashes(self):
        vendor = WEB_UI / "static" / "vendor"
        self.assertEqual({p.name for p in vendor.iterdir()}, set(VENDORED))
        for name, expected in VENDORED.items():
            digest = base64.b64encode(hashlib.sha512((vendor / name).read_bytes()).digest()).decode()
            self.assertEqual(f"sha512-{digest}", expected, name)

    def test_the_charts_know_the_traffic_loops_period(self):
        charts = (Path(WEB_UI_DIR) / "static" / "js" / "charts.js").read_text(encoding="utf-8")
        self.assertIn(f"'1h': {TrafficHistory.TICK_SECONDS},", charts)

    def test_index_references_the_vendored_files_and_built_css(self):
        html = INDEX.read_text(encoding="utf-8")
        for name in (*VENDORED, "css/tailwind.css"):
            self.assertIn(name, html)
        # style.css first: the compiled utilities must win ties with it, as before.
        self.assertLess(html.index("css/style.css"), html.index("css/tailwind.css"))


class LoginPageTests(unittest.TestCase):
    """What anybody can open (templates/login.html): it tells nothing, and works without a script."""

    def test_it_gives_no_version_and_no_config(self):
        html = re.sub(r"\{#.*?#\}", "", LOGIN.read_text(encoding="utf-8"), flags=re.DOTALL)
        for told in ("cache_bust", "build_label", "?v=", "app_config", "appConfig"):
            self.assertNotIn(told, html)
        # Its scripts are its own: the panel's say more than a stranger has to know.
        self.assertEqual(re.findall(r"filename='(js/[^']+)'", html), ["js/login.js", "js/passkey.js"])

    def test_the_theme_is_set_before_anything_is_drawn(self):
        html = LOGIN.read_text(encoding="utf-8")
        body = html.split("<body", 1)[1].split(">", 1)[1]
        first = re.search(r"<(?!!--)[a-z]+[^>]*>", body).group(0)
        self.assertIn("js/login.js", first)
        self.assertNotRegex(first, r"\b(async|defer)\b")
        # Under the panel's own key, or the two pages would each have a theme.
        key = re.search(r'data-theme-key="([^"]+)"', html).group(1)
        self.assertIn(f"localStorage.getItem('{key}')", (WEB_UI / "static" / "js" / "app.js").read_text(encoding="utf-8"))

    def test_what_needs_the_script_is_hidden_without_it(self):
        html = LOGIN.read_text(encoding="utf-8")
        box = re.search(r'<div class="lg-key lg-script" id="passkey".*?</div>', html).group(0)  # hidden whole
        for button in re.findall(r"<button\b[^>]*>", html.replace(box, "")):
            self.assertEqual("lg-script" in button, 'type="button"' in button, button)
        css = (WEB_UI / "static" / "css" / "login.css").read_text(encoding="utf-8")
        self.assertIn(".lg-script { display: none; }", css)
        # 16 px on a phone: iPhone zooms into a smaller field.
        self.assertRegex(css, r"\(pointer: coarse\)[^{]*\{\s*\.lg-form \.field-box > \.field \{ font-size: 16px; \}")


class ContentSecurityPolicyTests(unittest.TestCase):
    """nginx sends script-src 'self', so the page may hold no inline script of any kind."""

    def test_no_inline_event_handlers(self):
        for path in MARKUP:
            found = re.findall(r"\son[a-z]+\s*=\s*[\"']", path.read_text(encoding="utf-8"))
            self.assertEqual(found, [], f"{path.name}: use data-action (AmneziaApp.setupActions) instead")

    def test_no_inline_script_or_javascript_urls(self):
        for page in PAGES:
            for tag in re.findall(r"<script\b[^>]*>", page.read_text(encoding="utf-8")):
                self.assertTrue("src=" in tag or 'type="application/json"' in tag, tag)
        for path in MARKUP:
            self.assertNotIn("javascript:", path.read_text(encoding="utf-8"), path.name)

    def test_every_action_in_the_markup_has_a_handler(self):
        app = (WEB_UI / "static" / "js" / "app.js").read_text(encoding="utf-8")
        handled = set(re.findall(r"^\s+'([a-z-]+)': \(", app, re.MULTILINE))
        used = {a for path in MARKUP for a in re.findall(r'data-action="([a-z-]+)"', path.read_text(encoding="utf-8"))}
        # A card's line draws its buttons from a list.
        line = re.search(r"static LINE_ACTIONS = \[(.*?)\n    \];", SERVER_UI.read_text(encoding="utf-8"), re.DOTALL)[1]
        used |= set(re.findall(r"\['([a-z-]+)'", line))
        self.assertTrue(used)
        self.assertEqual(sorted(used - handled), [])
        self.assertEqual(sorted(handled - used), [])


class HiddenAttributeTests(unittest.TestCase):
    def test_nothing_hidden_carries_a_display_utility(self):
        # Tailwind's [hidden] rule and a utility such as .flex are equally specific and
        # the utility comes later, so the element shows anyway: a banner stayed visible
        # after what it warned of was over.
        display = re.compile(r"(?<![\w:-])(flex|inline-flex|grid|inline-grid|block|inline-block|inline|table)(?![\w-])")
        for path in MARKUP:
            for tag in re.findall(r"<[a-z]+\b[^>]*>", path.read_text(encoding="utf-8")):
                if not re.search(r"\shidden(\s|>|\$|')", tag) and "' hidden'" not in tag:
                    continue
                classes = re.search(r'class="([^"]*)"', tag)
                if classes:
                    found = display.findall(re.sub(r"\$\{[^}]*\}", "", classes.group(1)))
                    self.assertEqual(found, [], f"{path.name}: {tag[:80]}")


class NativeDialogTests(unittest.TestCase):
    def test_no_alert_confirm_or_prompt(self):
        # They block the page and cannot follow the theme; ui.js has toasts, an in-app
        # confirm and inline rename instead.
        call = re.compile(r"(?<![.\w])(?<!function )(?:window\.)?(alert|confirm|prompt)\(")
        found = []
        for path in sorted((WEB_UI / "static" / "js").glob("*.js")):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                code = line.split("//", 1)[0]
                if call.search(code):
                    found.append(f"{path.name}:{number}: {line.strip()}")
        self.assertEqual(found, [])


class DarkModeTests(unittest.TestCase):
    def test_every_colour_class_has_a_dark_partner(self):
        unpaired = set()
        for unit in class_units():
            tokens = unit.split()
            dark_kinds = {t.split(":", 1)[1].split("-", 1)[0] for t in tokens if t.startswith("dark:")}
            for token in tokens:
                m = COLOUR.fullmatch(token)
                if m and m["kind"] not in dark_kinds and token not in ALLOWED_UNPAIRED:
                    unpaired.add(token)
        self.assertEqual(sorted(unpaired), [], "add a dark: class next to these, or list them on purpose above")

    def test_the_allow_lists_have_no_stale_entries(self):
        # Keeps the lists honest: an entry whose class is gone from the markup goes too.
        used = {t for unit in class_units() for t in unit.split() if COLOUR.fullmatch(t)}
        self.assertEqual(sorted(ALLOWED_UNPAIRED - used), [])

    def test_every_component_colour_has_a_dark_partner(self):
        css = re.sub(r"/\*.*?\*/", "", COMPONENT_CSS.read_text(encoding="utf-8"), flags=re.DOTALL)
        unpaired, used = set(), set()
        for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
            tokens = " ".join(re.findall(r"@apply\s+([^;]+);", body)).split()
            dark_kinds = {t.split(":", 1)[1].split("-", 1)[0] for t in tokens if t.startswith("dark:")}
            for token in tokens:
                m = COLOUR.fullmatch(token)
                if m and m["kind"] not in dark_kinds:
                    used.add(token)
                    if token not in COMPONENT_UNPAIRED:
                        unpaired.add(f"{selector.strip()}: {token}")
        self.assertEqual(sorted(unpaired), [], "add a dark: partner in the same rule, or list it on purpose above")
        self.assertEqual(sorted(COMPONENT_UNPAIRED - used), [])

    def test_the_old_override_style_is_gone(self):
        css = (WEB_UI / "static" / "css" / "style.css").read_text(encoding="utf-8")
        # body.dark .<utility> { ... !important } rules are what the dark: classes replaced.
        self.assertEqual(re.findall(r"body\.dark \.(?:bg|text|border|shadow)-[\w\\/-]+", css), [])


if __name__ == "__main__":
    unittest.main()
