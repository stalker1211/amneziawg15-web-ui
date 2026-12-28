"""What a new password has to be (DEVELOPMENT.md §6; OWASP ASVS 5.0, 6.2): long, not a common one,
and not made of the panel's own words. Nothing else: no digits, capitals or signs are asked for.

The rules are for a new password, the monitor sign-in's too. A stored one goes on working, and
one from a variable is only warned of at boot (app.py).
"""

import re
from pathlib import Path

MIN_LENGTH = 8  # what ASVS 6.2.1 requires; it recommends 15 (why not: DEVELOPMENT.md §6)
# The words somebody who sees the panel tries first, and the runs of keys that fill them up.
WORDS = (
    ("amneziawg", "amnezia", "awg", "wireguard", "vpn", "webui", "panel", "server", "client", "dashboard")
    + ("administrator", "admin", "monitor", "root", "user", "login", "password", "passwort", "changeme", "secret", "default")
    + ("1234567890", "0123456789", "123456789", "12345678", "1234567", "123456", "12345", "1234", "123")
    + ("qwertyuiop", "qwerty", "asdfgh", "abc")
)
LEFT_OVER = 8  # so many letters and digits must be left without those words
SHORTEST_NAME = 4  # the user name is such a word too, but a shorter one stands in any password by chance

# From SecLists' two lists of a million, those long enough; its head says which and how.
COMMON = Path(__file__).with_name("common_passwords.txt")


def _common(password):
    folded = password.strip().casefold()
    with open(COMMON, encoding="utf-8") as f:
        return any(line.rstrip("\n") == folded for line in f)


def _made_of_words(password, user):
    """Those words in it, as they stand there, when it is little more than them; else none."""
    letters = "".join(c for c in password.casefold() if c.isalnum())
    name = "".join(c for c in user.casefold() if c.isalnum())
    words = {*WORDS, name} if len(name) >= SHORTEST_NAME else WORDS
    pattern = "|".join(sorted(map(re.escape, words), key=len, reverse=True))
    found = list(dict.fromkeys(re.findall(pattern, letters)))
    return found if len(re.sub(pattern, "", letters)) < LEFT_OVER else []


def weakness(password, user="", logged=False):
    """Why `password` is not good enough for a new one, as the end of "The password ...", or None.
    It names the words found, for whoever typed them; `logged`, of one that goes on working, not."""
    if len(password) < MIN_LENGTH:
        return f"must be at least {MIN_LENGTH} characters; longer is better, and a few words are fine"
    if not password.strip():
        return "must be more than spaces"
    if _common(password):
        return "is on the list of common passwords"
    if found := _made_of_words(password, user):
        named = " and ".join(filter(None, (", ".join(found[:-1]), found[-1])))
        beside = f"{named}, which {'is' if len(found) == 1 else 'are'} tried first"
        if logged:
            beside = "what is tried first, such as admin, amnezia or 123"
        return f"needs {LEFT_OVER} letters or digits beside {beside}"
    return None
