"""The panel's password: /etc/amnezia/.htpasswd, looked at and changed (DEVELOPMENT.md §6).

lan-dash copies this file as it is.
"""

import grp
import hashlib
import hmac
import os
import secrets
import subprocess
import tempfile

from core.passwords import weakness


class WrongPassword(ValueError):
    """The panel's own password, asked for once more in a dialog, is not the one typed."""

    def __init__(self):
        super().__init__("The current password is wrong")


class Access:
    """The panel's password: /etc/amnezia/.htpasswd, which nginx reads for a script's request
    and routes/signin.py for the page.

    scripts/start.sh writes it at boot: from NGINX_PASSWORD when set (and NGINX_USER
    renames it), else it keeps the stored one, else admin/changeme, which opens nothing: it
    marks that the page has to ask for the first one (routes/signin.py). The drawer changes it
    here, after checking the current password. Hashes are SHA-512 crypt ($6$) from
    `openssl passwd`, which reads the password on stdin, never argv.

    The monitor sign-in (.htpasswd-monitor beside it, GET /api/summary only) follows the
    same rule with MONITOR_PASSWORD, but there is none by default. The drawer's switch
    sets its password (on) or removes the file (off).
    """

    DEFAULT_USER = "admin"
    DEFAULT_PASSWORD = "changeme"
    MONITOR_USER = "monitor"
    MAX_PASSWORD_BYTES = 256
    # After the hash, where nginx takes a third field for a comment: the password was removed. The hash
    # is of one that nobody has seen, so nginx refuses them all, and no other can equal the line.
    REMOVED = ":removed"

    def __init__(self, htpasswd_path, environ=None):
        self.path = htpasswd_path
        self.monitor_path = f"{htpasswd_path}-monitor"
        self.environ = os.environ if environ is None else environ
        self._default_checked = (None, False)  # (the file's mtime and size, the answer)

    def _entry(self, path=None):
        try:
            # A name typed there by hand may be in another encoding: no reason for the panel not to start.
            with open(path or self.path, encoding="utf-8", errors="replace") as f:
                user, _, password_hash = f.readline().strip().partition(":")
                return user, password_hash
        except OSError:
            return None, ""

    def user(self):
        return self._entry()[0] or self.DEFAULT_USER

    def fingerprint(self):
        """The stored line, user and hash, by its SHA-256, or None when there is none: the tickets
        are good while it stays the same (core/tickets.py)."""
        user, password_hash = self._entry()
        return hashlib.sha256(f"{user}:{password_hash}".encode()).hexdigest() if user and password_hash else None

    def pinned(self, variable):
        return bool(str(self.environ.get(variable) or "").strip())

    def is_default(self):
        """True while the password is still `changeme`, whoever set it (NGINX_PASSWORD
        included). Checked by hashing, once per change of the file."""
        try:
            stat = os.stat(self.path)
        except OSError:
            return False
        key = (stat.st_mtime_ns, stat.st_size)
        if self._default_checked[0] != key:
            self._default_checked = (key, self.verify(self.DEFAULT_PASSWORD))
        return self._default_checked[1]

    def removed(self):
        """Whether there is no password, and only passkeys sign in."""
        return self._entry()[1].endswith(self.REMOVED)

    def payload(self):
        stored = self._entry()[0] is not None
        return {
            "user": self.user(),
            "user_source": "env" if self.pinned("NGINX_USER") else ("panel" if stored else "default"),
            "password_source": "env" if self.pinned("NGINX_PASSWORD") else "panel",
            # Nothing to change in the drawer when both come from the environment.
            "editable": not (self.pinned("NGINX_USER") and self.pinned("NGINX_PASSWORD")),
            "removed": self.removed(),
            "monitor": self.monitor(),
        }

    def monitor(self):
        """The monitor sign-in for the drawer: on or off, and whether MONITOR_PASSWORD
        pins it on."""
        return {"enabled": bool(self._entry(self.monitor_path)[0]), "pinned": self.pinned("MONITOR_PASSWORD")}

    def _monitor_unpinned(self):
        if self.pinned("MONITOR_PASSWORD"):
            raise ValueError("The monitor sign-in is set by MONITOR_PASSWORD; remove the variable to change it here")

    def set_monitor(self, confirm, password):
        """Switch the monitor sign-in on with a new password. `confirm`: as in change."""
        self._monitor_unpinned()
        errors = self.check_new(None, password or "")
        if errors:
            raise ValueError(errors[0])
        confirm()
        if self.verify(password):
            # A dashboard would hold the main password again, which this is there to avoid.
            raise ValueError("The monitor's password must differ from the main one")
        self._write(self.MONITOR_USER, self.hash_password(password), self.monitor_path)

    def remove_monitor(self):
        """Switch it off: nginx reads the file on each request and without it answers 403.
        True when there was one."""
        self._monitor_unpinned()
        try:
            os.unlink(self.monitor_path)
        except FileNotFoundError:
            return False
        return True

    @staticmethod
    def hash_password(password, salt=None):
        argv = ["openssl", "passwd", "-6", *(["-salt", salt] if salt else []), "-stdin"]
        result = subprocess.run(argv, input=password, capture_output=True, text=True, check=True)
        return result.stdout.strip()

    def verify(self, password, path=None):
        """Whether `password` is the stored one: the main sign-in's, or the one in `path`."""
        _user, stored = self._entry(path)
        parts = stored.split("$")  # "", "6", the salt, the hash; one with `rounds=` has a part more
        if len(parts) != 4 or parts[1] != "6" or not self._hashable(password):
            return False
        return hmac.compare_digest(self.hash_password(password, salt=parts[2]), stored)

    @staticmethod
    def _hashable(password):
        """Whether openssl would hash all of it: it stops at a line's end or a NUL, and at 256
        bytes, and would find what it dropped to be right."""
        if not isinstance(password, str) or any(c in password for c in "\n\r\0"):
            return False
        try:
            return len(password.encode("utf-8")) <= Access.MAX_PASSWORD_BYTES
        except UnicodeEncodeError:  # half an emoji, from JSON
            return False

    def confirm(self, password):
        """The panel's own password, typed again; anything else raises WrongPassword."""
        if not self.verify(password):
            raise WrongPassword

    def signs_in(self, user, password):
        """The name and the password of a sign-in on the page. The password is hashed whatever the
        name is, so the time taken does not tell which of them was wrong."""
        right = self.verify(password)
        return hmac.compare_digest(user.encode("utf-8", "replace"), self.user().encode()) and right

    @staticmethod
    def check_new(user, password):
        """Errors in a proposed user name or password: they go into a colon-separated file,
        where nginx takes a line that starts with # for a comment. Its crypt (musl's) takes no
        password over MAX_PASSWORD_BYTES, so a longer one would let nobody in. What makes a
        password good enough is core/passwords.py's."""
        errors = []
        if user is not None and (
            not isinstance(user, str) or not user or ":" in user or user[0] == "#" or any(c.isspace() for c in user)
        ):
            errors.append("The user name must be non-empty, without spaces or ':', and not start with '#'")
        if password is not None:
            weak = None
            if not isinstance(password, str) or any(c in password for c in "\n\r\0"):
                weak = "must be text on one line"
            elif len(password.encode("utf-8", "replace")) > Access.MAX_PASSWORD_BYTES:
                weak = f"must be at most {Access.MAX_PASSWORD_BYTES} bytes"
            elif not Access._hashable(password):
                weak = "holds a character that is none"
            else:
                weak = weakness(password)
            if weak:
                errors.append(f"The new password {weak}")
        return errors

    def change(self, confirm, user=None, password=None):
        """Change the user name and/or password. `confirm` raises unless whoever asks has shown who they
        are, by the current password or a passkey. Returns the new line's fingerprint, for a ticket of
        whoever changed it."""
        if user is not None and self.pinned("NGINX_USER"):
            raise ValueError("The user name is set by NGINX_USER; remove the variable to change it here")
        if password is not None and self.pinned("NGINX_PASSWORD"):
            raise ValueError("The password is set by NGINX_PASSWORD; remove the variable to change it here")
        errors = self.check_new(user, password)
        if errors:
            raise ValueError(errors[0])
        confirm()
        if password is not None and self.verify(password, self.monitor_path):
            # As in set_monitor: a dashboard would hold the main password.
            raise ValueError("The new password must differ from the monitor sign-in's")
        _old_user, old_hash = self._entry()
        new_hash = self.hash_password(password) if password is not None else old_hash
        return self._store(user if user is not None else self.user(), new_hash)

    def remove(self, confirm):
        """No password from now on: scripts are refused, and on the page only a passkey signs in.
        NGINX_PASSWORD and a restart bring one back (scripts/start.sh). Returns as change does."""
        if self.pinned("NGINX_PASSWORD"):
            raise ValueError("The password is set by NGINX_PASSWORD; remove the variable first")
        confirm()
        return self._store(self.user(), self.hash_password(secrets.token_urlsafe(32)) + self.REMOVED)

    def _store(self, user, password_hash):
        self._write(user, password_hash)
        return hashlib.sha256(f"{user}:{password_hash}".encode()).hexdigest()

    def _write(self, user, password_hash, path=None):
        """Atomically, root:nginx 640: nginx's workers run as nginx (a root-only file is a 500)."""
        path = path or self.path
        directory = os.path.dirname(path)
        fd, tmp = tempfile.mkstemp(prefix=".htpasswd-", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(f"{user}:{password_hash}\n")
                f.flush()
                os.fsync(f.fileno())  # an empty one after a power cut is `changeme` at the next boot
            try:
                os.chown(tmp, 0, grp.getgrnam("nginx").gr_gid)
            except (KeyError, PermissionError):
                pass  # outside the container (tests): no nginx group to hand it to
            os.chmod(tmp, 0o640)
            os.replace(tmp, path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
