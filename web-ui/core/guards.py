"""Request guards: anti-CSRF for the API, no API before a password is chosen, and no answer of the
API kept by the browser.

Kept out of app.py, which builds the whole app at import time (a real
AmneziaManager, /etc/amnezia), so the tests can install these exact functions on
a bare Flask app instead of re-implementing them.
"""

from flask import jsonify, request


def install_guards(app, access=None):
    """Set up the before_request guards.

    None of them asks who is there: Flask listens on 127.0.0.1 only, so every request, the
    event stream included, has already passed nginx's gate, and app.py has the sign-in ask
    again (routes/signin.py install_recheck; DEVELOPMENT.md §6).
    """

    @app.before_request
    def refuse_the_default_password():
        """While the password is `changeme`, which marks that none has been chosen, the API does
        nothing for anyone: all there is to do is to choose one, on the page (routes/signin.py). The summary has a password of its own."""
        if access is None or not request.path.startswith("/api/") or request.path == "/api/summary":
            return None
        if access.is_default():
            return jsonify({"error": "The panel has no password of its own yet: open its page and choose one"}), 403
        return None

    @app.before_request
    def require_json_for_mutations():
        """Require a JSON content-type on state-changing API requests (anti-CSRF).

        A browser that was given the password caches it per origin and attaches it to any
        request, so a page on another site could otherwise POST to the API as its user.
        (The ticket's cookie is SameSite=Lax and stays home by itself.) An HTML form can only send urlencoded, text/plain or
        multipart bodies; asking for application/json means a cross-site request needs
        a CORS preflight, which is not granted. Same-origin calls from the UI are
        unaffected because ApiClient always sets this header.
        """
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return None
        if not request.path.startswith("/api/"):
            return None

        if not request.is_json:
            return jsonify(
                {
                    "error": (
                        "Content-Type: application/json is required for this request "
                        f"(got {request.headers.get('Content-Type') or 'none'})"
                    )
                }
            ), 415

        return None

    @app.after_request
    def kept_nowhere(response):
        """No answer of the API is kept by the browser: some hold private keys, and a sign-out on
        a shared computer is to leave none of them on its disk (a download's `no-cache` let the
        browser store it). Here, not in nginx: a location with an add_header of its own loses the
        server's (the CSP and the rest)."""
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response
