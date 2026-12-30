"""Panel settings API: the settings drawer (⚙ in the header).

GET  /api/settings                  values, where each comes from, the credential's state, About,
                                    how the GeoIP source has done (geoip_status)
POST /api/settings                  one of {"settings": {...partial}}, {"access": {current_password, user?,
                                    password?} | {passkey, remove: true}} and {"monitor":
                                    {current_password, password} | {"enabled": false}}: the monitor
                                    sign-in on, with a password (current_password is the main one), or
                                    off. A `passkey` (routes/passkey.py) does in current_password's place
POST /api/settings/restart-servers  restart the running servers (a new daemon log level needs it)
POST /api/settings/geoip-test       {"provider"}: ask it, as typed, where the public IP is; saves nothing
POST /api/settings/telegram-test    {"token"?, "chat"?}: one message with the fields as typed, or, without a
                                    chat, the chats that wrote to the bot; saves nothing

The rules live in core/settings.py; /api/validate checks the drawer as you type.
"""

import logging

from core.logging_setup import get_logger
from core.settings import FIELDS, NOT_LOGGED, SECRET
from flask import Blueprint, jsonify, request
from services.activity import field_changes
from werkzeug.exceptions import HTTPException

logger = get_logger(__name__)


def register_settings_routes(app, amnezia_manager, signin, *, build_label):
    settings_bp = Blueprint("settings_routes", __name__)
    access = signin.access
    settings = amnezia_manager.settings

    @settings_bp.errorhandler(HTTPException)
    def http_error(error):
        return jsonify({"error": error.description}), error.code

    @settings_bp.errorhandler(ValueError)
    def invalid_input(error):
        return jsonify({"error": str(error)}), 400

    @settings_bp.errorhandler(OSError)
    def cannot_write(error):
        # A full volume, as a rule. By its reason alone: str(error) may name more.
        logger.exception("Unhandled error in %s %s", request.method, request.path)
        return jsonify({"error": error.strerror or type(error).__name__}), 500

    def first_line(argv):
        output = amnezia_manager.run_command(argv) or ""
        return output.splitlines()[0].strip() if output.strip() else None

    # Read once: they change only with the image.
    about = {
        "build_label": build_label,
        "daemon": first_line(["amneziawg-go", "--version"]),
        "tools": first_line(["awg", "--version"]),
    }

    def running_servers():
        return [s for s in amnezia_manager.config["servers"] if amnezia_manager.get_server_status(s["id"]) == "running"]

    def payload():
        return {
            **settings.payload(),
            "access": access.payload(),
            "about": about,
            "running_servers": len(running_servers()),
            "geoip_status": amnezia_manager.netinfo.geoip_status(),
            "telegram_status": amnezia_manager.telegram.status(),
        }

    def proof(sent, action):
        """What Access asks before it changes anything: the current password or a passkey, as sent."""
        return lambda: signin.confirm({**sent, "password": sent.get("current_password")}, action)

    @settings_bp.route("/api/settings", methods=["GET"])
    def get_settings():
        return jsonify(payload())

    @settings_bp.route("/api/settings", methods=["POST"])
    def save_settings():
        """Nothing is applied unless all of it is valid, the current password included."""
        data = request.get_json(silent=True)
        data = data if isinstance(data, dict) else {}
        changes, credential = data.get("settings"), data.get("access")
        changes = changes if isinstance(changes, dict) else {}
        credential = credential if isinstance(credential, dict) else {}

        _values, errors = settings.check(changes)
        if errors:
            raise ValueError(errors[0])
        monitor = data.get("monitor")
        if monitor is not None:
            # On its own: it is not a part of the drawer's Save.
            if changes or credential or not isinstance(monitor, dict):
                raise ValueError("Set the monitor sign-in in a request of its own")
            on = monitor.get("enabled") is not False
            if on:
                access.set_monitor(proof(monitor, "monitor.on "), monitor.get("password"))
            if on or access.remove_monitor():
                logger.info("The monitor sign-in was switched %s in Settings", "on" if on else "off")
                amnezia_manager.activity.record("change", "access.change", detail={"monitor": on})

        remove = credential.get("remove") is True
        access_changed = remove or credential.get("user") is not None or credential.get("password") is not None
        if access_changed and changes:
            # Two files: with the config unwritable (a full volume) the answer was an error, the
            # password changed all the same, and everybody signed out.
            raise ValueError("Change the user name or the password in a request of its own")
        ticket = line = None
        if access_changed:
            old_user, ticket = access.user(), signin.ticket()
            if remove:
                if "passkey" not in credential:  # it has to work before it is the only way in
                    raise ValueError("Confirm it with a passkey")
                with signin.ways_in:
                    line = access.remove(proof(credential, "password.remove "))
                logger.info("The panel's password was removed in Settings: only passkeys sign in")
                detail = {"removed": True}
            else:
                line = access.change(
                    proof(credential, "password.change "), user=credential.get("user"), password=credential.get("password")
                )
                logger.info("The panel's credential was changed in Settings")
                # Whether the name changed, never what to: the user name is half the credential.
                detail = {"user_changed": access.user() != old_user}
            amnezia_manager.activity.record("change", "access.change", detail=detail)
            signin.close_streams()  # let in by a sign-in or a password of before

        stored = amnezia_manager.config.setdefault("settings", {})
        old_values = dict(settings.values)
        before = dict(stored), old_values, dict(settings.sources)
        changed = settings.update(stored, changes)
        if changed:
            # Before anything follows them: settings that cannot be saved are refused.
            try:
                amnezia_manager.save_config()
            except Exception:
                amnezia_manager.config["settings"], settings.values, settings.sources = before
                raise
            # Each setting's old and new value, but the provider URL and the token only by name.
            shown = frozenset(FIELDS) - NOT_LOGGED - SECRET
            changes = field_changes(old_values, settings.values, fields=changed, values=shown)
            amnezia_manager.activity.change("settings.save", changes=changes)
            amnezia_manager.apply_settings()
            if "log_level" in changed:
                logging.getLogger().setLevel(settings.values["log_level"])
            logger.info("Settings changed: %s", ", ".join(changed))

        # amneziawg-go reads its level once at start: running servers keep theirs until
        # restarted, which the drawer offers.
        restart_needed = len(running_servers()) if "awg_log_level" in changed else 0
        # Every ticket ended with the old password or name; the tab that changed it goes on, with a new
        # one. One that came with the password has only the old one to send, and has to sign in.
        renewed = bool(ticket and line)
        flags = {"changed": changed, "access_changed": access_changed, "signed_in": renewed, "restart_needed": restart_needed}
        answer = jsonify({**payload(), **flags})
        return signin.give(answer, line) if renewed else answer

    @settings_bp.route("/api/settings/restart-servers", methods=["POST"])
    def restart_servers():
        """Restart every running server, so it picks up the daemon's log level."""
        restarted, failed = [], []
        for server in running_servers():
            ok = amnezia_manager.stop_server(server["id"], keep_status=True) and amnezia_manager.start_server(server["id"])
            (restarted if ok else failed).append(server["name"])
        return jsonify({"restarted": restarted, "failed": failed})

    @settings_bp.route("/api/settings/geoip-test", methods=["POST"])
    def geoip_test():
        """Ask a GeoIP provider as the drawer has it, saved or not ("" for ipapi.co),
        where this server's public IP is: once, without falling back. Nothing is saved,
        cached or counted; a URL the setting would refuse is a 400, with its reason."""
        data = request.get_json(silent=True)
        provider = data.get("provider") if isinstance(data, dict) else None
        _env, parse, _default = FIELDS["geoip_provider"]
        url = parse(provider or "")
        return jsonify(amnezia_manager.netinfo.check_geoip_source(url, amnezia_manager.public_ip))

    @settings_bp.route("/api/settings/telegram-test", methods=["POST"])
    def telegram_test():
        """One message with the fields as typed; a token left out is the stored one, which the
        page does not know. A value the settings would refuse is a 400, with its reason."""
        data = request.get_json(silent=True)
        data = data if isinstance(data, dict) else {}

        def value(key, field):
            typed = data.get(field)
            return settings.values[key] if typed is None else FIELDS[key][1](typed)

        token, chat = value("telegram_token", "token"), value("telegram_chat", "chat")
        if not token:
            raise ValueError("Enter the bot's token first")
        return jsonify(amnezia_manager.telegram.test(token, chat))

    app.register_blueprint(settings_bp)
