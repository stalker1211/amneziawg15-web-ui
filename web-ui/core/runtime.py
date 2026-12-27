"""Runtime wiring helpers for Flask startup, and the clean stop."""

import os
import signal

from flask import Flask

from core.logging_setup import get_logger

logger = get_logger(__name__)


def create_flask_app(template_dir, static_dir):
    """Create and configure the Flask application instance."""
    app = Flask(
        __name__,
        template_folder=template_dir,
        static_folder=static_dir,
    )
    return app


def install_stop_handler(on_stop):
    """Run `on_stop` when the panel is told to stop (SIGTERM: supervisord's, as the container
    or the program is stopped), then end as before: by the signal's own default action, so
    supervisord sees the end it always saw. An error in `on_stop` is logged, never raised.

    Python runs a handler in the main thread, between two steps of whatever it does. That
    is Werkzeug's accept loop, which holds no lock of ours; the requests and the traffic
    loop go on in their threads meanwhile, and end with the process. A second signal is
    ignored, or it would cut the first one's save short. supervisord and Docker both kill
    after 10 s, so `on_stop` must bound its waits.
    """

    def stop(signum, _frame):
        signal.signal(signum, signal.SIG_IGN)
        try:
            on_stop()
        except Exception as e:  # pylint: disable=broad-exception-caught  -- the panel ends either way
            logger.error("The clean stop failed: %s", e)
        signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)

    signal.signal(signal.SIGTERM, stop)


def run_web_ui(app, *, web_ui_port, nginx_port, public_ip):
    """Log the startup summary and run the web UI server.

    Loopback only: nginx's Basic Auth is the only gate, so nothing may reach Flask
    around it (on a macvlan network the container's own address is on the LAN).
    Werkzeug's threaded server, the one Flask-SocketIO ran until 2.5: every request is
    a thread, each open event stream (GET /api/events) included. The full
    configuration is already logged by app.py at import time.
    """
    logger.info(
        "AmneziaWG Web UI listening on 127.0.0.1:%s (behind nginx on port %s), public IP %s", web_ui_port, nginx_port, public_ip
    )
    app.run(host="127.0.0.1", port=web_ui_port, debug=False, threaded=True)
