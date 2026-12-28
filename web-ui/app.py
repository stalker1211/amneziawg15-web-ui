"""Main Flask entrypoint for the AmneziaWG web UI."""

import logging
import os
import time
from urllib.parse import quote

from core.events import EventBroadcaster
from core.guards import install_guards
from core.helpers import to_bool
from core.logging_setup import configure_logging, get_logger
from core.runtime import create_flask_app, install_stop_handler, run_web_ui
from core.settings import Access, Settings, retired_variables
from core.tickets import Tickets
from routes.servers import register_server_routes
from routes.settings import register_settings_routes
from routes.signin import SignIn, install_recheck, register_signin_routes
from routes.system import register_system_routes, render_page
from services.amnezia_manager import AmneziaManager

configure_logging()
logger = get_logger(__name__)

# Get the absolute path to the current directory
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")

# Build label shown under the page heading. The Dockerfile writes this file from
# --build-arg BUILD_LABEL (run.sh, publish_dockerhub.sh), so a plain `docker build`
# or a source bind-mount has none and reads "dev".
try:
    with open(os.path.join(BASE_DIR, "BUILD"), encoding="utf-8") as _fh:
        BUILD_LABEL = _fh.read().strip() or "dev"
except OSError:
    BUILD_LABEL = "dev"

# Deployment-only environment variables. Everything else is a panel setting
# (core/settings.py): stored in web_config.json, pinned while its variable is set.
NGINX_PORT = os.getenv("NGINX_PORT", "80")
AWG_LOG_FILE = os.getenv("AWG_LOG_FILE", "/var/log/amnezia/amneziawg-go.log")

# Fixed values for other settings
WEB_UI_PORT = 5000
CONFIG_DIR = "/etc/amnezia"
WIREGUARD_CONFIG_DIR = os.path.join(CONFIG_DIR, "amneziawg")
CONFIG_FILE = os.path.join(CONFIG_DIR, "web_config.json")
# Written by scripts/start.sh; nginx reads the credential from the volume.
HTPASSWD_FILE = os.path.join(CONFIG_DIR, ".htpasswd")
TICKETS_FILE = os.path.join(CONFIG_DIR, "web_tickets.json")
# Signed the /socket.io/ session cookie until 2.5; a volume from before still has it.
RETIRED_SECRET_KEY_FILE = os.path.join(CONFIG_DIR, ".flask_secret_key")

logger.info("=== AmneziaWG Web UI configuration ===")
logger.info(
    "dirs: base=%s templates=%s (exists=%s) static=%s (exists=%s)",
    BASE_DIR,
    TEMPLATE_DIR,
    os.path.exists(TEMPLATE_DIR),
    STATIC_DIR,
    os.path.exists(STATIC_DIR),
)
logger.info("nginx_port=%s", NGINX_PORT)
for name, note in retired_variables():
    logger.warning("%s is set but no longer used (%s)", name, note)
if os.path.exists(RETIRED_SECRET_KEY_FILE):
    try:
        os.remove(RETIRED_SECRET_KEY_FILE)
        logger.info("Removed %s: the session cookie it signed went in 2.5", RETIRED_SECRET_KEY_FILE)
    except OSError as e:
        logger.warning("Could not remove %s (no longer used): %s", RETIRED_SECRET_KEY_FILE, e)
logger.info("config_dir=%s web_ui_port=%s (internal)", CONFIG_DIR, WEB_UI_PORT)
logger.debug("template files: %s", os.listdir(TEMPLATE_DIR) if os.path.exists(TEMPLATE_DIR) else [])
logger.debug("static files: %s", os.listdir(STATIC_DIR) if os.path.exists(STATIC_DIR) else [])

app = create_flask_app(TEMPLATE_DIR, STATIC_DIR)
# Live updates for the page, served on GET /api/events (see core/events.py).
events = EventBroadcaster()

settings = Settings()
access = Access(HTPASSWD_FILE)
# The anti-CSRF JSON check, and no API before a password is chosen (see core/guards.py).
install_guards(app, access)

# The built-in new-server values: the form's first server (page_config), and what an
# API call that leaves a field out gets. Later servers start from the newest one.
amnezia_manager = AmneziaManager(
    events=events,
    auto_start_servers=True,
    default_mtu=1280,
    default_subnet="10.0.0.0/24",
    default_port=51820,
    dns_servers=["8.8.8.8", "1.1.1.1"],
    default_enable_nat=True,
    default_block_lan_cidrs=True,
    config_dir=CONFIG_DIR,
    wireguard_config_dir=WIREGUARD_CONFIG_DIR,
    config_file=CONFIG_FILE,
    settings=settings,
)
logging.getLogger().setLevel(settings.values["log_level"])
logger.info("settings: %s", ", ".join(f"{k}={v} ({settings.sources[k]})" for k, v in settings.loggable().items()))
if access.is_default():
    if access.pinned("NGINX_PASSWORD"):
        logger.warning("NGINX_PASSWORD is still changeme, which opens nothing: give it another value and restart")
    else:
        logger.warning("The panel has no password yet: open its page and choose one, before anybody else does")
for name, weak in access.weak_variables():
    logger.warning("%s goes on working, but Settings would refuse it as a new password: it %s", name, weak)

register_system_routes(app, amnezia_manager, awg_log_file=AWG_LOG_FILE, nginx_port=NGINX_PORT, build_label=BUILD_LABEL)
register_server_routes(app, amnezia_manager, to_bool=to_bool)
signin = SignIn(access, Tickets(TICKETS_FILE), amnezia_manager)
# A line of .htpasswd that changed while the panel was down (NGINX_USER, NGINX_PASSWORD) ends the
# sign-ins of the old one for good, as a change in Settings does.
signin.tickets.end_other_lines(access.fingerprint())
instead_of_the_panel = register_signin_routes(app, signin)
# nginx asked as the request arrived; this asks again as it reaches Flask, its body in.
install_recheck(app, signin)
register_settings_routes(app, amnezia_manager, signin, build_label=BUILD_LABEL)


# API Routes
@app.route("/")
def index():
    """Render the main single-page web UI."""
    logger.debug("Serving index.html")
    return instead_of_the_panel() or render_page(amnezia_manager, cache_bust=cache_bust(), build_label=BUILD_LABEL)


def cache_bust():
    """The ?v= on every script and stylesheet, so a new image is never served stale JS.

    An image built with a label gets it (the files cannot change under it); a plain
    build or a bind-mounted source ("dev") uses the newest asset's mtime instead, so
    an edit shows up on the next reload.
    """
    if BUILD_LABEL != "dev":
        return quote(BUILD_LABEL, safe="")
    newest = 0.0
    for sub in ("js", "css"):
        folder = os.path.join(STATIC_DIR, sub)
        try:
            newest = max([newest, *(os.path.getmtime(os.path.join(folder, name)) for name in os.listdir(folder))])
        except OSError:
            continue
    return str(int(newest or time.time()))


if __name__ == "__main__":
    # From here on: a stop during the boot above changes nothing on disk, and the state saved
    # at the stop before it is still there.
    install_stop_handler(amnezia_manager.stop_recording)
    run_web_ui(
        app,
        web_ui_port=WEB_UI_PORT,
        nginx_port=NGINX_PORT,
        public_ip=amnezia_manager.public_ip,
    )
