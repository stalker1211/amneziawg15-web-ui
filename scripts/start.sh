#!/bin/sh

mkdir -p /var/log/amnezia /var/log/nginx
chmod 755 /var/log/amnezia /var/log/nginx
chmod -R 755 /app/web-ui/

if [ -n "$NGINX_PORT" ] && [ "$NGINX_PORT" != "80" ]; then
    echo "Configuring nginx to listen on port $NGINX_PORT"
    sed -i "s/listen 80;/listen $NGINX_PORT;/g" /etc/nginx/http.d/default.conf
fi

# The Basic Auth credential lives on the volume (/etc/amnezia/.htpasswd), where nginx
# reads it and the panel's settings drawer changes it (core/access.py). One
# rule, as for every setting: NGINX_PASSWORD, when set, writes through at every boot
# (and doubles as recovery: set it, restart, remove it); otherwise the stored one
# stays; with neither it is admin/changeme, by whose hash the panel knows that it has none yet: it
# opens nothing and its page asks for the first one. NGINX_USER renames the stored user.
HTPASSWD=/etc/amnezia/.htpasswd
mkdir -p /etc/amnezia

# SHA-512 crypt ($6$) with the password on stdin, never argv (ps would show it).
hash_password() {
    printf '%s' "$1" | openssl passwd -6 -stdin
}
# write_htpasswd <file> <user> <hash>: whole or not at all. On a full volume the old one
# stays, or an empty file would let nobody in.
write_htpasswd() {
    if ! printf '%s:%s\n' "$2" "$3" > "$1.tmp"; then
        rm -f "$1.tmp"
        echo "WARNING: could not write $1 (is the volume full?); what is stored there stays" >&2
        return 1
    fi
    # nginx's workers run as `nginx`: a root-only file is a 500 on every request.
    for_nginx "$1.tmp"
    mv "$1.tmp" "$1"
}
for_nginx() {
    chown root:nginx "$1"
    chmod 640 "$1"
}
# user_in <file>, hash_in <file>: of its first line, which is the panel's (another may have been
# added by hand). password_is <password> <file>: whether it is that one, hashed with its salt.
user_in() { head -n 1 "$1" 2>/dev/null | cut -d: -f1; }
hash_in() { head -n 1 "$1" 2>/dev/null | cut -d: -f2-; }
password_is() {
    salt=$(hash_in "$2" | cut -d'$' -f3)
    [ -n "$salt" ] && [ "$(printf '%s' "$1" | openssl passwd -6 -salt "$salt" -stdin)" = "$(hash_in "$2")" ]
}

stored_user=$(user_in "$HTPASSWD")
if [ -n "${NGINX_PASSWORD:-}" ]; then
    user="${NGINX_USER:-${stored_user:-admin}}"
    if [ "$user" = "$stored_user" ] && password_is "$NGINX_PASSWORD" "$HTPASSWD"; then
        # The line stays as it is: a new salt would end every sign-in on the page
        # (core/tickets.py), and so at each restart.
        for_nginx "$HTPASSWD"
        echo "Basic Auth: user '$user', password from NGINX_PASSWORD, unchanged"
    else
        if ! hash=$(hash_password "$NGINX_PASSWORD"); then
            echo "FATAL: failed to generate the nginx Basic Auth password hash" >&2
            exit 1
        fi
        write_htpasswd "$HTPASSWD" "$user" "$hash" && echo "Basic Auth: user '$user', password from NGINX_PASSWORD"
    fi
elif [ -s "$HTPASSWD" ]; then
    if [ -n "${NGINX_USER:-}" ] && [ "$NGINX_USER" != "$stored_user" ]; then
        write_htpasswd "$HTPASSWD" "$NGINX_USER" "$(hash_in "$HTPASSWD")"
    fi
    for_nginx "$HTPASSWD"
    case "$(hash_in "$HTPASSWD")" in
        *:removed) echo "Basic Auth: no password (removed in the panel), only passkeys sign in. Locked out? Set NGINX_PASSWORD and restart" ;;
        *) echo "Basic Auth: user '$(user_in "$HTPASSWD")', the stored password" ;;
    esac
else
    user="${NGINX_USER:-admin}"
    write_htpasswd "$HTPASSWD" "$user" "$(hash_password changeme)" \
        && echo "WARNING: no password yet (no NGINX_PASSWORD, nothing stored): open the panel's page and choose one for '$user', nothing else works until then"
fi

# The monitor sign-in: a second credential, user `monitor`, that opens GET /api/summary
# and nothing else (config/nginx.conf). The same rule, with no default: MONITOR_PASSWORD
# writes through, otherwise the stored one stays, and with neither there is none and
# nginx refuses the summary. The settings drawer sets and removes it too
# (core/access.py).
MONITOR_HTPASSWD=/etc/amnezia/.htpasswd-monitor
if [ -n "${MONITOR_PASSWORD:-}" ]; then
    if ! hash=$(hash_password "$MONITOR_PASSWORD"); then
        echo "FATAL: failed to generate the monitor sign-in's password hash" >&2
        exit 1
    fi
    write_htpasswd "$MONITOR_HTPASSWD" monitor "$hash" && echo "Monitor sign-in: on, password from MONITOR_PASSWORD"
    # Settings refuses this (core/access.py); a boot only says so.
    if password_is "$MONITOR_PASSWORD" "$HTPASSWD"; then
        echo "WARNING: MONITOR_PASSWORD is the panel's own password: a dashboard that has it can sign in to everything" >&2
    fi
elif [ -s "$MONITOR_HTPASSWD" ]; then
    for_nginx "$MONITOR_HTPASSWD"
    echo "Monitor sign-in: on, the stored password"
fi

# nginx's part of the panel settings (the request lines by the log level, the trusted
# proxies), from web_config.json and the environment, before nginx reads it. A save in
# the drawer rewrites it and reloads nginx (web-ui/core/nginx_conf.py).
(cd /app/web-ui && python3 -m core.nginx_conf)

nginx -t

echo "=== AmneziaWG runtime binaries ==="
echo "amneziawg-go: $(command -v amneziawg-go || echo '<missing>')"
echo "awg: $(command -v awg || echo '<missing>')"
echo "awg-quick: $(command -v awg-quick || echo '<missing>')"
echo "wg: $(command -v wg || echo '<missing>')"
echo "wg-quick: $(command -v wg-quick || echo '<missing>')"

# Version flags differ across forks/releases; try a few and never fail startup.
{ amneziawg-go --version 2>/dev/null || amneziawg-go -version 2>/dev/null || true; } | sed -n '1,3p' || true
{ awg --version 2>/dev/null || awg -v 2>/dev/null || true; } | sed -n '1,3p' || true
echo "=================================="

# The daemon's log level (AWG_LOG_LEVEL) is not exported here: the panel passes it to
# `awg-quick up` alone, so it never becomes the panel's own LOG_LEVEL.

# Start supervisord
exec /usr/bin/supervisord -c /etc/supervisor/conf.d/supervisord.conf