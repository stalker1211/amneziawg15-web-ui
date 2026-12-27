#!/bin/bash

# Cleanup iptables for WireGuard interface
# Usage: cleanup_iptables.sh <interface_name> [subnet]

INTERFACE=$1

if [ -z "$INTERFACE" ]; then
    echo "Usage: $0 <interface_name> [subnet]"
    echo "Example: $0 wg0 10.8.1.0/24"
    exit 1
fi

# Basic validation to avoid passing unexpected strings to iptables.
if ! [[ "$INTERFACE" =~ ^[A-Za-z0-9_.:-]+$ ]]; then
    echo "Invalid interface name: $INTERFACE" >&2
    exit 1
fi

echo "Cleaning up iptables for interface $INTERFACE"

# Every rule carrying this server's tag (see setup_iptables.sh), as iptables lists it, not as
# setup would write it today: the default route, the panel's port or the server's switches may
# have changed since, and a rule spelled otherwise would stay.
FAILED=0
for TABLE in nat filter; do
    if ! RULES=$(iptables -t "$TABLE" -S); then
        echo "Could not list the $TABLE table" >&2
        FAILED=1
        continue
    fi
    # "-A FORWARD -i wg0 ... --comment "awg:wg0" -j ACCEPT": no value in it holds a space.
    while read -r _ RULE; do
        # shellcheck disable=SC2086
        iptables -t "$TABLE" -D $RULE || FAILED=1
    done < <(grep -F -- "\"awg:$INTERFACE\"" <<< "$RULES" | tr -d '"')
done

if [ "$FAILED" = "1" ]; then
    echo "Some iptables rules of $INTERFACE could not be removed" >&2
    exit 1
fi
echo "iptables rules cleaned up successfully for $INTERFACE"
