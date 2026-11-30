#!/bin/sh
# Blocks new outbound connections from the honeypot network (the "dmz"
# Docker network) so a compromised decoy cannot be used to attack others.
# Replies to inbound connections keep working. Run on the Docker host as root
# after `docker compose up`, and again after every reboot (or persist the
# rules with your distribution's iptables tooling).
#
#   sudo ./scripts/egress-lockdown.sh           # apply
#   sudo ./scripts/egress-lockdown.sh --remove  # undo

set -eu

DMZ_SUBNET="${DMZ_SUBNET:-172.30.10.0/24}"

allow_replies() { iptables "$1" DOCKER-USER -s "$DMZ_SUBNET" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN; }
drop_new() { iptables "$1" DOCKER-USER -s "$DMZ_SUBNET" -j DROP; }

if [ "${1:-}" = "--remove" ]; then
  while allow_replies -D 2>/dev/null; do :; done
  while drop_new -D 2>/dev/null; do :; done
  echo "Egress rules for $DMZ_SUBNET removed."
  exit 0
fi

iptables -L DOCKER-USER >/dev/null 2>&1 || { echo "DOCKER-USER chain not found: is Docker running?" >&2; exit 1; }

# Idempotent: remove any previous copy, then insert in the right order
# (the RETURN for replies must come before the DROP).
while allow_replies -D 2>/dev/null; do :; done
while drop_new -D 2>/dev/null; do :; done
iptables -I DOCKER-USER 1 -s "$DMZ_SUBNET" -j DROP
iptables -I DOCKER-USER 1 -s "$DMZ_SUBNET" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN

echo "Outbound traffic from $DMZ_SUBNET is now blocked (replies still allowed)."
iptables -L DOCKER-USER -n --line-numbers
