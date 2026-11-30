#!/bin/sh
# Runs Snort on the honeypot's network interface and keeps the alert file
# bounded. The container shares the honeypot's network namespace
# (network_mode: service:honeypot) and only holds NET_RAW and NET_ADMIN.
set -eu

LOG_DIR=/var/log/snort
ALERT="$LOG_DIR/alert"
IFACE="${SNORT_INTERFACE:-eth0}"
MAX_BYTES="${SNORT_ALERT_MAX_BYTES:-52428800}"

# Snort keeps the alert file open in append mode, so a copy followed by an
# in-place truncation is safe. The bridge notices the truncation and starts
# again from the beginning of the file.
(
  while sleep 60; do
    if [ -f "$ALERT" ] && [ "$(stat -c %s "$ALERT")" -gt "$MAX_BYTES" ]; then
      cp "$ALERT" "$ALERT.1" && : > "$ALERT"
    fi
  done
) &

# -A fast      one line per alert, parsed by the bridge
# -N           no packet logging (alerts only)
# -k none      ignore checksums (offloading inside containers)
# -U -y        UTC timestamps that include the year
# -m 022       alert files readable by the bridge container
exec snort -q -c /etc/snort/evse/snort.conf -i "$IFACE" -l "$LOG_DIR" -A fast -N -k none -U -y -m 022
