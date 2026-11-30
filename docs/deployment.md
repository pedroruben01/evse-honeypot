# Deploying safely

A honeypot is software you expect to be attacked. Treat the machine that runs it as hostile territory.

## Before you expose it

1. **Permission.** Run it only on infrastructure you own or have written permission to use, and check your hosting provider's terms: some forbid honeypots.
2. **A dedicated machine.** A small VM or VPS with nothing else on it. No credentials, SSH keys or access to other systems.
3. **Up to date.** Update the host and rebuild the images regularly (`docker compose build --pull`).
4. **Strong dashboard password** in `.env`, and the dashboard only on `127.0.0.1` (the default). Reach it through an SSH tunnel:
   ```sh
   ssh -L 8081:127.0.0.1:8081 you@honeypot-host
   ```
5. **Block outbound traffic** from the honeypot network, so a compromised decoy cannot be used against anyone else:
   ```sh
   sudo ./scripts/egress-lockdown.sh
   ```
   The script adds two rules to Docker's `DOCKER-USER` chain: replies to inbound connections are allowed, everything else leaving `DMZ_SUBNET` is dropped. Run it again after every reboot or persist the rules.
6. **Expose only the decoy.** Set `HP_HTTP_PORT=80` in `.env` if you want it on the standard port, and allow only that port in the host firewall (plus SSH from your own address).
7. **MISP over TLS** with certificate verification on (`MISP_VERIFY_TLS=true`). Start with `MISP_DISTRIBUTION=0` and `MISP_PUBLISH=false`, review what arrives, then widen sharing.

## Data protection

Source IP addresses, user agents and anything typed into the decoy can be personal data under the GDPR.

- **Purpose**: security research and threat intelligence. Do not use the data for anything else.
- **Minimisation**: the sensor stores only what is needed to understand an attack, with every value capped in size.
- **Retention**: the logs rotate by size (`HP_LOG_MAX_BYTES` × `HP_LOG_MAX_FILES`, `BRIDGE_EVENTS_MAX_BYTES` × `BRIDGE_EVENTS_MAX_FILES`). Choose sizes that match the retention period you can justify, and delete the volumes when the study ends.
- **Sharing**: share through MISP with an appropriate TLP and distribution level. Never publish raw logs; anonymise datasets before releasing them.

If you run it for an organisation or a university, involve the data protection officer before going live.

## Day-to-day

- `docker compose ps` shows the health of every container.
- `docker compose logs bridge` shows MISP errors (the key is never printed).
- The dashboard's *Events* counter should move within minutes of exposure: internet-wide scanners are constant.
- To start from scratch: `docker compose down -v` deletes all collected data, including the honeytokens.
