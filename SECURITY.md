# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue. You should get a first answer within seven days.

## What counts as a vulnerability

This software is meant to be attacked, so some behaviour is insecure **by design** and is not a vulnerability:

- the decoy accepts well-known weak admin logins (configurable);
- the `.env` and `.git` lures return fake secrets;
- the decoy announces an old web server version.

These are vulnerabilities, and reports are very welcome:

- anything that lets an attacker escape the decoy: code execution, reading or writing files outside the log directory, reaching other services or containers;
- crashing or freezing the sensor, or filling the disk despite the rate limits and log rotation;
- injecting content into the logs that breaks the bridge, or script injection in the dashboard;
- leaking the MISP key or the dashboard password;
- a way for the honeypot container to reach the bridge, the dashboard or MISP.

## Hardening already in place

- Containers run with a read-only root filesystem, `no-new-privileges`, all Linux capabilities dropped and memory, CPU and process limits. The sensor, the bridge and the dashboard run as non-root users.
- The IDS container keeps only `NET_RAW` and `NET_ADMIN`, which packet capture needs. Snort runs as root inside that container so that it can rotate its own alert file; there is no other privilege.
- The decoy holds no real data and no database. Bodies are limited to 32 KB, every logged value is bounded in size and depth, and each source address has a per-minute log budget.
- Data flows one way through volumes, read-only for every consumer. The honeypot network cannot reach the management network.
- The dashboard is published on `127.0.0.1` only, requires a strong password, locks out repeated failed logins, sends a strict Content Security Policy and renders attacker strings as text only.

See [docs/deployment.md](docs/deployment.md) for what you need to do on the host.
