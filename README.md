# EVSE Honeypot

[![CI](https://github.com/pedroruben01/evse-honeypot/actions/workflows/ci.yml/badge.svg)](https://github.com/pedroruben01/evse-honeypot/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A research honeypot for **electric vehicle charging infrastructure**. It exposes a decoy charging platform (web portal, REST API and an **OCPP-J central system**), detects what is thrown at it with sensor-side analysis and **Snort**, and turns the observations into threat intelligence that can be shared through **MISP**.

> Status: v0.1, research prototype. Every component has automated tests and the Snort rules are tested end to end against captured traffic, but the honeypot has **not yet been run on the public internet**. Read [docs/deployment.md](docs/deployment.md) before exposing it.

## Why

EV charging is turning into critical infrastructure, and charge points and the backends that manage them (CSMS) are reachable from the internet. Defenders have very little tooling built for this domain. While reviewing the literature for my MSc dissertation, the only dedicated EV charging honeypot I found was HoneyEVSE. Generic web honeypots do not speak OCPP and do not look like a charging backend, so they miss what attackers try against one.

This project is an open, reproducible starting point for observing those attacks and sharing what is learned.

## What it does

- **Decoy charging platform**: customer charging flow, operator login and an admin API, all on synthetic data. Well-known weak logins can be let in on purpose, so the behaviour that follows a "successful" break-in can be observed.
- **OCPP-J central system decoy** (OCPP 1.6 and a 2.0.1 subset) on `/ocpp/{chargePointId}` and on the path used by the SteVe CSMS. It answers what a charge point would send, refuses backend-only commands (for example `RemoteStartTransaction` arriving *from* a client) and flags malformed frames, schema violations and injection payloads inside OCPP fields.
- **Lures and honeytokens**: fake `.env` and `.git` files that contain random secrets generated on first start. Any later reuse of those secrets, as an admin password, an API token or an OCPP Basic auth key, is flagged as credential reuse.
- **Snort 2.9 rules** (20) for web attacks, reconnaissance, brute force, bulk export and OCPP upgrade anomalies.
- **Bridge**: merges sensor events and Snort alerts into one stream, maps every detection to a category, a severity and a MITRE ATT&CK technique, and shares indicators with MISP (one event per day, de-duplicated, TLP-tagged, nothing flagged for IDS export). Without MISP it runs in dry-run mode and writes what it would send.
- **Dashboard**: read-only analyst view, published on `127.0.0.1` only.

## Architecture

```mermaid
flowchart LR
  attacker([Internet]) -->|HTTP / OCPP-J| hp
  subgraph dmz [dmz network]
    hp[honeypot<br/>decoy CSMS + OCPP]
    ids[ids<br/>Snort 2.9]
  end
  ids -. sniffs .- hp
  hp -->|JSON lines| v1[(hp-logs)]
  ids -->|fast alerts| v2[(ids-logs)]
  subgraph mgmt [mgmt network]
    br[bridge<br/>normalise and map]
    db[dashboard<br/>127.0.0.1 only]
  end
  v1 -->|read-only| br
  v2 -->|read-only| br
  br --> v3[(events)]
  v3 -->|read-only| db
  br -->|optional| misp[(MISP)]
```

Data only flows one way, through volumes. The honeypot cannot reach the bridge, the dashboard or MISP. Details in [docs/architecture.md](docs/architecture.md).

## Quick start

Requires Docker with Compose v2.

```sh
git clone https://github.com/pedroruben01/evse-honeypot.git
cd evse-honeypot
cp .env.example .env
# set DASHBOARD_PASSWORD in .env, for example: openssl rand -base64 24
docker compose up -d --build
```

- Decoy platform: <http://localhost:8080>
- Dashboard: <http://127.0.0.1:8081> (user `analyst`, the password from `.env`)

Send it something and watch the dashboard:

```sh
curl "http://localhost:8080/api/stations?id=1%27%20OR%20%271%27%3D%271"
curl http://localhost:8080/.env
```

To connect MISP, set `MISP_URL` and `MISP_KEY` in `.env` and restart the bridge. Until then, the indicators it would share are written to `misp-dryrun.jsonl` in the `events` volume.

## Development without Docker

From the repository root:

```sh
# honeypot sensor (Node.js 22)
(cd honeypot && npm ci && npm test)
HP_PORT=8080 HP_LOG_DIR=/tmp/evse-hp node honeypot/src/index.js

# bridge (Python 3.11+)
(cd bridge && pip install -r requirements.txt -r requirements-dev.txt && python -m pytest)

# dashboard
(cd dashboard && npm ci && npm test)

# Snort rules, end to end (needs snort 2.9, tcpdump and root for the capture)
sudo ./ids/tests/run-rules-test.sh
```

## Configuration

All settings are environment variables; `.env.example` lists them with comments. The most relevant:

| Variable | Default | Purpose |
|---|---|---|
| `HP_HTTP_PORT` | `8080` | Host port of the decoy. Use `80` when exposing it on purpose. |
| `DECOY_ACCEPT_WEAK_CREDS` | `true` | Let well-known weak logins into the fake admin area. |
| `DASHBOARD_PASSWORD` | none | Required, at least 12 characters. |
| `MISP_URL`, `MISP_KEY` | empty | Enable MISP sharing. Empty means dry-run. |
| `MISP_TLP` | `tlp:amber` | TLP tag on everything shared. |
| `MISP_DISTRIBUTION` | `0` | MISP distribution level (0 = your organisation only). |
| `MISP_INCLUDE_PRIVATE_IPS` | `false` | Lab only: also share private source addresses. |

## Detection coverage

| Area | Sensor (application level) | Snort |
|---|---|---|
| SQL injection, XSS, path traversal, command injection, Log4Shell | tags on every request and OCPP payload | sids 1000001–1000010 |
| Reconnaissance (`.env`, `.git`, admin panels, scanners) | `sensitive-file`, `scanner`, lures | sids 1000011–1000014, 1000022 |
| Brute force and post-login activity | `admin-login-*`, `admin-recon`, `admin-modify`, `data-export` | sids 1000015–1000016 |
| Credential reuse | `honeytoken-used` | not possible (secrets are generated at runtime) |
| OCPP | backend-only actions, unknown actions, schema violations, malformed and binary frames, floods | sids 1000020–1000023 (upgrade only) |

Snort cannot inspect OCPP messages because WebSocket frames sent by clients are masked (RFC 6455), which is why OCPP analysis happens in the sensor. The mapping from every tag and sid to a category, severity and ATT&CK technique lives in [bridge/mapping.yml](bridge/mapping.yml); a test keeps it in sync with the rules and the sensor.

## Safety and legal

A honeypot invites attacks. Run it on a dedicated machine, block its outbound traffic (`scripts/egress-lockdown.sh`), keep the dashboard off the internet, and make sure you are allowed to run it on the network you use. Source IP addresses are personal data under the GDPR; keep only what you need and for a limited time. The full checklist is in [docs/deployment.md](docs/deployment.md), and [SECURITY.md](SECURITY.md) explains how to report a vulnerability in the project itself.

## Roadmap

- Fuller OCPP 2.0.1 coverage and OCPP security profiles 2 and 3 (TLS, client certificates)
- Detection metrics (detection rate, false positives, time to detect) on replayed attack datasets
- MISP object templates for OCPP observations
- Additional decoys for adjacent protocols (OCPI, ISO 15118)

## Background

This project grew out of my MSc research in Computer Engineering at the University of Trás-os-Montes and Alto Douro (UTAD, Portugal) on honeypots and cyber threat intelligence for EV charging infrastructure. This repository is a clean rewrite of the lab I built for that work, packaged so that others can run and extend it.

## License

[MIT](LICENSE)
