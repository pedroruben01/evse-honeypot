# Architecture

Four containers, three volumes, two networks.

| Container | Network | Role | Writes to | Reads from |
|---|---|---|---|---|
| `honeypot` | `dmz` | Decoy charging platform and OCPP-J central system | `hp-logs` | – |
| `ids` | shares the honeypot's network namespace | Snort 2.9 on the honeypot interface | `ids-logs` | – |
| `bridge` | `mgmt` | Normalises, maps, keeps statistics, shares with MISP | `events` | `hp-logs`, `ids-logs` (read-only) |
| `dashboard` | `mgmt` | Read-only analyst view on `127.0.0.1` | – | `events` (read-only) |

Docker isolates user-defined networks from each other, so nothing on `dmz` can open a connection to `mgmt`. The only path between them is the log volumes, and every consumer mounts them read-only.

## Honeypot sensor (`honeypot/`)

Node.js 22, Express 5 and `ws`. No database and no real functionality: all data is synthetic and kept in memory.

- `src/app.js`: the decoy web platform. Logging middleware is registered first, so requests rejected by the body parsers are recorded too. Bodies are capped at 32 KB.
- `src/ocpp.js`: the OCPP-J central system. Accepts `ocpp1.6` and `ocpp2.0.1` subprotocols, answers charge-point-initiated messages, refuses backend-only actions with `NotSupported`, unknown actions with `NotImplemented`, and tags malformed frames, binary frames, schema violations (OCPP 1.6 string length limits), injection payloads and floods. Connections are limited globally and per source, idle connections are closed and each connection has a message rate limit.
- `src/classify.js`: tags requests and OCPP payloads (SQL injection, XSS, traversal, command injection, Log4Shell, sensitive files, scanners and scripted clients).
- `src/decoy.js`: synthetic stations, vehicles and sessions, plus the honeytokens.
- `src/logger.js`: JSON lines with size-based rotation. Every value is bounded (2 KB per string, 50 keys or items, depth 6). Each source address has a per-minute budget; the excess is counted and summarised in a `rate-limited` event.

### Honeytokens

On first start the sensor generates random values for `DB_PASSWORD`, `JWT_SECRET`, `OCPP_BASIC_AUTH_KEY`, `ADMIN_API_TOKEN` and `MQTT_PASSWORD`, stores them in `honeytokens.json` (mode 0600, next to the logs) and serves them through the `.env` lures. Every request body, query string, `Authorization` header and OCPP Basic auth credential is checked against them. A match adds the `honeytoken-used` tag and the token names to the event: someone read the lure and came back with what they found.

### Sensor record

```json
{
  "kind": "http",
  "src_ip": "203.0.113.10",
  "src_port": 51146,
  "http": { "method": "POST", "path": "/api/admin/login", "query": "", "status": 401,
            "ua": "python-requests/2.32", "headers": {}, "body": "{\"username\":\"admin\"}", "duration_ms": 152.3 },
  "tags": ["scripted-client", "admin-login-failed"],
  "ts": "2026-11-30T11:23:28.096Z",
  "sensor": "evse-hp-01"
}
```

OCPP records use `"kind": "ocpp"` with an `ocpp` object (`conn`, `cp_id`, `protocol`, `action`, `payload`, `reply`) and an `event` of `connect`, `message`, `disconnect`, `error` or `upgrade-rejected`.

## IDS (`ids/`)

Snort 2.9 from the Ubuntu archive, with `http_inspect` and 20 local rules (`ids/rules/local.rules`, sids 1000001–1000023). The container shares the honeypot's network namespace and sniffs `eth0`. Alerts are written in Snort's fast format with UTC timestamps that include the year.

Snort keeps the alert file open in append mode; the entrypoint copies and truncates it when it passes `SNORT_ALERT_MAX_BYTES`. Checksum verification is off because container interfaces use checksum offloading.

Client-to-server WebSocket frames are masked (RFC 6455), so Snort only sees the HTTP upgrade of an OCPP connection, not the OCPP messages. Message-level OCPP analysis is the sensor's job.

`ids/tests/run-rules-test.sh` starts the sensor, sends one request per technique, captures the traffic with tcpdump, replays it through Snort with this configuration and fails if any expected sid is missing.

## Bridge (`bridge/`)

Python 3.11+, PyYAML and PyMISP.

1. `follow.py` tails both inputs like `tail -F`: it survives rotation by rename, in-place truncation (detected by size and by a fingerprint of the first bytes) and restarts (position saved in `state.json`).
2. `parsers.py` reads Snort fast alerts and sensor JSON lines. Anything that does not parse is counted and skipped.
3. `normalize.py` and `mapping.py` turn both into one event schema, using `mapping.yml`: each sid and each sensor tag maps to a category, a severity and MITRE ATT&CK techniques. For sensor events the most severe tag wins; on a tie the later, more specific tag wins.
4. `sinks.py` writes `events.jsonl` (rotated by size) and `stats.json` (atomic replace).
5. `misp.py` shares indicators.

### Normalised event

```json
{
  "ts": "2026-11-30T11:23:26.332876Z",
  "source": "snort",
  "sensor": "evse-hp-01",
  "src_ip": "203.0.113.10",
  "src_port": 50962,
  "dst_port": 8080,
  "category": "sqli",
  "severity": "high",
  "attack": ["T1190"],
  "summary": "EVSE-HP WEB SQL injection - UNION SELECT in URI",
  "tags": ["sid:1000001"],
  "rule": { "gid": 1, "sid": 1000001, "rev": 1, "classification": "Web Application Attack", "priority": 1 }
}
```

### MISP strategy

- One MISP event per sensor and UTC day, `EVSE honeypot activity YYYY-MM-DD (sensor)`, found again by its title after a restart.
- Attributes: the source address (`ip-src`), the requested URI for attack and lure categories (`uri`), the user agent of scanners and scripted clients (`user-agent`) and the charge point id presented in anomalous OCPP sessions (`text`).
- Each attribute carries the TLP tag, `evse-honeypot:category="…"` and the ATT&CK galaxy tags of the detection.
- De-duplicated per day; sent in batches every `MISP_FLUSH_INTERVAL` seconds with exponential back-off on errors; the queue is bounded.
- `to_ids` is always false: honeypot sightings are observations, not vetted detection signatures.
- Informational events and non-public source addresses are not shared, unless `MISP_INCLUDE_PRIVATE_IPS=true` (for labs that use private addressing).
- Without `MISP_URL` and `MISP_KEY`, everything that would be sent is written to `misp-dryrun.jsonl` instead.

## Dashboard (`dashboard/`)

Express 5 and helmet. HTTP Basic authentication compared in constant time, lockout after 10 failed attempts in 15 minutes, 300 requests per minute per client, strict Content Security Policy, no inline scripts, `Cache-Control: no-store`. The page polls `/api/stats` and `/api/events` every five seconds and writes every value with `textContent`. Events are read from the end of `events.jsonl` in chunks, without loading the whole file.
