# Contributing

Thanks for your interest. Issues and pull requests are welcome, especially new OCPP behaviours, detection rules and real-world feedback from deployments.

## Before opening a pull request

Run the tests of every component you touched:

```sh
(cd honeypot && npm ci && npm test)
(cd dashboard && npm ci && npm test)
(cd bridge && pip install -r requirements.txt -r requirements-dev.txt && python -m pytest)
sudo ./ids/tests/run-rules-test.sh   # when you change Snort rules or sensor behaviour
```

## Conventions

- **New Snort rule**: use the next free sid in the 1000001–1000099 range, add it to `bridge/mapping.yml` and to the expected list in `ids/tests/run-rules-test.sh`, and send the traffic that triggers it from that script.
- **New sensor tag**: add it to `bridge/mapping.yml`. A bridge test fails when a tag emitted by the sensor has no mapping.
- **Never commit real data**: no captured traffic, attacker addresses, honeytokens or `.env` files. Use documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) in examples and tests.
- Keep the decoy free of real functionality: it must not execute commands, open outbound connections or touch files outside its log directory.

## Reporting security issues

See [SECURITY.md](SECURITY.md).
