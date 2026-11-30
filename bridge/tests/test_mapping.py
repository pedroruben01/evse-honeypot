import re

import pytest

from evse_bridge.mapping import Mapping
from evse_bridge.normalize import from_sensor, from_snort
from evse_bridge.parsers import parse_snort_fast

from .conftest import FIXTURES, REPO

SYSTEM_ONLY_TAGS = {"sensor-start", "sensor-stop"}


def test_every_snort_rule_is_mapped(mapping):
    rules = (REPO / "ids" / "rules" / "local.rules").read_text()
    sids = {int(s) for s in re.findall(r"\bsid:(\d+);", rules)}
    assert sids, "no rules found"
    assert sids <= set(mapping.snort), f"unmapped sids: {sorted(sids - set(mapping.snort))}"


def test_every_tag_the_sensor_emits_is_mapped(mapping):
    pattern = re.compile(
        r"(?:tag\(res,\s*|\.push\(|\.add\(|tags:\s*\[\s*|[tT]ags\s*=\s*\[\s*|\},\s*\[\s*|^\s*\[\s*)'([a-z][a-z0-9-]*)'",
        re.M,
    )
    emitted = set()
    for source in (REPO / "honeypot" / "src").glob("*.js"):
        emitted |= set(pattern.findall(source.read_text()))
    emitted -= SYSTEM_ONLY_TAGS
    assert {"sqli", "honeytoken-used", "ocpp-csms-only-action"} <= emitted  # the scan works
    missing = emitted - set(mapping.sensor_tags)
    assert not missing, f"tags without mapping: {sorted(missing)}"


def test_invalid_mappings_are_refused():
    with pytest.raises(ValueError):
        Mapping({"version": 2})
    with pytest.raises(ValueError):
        Mapping({"version": 1, "snort": {1: {"category": "x", "severity": "critical"}}})
    with pytest.raises(ValueError):
        Mapping({"version": 1, "snort": {1: {"category": "x", "severity": "low", "attack": ["T9999"]}}})


def test_snort_alert_is_normalised(mapping):
    alert = parse_snort_fast((FIXTURES / "snort-alert.txt").read_text().splitlines()[0])
    event = from_snort(alert, mapping, "evse-hp-01")
    assert event["category"] == "sqli"
    assert event["severity"] == "high"
    assert event["attack"] == ["T1190"]
    assert event["rule"]["sid"] == 1000001


def test_most_severe_sensor_tag_wins(mapping):
    record = {
        "ts": "2026-11-30T10:00:00.000Z",
        "kind": "http",
        "src_ip": "203.0.113.9",
        "http": {"method": "POST", "path": "/api/admin/login", "status": 401, "body": "{}"},
        "tags": ["scripted-client", "admin-login-failed", "honeytoken-used"],
        "honeytokens": ["JWT_SECRET"],
    }
    event = from_sensor(record, mapping, "evse-hp-01")
    assert (event["category"], event["severity"]) == ("credential-reuse", "high")
    assert set(event["attack"]) == {"T1110", "T1078", "T1552.001"}
    assert event["summary"] == "POST /api/admin/login -> 401"
    assert event["honeytokens"] == ["JWT_SECRET"]


def test_system_notices_are_skipped_but_rate_limits_are_kept(mapping):
    start = {"ts": "2026-11-30T10:00:00Z", "kind": "system", "event": "sensor-start", "tags": ["sensor-start"]}
    flood = {"ts": "2026-11-30T10:01:00Z", "kind": "system", "src_ip": "203.0.113.5", "suppressed": 500, "tags": ["rate-limited"]}
    assert from_sensor(start, mapping, "s") is None
    assert from_sensor(flood, mapping, "s")["category"] == "flood"
