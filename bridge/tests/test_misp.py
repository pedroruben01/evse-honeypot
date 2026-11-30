import json
from types import SimpleNamespace

from evse_bridge.config import Config
from evse_bridge.misp import MispPublisher


def event(ip="203.0.113.7", category="sqli", severity="high", ts="2026-11-30T10:00:00Z", **extra):
    base = {
        "ts": ts,
        "source": "sensor",
        "src_ip": ip,
        "category": category,
        "severity": severity,
        "attack": ["T1190"],
        "summary": "GET /api/stations?id=1' OR '1'='1 -> 200",
        "tags": ["sqli", "scanner"],
        "http": {"method": "GET", "path": "/api/stations", "query": "id=1' OR '1'='1", "ua": "sqlmap/1.8"},
    }
    base.update(extra)
    return base


class FakeClient:
    def __init__(self, fail=False):
        self.fail = fail
        self.events = []
        self.attribute_calls = []

    def search_index(self, eventinfo, pythonify):
        return [e for e in self.events if e.info == eventinfo]

    def add_event(self, ev, pythonify):
        ev.id = len(self.events) + 1
        self.events.append(ev)
        return ev

    def add_attribute(self, event_id, attributes, pythonify, break_on_duplicate):
        if self.fail:
            raise ConnectionError("MISP down")
        self.attribute_calls.append((event_id, attributes))
        return {"attributes": attributes}

    def publish(self, event_id):
        pass


def test_dry_run_writes_deduplicated_attributes(tmp_path, mapping):
    cfg = Config(out_dir=str(tmp_path))
    pub = MispPublisher(cfg, mapping, include_private_ips=True)  # 203.0.113.0/24 is a documentation range
    pub.submit(event())
    pub.submit(event())  # same day, same indicators: nothing new
    pub.flush_if_due(force=True)
    pub.close()
    lines = (tmp_path / "misp-dryrun.jsonl").read_text().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["event_info"] == "EVSE honeypot activity 2026-11-30 (evse-hp-01)"
    types = sorted(a["type"] for a in record["attributes"])
    assert types == ["ip-src", "uri", "user-agent"]
    ip_attr = next(a for a in record["attributes"] if a["type"] == "ip-src")
    assert ip_attr["to_ids"] is False
    assert "tlp:amber" in ip_attr["tags"]
    assert 'misp-galaxy:mitre-attack-pattern="Exploit Public-Facing Application - T1190"' in ip_attr["tags"]


def test_private_and_informational_events_are_not_shared(tmp_path, mapping):
    pub = MispPublisher(Config(out_dir=str(tmp_path)), mapping)
    pub.submit(event(ip="10.1.2.3"))
    pub.submit(event(ip="127.0.0.1"))
    pub.submit(event(ip="203.0.113.7"))  # documentation range: not a real source
    pub.submit(event(category="ocpp", severity="info"))
    assert pub.pending == []


def test_sends_to_misp_and_reuses_the_daily_event(tmp_path, mapping):
    client = FakeClient()
    cfg = Config(out_dir=str(tmp_path), misp_url="https://misp.example", misp_key="k")
    pub = MispPublisher(cfg, mapping, client_factory=lambda c: client, include_private_ips=True)
    pub.submit(event())
    pub.flush_if_due(force=True)
    pub.submit(event(ip="203.0.113.8"))
    pub.flush_if_due(force=True)
    assert len(client.events) == 1
    assert client.events[0].info == "EVSE honeypot activity 2026-11-30 (evse-hp-01)"
    assert [len(attrs) for _, attrs in client.attribute_calls] == [3, 1]  # same URI and UA: only the new IP
    assert not (tmp_path / "misp-dryrun.jsonl").exists()


def test_failures_keep_the_queue_and_back_off(tmp_path, mapping):
    clock = SimpleNamespace(t=1000.0)
    client = FakeClient(fail=True)
    cfg = Config(out_dir=str(tmp_path), misp_url="https://misp.example", misp_key="k", misp_flush_interval=30)
    pub = MispPublisher(cfg, mapping, client_factory=lambda c: client, clock=lambda: clock.t, include_private_ips=True)
    pub.submit(event())
    pub.flush_if_due(force=True)
    assert len(pub.pending) == 3
    assert pub.next_flush == 1060.0
    client.fail = False
    clock.t = 1061.0
    pub.flush_if_due()
    assert pub.pending == []


def test_key_is_never_printed():
    cfg = Config(misp_url="https://misp.example", misp_key="super-secret-key")
    assert "super-secret-key" not in repr(cfg.redacted())
