import json

from evse_bridge.__main__ import Bridge
from evse_bridge.config import Config

from .conftest import FIXTURES


def sensor_line(**fields):
    base = {"ts": "2026-11-30T11:00:00.000Z", "sensor": "evse-hp-01", "kind": "http", "src_ip": "203.0.113.20"}
    base.update(fields)
    return json.dumps(base) + "\n"


def test_end_to_end(tmp_path, mapping):
    hp_log = tmp_path / "honeypot.jsonl"
    alert = tmp_path / "alert"
    out = tmp_path / "events"
    hp_log.write_text(
        sensor_line(kind="system", event="sensor-start", src_ip="local", tags=["sensor-start"])
        + sensor_line(http={"method": "GET", "path": "/.env", "status": 200, "ua": "curl/8.5.0"}, tags=["sensitive-file", "lure-env", "scripted-client"])
        + "this line is not json\n"
    )
    alert.write_text((FIXTURES / "snort-alert.txt").read_text())
    cfg = Config(honeypot_log=str(hp_log), snort_alert=str(alert), out_dir=str(out), stats_interval=1)

    bridge = Bridge(cfg, mapping)
    assert bridge.step() == 6  # 1 sensor event + 5 alerts (start notice skipped)
    assert bridge.skipped == 1
    bridge.close()

    events = [json.loads(line) for line in (out / "events.jsonl").read_text().splitlines()]
    assert [e["source"] for e in events] == ["sensor"] + ["snort"] * 5
    assert events[0]["category"] == "lure"
    stats = json.loads((out / "stats.json").read_text())
    assert stats["total"] == 6
    assert stats["by_source"] == {"sensor": 1, "snort": 5}
    assert stats["by_category"]["sqli"] == 2

    # A restart resumes where it stopped: no event is processed twice.
    with hp_log.open("a") as fh:
        fh.write(sensor_line(http={"method": "GET", "path": "/", "status": 200, "ua": "sqlmap/1.8"}, tags=["scanner"]))
    again = Bridge(cfg, mapping)
    assert again.step() == 1
    again.close()
    assert json.loads((out / "stats.json").read_text())["total"] == 7
