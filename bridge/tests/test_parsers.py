from datetime import datetime, timezone

from evse_bridge.parsers import parse_fast_timestamp, parse_sensor_line, parse_snort_fast, split_host_port

from .conftest import FIXTURES


def test_parses_real_snort_fast_alerts():
    lines = (FIXTURES / "snort-alert.txt").read_text().splitlines()
    alerts = [parse_snort_fast(line) for line in lines]
    assert all(alerts)
    first = alerts[0]
    assert first["sid"] == 1000001 and first["gid"] == 1 and first["rev"] == 1
    assert first["msg"] == "EVSE-HP WEB SQL injection - UNION SELECT in URI"
    assert first["classification"] == "Web Application Attack"
    assert first["priority"] == 1
    assert first["proto"] == "TCP"
    assert (first["src_ip"], first["dst_ip"], first["dst_port"]) == ("203.0.113.10", "172.30.10.2", 8080)
    assert first["ts"] == "2026-11-30T11:23:26.332876Z"


def test_rejects_garbage():
    assert parse_snort_fast("") is None
    assert parse_snort_fast("not an alert at all") is None
    assert parse_snort_fast("99/99/26-99:99:99.0  [**] [1:1:1] x [**] {TCP} 1.2.3.4:1 -> 5.6.7.8:2") is None


def test_timestamp_without_year_never_lands_in_the_future():
    now = datetime(2027, 1, 1, 0, 5, tzinfo=timezone.utc)
    assert parse_fast_timestamp("12/31-23:59:00.000001", now).startswith("2026-12-31")
    assert parse_fast_timestamp("01/01-00:01:00", now).startswith("2027-01-01")


def test_host_port_split_handles_ipv6_and_missing_ports():
    assert split_host_port("198.51.100.4:443") == ("198.51.100.4", 443)
    assert split_host_port("2001:db8::1") == ("2001:db8::1", None)
    assert split_host_port("[2001:db8::1]:8080") == ("2001:db8::1", 8080)


def test_sensor_lines():
    ok = parse_sensor_line('{"ts":"2026-11-30T10:00:00.000Z","kind":"http","src_ip":"203.0.113.9","tags":["sqli"]}')
    assert ok["tags"] == ["sqli"]
    assert parse_sensor_line("{broken") is None
    assert parse_sensor_line('["not", "an", "object"]') is None
    assert parse_sensor_line('{"kind":"http"}') is None  # no timestamp
    assert parse_sensor_line('{"ts":"x","tags":"not-a-list"}')["tags"] == []
