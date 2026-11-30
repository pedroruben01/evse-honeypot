"""Turn sensor records and Snort alerts into one event schema.

Normalised event:
    ts, source ("sensor" | "snort"), sensor, src_ip, src_port, dst_port,
    category, severity, attack (ATT&CK ids), summary, tags,
    plus "http" / "ocpp" / "rule" details depending on the source.
"""

from __future__ import annotations

from .mapping import Mapping


def _short(value: object, limit: int = 160) -> str:
    text = str(value if value is not None else "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def from_snort(alert: dict, mapping: Mapping, sensor_id: str) -> dict:
    rule = mapping.for_sid(alert["sid"])
    return {
        "ts": alert["ts"],
        "source": "snort",
        "sensor": sensor_id,
        "src_ip": alert["src_ip"],
        "src_port": alert["src_port"],
        "dst_port": alert["dst_port"],
        "category": rule.category,
        "severity": rule.severity,
        "attack": list(rule.attack),
        "summary": _short(alert["msg"]),
        "tags": [f"sid:{alert['sid']}"],
        "rule": {
            "gid": alert["gid"],
            "sid": alert["sid"],
            "rev": alert["rev"],
            "classification": alert["classification"],
            "priority": alert["priority"],
        },
    }


def _sensor_summary(record: dict) -> str:
    kind = record.get("kind")
    if kind == "http" and isinstance(record.get("http"), dict):
        h = record["http"]
        query = f"?{h.get('query')}" if h.get("query") else ""
        return _short(f"{h.get('method', '?')} {h.get('path', '')}{query} -> {h.get('status', '?')}")
    if kind == "ocpp" and isinstance(record.get("ocpp"), dict):
        o = record["ocpp"]
        what = o.get("action") or record.get("event") or "frame"
        return _short(f"OCPP {what} from charge point {o.get('cp_id', '?')}")
    return _short(record.get("message") or record.get("event") or kind or "event")


def from_sensor(record: dict, mapping: Mapping, sensor_id: str) -> dict | None:
    if record.get("kind") == "system" and "rate-limited" not in record["tags"]:
        return None  # start/stop notices are not security events
    rule = mapping.for_tags(record["tags"])
    event = {
        "ts": record["ts"],
        "source": "sensor",
        "sensor": str(record.get("sensor") or sensor_id)[:64],
        "src_ip": str(record.get("src_ip") or "unknown")[:64],
        "src_port": record.get("src_port") if isinstance(record.get("src_port"), int) else None,
        "dst_port": None,
        "category": rule.category,
        "severity": rule.severity,
        "attack": list(rule.attack),
        "summary": _sensor_summary(record),
        "tags": record["tags"],
    }
    if isinstance(record.get("http"), dict):
        h = record["http"]
        event["http"] = {
            k: h.get(k) for k in ("method", "path", "query", "status", "ua", "body") if h.get(k) not in (None, "")
        }
    if isinstance(record.get("ocpp"), dict):
        event["ocpp"] = {
            k: record["ocpp"].get(k)
            for k in ("cp_id", "protocol", "action", "path", "reply", "offered_protocols")
            if record["ocpp"].get(k) not in (None, "")
        }
    if record.get("honeytokens"):
        event["honeytokens"] = [str(t)[:64] for t in record["honeytokens"]][:10]
    return event
