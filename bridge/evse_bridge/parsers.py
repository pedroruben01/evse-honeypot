"""Parsers for the two inputs: Snort 2.9 fast alerts and sensor JSON lines."""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone

# 11/30/26-11:23:26.332876  [**] [1:1000001:1] msg [**] [Classification: x] [Priority: 1] {TCP} 1.2.3.4:5 -> 6.7.8.9:80
FAST_RE = re.compile(
    r"^(?P<ts>\d{2}/\d{2}(?:/\d{2})?-\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+\[\*\*\]\s+"
    r"\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+(?P<msg>.*?)\s+\[\*\*\]\s*"
    r"(?:\[Classification:\s*(?P<classification>[^\]]*)\]\s*)?"
    r"(?:\[Priority:\s*(?P<priority>\d+)\]\s*)?"
    r"\{(?P<proto>[^}]+)\}\s+(?P<src>\S+)\s+->\s+(?P<dst>\S+)\s*$"
)


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def split_host_port(value: str) -> tuple[str, int | None]:
    """'1.2.3.4:80' -> ('1.2.3.4', 80). IPv6 and port-less values keep port None."""
    if _valid_ip(value):
        return value, None
    host, sep, port = value.rpartition(":")
    if sep and port.isdigit() and _valid_ip(host.strip("[]")):
        return host.strip("[]"), int(port)
    return value, None


def parse_fast_timestamp(ts: str, now: datetime | None = None) -> str:
    """Snort runs with -U (UTC) and -y (year). Without a year, assume the
    current one, stepping back a year for alerts that would be in the future."""
    now = now or datetime.now(timezone.utc)
    date_part, time_part = ts.split("-", 1)
    pieces = date_part.split("/")
    month, day = int(pieces[0]), int(pieces[1])
    year = 2000 + int(pieces[2]) if len(pieces) == 3 else now.year
    hms, _, frac = time_part.partition(".")
    hour, minute, second = (int(x) for x in hms.split(":"))
    micro = int((frac + "000000")[:6]) if frac else 0
    dt = datetime(year, month, day, hour, minute, second, micro, tzinfo=timezone.utc)
    if len(pieces) == 2 and (dt - now).days >= 1:
        dt = dt.replace(year=year - 1)
    return dt.isoformat().replace("+00:00", "Z")


def parse_snort_fast(line: str, now: datetime | None = None) -> dict | None:
    m = FAST_RE.match(line.strip())
    if not m:
        return None
    src_ip, src_port = split_host_port(m["src"])
    dst_ip, dst_port = split_host_port(m["dst"])
    try:
        ts = parse_fast_timestamp(m["ts"], now)
    except ValueError:
        return None
    return {
        "ts": ts,
        "gid": int(m["gid"]),
        "sid": int(m["sid"]),
        "rev": int(m["rev"]),
        "msg": m["msg"][:512],
        "classification": (m["classification"] or "").strip()[:128] or None,
        "priority": int(m["priority"]) if m["priority"] else None,
        "proto": m["proto"].strip().upper()[:16],
        "src_ip": src_ip[:64],
        "src_port": src_port,
        "dst_ip": dst_ip[:64],
        "dst_port": dst_port,
    }


def parse_sensor_line(line: str) -> dict | None:
    """One JSON object per line, as written by the honeypot sensor."""
    try:
        record = json.loads(line)
    except (json.JSONDecodeError, RecursionError):
        return None
    if not isinstance(record, dict) or not isinstance(record.get("ts"), str):
        return None
    tags = record.get("tags")
    record["tags"] = [str(t)[:64] for t in tags][:32] if isinstance(tags, list) else []
    return record
