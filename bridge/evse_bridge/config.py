"""Configuration from environment variables. No secret has a default value."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Mapping


def _bool(value: str | None, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _int(value: str | None, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(high, int(str(value).strip())))
    except (TypeError, ValueError):
        return default


def _float(value: str | None, default: float, low: float, high: float) -> float:
    try:
        return max(low, min(high, float(str(value).strip())))
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class Config:
    honeypot_log: str = "/data/honeypot/honeypot.jsonl"
    snort_alert: str = "/data/snort/alert"
    out_dir: str = "/data/events"
    mapping_file: str = "/app/mapping.yml"
    sensor_id: str = "evse-hp-01"
    poll_interval: float = 1.0
    events_max_bytes: int = 100 * 1024 * 1024
    events_max_files: int = 5
    stats_interval: float = 5.0
    misp_url: str | None = None
    misp_key: str | None = None
    misp_verify_tls: bool = True
    misp_distribution: int = 0
    misp_tlp: str = "tlp:amber"
    misp_publish: bool = False
    misp_flush_interval: float = 30.0
    misp_include_private_ips: bool = False

    @property
    def misp_enabled(self) -> bool:
        return bool(self.misp_url and self.misp_key)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Config":
        env = os.environ if env is None else env
        tlp = (env.get("MISP_TLP") or "tlp:amber").strip().lower()
        if tlp not in {"tlp:clear", "tlp:white", "tlp:green", "tlp:amber", "tlp:amber+strict", "tlp:red"}:
            tlp = "tlp:amber"
        return cls(
            honeypot_log=env.get("BRIDGE_HONEYPOT_LOG", cls.honeypot_log),
            snort_alert=env.get("BRIDGE_SNORT_ALERT", cls.snort_alert),
            out_dir=env.get("BRIDGE_OUT_DIR", cls.out_dir),
            mapping_file=env.get("BRIDGE_MAPPING_FILE", cls.mapping_file),
            sensor_id=(env.get("HP_SENSOR_ID") or cls.sensor_id)[:64],
            poll_interval=_float(env.get("BRIDGE_POLL_INTERVAL"), cls.poll_interval, 0.1, 60),
            events_max_bytes=_int(env.get("BRIDGE_EVENTS_MAX_BYTES"), cls.events_max_bytes, 64 * 1024, 10 * 1024**3),
            events_max_files=_int(env.get("BRIDGE_EVENTS_MAX_FILES"), cls.events_max_files, 1, 100),
            stats_interval=_float(env.get("BRIDGE_STATS_INTERVAL"), cls.stats_interval, 1, 3600),
            misp_url=(env.get("MISP_URL") or "").strip() or None,
            misp_key=(env.get("MISP_KEY") or "").strip() or None,
            misp_verify_tls=_bool(env.get("MISP_VERIFY_TLS"), True),
            misp_distribution=_int(env.get("MISP_DISTRIBUTION"), 0, 0, 3),
            misp_tlp=tlp,
            misp_publish=_bool(env.get("MISP_PUBLISH"), False),
            misp_flush_interval=_float(env.get("MISP_FLUSH_INTERVAL"), cls.misp_flush_interval, 5, 3600),
            misp_include_private_ips=_bool(env.get("MISP_INCLUDE_PRIVATE_IPS"), False),
        )

    def redacted(self) -> dict:
        """Configuration safe to print: the MISP key never appears in logs."""
        data = dict(self.__dict__)
        data["misp_key"] = "***" if self.misp_key else None
        return data
