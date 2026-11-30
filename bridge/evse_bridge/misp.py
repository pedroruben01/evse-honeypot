"""Share honeypot observations with MISP.

One MISP event per sensor and UTC day collects the indicators seen that day
(source addresses, requested URIs, user agents, OCPP charge point ids), each
tagged with the detection category and the ATT&CK technique. Attributes are
de-duplicated per day and sent in batches. Nothing is marked for IDS export
(to_ids=False): honeypot sightings are observations, not vetted signatures.

Without MISP_URL and MISP_KEY the publisher runs in dry-run mode and writes
what it would have sent to misp-dryrun.jsonl, which is handy for review.
"""

from __future__ import annotations

import ipaddress
import logging
import time
from collections import OrderedDict
from typing import Callable

from .config import Config
from .mapping import Mapping
from .sinks import RotatingJsonlWriter

log = logging.getLogger("evse_bridge.misp")

MAX_PENDING = 5000
SHARE_CATEGORIES_URI = {
    "sqli", "xss", "path-traversal", "command-injection", "log4shell", "lure", "credential-reuse",
    "exfiltration", "post-auth", "recon",
}


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


class MispPublisher:
    def __init__(
        self,
        cfg: Config,
        mapping: Mapping,
        client_factory: Callable[[Config], object] | None = None,
        clock: Callable[[], float] = time.time,
        include_private_ips: bool | None = None,
    ) -> None:
        self.cfg = cfg
        self.mapping = mapping
        self.clock = clock
        # Lab setups use private addresses; sharing those outside the lab is
        # meaningless and leaks topology, so they are skipped unless enabled.
        self.include_private_ips = cfg.misp_include_private_ips if include_private_ips is None else include_private_ips
        self.client_factory = client_factory or _pymisp_client
        self.client = None
        self.pending: list[dict] = []
        self.seen: OrderedDict[tuple[str, str, str], None] = OrderedDict()
        self.event_ids: dict[str, str] = {}
        self.next_flush = clock() + cfg.misp_flush_interval
        self.backoff = cfg.misp_flush_interval
        self.last_publish: dict[str, float] = {}
        self.dryrun = None
        if not cfg.misp_enabled:
            self.dryrun = RotatingJsonlWriter(f"{cfg.out_dir}/misp-dryrun.jsonl", 20 * 1024 * 1024, 2)
            log.info("MISP not configured: dry-run mode, writing to misp-dryrun.jsonl")

    # -- building attributes ------------------------------------------------
    def _queue(self, day: str, type_: str, value: str, category: str, comment: str, tags: list[str]) -> None:
        key = (day, type_, value)
        if key in self.seen:
            return
        self.seen[key] = None
        while len(self.seen) > 100_000:
            self.seen.popitem(last=False)
        if len(self.pending) >= MAX_PENDING:
            self.pending.pop(0)
            log.warning("MISP queue full: dropping the oldest pending attribute")
        self.pending.append(
            {"day": day, "type": type_, "value": value, "category": category, "comment": comment[:250], "tags": tags, "to_ids": False}
        )

    def submit(self, event: dict) -> None:
        if event["severity"] == "info":
            return
        ip = event["src_ip"]
        if not self.include_private_ips and not _is_public(ip):
            return
        day = event["ts"][:10]
        tags = [self.cfg.misp_tlp, f'evse-honeypot:category="{event["category"]}"']
        tags += [self.mapping.attack_tag(t) for t in event.get("attack", [])]
        self._queue(day, "ip-src", ip, "Network activity", f"{event['category']}: {event['summary']}", tags)

        http = event.get("http") or {}
        if event["category"] in SHARE_CATEGORIES_URI and http.get("path"):
            uri = http["path"] + (f"?{http['query']}" if http.get("query") else "")
            self._queue(day, "uri", uri[:1024], "Network activity", f"requested by {ip}", tags)
        if http.get("ua") and any(t in event["tags"] for t in ("scanner", "scripted-client")):
            self._queue(day, "user-agent", http["ua"][:512], "Network activity", f"used by {ip}", tags)
        ocpp = event.get("ocpp") or {}
        if ocpp.get("cp_id") and event["category"] == "ocpp-anomaly":
            self._queue(day, "text", f"ocpp-cp-id:{ocpp['cp_id']}"[:255], "Other", f"charge point id presented by {ip}", tags)

    # -- sending ---------------------------------------------------------------
    def flush_if_due(self, force: bool = False) -> None:
        if not self.pending:
            return
        if not force and self.clock() < self.next_flush and len(self.pending) < 200:
            return
        try:
            self.flush()
            self.backoff = self.cfg.misp_flush_interval
            self.next_flush = self.clock() + self.cfg.misp_flush_interval
        except Exception as exc:  # noqa: BLE001 - never let MISP problems stop the pipeline
            self.backoff = min(self.backoff * 2, 900)
            self.next_flush = self.clock() + self.backoff
            log.warning("MISP flush failed (%s); retrying in %.0fs", type(exc).__name__, self.backoff)

    def flush(self) -> None:
        by_day: dict[str, list[dict]] = {}
        for attr in self.pending:
            by_day.setdefault(attr["day"], []).append(attr)
        if self.dryrun is not None:
            for day, attrs in by_day.items():
                self.dryrun.write({"event_info": self._info(day), "attributes": attrs})
            self.dryrun.flush()
            self.pending = []
            return
        if self.client is None:
            self.client = self.client_factory(self.cfg)
        for day, attrs in by_day.items():
            event_id = self._event_for(day)
            self._add(event_id, attrs)
            self.pending = [a for a in self.pending if a["day"] != day]
            self._maybe_publish(day, event_id)

    def _info(self, day: str) -> str:
        return f"EVSE honeypot activity {day} ({self.cfg.sensor_id})"

    def _event_for(self, day: str) -> str:
        if day in self.event_ids:
            return self.event_ids[day]
        from pymisp import MISPEvent  # imported lazily so tests run without network access

        info = self._info(day)
        for existing in self.client.search_index(eventinfo=info, pythonify=True) or []:
            if getattr(existing, "info", None) == info:
                self.event_ids[day] = str(existing.id)
                return self.event_ids[day]
        event = MISPEvent()
        event.info = info
        event.distribution = self.cfg.misp_distribution
        event.threat_level_id = 3
        event.analysis = 1
        event.set_date(day)
        event.add_tag(self.cfg.misp_tlp)
        event.add_tag('evse-honeypot:sensor="' + self.cfg.sensor_id + '"')
        created = self.client.add_event(event, pythonify=True)
        if isinstance(created, dict):
            raise RuntimeError(f"MISP refused the event: {created.get('errors')}")
        self.event_ids[day] = str(created.id)
        if len(self.event_ids) > 7:
            self.event_ids.pop(next(iter(self.event_ids)))
        return self.event_ids[day]

    def _add(self, event_id: str, attrs: list[dict]) -> None:
        from pymisp import MISPAttribute

        objects = []
        for a in attrs:
            attribute = MISPAttribute()
            attribute.from_dict(type=a["type"], value=a["value"], category=a["category"], comment=a["comment"], to_ids=a["to_ids"])
            for tag in a["tags"]:
                attribute.add_tag(tag)
            objects.append(attribute)
        result = self.client.add_attribute(event_id, objects, pythonify=True, break_on_duplicate=False)
        if isinstance(result, dict) and result.get("errors") and not result.get("attributes"):
            raise RuntimeError("MISP refused the attributes")

    def _maybe_publish(self, day: str, event_id: str) -> None:
        if not self.cfg.misp_publish:
            return
        if self.clock() - self.last_publish.get(day, 0) < 3600:
            return
        self.client.publish(event_id)
        self.last_publish[day] = self.clock()

    def close(self) -> None:
        self.flush_if_due(force=True)
        if self.dryrun is not None:
            self.dryrun.close()


def _pymisp_client(cfg: Config):
    from pymisp import PyMISP

    if not cfg.misp_verify_tls:
        log.warning("MISP TLS verification is disabled: use only in an isolated lab")
    return PyMISP(cfg.misp_url, cfg.misp_key, ssl=cfg.misp_verify_tls, timeout=(10, 30))
