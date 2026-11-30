"""Outputs: rotating JSON lines file, statistics file and persistent state."""

from __future__ import annotations

import json
import os
import tempfile
from collections import Counter
from datetime import datetime, timezone


def atomic_write_json(path: str, data: dict) -> None:
    directory = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def read_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


class RotatingJsonlWriter:
    def __init__(self, path: str, max_bytes: int, max_files: int) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self.max_files = max_files
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._fh = open(path, "a", encoding="utf-8")  # noqa: SIM115
        self._size = self._fh.tell()

    def write(self, record: dict) -> None:
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        size = len(line.encode("utf-8"))
        if self._size and self._size + size > self.max_bytes:
            self._rotate()
        self._fh.write(line)
        self._size += size

    def flush(self) -> None:
        self._fh.flush()

    def _rotate(self) -> None:
        self._fh.close()
        oldest = f"{self.path}.{self.max_files}"
        if os.path.exists(oldest):
            os.remove(oldest)
        for i in range(self.max_files - 1, 0, -1):
            src = f"{self.path}.{i}"
            if os.path.exists(src):
                os.replace(src, f"{self.path}.{i + 1}")
        os.replace(self.path, f"{self.path}.1")
        self._fh = open(self.path, "a", encoding="utf-8")  # noqa: SIM115
        self._size = 0

    def close(self) -> None:
        self._fh.close()


class Stats:
    """Running counters for the dashboard. Bounded: only the top sources are kept."""

    MAX_SOURCES = 5000

    def __init__(self, path: str, sensor_id: str) -> None:
        self.path = path
        previous = read_json(path)
        self.sensor_id = sensor_id
        self.total = int(previous.get("total", 0))
        self.by_category: Counter[str] = Counter(previous.get("by_category", {}))
        self.by_severity: Counter[str] = Counter(previous.get("by_severity", {}))
        self.by_source: Counter[str] = Counter(previous.get("by_source", {}))
        counts = previous.get("src_ip_counts", {})
        self.sources: Counter[str] = Counter(counts if isinstance(counts, dict) else {})
        self.first_event = previous.get("first_event")
        self.last_event = previous.get("last_event")
        self.dirty = False

    def add(self, event: dict) -> None:
        self.total += 1
        self.by_category[event["category"]] += 1
        self.by_severity[event["severity"]] += 1
        self.by_source[event["source"]] += 1
        self.sources[event["src_ip"]] += 1
        if len(self.sources) > self.MAX_SOURCES:
            self.sources = Counter(dict(self.sources.most_common(self.MAX_SOURCES // 2)))
        self.first_event = self.first_event or event["ts"]
        self.last_event = event["ts"]
        self.dirty = True

    def snapshot(self) -> dict:
        return {
            "sensor": self.sensor_id,
            "updated": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "total": self.total,
            "by_category": dict(self.by_category),
            "by_severity": dict(self.by_severity),
            "by_source": dict(self.by_source),
            "top_src_ips": self.sources.most_common(20),
            "unique_src_ips": len(self.sources),
            "src_ip_counts": dict(self.sources),
            "first_event": self.first_event,
            "last_event": self.last_event,
        }

    def write(self) -> None:
        atomic_write_json(self.path, self.snapshot())
        self.dirty = False
