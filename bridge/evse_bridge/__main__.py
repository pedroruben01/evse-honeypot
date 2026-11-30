"""Run the bridge: python -m evse_bridge"""

from __future__ import annotations

import logging
import os
import signal
import threading
import time

from .config import Config
from .follow import FileFollower
from .mapping import Mapping
from .misp import MispPublisher
from .normalize import from_sensor, from_snort
from .parsers import parse_sensor_line, parse_snort_fast
from .sinks import RotatingJsonlWriter, Stats, atomic_write_json, read_json

log = logging.getLogger("evse_bridge")


class Bridge:
    def __init__(self, cfg: Config, mapping: Mapping, misp: MispPublisher | None = None) -> None:
        self.cfg = cfg
        self.mapping = mapping
        os.makedirs(cfg.out_dir, exist_ok=True)
        self.state_path = os.path.join(cfg.out_dir, "state.json")
        state = read_json(self.state_path)
        self.sensor = FileFollower(cfg.honeypot_log, state.get("sensor"))
        self.snort = FileFollower(cfg.snort_alert, state.get("snort"))
        self.events = RotatingJsonlWriter(os.path.join(cfg.out_dir, "events.jsonl"), cfg.events_max_bytes, cfg.events_max_files)
        self.stats = Stats(os.path.join(cfg.out_dir, "stats.json"), cfg.sensor_id)
        self.misp = misp or MispPublisher(cfg, mapping)
        self.skipped = 0
        self.next_stats = 0.0

    def _emit(self, event: dict) -> None:
        self.events.write(event)
        self.stats.add(event)
        self.misp.submit(event)

    def step(self) -> int:
        """Process whatever is new in both inputs. Returns the number of events."""
        count = 0
        for line in self.sensor.read_lines():
            record = parse_sensor_line(line)
            event = from_sensor(record, self.mapping, self.cfg.sensor_id) if record else None
            if event is None:
                self.skipped += record is None
                continue
            self._emit(event)
            count += 1
        for line in self.snort.read_lines():
            alert = parse_snort_fast(line)
            if alert is None:
                self.skipped += 1
                continue
            self._emit(from_snort(alert, self.mapping, self.cfg.sensor_id))
            count += 1
        if count:
            self.events.flush()
            self._save_state()
        now = time.monotonic()
        if self.stats.dirty and now >= self.next_stats:
            self.stats.write()
            self.next_stats = now + self.cfg.stats_interval
        self.misp.flush_if_due()
        return count

    def _save_state(self) -> None:
        atomic_write_json(self.state_path, {"sensor": self.sensor.state(), "snort": self.snort.state()})

    def close(self) -> None:
        self.misp.close()
        if self.stats.dirty:
            self.stats.write()
        self.events.close()
        self._save_state()
        self.sensor.close()
        self.snort.close()


def main() -> None:
    logging.basicConfig(level=os.environ.get("BRIDGE_LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = Config.from_env()
    log.info("starting with %s", cfg.redacted())
    bridge = Bridge(cfg, Mapping.load(cfg.mapping_file))
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    while not stop.is_set():
        if bridge.step() == 0:
            stop.wait(cfg.poll_interval)
    bridge.close()
    log.info("stopped (skipped %d unparsable lines)", bridge.skipped)


if __name__ == "__main__":
    main()
