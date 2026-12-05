"""The running SIEM: wires storage, parsing, enrichment, detection, alerting,
SOAR, plugins and the market monitor together."""
from __future__ import annotations

import logging
import queue
import threading
import time
from pathlib import Path

from . import parsers, registry
from .alerts import AlertManager
from .config import ROOT, Config, load
from .detection.engine import DetectionEngine
from .plugins import load_plugins
from .soar import Playbooks
from .storage import Store

log = logging.getLogger("cgsie")
registry.provides("ingest.batch_pipeline", "core")
registry.provides("platform.lightweight_single_binary", "core")


class SIEM:
    def __init__(self, cfg: Config | None = None, db_path: str | None = None):
        self.cfg = cfg or load()
        data_dir = self.cfg.path("data_dir")
        self.store = Store(db_path or (data_dir / "cgsie.db"))
        parsers.load_spec_dir(ROOT / "parsers")
        parsers.load_spec_dir(ROOT / "parsers" / "generated")
        self.engine = DetectionEngine(self.store, [self._p(d) for d in self.cfg["rules_dirs"]], self.cfg["anomaly"])
        self.playbooks = Playbooks(self._p(self.cfg["playbooks_dir"]), self.store, self.engine.intel)
        self.alerts = AlertManager(self.store, self.cfg, self.playbooks)
        self.plugins, self.plugin_errors = load_plugins(self._p(self.cfg["plugins_dir"]))
        for p in self.plugins:
            try:
                p.setup(self)
            except Exception:
                log.exception("plugin %s setup failed", p.name)
        self.alerts.listeners.append(self._plugin_alert)
        self.q: queue.Queue = queue.Queue(maxsize=100_000)
        self.stats = {"ingested": 0, "alerts": 0, "dropped": 0, "started": time.time(), "parse_errors": 0}
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def _p(self, rel: str) -> Path:
        p = Path(rel)
        return p if p.is_absolute() else ROOT / p

    def _plugin_alert(self, alert: dict) -> None:
        for p in self.plugins:
            try:
                p.on_alert(alert)
            except Exception:
                log.exception("plugin %s on_alert failed", p.name)

    # ------------------------------------------------------------------ ingest
    def ingest(self, raw, hint: str | None = None, dataset: str | None = None, sync: bool = False) -> None:
        item = (raw, hint, dataset)
        if sync:
            self._process([item])
            return
        try:
            self.q.put_nowait(item)
        except queue.Full:
            self.stats["dropped"] += 1

    def process_batch(self, items: list) -> list[dict]:
        return self._process([(r, None, None) if not isinstance(r, tuple) else r for r in items])

    def _process(self, items: list[tuple]) -> list[dict]:
        events = []
        for raw, hint, dataset in items:
            try:
                ev = parsers.parse(raw, hint, dataset)
            except Exception:
                self.stats["parse_errors"] += 1
                log.debug("parse failed", exc_info=True)
                continue
            for p in self.plugins:
                try:
                    ev = p.enrich(ev) or ev
                except Exception:
                    log.exception("plugin %s enrich failed", p.name)
            events.append(ev)
        candidates = []
        for ev in events:
            candidates.extend(self.engine.evaluate(ev))
        self.store.insert_events(events)
        self.stats["ingested"] += len(events)
        created = []
        for c in candidates:
            aid = self.alerts.submit(c, ts=None)
            if aid:
                self.stats["alerts"] += 1
                created.append({**c, "id": aid})
        return created

    def _worker(self) -> None:
        while not self._stop.is_set():
            batch = []
            try:
                batch.append(self.q.get(timeout=0.5))
                while len(batch) < 500:
                    batch.append(self.q.get_nowait())
            except queue.Empty:
                pass
            if batch:
                try:
                    self._process(batch)
                except Exception:
                    log.exception("pipeline batch failed")

    def _housekeeping(self) -> None:
        while not self._stop.wait(3600):
            try:
                n = self.store.purge(self.cfg["retention_days"])
                log.info("retention purge removed %d events", n)
                for feed in self.cfg["intel"]["feeds"]:
                    try:
                        self.engine.intel.fetch_feed(feed)
                    except Exception as e:
                        log.warning("intel feed %s failed: %s", feed.get("name"), e)
            except Exception:
                log.exception("housekeeping failed")

    def start(self) -> None:
        for target in (self._worker, self._housekeeping):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()

    def flush(self, timeout: float = 10) -> None:
        end = time.time() + timeout
        while not self.q.empty() and time.time() < end:
            time.sleep(0.05)
        time.sleep(0.6)

    def reload(self) -> dict:
        parsers.load_spec_dir(ROOT / "parsers")
        parsers.load_spec_dir(ROOT / "parsers" / "generated")
        r = self.engine.reload()
        r["playbooks"] = self.playbooks.reload()
        return r
