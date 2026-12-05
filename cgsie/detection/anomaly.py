"""Lightweight UEBA: statistical baselines per entity, no ML stack needed.

* Rate anomalies - per (dataset, entity) event counts per bucket, tracked with an
  exponentially weighted mean/variance; a bucket whose z-score exceeds the
  threshold raises an alert.
* First-seen - a user authenticating from a source IP / to a host never seen
  before for that user (after a learning period).
"""
from __future__ import annotations

import math
import threading
from collections import defaultdict

from .. import registry
from ..event import get

registry.provides("ueba.baseline_anomaly", "detection.anomaly")
registry.provides("ueba.first_seen", "detection.anomaly")
registry.provides("ueba.entity_analytics", "detection.anomaly", level="partial")


class EWStat:
    __slots__ = ("n", "mean", "var")

    def __init__(self):
        self.n, self.mean, self.var = 0, 0.0, 0.0

    def update(self, x: float, alpha: float = 0.1) -> None:
        self.n += 1
        if self.n == 1:
            self.mean = x
            return
        d = x - self.mean
        self.mean += alpha * d
        self.var = (1 - alpha) * (self.var + alpha * d * d)

    def z(self, x: float) -> float:
        sd = math.sqrt(self.var) if self.var > 0 else max(1.0, self.mean * 0.5)
        return (x - self.mean) / sd


class AnomalyDetector:
    ENTITY_FIELDS = ("user.name", "source.ip", "host.name")

    def __init__(self, bucket_seconds: int = 300, z_threshold: float = 4.0, min_samples: int = 12,
                 first_seen_learning: int = 500):
        self.bucket = bucket_seconds
        self.z = z_threshold
        self.min_samples = min_samples
        self.learning = first_seen_learning
        self.stats: dict = defaultdict(EWStat)
        self.cur: dict = {}  # key -> [bucket_id, count]
        self.seen_pairs: set = set()
        self.auth_events = 0
        self.lock = threading.Lock()

    def observe(self, ev: dict) -> list[dict]:
        out: list[dict] = []
        ts = ev["@timestamp"]
        b = int(ts // self.bucket)
        ds = ev.get("event.dataset", "generic")
        with self.lock:
            for f in self.ENTITY_FIELDS:
                v = ev.get(f)
                if v is None:
                    continue
                key = (ds, f, v)
                cur = self.cur.get(key)
                if cur is None:
                    self.cur[key] = [b, 1]
                    continue
                if cur[0] == b:
                    cur[1] += 1
                    continue
                st = self.stats[key]
                # close finished bucket (and any empty buckets in between, capped)
                gaps = min(b - cur[0] - 1, 24)
                z = st.z(cur[1]) if st.n >= self.min_samples else 0.0
                if z >= self.z and cur[1] >= 10:
                    out.append({"rule_id": "ueba-rate-anomaly", "title": f"Unusual event volume for {f}={v}",
                                "level": "medium", "entity": f"{f}:{v}", "details": {
                                    "dataset": ds, "count": cur[1], "baseline_mean": round(st.mean, 2),
                                    "z_score": round(z, 2), "bucket_seconds": self.bucket}})
                st.update(cur[1])
                for _ in range(gaps):
                    st.update(0)
                self.cur[key] = [b, 1]
            if ev.get("event.category") == "authentication" and ev.get("event.outcome") == "success":
                user, src, host = ev.get("user.name"), ev.get("source.ip"), ev.get("host.name")
                self.auth_events += 1
                for kind, other in (("source", src), ("host", host)):
                    if user and other:
                        pair = (kind, user, other)
                        if pair not in self.seen_pairs:
                            self.seen_pairs.add(pair)
                            if self.auth_events > self.learning:
                                out.append({"rule_id": f"ueba-first-seen-{kind}",
                                            "title": f"First-seen {kind} for user {user}: {other}",
                                            "level": "low", "entity": f"user.name:{user}",
                                            "details": {kind: other}})
        return out
