"""Threat-intelligence IOC matching and feed ingestion."""
from __future__ import annotations

import csv
import io
import ipaddress
import re
import threading
import time
import urllib.request

from .. import registry

registry.provides("threat_intel.ioc_matching", "detection.intel")
registry.provides("threat_intel.feed_ingestion", "detection.intel")

IOC_FIELDS = {
    "ip": ("source.ip", "destination.ip", "client.ip", "server.ip"),
    "domain": ("dns.question.name", "url.domain", "destination.domain", "source.domain"),
    "hash": ("file.hash.md5", "file.hash.sha1", "file.hash.sha256", "process.hash.sha256"),
    "url": ("url.original", "url.full"),
}


class IntelStore:
    def __init__(self, store):
        self.store = store
        self.lock = threading.Lock()
        self.cache: dict[str, dict[str, str]] = {t: {} for t in IOC_FIELDS}
        self.nets: list[tuple] = []
        self.reload()

    def reload(self) -> None:
        cache = {t: {} for t in IOC_FIELDS}
        nets = []
        for value, typ, source in self.store.query(
                "SELECT value, type, source FROM iocs WHERE expires IS NULL OR expires > ?", (time.time(),)):
            if typ == "ip" and "/" in value:
                try:
                    nets.append((ipaddress.ip_network(value, strict=False), source))
                except ValueError:
                    pass
            cache.setdefault(typ, {})[value.lower()] = source
        with self.lock:
            self.cache, self.nets = cache, nets

    def add(self, values: list[str], typ: str, source: str, confidence: int = 70, ttl_days: float | None = 30) -> int:
        exp = time.time() + ttl_days * 86400 if ttl_days else None
        rows = [(v.strip().lower(), typ, source, confidence, time.time(), exp) for v in values if v and v.strip()]
        with self.store._write_lock, self.store.conn:
            self.store.conn.executemany("INSERT OR REPLACE INTO iocs VALUES (?,?,?,?,?,?)", rows)
        self.reload()
        return len(rows)

    def match(self, ev: dict) -> list[dict]:
        hits = []
        with self.lock:
            for typ, fields in IOC_FIELDS.items():
                table = self.cache.get(typ, {})
                for f in fields:
                    v = ev.get(f)
                    if v is None:
                        continue
                    sv = str(v).lower()
                    if sv in table:
                        hits.append({"field": f, "value": sv, "type": typ, "source": table[sv]})
                    elif typ == "ip" and self.nets:
                        try:
                            ip = ipaddress.ip_address(sv)
                        except ValueError:
                            continue
                        for net, src in self.nets:
                            if ip in net:
                                hits.append({"field": f, "value": sv, "type": typ, "source": src})
                                break
        return hits

    def fetch_feed(self, feed: dict, timeout: int = 30) -> int:
        req = urllib.request.Request(feed["url"], headers={"User-Agent": "cgsie-intel/0.1"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            text = r.read().decode("utf-8", "replace")
        vals: list[str] = []
        if feed.get("format") == "csv":
            col = feed.get("column", 0)
            for row in csv.reader(io.StringIO(text)):
                if row and not row[0].startswith("#") and len(row) > int(col):
                    vals.append(row[int(col)])
        else:
            for line in text.splitlines():
                line = line.split("#", 1)[0].strip()
                if line:
                    vals.append(re.split(r"[\s,;]", line)[0])
        return self.add(vals, feed.get("type", "ip"), feed.get("name", feed["url"]),
                        ttl_days=feed.get("ttl_days", 7))
