"""Normalized event model.

Events are flat dicts keyed by ECS-style dotted field names, e.g.
``source.ip``, ``user.name``, ``event.action``. Flat keys keep matching,
storage and querying simple and fast.
"""
from __future__ import annotations

import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any

CORE_FIELDS = (
    "@timestamp", "event.id", "event.dataset", "event.category", "event.action",
    "event.outcome", "event.severity", "host.name", "user.name", "source.ip",
    "destination.ip", "message",
)

# Common aliases (Sigma / Windows / vendor names) -> normalized field names.
FIELD_ALIASES = {
    "image": "process.executable", "commandline": "process.command_line",
    "parentimage": "process.parent.executable", "parentcommandline": "process.parent.command_line",
    "processid": "process.pid", "user": "user.name", "username": "user.name",
    "targetusername": "user.target.name", "subjectusername": "user.name",
    "sourceip": "source.ip", "src_ip": "source.ip", "src": "source.ip", "ipaddress": "source.ip",
    "destinationip": "destination.ip", "dst_ip": "destination.ip", "dst": "destination.ip",
    "sourceport": "source.port", "destinationport": "destination.port", "dpt": "destination.port",
    "spt": "source.port", "computer": "host.name", "computername": "host.name",
    "hostname": "host.name", "eventid": "event.code", "event_id": "event.code",
    "cs-method": "http.request.method", "cs-uri-query": "url.query", "cs-uri-stem": "url.path",
    "c-uri": "url.original", "c-useragent": "user_agent.original", "cs-user-agent": "user_agent.original",
    "sc-status": "http.response.status_code", "status": "http.response.status_code",
    "query": "dns.question.name", "queryname": "dns.question.name",
    "targetfilename": "file.path", "filename": "file.path", "md5": "file.hash.md5",
    "sha1": "file.hash.sha1", "sha256": "file.hash.sha256", "logontype": "winlog.logon.type",
    "eventname": "event.action", "eventsource": "event.provider", "useridentity.arn": "user.id",
}


def normalize_field(name: str) -> str:
    return FIELD_ALIASES.get(name.lower(), name)


def now() -> float:
    return time.time()


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def parse_time(value: Any) -> float | None:
    """Best-effort timestamp parsing to epoch seconds."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return float(value) / 1000.0 if value > 1e12 else float(value)
    s = str(value).strip()
    if s.replace(".", "", 1).isdigit():
        return parse_time(float(s))
    s = s.replace("Z", "+00:00")
    if re.fullmatch(r"[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d", s):  # syslog: no year
        year = datetime.now(timezone.utc).year
        dt = datetime.strptime(f"{year} {' '.join(s.split())}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        if dt.timestamp() > time.time() + 86400:  # Dec log read in Jan
            dt = dt.replace(year=year - 1)
        return dt.timestamp()
    for fmt in (None, "%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%d %H:%M:%S", "%b %d %Y %H:%M:%S"):
        try:
            dt = datetime.fromisoformat(s) if fmt is None else datetime.strptime(s, fmt)
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    return None


def new_event(**fields: Any) -> dict:
    ev = {k.replace("__", "."): v for k, v in fields.items() if v is not None}
    finalize(ev)
    return ev


def finalize(ev: dict) -> dict:
    ts = parse_time(ev.get("@timestamp"))
    ev["@timestamp"] = ts if ts is not None else now()
    ev.setdefault("event.id", uuid.uuid4().hex)
    ev.setdefault("event.ingested", now())
    ev.setdefault("event.severity", 0)
    if "message" not in ev and "raw" in ev:
        ev["message"] = ev["raw"]
    return ev


def get(ev: dict, field: str, default: Any = None) -> Any:
    if field in ev:
        return ev[field]
    nf = normalize_field(field)
    if nf in ev:
        return ev[nf]
    low = field.lower()
    for k, v in ev.items():  # case-insensitive fallback (also matches labels.*)
        if k.lower() == low or k.lower().endswith("." + low):
            return v
    return default
