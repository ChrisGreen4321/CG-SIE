"""REST API + dashboard server (standard library only)."""
from __future__ import annotations

import hmac
import json
import logging
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

from . import registry
from .config import ROOT
from .detection.sigma import compile_rule
from .event import finalize
from .market import builder, content, gaps
from .query import QueryError, search

log = logging.getLogger("cgsie.api")
WEB = Path(__file__).parent / "web"
registry.provides("dashboard.ui", "api")
registry.provides("ueba.entity_analytics", "api", level="partial", notes="entity timeline view")

ROUTES: list[tuple[str, re.Pattern, callable]] = []


def route(method: str, pattern: str):
    def deco(fn):
        ROUTES.append((method, re.compile("^" + pattern + "$"), fn))
        return fn
    return deco


class ApiError(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status = status


def _f(q: dict, k: str, default=None, cast=str):
    v = q.get(k, [None])[0]
    if v in (None, ""):
        return default
    try:
        return cast(v)
    except ValueError:
        raise ApiError(400, f"bad value for {k}")


# ------------------------------------------------------------------ routes
@route("GET", "/api/health")
def health(siem, q, body):
    return {"ok": True, "version": __import__("cgsie").__version__, "uptime": time.time() - siem.stats["started"]}


@route("POST", "/api/ingest")
def ingest(siem, q, body):
    hint, dataset = _f(q, "parser"), _f(q, "dataset")
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else ""
    items: list = []
    s = text.strip()
    if s.startswith("["):
        items = json.loads(s)
    elif s.startswith("{") and "\n" not in s:
        items = [json.loads(s)]
    else:
        for line in s.splitlines():
            if line.strip():
                if line.lstrip().startswith("{"):
                    try:
                        items.append(json.loads(line))
                        continue
                    except ValueError:
                        pass
                items.append(line)
    sync = _f(q, "sync") == "1"
    if sync:
        created = siem._process([(i, hint, dataset) for i in items])
        return {"accepted": len(items), "alerts": [a["id"] for a in created]}
    for i in items:
        siem.ingest(i, hint, dataset)
    return {"accepted": len(items)}


@route("GET", "/api/search")
def do_search(siem, q, body):
    try:
        return search(siem.store, _f(q, "q", "*"), _f(q, "earliest", None, float), _f(q, "latest", None, float),
                      _f(q, "limit", 200, int))
    except QueryError as e:
        raise ApiError(400, str(e))


@route("GET", "/api/alerts")
def list_alerts(siem, q, body):
    return siem.store.alerts(_f(q, "status"), _f(q, "limit", 200, int), _f(q, "since", 0, float))


@route("GET", r"/api/alerts/(\d+)")
def get_alert(siem, q, body, aid):
    a = siem.store.alert(int(aid))
    if not a:
        raise ApiError(404, "no such alert")
    a["events"] = sorted(siem.store.get_events(a["event_ids"][:50]), key=lambda e: e.get("@timestamp", 0))
    return a


@route("POST", r"/api/alerts/(\d+)")
def update_alert(siem, q, body, aid):
    d = json.loads(body or b"{}")
    if d.get("status") and d["status"] not in ("new", "in_progress", "closed", "false_positive"):
        raise ApiError(400, "bad status")
    siem.store.update_alert(int(aid), actor="api", **d)
    return siem.store.alert(int(aid))


@route("GET", "/api/cases")
def list_cases(siem, q, body):
    return siem.store.cases()


@route("POST", "/api/cases")
def create_case(siem, q, body):
    d = json.loads(body or b"{}")
    return {"id": siem.store.create_case(d.get("title", "case"), d.get("severity", "medium"),
                                         [int(x) for x in d.get("alert_ids", [])], actor="api")}


@route("GET", "/api/rules")
def list_rules(siem, q, body):
    rs = siem.engine.ruleset
    rules = [{"id": r.id, "title": r.title, "level": r.level, "mitre": r.mitre, "type": "sigma",
              "source": str(Path(r.source).relative_to(ROOT)) if r.source.startswith(str(ROOT)) else r.source,
              "enabled": r.id not in rs.disabled} for r in rs.rules.values()]
    rules += [{"id": c.id, "title": c.title, "level": c.level, "mitre": c.mitre, "type": f"correlation:{c.type}",
               "source": Path(c.source).name, "enabled": c.id not in rs.disabled} for c in rs.correlations.values()]
    return {"rules": rules, "errors": rs.errors[:50], "skipped_unsupported": rs.skipped}


@route("POST", r"/api/rules/([^/]+)/(enable|disable)")
def toggle_rule(siem, q, body, rid, action):
    siem.engine.set_enabled(urllib.parse.unquote(rid), action == "enable")
    siem.store.audit("api", f"rule.{action}", {"id": rid})
    return {"ok": True}


@route("POST", "/api/rules/test")
def test_rule(siem, q, body):
    d = json.loads(body or b"{}")
    try:
        rule = compile_rule(yaml.safe_load(d["sigma_yaml"]))
    except Exception as e:
        raise ApiError(400, f"rule error: {e}")
    if d.get("events"):
        evs = [finalize(dict(e)) for e in d["events"]]
    else:
        evs = search(siem.store, d.get("q", "*"), limit=int(d.get("limit", 5000)))["rows"]
    hits = [e for e in evs if rule.matches(e)]
    return {"tested": len(evs), "matched": len(hits), "sample": hits[:20]}


@route("POST", "/api/reload")
def reload(siem, q, body):
    return siem.reload()


@route("GET", "/api/stats")
def stats(siem, q, body):
    st = siem.store
    since = time.time() - _f(q, "hours", 24, float) * 3600
    return {
        **siem.stats, "queue": siem.q.qsize(), "events_total": st.count_events(),
        "datasets": dict(st.query("SELECT coalesce(dataset,'?'), count(*) FROM events WHERE ts>=? GROUP BY 1 ORDER BY 2 DESC LIMIT 15", (since,))),
        "alerts_by_severity": dict(st.query("SELECT severity, count(*) FROM alerts WHERE ts>=? GROUP BY 1", (since,))),
        "alerts_by_status": dict(st.query("SELECT status, count(*) FROM alerts GROUP BY 1")),
        "top_alert_entities": st.query("SELECT entity, count(*), sum(risk) FROM alerts WHERE ts>=? GROUP BY 1 ORDER BY 3 DESC LIMIT 10", (since,)),
        "events_timeline": st.query("SELECT CAST(ts/3600 AS INTEGER)*3600, count(*) FROM events WHERE ts>=? GROUP BY 1 ORDER BY 1", (since,)),
        "rules_loaded": len(siem.engine.ruleset.rules) + len(siem.engine.ruleset.correlations),
        "plugins": [{"name": p.name, "capabilities": p.capabilities} for p in siem.plugins],
    }


@route("GET", "/api/entity")
def entity(siem, q, body):
    field, value = _f(q, "field"), _f(q, "value")
    if not field or value is None:
        raise ApiError(400, "field and value required")
    evs = search(siem.store, f'{field}:"{value}"' if " " not in value else f'{field}:{value}', limit=500)["rows"]
    alerts = [a for a in siem.store.alerts(limit=2000) if (a.get("entity") or "").endswith(f"{field}:{value}")
              or f"{field}:{value}" in (a.get("entity") or "")]
    return {"field": field, "value": value, "events": evs, "alerts": alerts,
            "risk": sum(a["risk"] or 0 for a in alerts if time.time() - a["ts"] < 86400)}


@route("POST", "/api/intel")
def add_intel(siem, q, body):
    d = json.loads(body or b"{}")
    n = siem.engine.intel.add(d.get("values", []), d.get("type", "ip"), d.get("source", "manual"),
                              ttl_days=d.get("ttl_days", 30))
    return {"added": n}


@route("GET", "/api/saved")
def saved(siem, q, body):
    return siem.store.kv_get("saved_searches", [])


@route("POST", "/api/saved")
def save_search(siem, q, body):
    d = json.loads(body or b"{}")
    lst = [s for s in siem.store.kv_get("saved_searches", []) if s["name"] != d["name"]]
    lst.append({"name": d["name"], "q": d["q"]})
    siem.store.kv_set("saved_searches", lst)
    return lst


@route("GET", "/api/capabilities")
def capabilities(siem, q, body):
    cat = gaps.load_catalog(ROOT / siem.cfg["market"]["catalog"])
    return gaps.analyze(cat, siem.store.kv_get("market.momentum", {}))


@route("GET", "/api/attack")
def attack(siem, q, body):
    return content.attack_coverage(siem.engine, siem.cfg.path("data_dir"))


@route("GET", "/api/market/report")
def market_report(siem, q, body):
    f = siem.cfg.path("data_dir") / "market" / "latest.json"
    return json.loads(f.read_text()) if f.exists() else {"message": "no market cycle has run yet"}


@route("POST", "/api/market/run")
def market_run(siem, q, body):
    sched = getattr(siem, "market_scheduler", None)
    if sched is None:
        from .market.cycle import run_cycle
        return run_cycle(siem, fetch=_f(q, "fetch", "1") == "1")
    r = sched.trigger(fetch=_f(q, "fetch", "1") == "1")
    if r is None:
        raise ApiError(409, "a market cycle is already running")
    return r


@route("GET", "/api/market/proposals")
def market_proposals(siem, q, body):
    return builder.proposals()


@route("POST", r"/api/market/approve/(\w+)")
def market_approve(siem, q, body, name):
    dest = builder.approve(name)
    siem.store.audit("api", "plugin.approve", {"name": name})
    return {"enabled": str(dest.relative_to(ROOT)), "note": "restart CG-SIE to load the plugin"}


# ------------------------------------------------------------------ server
def _wrap(fn):
    return lambda s, q, b, *groups: fn(s, q, b)


def make_handler(siem):
    token = siem.cfg["api"].get("token")
    plugin_routes = []
    for p in siem.plugins:
        for key, fn in p.routes().items():
            m, path = key.split(" ", 1)
            plugin_routes.append((m, re.compile("^" + path + "$"), _wrap(fn)))

    class Handler(BaseHTTPRequestHandler):
        server_version = "CG-SIE"

        def log_message(self, fmt, *args):
            log.debug("%s " + fmt, self.address_string(), *args)

        def _send(self, status: int, payload, ctype="application/json"):
            data = payload if isinstance(payload, bytes) else json.dumps(payload, default=str).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(data)

        def _auth_ok(self) -> bool:
            if not token:
                return True
            got = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            return hmac.compare_digest(got, token)

        def _handle(self, method: str):
            u = urllib.parse.urlparse(self.path)
            if method == "GET" and not u.path.startswith("/api/"):
                name = "index.html" if u.path in ("/", "") else u.path.lstrip("/")
                f = (WEB / name).resolve()
                if WEB.resolve() in f.parents and f.is_file():
                    ctype = {".html": "text/html", ".js": "text/javascript", ".css": "text/css"}.get(f.suffix, "application/octet-stream")
                    return self._send(200, f.read_bytes(), ctype + "; charset=utf-8")
                return self._send(404, {"error": "not found"})
            if u.path != "/api/health" and not self._auth_ok():
                return self._send(401, {"error": "unauthorized"})
            q = urllib.parse.parse_qs(u.query)
            n = int(self.headers.get("Content-Length") or 0)
            if n > 50 * 1024 * 1024:
                return self._send(413, {"error": "body too large"})
            body = self.rfile.read(n) if n else b""
            for m, rx, fn in ROUTES + plugin_routes:
                if m == method and (match := rx.match(u.path)):
                    try:
                        return self._send(200, fn(siem, q, body, *match.groups()))
                    except ApiError as e:
                        return self._send(e.status, {"error": str(e)})
                    except (ValueError, KeyError, FileNotFoundError) as e:
                        return self._send(400, {"error": str(e)})
                    except Exception as e:
                        log.exception("API error")
                        return self._send(500, {"error": repr(e)})
            self._send(404, {"error": "not found"})

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

    return Handler


def serve(siem, host: str, port: int) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), make_handler(siem))
    httpd.daemon_threads = True
    return httpd
