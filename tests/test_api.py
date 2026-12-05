import json
import threading
import urllib.request

import pytest

from cgsie.api import serve
from cgsie.demo import generate


@pytest.fixture
def server(siem):
    siem.cfg["api"]["token"] = "s3cret"
    httpd = serve(siem, "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def call(base, path, body=None, token="s3cret"):
    req = urllib.request.Request(base + path, data=body if body is None or isinstance(body, bytes) else json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {token}"} if token else {})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_auth_required(server):
    assert call(server, "/api/health", token=None)[0] == 200
    assert call(server, "/api/stats", token=None)[0] == 401
    assert call(server, "/api/stats", token="wrong")[0] == 401


def test_ingest_search_alert_flow(server):
    st, r = call(server, "/api/ingest?sync=1", "\n".join(generate(300)).encode())
    assert st == 200 and r["accepted"] > 300 and r["alerts"]
    st, r = call(server, "/api/search?q=" + urllib.parse.quote("source.ip:203.0.113.66 | stats count"))
    assert r["rows"][0]["count"] > 20
    st, alerts = call(server, "/api/alerts")
    aid = alerts[0]["id"]
    st, a = call(server, f"/api/alerts/{aid}", {"status": "closed"})
    assert a["status"] == "closed"
    st, detail = call(server, f"/api/alerts/{aid}")
    assert detail["events"]
    assert call(server, "/api/search?q=" + urllib.parse.quote("a:(b"))[0] == 400


def test_rules_capabilities_and_ui(server):
    st, r = call(server, "/api/rules")
    assert st == 200 and len(r["rules"]) >= 20 and not r["errors"]
    st, c = call(server, "/api/capabilities")
    assert c["score"] > 50
    st, t = call(server, "/api/rules/test", {"sigma_yaml": "title: x\nlogsource: {product: any}\ndetection: {s: {a: 1}, condition: s}",
                                             "events": [{"a": 1}, {"a": 2}]})
    assert t["matched"] == 1
    with urllib.request.urlopen(server + "/") as r:
        assert b"CG-SIE" in r.read()
    with urllib.request.urlopen(server + "/app.js") as r:
        assert b"esc(" in r.read()
    assert call(server, "/../../etc/passwd")[0] == 404
