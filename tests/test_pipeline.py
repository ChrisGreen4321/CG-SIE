import json

from cgsie.demo import generate
from cgsie.query import search


def test_demo_end_to_end(siem):
    created = siem.process_batch(generate(1500))
    ids = {a["rule_id"] for a in created}
    expected = {"corr-ssh-bruteforce", "corr-ssh-bruteforce-success", "sudo-suspicious-command",
                "linux-user-created", "web-sqli", "web-jndi-injection", "corr-web-attack-burst",
                "corr-password-spray", "net-suspicious-port"}
    assert expected <= ids, expected - ids
    # building-block rules never alert
    assert "ssh-failed-login" not in ids
    alerts = siem.store.alerts(limit=500)
    assert any(a["rule_id"] == "rba-entity-risk-threshold" for a in alerts)
    # playbook ran: IOC added and case created
    assert siem.engine.intel.match({"source.ip": "203.0.113.66"})
    assert siem.store.cases()
    # no false positives from benign traffic
    assert not any(a["entity"] and "198.51.100." in a["entity"] for a in alerts)


def test_alert_suppression(siem):
    line = '<38>Dec  5 10:00:00 b sshd[1]: Accepted password for root from 10.9.9.9 port 1 ssh2'
    first = siem.process_batch([line])
    again = siem.process_batch([line.replace("10:00:00", "10:00:05")])
    assert [a["rule_id"] for a in first] == ["ssh-root-login"] and again == []


def test_threat_intel_match(siem):
    siem.engine.intel.add(["198.18.0.0/15", "evil.example"], "ip", "test")
    siem.engine.intel.add(["evil.example"], "domain", "test")
    out = siem.process_batch([json.dumps({"source.ip": "198.18.4.4"}), json.dumps({"dns.question.name": "EVIL.example"})])
    assert sum(a["rule_id"] == "ti-ioc-match" for a in out) == 2


def test_query_language(siem):
    siem.process_batch(generate(800))
    r = search(siem.store, 'event.outcome:failure AND source.ip:203.0.113.*')
    assert r["count"] > 20 and all(e["source.ip"] == "203.0.113.66" for e in r["rows"])
    r = search(siem.store, "event.dataset:web.access | stats count by http.response.status_code | sort -count")
    assert r["type"] == "stats" and r["rows"][0]["count"] >= r["rows"][-1]["count"]
    r = search(siem.store, '"Failed password" NOT user.name:root | head 3')
    assert r["count"] == 3 and all(e["user.name"] != "root" for e in r["rows"])
    r = search(siem.store, "source.ip:10.0.0.0/8 | stats dc(user.name) as users")
    assert r["rows"][0]["users"] >= 1
    r = search(siem.store, "http.response.status_code>=400 | timechart 10m count")
    assert r["type"] == "timechart" and r["rows"]


def test_ueba_rate_anomaly():
    from cgsie.detection.anomaly import AnomalyDetector
    d = AnomalyDetector(bucket_seconds=60, z_threshold=3, min_samples=5)
    out = []
    for b in range(20):
        for _ in range(3):
            out += d.observe({"@timestamp": b * 60.0, "event.dataset": "x", "user.name": "u"})
    for _ in range(200):
        out += d.observe({"@timestamp": 20 * 60.0, "event.dataset": "x", "user.name": "u"})
    out += d.observe({"@timestamp": 21 * 60.0, "event.dataset": "x", "user.name": "u"})
    assert any(a["rule_id"] == "ueba-rate-anomaly" for a in out)
