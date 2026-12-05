"""Alert manager: dedup/suppression, risk-based alerting (RBA), notification
fan-out, and SOAR playbook dispatch."""
from __future__ import annotations

import json
import logging
import smtplib
import threading
import time
import urllib.request
from collections import defaultdict, deque
from email.message import EmailMessage

from . import registry

log = logging.getLogger("cgsie.alerts")

for _c in ("alerting.dedup_suppression", "alerting.risk_based", "alerting.webhook", "alerting.email",
           "alerting.triage_workflow"):
    registry.provides(_c, "alerts")


class AlertManager:
    def __init__(self, store, cfg: dict, playbooks=None):
        self.store = store
        self.cfg = cfg
        self.playbooks = playbooks
        self.suppress_seconds = cfg.get("suppress_seconds", 300)
        self._recent: dict[tuple, float] = {}
        self._risk: dict[str, deque] = defaultdict(deque)
        self._risk_fired: dict[str, float] = {}
        self.lock = threading.Lock()
        self.listeners = []  # callables(alert) e.g. live UI stream

    def submit(self, cand: dict, ts: float | None = None) -> int | None:
        ts = ts or cand.get("ts") or time.time()
        key = (cand["rule_id"], cand.get("entity"))
        with self.lock:
            last = self._recent.get(key)
            if last and ts - last < self.suppress_seconds:
                return None
            self._recent[key] = ts
            if len(self._recent) > 100_000:
                cutoff = ts - self.suppress_seconds
                self._recent = {k: v for k, v in self._recent.items() if v > cutoff}
        alert = {"ts": ts, "rule_id": cand["rule_id"], "title": cand["title"],
                 "severity": cand.get("level", "medium"), "risk": int(cand.get("risk", 0)),
                 "entity": cand.get("entity"), "mitre": cand.get("mitre", []),
                 "event_ids": cand.get("event_ids", []), "details": cand.get("details", {})}
        alert["id"] = self.store.insert_alert(alert)
        self._dispatch(alert)
        self._accumulate_risk(alert)
        return alert["id"]

    def _accumulate_risk(self, alert: dict) -> None:
        if alert["rule_id"].startswith("rba-") or not alert.get("entity"):
            return
        rcfg = self.cfg.get("risk", {})
        thr, window = rcfg.get("threshold", 100), rcfg.get("window_seconds", 86400)
        ent = alert["entity"]
        with self.lock:
            q = self._risk[ent]
            q.append((alert["ts"], alert["risk"], alert["rule_id"], alert["id"]))
            while q and q[0][0] < alert["ts"] - window:
                q.popleft()
            total = sum(x[1] for x in q)
            distinct = {x[2] for x in q}
            if total < thr or len(distinct) < 2 or alert["ts"] - self._risk_fired.get(ent, 0) < window:
                return
            self._risk_fired[ent] = alert["ts"]
            contributing = [x[3] for x in q]
        self.submit({"rule_id": "rba-entity-risk-threshold", "title": f"Risk threshold exceeded for {ent}",
                     "level": "critical", "risk": total, "entity": ent, "mitre": [],
                     "details": {"risk_total": total, "rules": sorted(distinct), "alerts": contributing}},
                    ts=alert["ts"])

    def _dispatch(self, alert: dict) -> None:
        for fn in list(self.listeners):
            try:
                fn(alert)
            except Exception:
                log.exception("listener failed")
        ncfg = self.cfg.get("notify", {})
        min_sev = ncfg.get("min_severity", "high")
        order = ["informational", "low", "medium", "high", "critical"]
        sev_idx = order.index(alert["severity"]) if alert["severity"] in order else 2
        if sev_idx >= order.index(min_sev if min_sev in order else "high"):
            for hook in ncfg.get("webhooks", []):
                threading.Thread(target=send_webhook, args=(hook, alert), daemon=True).start()
            if ncfg.get("email"):
                threading.Thread(target=send_email, args=(ncfg["email"], alert), daemon=True).start()
        if self.playbooks:
            try:
                self.playbooks.on_alert(alert)
            except Exception:
                log.exception("playbook dispatch failed")


def send_webhook(hook, alert: dict) -> None:
    url = hook if isinstance(hook, str) else hook["url"]
    fmt = "json" if isinstance(hook, str) else hook.get("format", "json")
    text = f"[{alert['severity'].upper()}] {alert['title']} ({alert.get('entity')}) #{alert['id']}"
    body = {"text": text} if fmt == "slack" else alert
    req = urllib.request.Request(url, data=json.dumps(body, default=str).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=10).read()
    except Exception as e:
        log.warning("webhook %s failed: %s", url, e)


def send_email(ecfg: dict, alert: dict) -> None:
    msg = EmailMessage()
    msg["Subject"] = f"[CG-SIE {alert['severity'].upper()}] {alert['title']}"
    msg["From"] = ecfg.get("from", "cgsie@localhost")
    msg["To"] = ", ".join(ecfg["to"])
    msg.set_content(json.dumps(alert, indent=2, default=str))
    try:
        with smtplib.SMTP(ecfg.get("host", "localhost"), ecfg.get("port", 25), timeout=15) as s:
            if ecfg.get("starttls"):
                s.starttls()
            if ecfg.get("username"):
                s.login(ecfg["username"], ecfg["password"])
            s.send_message(msg)
    except Exception as e:
        log.warning("email failed: %s", e)
