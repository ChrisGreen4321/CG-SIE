import io
import json
import zipfile

import yaml

from cgsie import registry
from cgsie.config import ROOT
from cgsie.market import builder, content, gaps, monitor

CATALOG = [
    {"id": "x.ai_triage", "name": "AI triage", "category": "alerting", "prevalence": 0.8, "strategy": "plugin",
     "keywords": ["ai triage", "agentic soc"]},
    {"id": "parse.json", "name": "JSON", "category": "parsing", "prevalence": 1.0, "strategy": "builtin", "keywords": ["json"]},
]

RSS = """<?xml version="1.0"?><rss><channel>
<item><title>Introducing agentic SOC for every analyst</title><description>&lt;p&gt;AI triage closes alerts faster with quantum log fabric&lt;/p&gt;</description></item>
<item><title>Quantum log fabric GA</title><description>agentic SOC improvements and quantum log fabric</description></item>
<item><title>Another quantum log fabric story</title><description>details</description></item>
</channel></rss>"""


def test_feed_parsing_and_scoring():
    items = monitor.parse_feed(RSS, "vendor")
    assert len(items) == 3 and "<p>" not in items[0]["summary"]
    s = monitor.score(items, CATALOG, {"vendor": 2.0})
    assert s["momentum"]["x.ai_triage"] > 0 and "parse.json" not in s["momentum"]
    assert any(e["phrase"] == "quantum log fabric" for e in s["emerging"])


def test_gap_analysis_uses_live_registry():
    a = gaps.analyze(CATALOG, {"x.ai_triage": 5.0})
    rows = {r["id"]: r for r in a["capabilities"]}
    assert rows["parse.json"]["status"] == "implemented"
    assert rows["x.ai_triage"]["status"] == "missing" and rows["x.ai_triage"]["priority"] == 88.0
    registry.provides("x.ai_triage", "test-plugin")
    try:
        assert {r["id"]: r for r in gaps.analyze(CATALOG)["capabilities"]}["x.ai_triage"]["status"] == "implemented"
    finally:
        registry.withdraw("test-plugin")


def test_catalog_is_valid():
    cat = gaps.load_catalog(ROOT / "catalog" / "capabilities.yaml")
    ids = [c["id"] for c in cat]
    assert len(ids) == len(set(ids))
    for c in cat:
        assert c["strategy"] in ("builtin", "sigma_pack", "parser_spec", "rule", "plugin", "manual"), c
        assert 0 <= c["prevalence"] <= 1
    # every capability claimed as builtin is really registered by the code
    a = gaps.analyze(cat)
    missing_builtin = [r["id"] for r in a["capabilities"] if r["strategy"] == "builtin" and r["status"] == "missing"]
    assert not missing_builtin, missing_builtin


def test_validate_rule_gate():
    good = """
title: t
id: gen-x
logsource: {product: linux, service: sshd}
detection: {s: {user.name: root}, condition: s}
"""
    pos = [{"event.dataset": "linux.auth", "process.name": "sshd", "user.name": "root"}]
    neg = [{"event.dataset": "linux.auth", "process.name": "sshd", "user.name": "bob"}]
    assert builder.validate_rule(good, pos, neg) == []
    assert "negative event 0 matched" in " ".join(builder.validate_rule(good, pos, pos))
    assert builder.validate_rule(good.replace("linux", "solaris"), pos, neg)


def test_validate_parser_gate():
    spec = {"name": "p", "patterns": ["user=(?P<user__name>\\w+)"], "samples": [
        {"raw": "user=a", "expect": {"user.name": "a"}}, {"raw": "user=b", "expect": {"user.name": "b"}}]}
    assert builder.validate_parser(yaml.safe_dump(spec)) == []
    spec["samples"][1]["expect"]["user.name"] = "zzz"
    assert builder.validate_parser(yaml.safe_dump(spec))


def test_sigma_import_filters_and_validates(tmp_path):
    ok = {"title": "a", "id": "a", "status": "stable", "logsource": {"product": "linux"},
          "detection": {"s": {"x": 1}, "condition": "s"}}
    unsupported = {**ok, "id": "b", "logsource": {"product": "macos"}}
    broken = {**ok, "id": "c", "detection": {"s": {"x": 1}, "condition": "nope"}}
    exp = {**ok, "id": "d", "status": "experimental"}
    docs = [("sigma/rules/linux/a.yml", yaml.safe_dump(ok)), ("sigma/rules/linux/b.yml", yaml.safe_dump(unsupported)),
            ("sigma/rules/linux/c.yml", yaml.safe_dump(broken)), ("sigma/rules/linux/d.yml", yaml.safe_dump(exp)),
            ("sigma/rules/windows/e.yml", yaml.safe_dump(ok))]
    r = content.import_sigma_rules(docs, tmp_path / "sigma", categories=["linux"])
    assert r == {"accepted": 1, "rejected": 1, "unsupported_logsource": 1}
    assert (tmp_path / "sigma" / "linux" / "a.yml").exists()


def test_offline_cycle_with_notes(siem, tmp_path, monkeypatch):
    from cgsie.market import cycle
    items = [{"title": "RFP requirements", "summary": "must support stix and taxii feeds, geoip, jira ticketing",
              "source": "analyst-notes", "published": None}]
    r = cycle.run_cycle(siem, fetch=False, build=True, sync_content=False, extra_items=items)
    assert r["coverage"]["score"] > 50
    assert r["signals"]["items"] == 1
    top = [b["capability"] for b in r["backlog"][:6]]
    assert "threat_intel.stix_taxii" in top
    assert (siem.cfg.path("data_dir") / "market" / "latest.md").exists()
