"""Command line interface: `cgsie <command>`."""
from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import time
from pathlib import Path

from . import config


def _siem(args):
    from .core import SIEM
    return SIEM(config.load(args.config))


def cmd_serve(args):
    from .api import serve
    from .ingest import FileTailer, start_syslog
    from .market.cycle import MarketScheduler
    siem = _siem(args)
    siem.start()
    cfg = siem.cfg
    start_syslog(siem, cfg["ingest"].get("syslog_udp"), cfg["ingest"].get("syslog_tcp"))
    if cfg["ingest"].get("files"):
        FileTailer(siem, cfg["ingest"]["files"]).start()
    if cfg["market"].get("enabled"):
        siem.market_scheduler = MarketScheduler(siem)
        siem.market_scheduler.start()
    host, port = args.host or cfg["api"]["host"], args.port or cfg["api"]["port"]
    httpd = serve(siem, host, port)
    if not cfg["api"].get("token") and host not in ("127.0.0.1", "localhost"):
        logging.warning("API is listening on %s without a token: set api.token or CGSIE_API_TOKEN", host)
    logging.info("CG-SIE dashboard on http://%s:%d", host, port)
    signal.signal(signal.SIGTERM, lambda *a: (httpd.shutdown(), siem.stop()))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    siem.stop()


def cmd_ingest(args):
    siem = _siem(args)
    src = sys.stdin if args.file == "-" else open(args.file, encoding="utf-8", errors="replace")
    batch, total, alerts = [], 0, 0
    for line in src:
        if line.strip():
            batch.append((line, args.parser, args.dataset))
        if len(batch) >= 1000:
            alerts += len(siem._process(batch)); total += len(batch); batch = []
    if batch:
        alerts += len(siem._process(batch)); total += len(batch)
    print(json.dumps({"ingested": total, "alerts": alerts}))


def cmd_search(args):
    from .query import search
    siem = _siem(args)
    r = search(siem.store, args.query, limit=args.limit)
    for row in r["rows"]:
        print(json.dumps(row, default=str))
    print(f"# {r['count']} rows, {r['took_ms']} ms", file=sys.stderr)


def cmd_alerts(args):
    siem = _siem(args)
    for a in siem.store.alerts(args.status, args.limit):
        print(f"#{a['id']:<5} {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(a['ts']))} {a['severity']:<8} "
              f"risk={a['risk']:<4} {a['title']}  [{a['entity']}]")


def cmd_demo(args):
    from .demo import generate
    siem = _siem(args)
    lines = generate(args.events)
    created = siem.process_batch(lines)
    print(f"ingested {len(lines)} demo events, raised {len(created)} alerts")
    for a in created[:40]:
        print(f"  [{a.get('level')}] {a['title']}  ({a.get('entity')})")


def cmd_rules(args):
    siem = _siem(args)
    rs = siem.engine.ruleset
    if args.action == "list":
        for r in rs.rules.values():
            print(f"{r.level:<9} {r.id:<40} {r.title}")
        for c in rs.correlations.values():
            print(f"{c.level:<9} {c.id:<40} {c.title}  (correlation:{c.type})")
    elif args.action == "test":
        # run every rule's embedded tests (x-cgsie.tests) - detection-as-code CI gate
        from .detection.sigma import compile_rule
        from .event import finalize
        import yaml
        failures = 0
        for r in rs.rules.values():
            tests = (r.raw.get("x-cgsie") or {}).get("tests") if isinstance(r.raw.get("x-cgsie"), dict) else None
            if not tests:
                continue
            for kind, want in (("positive", True), ("negative", False)):
                for ev in tests.get(kind, []):
                    if r.matches(finalize(dict(ev))) != want:
                        failures += 1
                        print(f"FAIL {r.id}: {kind} test event {'missed' if want else 'matched'}")
        print(f"{len(rs.rules)} rules, {len(rs.correlations)} correlations, {len(rs.errors)} load errors, {failures} test failures")
        for e in rs.errors:
            print("ERROR", e["file"], e["error"])
        sys.exit(1 if failures or rs.errors else 0)


def cmd_market(args):
    from .market import builder
    from .market.cycle import run_cycle
    siem = _siem(args)
    if args.action == "run":
        if args.ai:
            siem.cfg["market"]["builder"]["ai_enabled"] = True
        r = run_cycle(siem, fetch=not args.offline, build=not args.no_build)
        print((siem.cfg.path("data_dir") / "market" / "latest.md").read_text())
    elif args.action == "report":
        f = siem.cfg.path("data_dir") / "market" / "latest.md"
        print(f.read_text() if f.exists() else "No report yet: run `cgsie market run`.")
    elif args.action == "gaps":
        from .market.gaps import analyze, load_catalog
        a = analyze(load_catalog(config.ROOT / siem.cfg["market"]["catalog"]), siem.store.kv_get("market.momentum", {}))
        print(f"coverage score {a['score']}%  ({a['implemented']} implemented, {a['partial']} partial, {a['missing']} missing)")
        for r in a["capabilities"]:
            if r["status"] != "implemented":
                print(f"  {r['priority']:>5}  {r['status']:<8} {r['strategy']:<11} {r['id']}  - {r['name']}")
    elif args.action == "proposals":
        for p in builder.proposals():
            print(f"{p['name']:<30} {p['capability']:<28} tests={'pass' if p['tests_passed'] else 'FAIL'} "
                  f"{'ENABLED' if p['enabled'] else 'awaiting review'}\n    {p['summary']}")
    elif args.action == "approve":
        print("enabled:", builder.approve(args.name), "- restart CG-SIE to load it")
    elif args.action == "sources":
        from .market.cycle import _sources
        from .market.monitor import collect
        _, status = collect(_sources(siem.cfg))
        for s in status:
            print(("OK  " if s["ok"] else "FAIL"), s["source"], s.get("items", s.get("error", "")))


def main(argv=None):
    p = argparse.ArgumentParser(prog="cgsie", description="CG-SIE: lightweight self-evolving SIEM")
    p.add_argument("-c", "--config", help="YAML config file (or $CGSIE_CONFIG)")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run collectors, detection, API & dashboard")
    s.add_argument("--host"); s.add_argument("--port", type=int); s.set_defaults(fn=cmd_serve)
    s = sub.add_parser("ingest", help="ingest a log file (or - for stdin)")
    s.add_argument("file"); s.add_argument("--parser"); s.add_argument("--dataset"); s.set_defaults(fn=cmd_ingest)
    s = sub.add_parser("search", help="run a CQL query")
    s.add_argument("query"); s.add_argument("--limit", type=int, default=50); s.set_defaults(fn=cmd_search)
    s = sub.add_parser("alerts", help="list alerts")
    s.add_argument("--status"); s.add_argument("--limit", type=int, default=50); s.set_defaults(fn=cmd_alerts)
    s = sub.add_parser("demo", help="load synthetic benign + attack traffic")
    s.add_argument("--events", type=int, default=2000); s.set_defaults(fn=cmd_demo)
    s = sub.add_parser("rules", help="list or test detections")
    s.add_argument("action", choices=["list", "test"]); s.set_defaults(fn=cmd_rules)
    s = sub.add_parser("market", help="market monitoring & self-evolution")
    s.add_argument("action", choices=["run", "report", "gaps", "proposals", "approve", "sources"])
    s.add_argument("name", nargs="?"); s.add_argument("--offline", action="store_true", help="no network; local notes only")
    s.add_argument("--no-build", action="store_true"); s.add_argument("--ai", action="store_true", help="enable the Claude feature builder for this run")
    s.set_defaults(fn=cmd_market)
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    args.fn(args)


if __name__ == "__main__":
    main()
