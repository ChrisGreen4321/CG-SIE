"""Feature builder: turns prioritized gaps into working capabilities.

Safety model
------------
* Declarative content (Sigma rules, parser specs, IOC feeds) is enabled
  automatically, but only after it validates: rules must compile, use a
  supported logsource, fire on their positive test events and stay quiet on
  their negative ones; parsers must pass their own sample tests.
* Generated Python plugins are written to ``plugins/proposed/<name>/`` with a
  test file and a review report. Tests run in a subprocess with a timeout.
  They are enabled only by ``cgsie market approve <name>``, or automatically
  if ``market.builder.auto_enable_generated_code`` is true (off by default:
  the generated code runs inside your SIEM, so read it first).
"""
from __future__ import annotations

import json
import logging
import shutil
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import yaml

from .. import registry
from ..config import ROOT
from ..detection.sigma import compile_rule, logsource_supported
from ..event import finalize
from ..parsers.spec import RegexParser

log = logging.getLogger("cgsie.market.builder")
registry.provides("detection.ai_rule_generation", "market.builder")
registry.provides("detection.rule_testing", "market.builder")

PROPOSED = ROOT / "plugins" / "proposed"
ENABLED = ROOT / "plugins" / "enabled"

SYSTEM = """You are a senior detection engineer and Python developer extending CG-SIE, a lightweight
open SIEM. Events are flat dicts with ECS-style dotted keys (e.g. "source.ip", "user.name",
"event.action", "event.outcome", "event.category", "event.dataset", "process.command_line",
"url.path", "http.response.status_code", "@timestamp" as epoch float, "message", "raw").
Only use the Python standard library and PyYAML. Never perform network calls at import time.
Prefer precise, low-false-positive logic. Output only what the JSON schema asks for."""

PROJECT_CONTEXT = """Supported Sigma logsource values (others are rejected):
  product: linux, windows, aws, cgsie, any
  service: auth, sshd, sudo, syslog, security, cloudtrail
  category: webserver, proxy, firewall, dns, process_creation, authentication
Sigma modifiers supported: contains, startswith, endswith, all, re, cidr, base64, base64offset, windash,
gt, gte, lt, lte, exists, fieldref, cased. Field names may be ECS dotted names.

Plugin API (module must end with `PLUGIN = <instance>`):
    from cgsie.plugins import Plugin
    class X(Plugin):
        name = "snake_case_name"; version = "0.1"; description = "..."
        capabilities = ["<capability id>"]
        def setup(self, siem): ...            # siem.store, siem.engine, siem.cfg available
        def enrich(self, ev: dict) -> dict: ...  # per event, before detection
        def on_alert(self, alert: dict) -> None: ...
        def routes(self) -> dict: ...  # {"GET /api/plugins/<name>/x": fn(siem, query: dict, body) -> JSON-able}
Tests: pytest, import the plugin with
    from cgsie.plugins import load_module; mod = load_module(Path(__file__).with_name("plugin.py"))
and must not need network access or a running server."""

RULE_SCHEMA = {
    "type": "object",
    "properties": {
        "sigma_yaml": {"type": "string", "description": "One complete Sigma rule in YAML"},
        "positive_events": {"type": "array", "items": {"type": "string"},
                            "description": "JSON-encoded normalized events that MUST match"},
        "negative_events": {"type": "array", "items": {"type": "string"},
                            "description": "JSON-encoded benign events that must NOT match"},
    },
    "required": ["sigma_yaml", "positive_events", "negative_events"],
    "additionalProperties": False,
}
PARSER_SCHEMA = {
    "type": "object",
    "properties": {"parser_yaml": {"type": "string", "description": "CG-SIE declarative parser spec in YAML, "
                                   "with name, match, patterns (named groups use __ for dots), static, "
                                   "capabilities, and at least 3 samples each with raw and expect"}},
    "required": ["parser_yaml"], "additionalProperties": False,
}
PLUGIN_SCHEMA = {
    "type": "object",
    "properties": {
        "name": {"type": "string", "description": "snake_case plugin name"},
        "plugin_py": {"type": "string"},
        "test_py": {"type": "string"},
        "summary": {"type": "string", "description": "What it does, config it needs, limitations, risks"},
    },
    "required": ["name", "plugin_py", "test_py", "summary"], "additionalProperties": False,
}
DISCOVER_SCHEMA = {
    "type": "object",
    "properties": {"capabilities": {"type": "array", "items": {
        "type": "object",
        "properties": {"id": {"type": "string"}, "name": {"type": "string"}, "category": {"type": "string"},
                       "prevalence": {"type": "number"}, "strategy": {"type": "string",
                       "enum": ["rule", "parser_spec", "plugin", "manual"]},
                       "keywords": {"type": "array", "items": {"type": "string"}}},
        "required": ["id", "name", "category", "prevalence", "strategy", "keywords"],
        "additionalProperties": False}}},
    "required": ["capabilities"], "additionalProperties": False,
}


class LLMUnavailable(RuntimeError):
    pass


def ask_claude(prompt: str, schema: dict, model: str) -> dict:
    """One structured-output request to Claude. Streams to avoid HTTP timeouts."""
    try:
        import anthropic
    except ImportError as e:
        raise LLMUnavailable("pip install 'cgsie[ai]' to enable AI feature generation") from e
    client = anthropic.Anthropic()
    try:
        with client.beta.messages.stream(
            model=model,
            max_tokens=64000,
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            thinking={"type": "adaptive"},
            output_config={"effort": "high", "format": {"type": "json_schema", "schema": schema}},
            system=SYSTEM,
            messages=[{"role": "user", "content": prompt}],
        ) as stream:
            msg = stream.get_final_message()
    except anthropic.AuthenticationError as e:
        raise LLMUnavailable("no Anthropic credentials (run `ant auth login` or set ANTHROPIC_API_KEY)") from e
    except anthropic.RateLimitError as e:
        raise LLMUnavailable(f"rate limited: {e}") from e
    except anthropic.APIStatusError as e:
        raise LLMUnavailable(f"API error {e.status_code}: {e.message}") from e
    except anthropic.APIConnectionError as e:
        raise LLMUnavailable(f"cannot reach the API: {e}") from e
    if msg.stop_reason == "refusal":
        raise LLMUnavailable("model declined the request")
    if msg.stop_reason == "max_tokens":
        raise LLMUnavailable("response truncated")
    text = next((b.text for b in msg.content if b.type == "text"), None)
    if text is None:
        raise LLMUnavailable("no text in response")
    return json.loads(text)


# ------------------------------------------------------------------ validators
def validate_rule(sigma_yaml: str, positives: list[dict], negatives: list[dict]) -> list[str]:
    errors = []
    try:
        doc = yaml.safe_load(sigma_yaml)
        rule = compile_rule(doc)
    except Exception as e:
        return [f"rule does not compile: {e}"]
    if not logsource_supported(rule.logsource):
        errors.append(f"unsupported logsource {rule.logsource}")
    if len(positives) < 1 or len(negatives) < 1:
        errors.append("need at least one positive and one negative test event")
    for i, ev in enumerate(positives):
        if not rule.matches(finalize(dict(ev))):
            errors.append(f"positive event {i} did not match")
    for i, ev in enumerate(negatives):
        if rule.matches(finalize(dict(ev))):
            errors.append(f"negative event {i} matched (false positive)")
    return errors


def validate_parser(parser_yaml: str) -> list[str]:
    try:
        spec = yaml.safe_load(parser_yaml)
        p = RegexParser(spec)
    except Exception as e:
        return [f"parser spec invalid: {e}"]
    if len(p.samples) < 2:
        return ["parser needs at least 2 samples"]
    return p.self_test()


def run_plugin_tests(folder: Path, timeout: int = 120) -> tuple[bool, str]:
    proc = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(folder)],
                          cwd=ROOT, capture_output=True, text=True, timeout=timeout,
                          env={"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin", "HOME": str(folder)})
    return proc.returncode == 0, (proc.stdout + proc.stderr)[-4000:]


# ------------------------------------------------------------------ builders
def _cap_prompt(cap: dict, evidence: list) -> str:
    ev = "\n".join(f"- {e.get('title')} ({e.get('source')})" for e in (evidence or [])[:5]) or "- (none)"
    return (f"Capability to add: {cap['id']} - {cap['name']} (category {cap.get('category')}).\n"
            f"Market keywords: {', '.join(cap.get('keywords', []))}\nRecent market evidence:\n{ev}\n\n"
            f"{PROJECT_CONTEXT}\n")


def build_rule(cap: dict, evidence: list, model: str, attempts: int = 2) -> dict:
    prompt = _cap_prompt(cap, evidence) + (
        "Write ONE high-quality Sigma rule implementing this capability for CG-SIE, with `id` set to "
        f"'gen-{cap['id']}', MITRE ATT&CK tags, a level, and falsepositives. Give 2-4 positive and "
        "2-4 realistic negative test events (each a JSON object string with normalized fields, "
        "including event.dataset/event.category consistent with the logsource).")
    feedback = ""
    for _ in range(attempts):
        out = ask_claude(prompt + feedback, RULE_SCHEMA, model)
        pos = [json.loads(x) for x in out["positive_events"]]
        neg = [json.loads(x) for x in out["negative_events"]]
        errs = validate_rule(out["sigma_yaml"], pos, neg)
        if not errs:
            dest = ROOT / "rules" / "generated" / f"{cap['id'].replace('.', '_')}.yml"
            dest.parent.mkdir(parents=True, exist_ok=True)
            doc = yaml.safe_load(out["sigma_yaml"])
            doc.setdefault("x-cgsie", {})["capability"] = cap["id"]
            doc["x-cgsie"]["tests"] = {"positive": pos, "negative": neg}
            dest.write_text(yaml.safe_dump(doc, sort_keys=False))
            _register_generated_capability(cap["id"], f"rule:{dest.name}")
            return {"capability": cap["id"], "result": "enabled", "artifact": str(dest.relative_to(ROOT))}
        feedback = "\n\nYour previous attempt failed validation:\n" + "\n".join(errs) + "\nFix these."
    return {"capability": cap["id"], "result": "failed_validation", "errors": errs}


def build_parser(cap: dict, evidence: list, model: str, attempts: int = 2) -> dict:
    prompt = _cap_prompt(cap, evidence) + (
        "Write a CG-SIE declarative parser spec (YAML) for this log source. Use realistic sample "
        f"lines from the vendor's documented format. Set capabilities: [{cap['id']}]. Fields must "
        "be ECS-style. Example:\n" + textwrap.dedent("""
        name: example
        match: 'devname='
        patterns: ['srcip=(?P<source__ip>\\S+) dstip=(?P<destination__ip>\\S+)']
        static: {event.dataset: vendor.product, event.category: network}
        capabilities: [parse.example]
        samples: [{raw: '...', expect: {source.ip: 10.0.0.1}}]"""))
    feedback = ""
    for _ in range(attempts):
        out = ask_claude(prompt + feedback, PARSER_SCHEMA, model)
        errs = validate_parser(out["parser_yaml"])
        if not errs:
            spec = yaml.safe_load(out["parser_yaml"])
            dest = ROOT / "parsers" / "generated" / f"{spec['name']}.yml"
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(out["parser_yaml"])
            return {"capability": cap["id"], "result": "enabled", "artifact": str(dest.relative_to(ROOT))}
        feedback = "\n\nYour previous attempt failed its sample tests:\n" + "\n".join(errs) + "\nFix these."
    return {"capability": cap["id"], "result": "failed_validation", "errors": errs}


def build_plugin(cap: dict, evidence: list, model: str, auto_enable: bool = False, attempts: int = 2) -> dict:
    prompt = _cap_prompt(cap, evidence) + (
        "Implement this capability as a CG-SIE plugin (plugin.py) plus a pytest file (test_plugin.py) "
        "that exercises its main behaviour offline. External services (cloud APIs, ticketing, LLMs) "
        "must be optional and read configuration from siem.cfg.get('plugins', {}).get(<name>, {}); "
        "the plugin must load and its tests pass with no configuration.")
    feedback = ""
    for _ in range(attempts):
        out = ask_claude(prompt + feedback, PLUGIN_SCHEMA, model)
        name = "".join(ch for ch in out["name"].lower() if ch.isalnum() or ch == "_") or "plugin"
        folder = PROPOSED / name
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
        (folder / "plugin.py").write_text(out["plugin_py"])
        (folder / "test_plugin.py").write_text(out["test_py"])
        try:
            ok, output = run_plugin_tests(folder)
        except subprocess.TimeoutExpired:
            ok, output = False, "tests timed out"
        meta = {"capability": cap["id"], "name": name, "created": time.time(), "tests_passed": ok,
                "summary": out["summary"], "model": model, "test_output": output}
        (folder / "REVIEW.json").write_text(json.dumps(meta, indent=2))
        if ok:
            if auto_enable:
                approve(name)
                return {"capability": cap["id"], "result": "enabled", "artifact": f"plugins/enabled/{name}.py"}
            return {"capability": cap["id"], "result": "awaiting_review", "artifact": str(folder.relative_to(ROOT))}
        feedback = f"\n\nYour previous attempt failed its tests:\n{output[-2500:]}\nFix the code."
    return {"capability": cap["id"], "result": "failed_tests", "artifact": str(folder.relative_to(ROOT))}


def approve(name: str) -> Path:
    folder = PROPOSED / name
    if not (folder / "plugin.py").exists():
        raise FileNotFoundError(f"no proposed plugin {name!r}")
    ENABLED.mkdir(parents=True, exist_ok=True)
    dest = ENABLED / f"{name}.py"
    shutil.copy(folder / "plugin.py", dest)
    tests = ROOT / "tests" / "plugins"
    tests.mkdir(parents=True, exist_ok=True)
    shutil.copy(folder / "test_plugin.py", tests / f"test_{name}.py")
    return dest


def proposals() -> list[dict]:
    out = []
    for f in sorted(PROPOSED.glob("*/REVIEW.json")):
        meta = json.loads(f.read_text())
        meta.pop("test_output", None)
        meta["enabled"] = (ENABLED / f"{f.parent.name}.py").exists()
        out.append(meta)
    return out


def discover(emerging: list[dict], catalog: list[dict], model: str) -> list[dict]:
    """Ask Claude which emerging market phrases are real SIEM capabilities missing from the catalog."""
    if not emerging:
        return []
    known = "\n".join(f"- {c['id']}: {c['name']}" for c in catalog)
    phrases = "\n".join(f"- {e['phrase']} ({e['documents']} docs)" for e in emerging)
    out = ask_claude(
        "These phrases recur in recent SIEM-market sources but match no capability in our catalog.\n"
        f"Catalog:\n{known}\n\nPhrases:\n{phrases}\n\nReturn only genuine, distinct SIEM product "
        "capabilities NOT already in the catalog (zero is fine). Use dotted ids like "
        "'detection.xyz'; prevalence is your estimate of the share of leading SIEMs offering it.",
        DISCOVER_SCHEMA, model)
    new = [c for c in out["capabilities"] if c["id"] not in {x["id"] for x in catalog}]
    if new:
        f = ROOT / "catalog" / "discovered.yaml"
        existing = (yaml.safe_load(f.read_text()) or {}).get("capabilities", []) if f.exists() else []
        for c in new:
            c["discovered"] = time.strftime("%Y-%m-%d")
        f.write_text(yaml.safe_dump({"capabilities": existing + new}, sort_keys=False))
    return new


def _register_generated_capability(cap_id: str, provider: str) -> None:
    registry.provides(cap_id, provider)


def register_generated_content() -> None:
    """Re-register capabilities provided by previously generated rules (on startup)."""
    for f in (ROOT / "rules" / "generated").glob("*.yml"):
        try:
            doc = yaml.safe_load(f.read_text())
            cap = (doc.get("x-cgsie") or {}).get("capability")
            if cap:
                registry.provides(cap, f"rule:{f.name}")
        except Exception:
            pass
