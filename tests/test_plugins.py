import json

from cgsie import registry
from cgsie.market import builder
from cgsie.plugins import load_plugins

PLUGIN = '''
from cgsie.plugins import Plugin

class Tagger(Plugin):
    name = "tagger"
    capabilities = ["enrich.test_tag"]
    def enrich(self, ev):
        ev["labels.tagged"] = True
        return ev
    def routes(self):
        return {"GET /api/plugins/tagger/ping": lambda siem, q, b: {"pong": True}}

PLUGIN = Tagger()
'''
TEST = '''
from pathlib import Path
from cgsie.plugins import load_module

def test_tags():
    mod = load_module(Path(__file__).with_name("plugin.py"))
    assert mod.PLUGIN.enrich({})["labels.tagged"] is True
'''


def test_plugin_loading_registers_capability(tmp_path):
    (tmp_path / "tagger.py").write_text(PLUGIN)
    (tmp_path / "broken.py").write_text("raise RuntimeError('boom')")
    plugins, errors = load_plugins(tmp_path)
    assert [p.name for p in plugins] == ["tagger"] and len(errors) == 1
    assert registry.level_of("enrich.test_tag") == "full"
    registry.withdraw("plugin:tagger")


def test_proposed_plugin_tests_run_in_subprocess(tmp_path, monkeypatch):
    folder = tmp_path / "tagger"
    folder.mkdir()
    (folder / "plugin.py").write_text(PLUGIN)
    (folder / "test_plugin.py").write_text(TEST)
    ok, out = builder.run_plugin_tests(folder)
    assert ok, out
    (folder / "plugin.py").write_text(PLUGIN.replace("True", "False"))
    ok, _ = builder.run_plugin_tests(folder)
    assert not ok


def test_approve_flow(tmp_path, monkeypatch):
    monkeypatch.setattr(builder, "PROPOSED", tmp_path / "proposed")
    monkeypatch.setattr(builder, "ENABLED", tmp_path / "enabled")
    monkeypatch.setattr(builder, "ROOT", tmp_path)
    f = tmp_path / "proposed" / "tagger"
    f.mkdir(parents=True)
    (f / "plugin.py").write_text(PLUGIN)
    (f / "test_plugin.py").write_text(TEST)
    (f / "REVIEW.json").write_text(json.dumps({"capability": "enrich.test_tag", "name": "tagger", "tests_passed": True, "summary": "s"}))
    assert builder.proposals()[0]["enabled"] is False
    builder.approve("tagger")
    assert (tmp_path / "enabled" / "tagger.py").exists()
    assert builder.proposals()[0]["enabled"] is True


def test_ai_builder_reports_unavailable_without_sdk(monkeypatch):
    import builtins
    real = builtins.__import__

    def fake(name, *a, **k):
        if name == "anthropic":
            raise ImportError
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", fake)
    try:
        builder.ask_claude("x", {}, "claude-opus-5-5")
    except builder.LLMUnavailable as e:
        assert "pip install" in str(e)
    else:
        raise AssertionError("expected LLMUnavailable")
