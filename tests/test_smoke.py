"""Smoke tests — run with: python -m pytest tests/ (or python tests/test_smoke.py)."""
from __future__ import annotations

from redteam.ai import knowledge
from redteam.core.scope import Scope, ScopeError
from redteam.modules.base import all_modules, load_builtin_modules


def test_modules_register():
    load_builtin_modules()
    names = {m.name for m in all_modules()}
    assert {"recon", "sec-headers", "injection", "idor", "llm-jailbreak"} <= names


def test_knowledge_loads_and_searches():
    assert len(knowledge.all_skills()) >= 50
    assert knowledge.search("idor", 1)[0].name == "hunt-idor"
    assert "hunt-graphql" in knowledge.classify("https://x/graphql")


def test_scope_blocks_out_of_scope(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text("targets:\n  - host: qk4.baga.vn\n")
    sc = Scope.load(p)
    assert sc.in_scope("https://qk4.baga.vn/x")
    assert not sc.in_scope("https://evil.com/")
    try:
        sc.check_url("https://evil.com/")
        assert False, "should have raised"
    except ScopeError:
        pass


if __name__ == "__main__":
    test_modules_register()
    test_knowledge_loads_and_searches()
    import tempfile, pathlib
    test_scope_blocks_out_of_scope(pathlib.Path(tempfile.mkdtemp()))
    print("all smoke tests passed")
