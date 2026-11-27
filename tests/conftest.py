import os
from dataclasses import dataclass

import pytest


@dataclass
class Env:
    home: str
    project: str       # <tmp>/z/proj
    sibling: str       # <tmp>/z/other: same parent as the project
    elsewhere: str     # <tmp>/elsewhere: outside the project's parent
    guard_home: str


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Unit tests never call TypeSafe or external LLMs."""
    from jev_guard import jev, summary

    def offline(*args, **kwargs):
        raise ConnectionError("network disabled in unit tests")
    monkeypatch.setattr(jev, "ask_jev", offline)
    monkeypatch.setattr(summary, "call_llm", lambda *a, **kw: None)


@pytest.fixture(autouse=True)
def isolated_guard_home(tmp_path_factory, monkeypatch):
    """Never read the real ~/.claude/jev-guard (its policy.json or audit log) in tests."""
    monkeypatch.setenv("JEV_GUARD_HOME", str(tmp_path_factory.mktemp("guard_home")))


@pytest.fixture
def env(tmp_path, monkeypatch) -> Env:
    root = os.path.realpath(tmp_path)
    paths = Env(
        home=f"{root}/home",
        project=f"{root}/z/proj",
        sibling=f"{root}/z/other",
        elsewhere=f"{root}/elsewhere",
        guard_home=f"{root}/home/.claude/jev-guard",
    )
    for p in (paths.home, paths.project, paths.sibling, paths.elsewhere, paths.guard_home):
        os.makedirs(p, exist_ok=True)
    monkeypatch.setenv("HOME", paths.home)
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", paths.project)
    monkeypatch.setenv("JEV_GUARD_HOME", paths.guard_home)
    monkeypatch.delenv("JEV_GUARD_MODE", raising=False)
    # pytest's tmp_path lives under /tmp, which the write scope exempts; use a stand-in.
    from jev_guard import rules
    os.makedirs(f"{root}/tmp", exist_ok=True)
    monkeypatch.setattr(rules, "TEMP_ROOTS", (f"{root}/tmp",))
    return paths
