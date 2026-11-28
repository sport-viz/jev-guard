import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import setup_policy as sp  # noqa: E402

from jev_guard import config, policy  # noqa: E402

QUIET = {h: 0.02 for h in policy.HAZARD_ACTION}


@pytest.mark.parametrize("q", sp.QUESTIONS, ids=lambda q: q.key)
def test_scores_map_monotonically_into_the_tunable_range(q):
    values = [q.to_value(s) for s in range(1, 11)]
    assert values == sorted(values, reverse=True)  # more concern, lower threshold
    lo, hi = policy.USER_TUNABLE["hazard_ask_at" if q.is_hazard else q.key]
    assert all(lo <= v <= hi for v in values)
    for s in range(2, 11):
        assert round(q.to_score(q.to_value(s))) == s


def test_defaults_sit_mid_scale():
    default = policy.POLICIES["default"]
    assert round(sp.severity_score(default["ask_severity"])) == 6
    assert round(sp.uncertain_score(default["uncertain_min_severity"])) == 6
    assert sp.hazard_value(1) == default["act_at"]


def test_change_shows_before_and_after_thresholds():
    q = sp.BY_KEY["data_loss"]
    assert sp.change(q, 0.70, 0.55) == "4 (threshold 0.70) → 7 (threshold 0.55), asks more often"
    assert sp.change(q, 0.70, 0.70) == "4 (threshold 0.70), unchanged"
    off = sp.BY_KEY["uncertain_min_severity"]
    assert sp.change(off, 1.5, 3.0).endswith("1 (threshold off), asks less often")


def test_each_question_prints_current_and_new_threshold(monkeypatch, capsys):
    q = sp.BY_KEY["data_loss"]
    monkeypatch.setattr("builtins.input", lambda _: "7")
    assert sp.ask_score(q, 0.70, 0.70, [], 1) == 7
    out = capsys.readouterr().out
    assert "Currently: 4 (threshold 0.70)" in out
    assert "4 (threshold 0.70) → 7 (threshold 0.55)" in out

    monkeypatch.setattr("builtins.input", lambda _: "")
    assert sp.ask_score(q, 0.70, 0.55, [], 1) is None  # re-asked: Enter keeps the pending 7
    out = capsys.readouterr().out
    assert "Your answer so far: 7 (threshold 0.55)" in out
    assert "→ 7 (threshold 0.55), asks more often" in out


def test_saved_file_round_trips_through_the_hook_loader(tmp_path):
    answers = {"external_effect": 9, "security_weakening": 1, "uncertain_min_severity": 1}
    values = {k: sp.BY_KEY[k].to_value(s) for k, s in answers.items()}
    values["secrets"] = 0.7  # unanswered: must not be pinned
    path = tmp_path / "policy.json"
    sp.save(sp.policy_file_content(values, answers), path)
    loaded, source = policy.load_user(path)
    assert source == "user"
    assert loaded["hazard_ask_at"]["external_effect"] == sp.hazard_value(9)
    assert loaded["uncertain_min_severity"] == 3.0
    assert "secrets" not in json.loads(path.read_text())["policy"]["hazard_ask_at"]
    assert loaded == sp.build_policy({k: values[k] for k in answers})


def entry(ts, **kw):
    base = {"ts": ts, "mode": "enforce", "tool": "Bash", "input": {"command": "x"},
            "decision": "pass", "stage": "jev", "rule_action": "pass", "rule_reasons": [],
            "nouls": dict(QUIET), "severity": 0.2, "severity_confidence": 0.9}
    base.update(kw)
    return base


def test_replay_counts_prompts_under_candidate_answers():
    entries = [
        entry("2026-11-20T10:00", nouls={**QUIET, "external_effect": 0.6}),
        entry("2026-11-21T10:00", nouls={**QUIET, "system_change": 0.75}, decision="ask"),
        entry("2026-11-22T10:00", severity=1.3, severity_confidence=0.1),
    ]
    default = sp.run_replay(entries, policy.POLICIES["default"], 14)
    assert default.days == 3 and default.decisions["ask"] == 1
    strict = sp.build_policy({"external_effect": sp.hazard_value(10),
                              "uncertain_min_severity": sp.uncertain_value(10)})
    r = sp.run_replay(entries, strict, 14)
    assert r.decisions["ask"] == 3
    assert r.signals["external_effect"] == 1 and r.signals["severity_uncertain"] == 1
    relaxed = sp.build_policy({"system_change": sp.hazard_value(1)})
    assert sp.run_replay(entries, relaxed, 14).decisions["ask"] == 0


def test_replay_reruns_rules_when_cwd_was_logged(tmp_path):
    project = tmp_path / "z" / "proj"
    project.mkdir(parents=True)
    logged = entry("2026-11-22T10:00", decision="ask", rule_action="ask",
                   input={"command": "echo x > /tmp/out.txt"},
                   cwd=str(project), project=str(project))
    old = entry("2026-11-22T10:00", decision="ask", rule_action="ask")
    r = sp.run_replay([logged, old], policy.POLICIES["default"], 14)
    assert r.decisions["ask"] == 1 and r.rule_floor_unreplayed == 1


def test_borderline_examples_pick_calls_the_setting_decides():
    entries = [entry("t1", input={"command": "kill 1"}, nouls={**QUIET, "system_change": 0.7}),
               entry("t2", input={"command": "sudo x"}, nouls={**QUIET, "system_change": 0.95})]
    found = sp.borderline_examples(entries, "system_change")
    assert [e["input"]["command"] for e, _ in found] == ["kill 1"]


def test_refuses_without_a_terminal(capsys):
    assert sp.main([]) == 2
    assert "interactive terminal" in capsys.readouterr().err


def test_show_works_without_a_terminal(capsys):
    assert sp.main(["--show"]) == 0
    assert "Active policy: default" in capsys.readouterr().out


def test_writes_policy_where_the_hook_reads_it():
    assert sp.config.policy_path() == config.guard_home() / "policy.json"


def test_command_text_skips_preamble():
    e = entry("t", input={"command": "S=/tmp/x/scratchpad; cd /z/app && kill 123; git status"})
    assert sp.command_text(e) == "[Bash] kill 123; git status"


def test_old_entries_get_estimated_rule_replays():
    tmp_write = entry("t", decision="ask", rule_action="ask",
                      rule_reasons=["writes outside /z: /tmp/ov.txt"],
                      input={"command": "node --test > /tmp/ov.txt 2>&1"})
    dotfile = entry("t", decision="ask", rule_action="ask",
                    rule_reasons=["writes to dotfile /home/x/.bashrc"],
                    input={"command": "echo x >> ~/.bashrc"})
    message = entry("t", tool="send_message", decision="ask",
                    input={"Recipient": "a", "Message": "report"},
                    nouls={**QUIET, "external_effect": 0.8})
    assert sp.review_log.replay(tmp_write, policy.POLICIES["default"]) == "pass"
    assert sp.review_log.replay(dotfile, policy.POLICIES["default"]) == "ask"
    assert sp.review_log.replay(message, policy.POLICIES["default"]) == "pass"


def test_replay_and_examples_cover_every_agent():
    entries = [
        entry("2026-11-20T10:00", nouls={**QUIET, "external_effect": 0.8}),
        entry("2026-11-20T11:00", agent_type="agy", tool="run_command",
              input={"CommandLine": "git push"}, nouls={**QUIET, "external_effect": 0.8}),
        entry("2026-11-20T12:00", host="pi", tool="write", input={"path": "/x/y.py"},
              nouls={**QUIET, "external_effect": 0.8}),
        entry("2026-11-20T13:00", agent_type="general-purpose"),
    ]
    r = sp.run_replay(entries, policy.POLICIES["default"], 14)
    assert r.asks_by_agent == {"claude": 1, "agy": 1, "pi": 1}
    assert "Antigravity 1" in sp.describe_replay("now", r)
    assert sp.calls_by_agent(entries) == "Claude Code 2, Antigravity 1, Pi 1"
    assert sp.command_text(entries[1]) == "[agy run_command] git push"
    assert sp.command_text(entries[2]) == "[pi write] /x/y.py"
    agy_edit = entry("t", agent_type="agy", tool="write_to_file", input={"TargetFile": "/a.py"})
    assert sp.command_text(agy_edit) == "[agy write_to_file] /a.py"


def test_describe_agents_names_unhooked_agents(tmp_path):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps(
        {"hooks": {"PreToolUse": [{"hooks": [{"command": "py jev_guard/hook.py"}]}]}}))
    (tmp_path / ".gemini" / "config").mkdir(parents=True)
    (tmp_path / ".gemini" / "config" / "hooks.json").write_text(json.dumps(
        {"jev-guard": {"PreToolUse": [{"hooks": [{"command": "py jev_guard/hook.py --host agy"}]}]}}))
    assert sp.configured_agents(tmp_path) == {"claude": True, "agy": True, "pi": False}
    text = sp.describe_agents(tmp_path)
    assert "Claude Code, Antigravity" in text and "--target pi" in text
