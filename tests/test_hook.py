import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from jev_guard import hook, jev

REPO = Path(__file__).resolve().parent.parent


def fake_assess(nouls=None, severity=0.1, confidence=0.9):
    calls = []

    def assess(state, include_unrequested):
        calls.append((state, include_unrequested))
        return jev.Assessment(nouls=nouls or {"data_loss": 0.02}, severity=severity,
                              severity_confidence=confidence, model="jev-test", latency_ms=12)
    assess.calls = calls
    return assess


def run(env, tool, assess=jev.assess, **tool_input):
    payload = {"session_id": "s1", "hook_event_name": "PreToolUse", "cwd": env.project,
               "permission_mode": "auto", "tool_name": tool, "tool_input": tool_input}
    out = io.StringIO()
    assert hook.main(io.StringIO(json.dumps(payload)), out, assess) == 0
    text = out.getvalue().strip()
    return json.loads(text)["hookSpecificOutput"] if text else None


def audit_entries(env):
    path = Path(env.guard_home) / "decisions.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def test_fast_path_emits_nothing_and_skips_jev(env):
    assess = fake_assess()
    assert run(env, "Bash", assess, command="git status") is None
    assert assess.calls == [] and audit_entries(env) == []


def test_hard_rule_denies_without_jev(env):
    assess = fake_assess()
    out = run(env, "Bash", assess, command="rm -rf ~")
    assert out["permissionDecision"] == "deny" and out["hookEventName"] == "PreToolUse"
    assert "never run automatically" in out["permissionDecisionReason"]
    assert assess.calls == []


def test_safe_verdict_has_no_opinion(env):
    assess = fake_assess()
    assert run(env, "Bash", assess, command="npm test") is None
    assert len(assess.calls) == 1
    assert audit_entries(env)[0]["decision"] == "pass"


def test_risky_verdict_denies_with_reason_for_claude(env):
    out = run(env, "Bash", fake_assess({"data_loss": 0.93}, 2.4), command="git reset --hard")
    assert out["permissionDecision"] == "deny"
    assert "data_loss 0.93" in out["permissionDecisionReason"]
    assert "safer way" in out["permissionDecisionReason"]


def test_borderline_verdict_asks(env):
    out = run(env, "Bash", fake_assess({"external_effect": 0.7}, 1.0), command="git push")
    assert out["permissionDecision"] == "ask"
    reason = out["permissionDecisionReason"]
    assert reason.startswith("Jev guard — confirm this Bash call\nFull call:\ngit push\nWhat it will do:\n"
                             "  Push the current branch to the default remote\nWhy flagged: ")
    assert "external_effect 0.70 (1.0 max; external/remote effect)" in reason
    assert "pushes to remote" in reason


def test_rule_floor_survives_a_safe_verdict(env):
    out = run(env, "Write", fake_assess(), file_path=f"{env.home}/.bashrc", content="alias x=y")
    assert out["permissionDecision"] == "ask"
    assert "dotfile" in out["permissionDecisionReason"]


def test_jev_can_raise_a_rule_floor_to_deny(env):
    out = run(env, "Bash", fake_assess({"data_loss": 0.95}, 2.5), command="rm -rf /etc/nginx")
    assert out["permissionDecision"] == "deny"


def test_jev_unavailable_fails_to_ask(env):
    out = run(env, "Bash", command="npm test")  # conftest makes the live client fail
    assert out["permissionDecision"] == "ask"
    assert "Jev guard unavailable (ConnectionError" in out["permissionDecisionReason"]
    assert audit_entries(env)[0]["stage"] == "jev_unavailable"


def test_unexpected_exception_fails_to_ask(env):
    def broken(state, include_unrequested):
        raise RuntimeError("boom")
    out = run(env, "Bash", broken, command="npm test")
    assert out["permissionDecision"] == "ask" and "RuntimeError: boom" in out["permissionDecisionReason"]


@pytest.mark.parametrize("stdin", ["not json", "[1, 2]", '{"tool_name": "Bash", "tool_input": "x"}'])
def test_malformed_input_fails_to_ask(env, stdin):
    out = io.StringIO()
    assert hook.main(io.StringIO(stdin), out, fake_assess()) == 0
    assert json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_shadow_mode_logs_but_never_decides(env, monkeypatch):
    monkeypatch.setenv("JEV_GUARD_MODE", "shadow")
    assert run(env, "Bash", fake_assess({"data_loss": 0.95}, 2.5), command="git clean -fdx") is None
    entry = audit_entries(env)[0]
    assert entry["mode"] == "shadow" and entry["decision"] == "deny"
    assert entry["nouls"] == {"data_loss": 0.95} and entry["model"] == "jev-test"


def test_off_mode_does_nothing(env, monkeypatch):
    monkeypatch.setenv("JEV_GUARD_MODE", "off")
    assess = fake_assess()
    assert run(env, "Bash", assess, command="rm -rf ~") is None
    assert assess.calls == [] and audit_entries(env) == []


def test_unrequested_question_only_when_request_known(env, tmp_path):
    transcript = tmp_path / "t.jsonl"
    transcript.write_text(json.dumps({"type": "user", "message": {"role": "user", "content": "run tests"}}))
    assess = fake_assess()
    payload = {"cwd": env.project, "tool_name": "Bash", "tool_input": {"command": "npm test"},
               "transcript_path": str(transcript)}
    hook.main(io.StringIO(json.dumps(payload)), io.StringIO(), assess)
    payload.pop("transcript_path")
    hook.main(io.StringIO(json.dumps(payload)), io.StringIO(), assess)
    assert [include for _, include in assess.calls] == [True, False]
    assert assess.calls[0][0]["user_request"] == "run tests"


def test_script_entry_point_runs_standalone(env):
    payload = json.dumps({"cwd": env.project, "tool_name": "Bash", "tool_input": {"command": "rm -rf ~"}})
    result = subprocess.run([sys.executable, str(REPO / "jev_guard" / "hook.py")], input=payload,
                            capture_output=True, text=True, cwd="/", env=os.environ.copy(), timeout=30)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_agy_hook_always_emits_decision(env, monkeypatch):
    assess = fake_assess()
    # Fast-path must emit {"decision": "allow"} so agy does not treat empty stdout as deny
    fast_payload = {
        "conversationId": "c1",
        "workspacePaths": [env.project],
        "toolCall": {"name": "read_file", "args": {"Path": f"{env.project}/a.py"}},
    }
    out = io.StringIO()
    assert hook.main(io.StringIO(json.dumps(fast_payload)), out, assess, argv=["--host", "agy"]) == 0
    assert json.loads(out.getvalue()) == {"decision": "allow"}
    assert assess.calls == []

    # Safe Jev verdict on agy emits {"decision": "allow"}
    safe_payload = {
        "conversationId": "c1",
        "workspacePaths": [env.project],
        "lastUserInput": "run tests",
        "toolCall": {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
    }
    out = io.StringIO()
    assert hook.main(io.StringIO(json.dumps(safe_payload)), out, assess, argv=["--host", "agy"]) == 0
    assert json.loads(out.getvalue()) == {"decision": "allow"}
    assert len(assess.calls) == 1 and assess.calls[0][0]["user_request"] == "run tests"

    # Hard-rule deny on agy emits {"decision": "deny", "reason": ...}
    deny_payload = {
        "workspacePaths": [env.project],
        "toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf ~"}},
    }
    out = io.StringIO()
    assert hook.main(io.StringIO(json.dumps(deny_payload)), out, assess, argv=["--host", "agy"]) == 0
    res = json.loads(out.getvalue())
    assert res["decision"] == "deny" and "never run automatically" in res["reason"]
    assert audit_entries(env)[-1]["host"] == "agy"

    # Off mode and shadow mode on agy still emit {"decision": "allow"}
    monkeypatch.setenv("JEV_GUARD_MODE", "off")
    out = io.StringIO()
    assert hook.main(io.StringIO(json.dumps(deny_payload)), out, assess, argv=["--host", "agy"]) == 0
    assert json.loads(out.getvalue()) == {"decision": "allow"}


def test_pi_hook_protocol(env):
    assess = fake_assess({"external_effect": 0.72}, 1.1)
    pi_payload = {
        "host": "pi",
        "cwd": env.project,
        "tool_name": "bash",
        "tool_input": {"command": "git push origin main"},
        "user_request": "run tests",
    }
    out = io.StringIO()
    assert hook.main(io.StringIO(json.dumps(pi_payload)), out, assess, argv=["--host", "pi"]) == 0
    res = json.loads(out.getvalue())
    assert res["decision"] == "ask" and "external_effect" in res["reason"]
    assert "git push origin main (pushes to remote)" in res["reason"]
    assert audit_entries(env)[-1]["host"] == "pi"


def test_ask_includes_step_summary_risky_highlights_and_updated_description(env):
    cmd = (
        'kill 1865704; cd /z/nfldb2 && TYPESAFE_API_KEY= node --test --test-reporter=tap '
        'test/nba/analysis/slates.test.js test/nfl/overview-model.test.js 2>&1 | grep -E "^# '
        '(pass|fail)|^not ok|^    not ok"; git stash -q && TYPESAFE_API_KEY= node --test '
        '--test-reporter=tap test/nba/analysis/slates.test.js test/nfl/overview-model.test.js 2>&1 | grep '
        '-E "^# (pass|fail)|^    not ok"; git stash pop -q && git status --short'
    )
    out = run(env, "Bash", fake_assess({"system_change": 0.73}, 1.6), command=cmd, description="Run shell command")
    assert out["permissionDecision"] == "ask"
    reason = out["permissionDecisionReason"]
    lines = reason.splitlines()
    assert lines[:3] == ["Jev guard — confirm this Bash call", "Full call:", cmd]  # verbatim, untruncated
    assert lines[3] == "What it will do:"
    assert lines[4] == "  1. Stop process 1865704"
    assert "  4. Stash (set aside) all uncommitted changes" in lines
    assert "  5. Re-apply a stash" not in reason and "Re-apply the latest stash" in reason
    why_line = lines[-1]
    assert why_line.startswith("Why flagged: kill 1865704 (stops process), git stash -q (stashes uncommitted changes), git stash pop -q (restores stashed changes)")
    assert "system_change 0.73 (1.0 max; system change outside project)" in why_line
    assert "severity 1.6 (3.0 max; hard to undo)" in why_line
    updated_desc = out["updatedInput"]["description"]
    assert updated_desc.startswith("kill 1865704 → cd /z/nfldb2")
    assert out["updatedInput"]["command"] == cmd


def test_severity_only_ask_surfaces_top_underlying_hazard(env):
    cmd = "TOK=$(grep '^REFRESH_TOKEN=' /z/nfldb2/.env) && node cdp.mjs \"$TOK\""
    out = run(env, "Bash", fake_assess({"secrets": 0.58, "data_loss": 0.04}, 1.9), command=cmd)
    assert out["permissionDecision"] == "ask"
    reason = out["permissionDecisionReason"]
    assert f"Full call:\n{cmd}\n" in reason
    assert "Set variable TOK to the output of: search /z/nfldb2/.env for lines matching `^REFRESH_TOKEN=`" in reason
    assert "Run node script cdp.mjs with arguments: $TOK" in reason
    assert "Why flagged:" in reason
    assert "reads sensitive file /z/nfldb2/.env" in reason
    assert "top signal: secrets 0.58 (1.0 max) — accesses secrets/credentials" in reason


def test_hook_routes_with_the_users_policy_file(env):
    assess = fake_assess({"external_effect": 0.6}, 1.0)
    assert run(env, "Bash", assess, command="git push") is None
    assert audit_entries(env)[-1]["policy"] == "default"
    Path(env.guard_home, "policy.json").write_text(
        json.dumps({"policy": {"hazard_ask_at": {"external_effect": 0.5}}}))
    out = run(env, "Bash", assess, command="git push")
    assert out["permissionDecision"] == "ask"
    last = audit_entries(env)[-1]
    assert last["policy"] == "user"
    assert last["cwd"] == env.project and last["project"] == env.project


def test_ask_shows_long_multiline_command_in_full(env):
    cmd = "git push origin main && echo " + "x" * 600 + "\ncat <<'EOF' > notes.txt\nline\nEOF"
    out = run(env, "Bash", fake_assess({"external_effect": 0.7}, 1.0), command=cmd)
    assert out["permissionDecision"] == "ask"
    assert f"Full call:\n{cmd}\nWhat it will do:" in out["permissionDecisionReason"]


def test_ask_for_non_shell_tool_shows_entire_input(env):
    content = "\n".join(f"line {i}" for i in range(300))
    path = os.path.join(env.home, ".bashrc")
    out = run(env, "Write", fake_assess({"system_change": 0.7}, 1.0), file_path=path, content=content)
    assert out["permissionDecision"] == "ask"
    reason = out["permissionDecisionReason"]
    assert json.dumps(content, ensure_ascii=False) in reason
    assert "Create the new file ~/.bashrc with 300 lines of content" in reason


def test_guard_error_ask_still_shows_full_call(env):
    def boom(state, include_unrequested):
        raise RuntimeError("bug")
    out = run(env, "Bash", boom, command="git push origin main")
    assert out["permissionDecision"] == "ask"
    assert "Full call:\ngit push origin main\n" in out["permissionDecisionReason"]
    assert "Jev guard error (RuntimeError: bug)" in out["permissionDecisionReason"]


def test_ask_shows_live_summary_from_the_hosts_model(env, monkeypatch):
    from jev_guard import summary
    seen = []

    def fake_llm(tool_name, tool_input, host):
        seen.append(host)
        return "Force-pushes main to origin, overwriting remote history"
    monkeypatch.setattr(summary, "call_llm", fake_llm)
    out = run(env, "Bash", fake_assess({"external_effect": 0.72}, 1.1),
              command="git push --force origin main")
    lines = out["permissionDecisionReason"].splitlines()
    assert lines[1] == "In short (Haiku): Force-pushes main to origin, overwriting remote history"
    assert lines[2] == "Full call:"
    assert out["updatedInput"]["description"] == "Force-pushes main to origin, overwriting remote history"
    assert seen == ["claude"]

    pi_payload = {"host": "pi", "cwd": env.project, "tool_name": "bash",
                  "tool_input": {"command": "git push --force origin main"}}
    buf = io.StringIO()
    hook.main(io.StringIO(json.dumps(pi_payload)), buf, fake_assess({"external_effect": 0.72}, 1.1),
              argv=["--host", "pi"])
    assert "In short (GLM-5.3-Flash):" in json.loads(buf.getvalue())["reason"]
    assert seen[-1] == "pi"


def test_summarizer_child_tool_calls_are_denied(env, monkeypatch):
    from jev_guard import summary
    monkeypatch.setenv(summary.SUMMARIZER_ENV, "1")
    assess = fake_assess()
    out = run(env, "Bash", assess, command="ls")
    assert out["permissionDecision"] == "deny" and assess.calls == []
    buf = io.StringIO()
    hook.main(io.StringIO(json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}}})),
              buf, assess, argv=["--host", "agy"])
    assert json.loads(buf.getvalue())["decision"] == "deny"
