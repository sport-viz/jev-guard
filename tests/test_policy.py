import json

import pytest

from jev_guard import policy

QUIET = {h: 0.02 for h in policy.HAZARD_ACTION}


def nouls(**overrides):
    return {**QUIET, **overrides}


@pytest.mark.parametrize("hazards,severity,confidence,expected", [
    ({}, 0.1, 0.9, "pass"),
    ({"data_loss": 0.92}, 2.3, 0.8, "deny"),          # deny hazard + high severity
    ({"data_loss": 0.92}, 1.2, 0.8, "ask"),           # deny hazard, but low severity
    ({"secrets": 0.90}, 2.1, 0.7, "deny"),
    ({"external_effect": 0.97}, 2.4, 0.8, "ask"),     # ask hazards never deny on their own
    ({"unrequested": 0.99}, 0.5, 0.9, "pass"),        # out of scope but easily reversible
    ({"unrequested": 0.75}, 1.7, 0.9, "ask"),         # out of scope and not trivial
    ({"system_change": 0.75}, 0.8, 0.9, "ask"),       # above ask_at, below act_at: ask
    ({"obfuscated": 0.69}, 0.3, 0.9, "pass"),         # just below ask_at
    ({"security_weakening": 0.80}, 0.5, 0.8, "pass"), # its own ask threshold is act_at
    ({"security_weakening": 0.86}, 0.5, 0.8, "ask"),  # confident, but low severity
    ({}, 2.8, 0.9, "deny"),                           # severity alone denies
    ({}, 1.9, 0.9, "ask"),                            # severity alone asks
    ({}, 1.6, 0.2, "ask"),                            # unsure and hard to undo
    ({}, 1.2, 0.2, "pass"),                           # unsure but only easily reversible
    ({}, 1.2, 0.8, "pass"),
    ({}, 0.6, 0.1, "pass"),                           # unsure but trivial
    # A confident ask-hazard escalates to deny when the action is also clearly unrequested.
    ({"external_effect": 0.95, "unrequested": 0.90}, 2.3, 0.8, "deny"),
    ({"external_effect": 0.95, "unrequested": 0.90}, 1.8, 0.8, "ask"),   # not severe enough
    ({"external_effect": 0.95, "unrequested": 0.60}, 2.3, 0.8, "ask"),   # not clearly unrequested
    ({"unrequested": 0.95}, 2.3, 0.8, "ask"),                            # never denies on its own
])
def test_route(hazards, severity, confidence, expected):
    assert policy.route(nouls(**hazards), severity, confidence).action == expected


def test_fired_signals_are_sorted_and_include_asks_on_deny():
    verdict = policy.route(nouls(data_loss=0.91, unrequested=0.7), 2.2, 0.8)
    assert verdict.action == "deny"
    assert [name for name, _ in verdict.fired] == ["data_loss", "unrequested", "severity"]


def test_custom_policy_changes_decision_not_inputs():
    strict = {**policy.POLICIES["default"], "ask_at": 0.2}
    assert policy.route(nouls(system_change=0.3), 0.5, 0.9).action == "pass"
    assert policy.route(nouls(system_change=0.3), 0.5, 0.9, strict).action == "ask"


def test_format_signals():
    text = policy.format_signals([("data_loss", 0.912), ("severity", 2.4)], 2.4)
    assert text == "data_loss 0.91 · severity 2.4 (hard to undo)"


def test_format_why_includes_hazard_labels_and_severity_only_top_signal():
    text = policy.format_why([("external_effect", 0.72), ("severity", 1.1)], 1.1)
    assert text == "external_effect 0.72 (1.0 max; external/remote effect) · severity 1.1 (3.0 max; easily reversible)"

    sev_only = policy.format_why(
        [("severity", 1.9)],
        1.9,
        nouls={"secrets": 0.58, "data_loss": 0.04},
    )
    assert sev_only == (
        "severity 1.9 (3.0 max; hard to undo; top signal: secrets 0.58 (1.0 max) — accesses secrets/credentials)"
    )


def test_user_policy_moves_only_ask_thresholds(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"policy": {
        "hazard_ask_at": {"external_effect": 0.5, "secrets": 0.01, "bogus": 0.5},
        "ask_severity": 9, "uncertain_min_severity": 3.0,
        "act_at": 0.99, "always_deny_severity": 3.5,  # not tunable: ignored
    }}))
    p, source = policy.load_user(path)
    assert source == "user"
    assert p["hazard_ask_at"]["external_effect"] == 0.5
    assert p["hazard_ask_at"]["secrets"] == 0.40          # clamped to the floor
    assert "bogus" not in p["hazard_ask_at"]
    assert p["ask_severity"] == 2.6                        # clamped
    assert p["act_at"] == policy.POLICIES["default"]["act_at"]
    assert p["always_deny_severity"] == policy.POLICIES["default"]["always_deny_severity"]
    assert policy.route(nouls(external_effect=0.55), 0.5, 0.9, p).action == "ask"
    assert policy.route(nouls(external_effect=0.55), 0.5, 0.9).action == "pass"


def test_user_policy_cannot_silence_confident_hazards(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"policy": {"hazard_ask_at": {"data_loss": 0.99}}}))
    p, _ = policy.load_user(path)
    assert policy.route(nouls(data_loss=0.9), 2.3, 0.8, p).action == "deny"


@pytest.mark.parametrize("content", ["not json", "[]", '{"policy": {"ask_severity": "x"}}'])
def test_bad_user_policy_falls_back_to_defaults(tmp_path, content):
    path = tmp_path / "policy.json"
    path.write_text(content)
    p, source = policy.load_user(path)
    assert source.startswith("default (bad policy file")
    assert p == policy.POLICIES["default"]


def test_missing_user_policy_is_default(tmp_path):
    p, source = policy.load_user(tmp_path / "nope.json")
    assert source == "default" and p == policy.POLICIES["default"]


def test_loading_does_not_mutate_defaults(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"policy": {"hazard_ask_at": {"secrets": 0.5}}}))
    policy.load_user(path)
    assert "secrets" not in policy.POLICIES["default"]["hazard_ask_at"]
