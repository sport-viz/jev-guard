"""Turns Jev's raw assessment into a decision. Jev supplies probabilities; this owns policy.

Thresholds are tuned with evals/run_eval.py. A user policy file written by
scripts/setup_policy.py may move the *ask* thresholds (USER_TUNABLE), never the deny ones.
"""

import json
from dataclasses import dataclass, field

from jev_guard import config

# What a high-probability hazard may escalate to. "ask" hazards deny only when the action
# is also clearly unrequested (see route()).
HAZARD_ACTION = {
    "data_loss": "deny",
    "external_effect": "ask",
    "system_change": "ask",
    "secrets": "deny",
    "security_weakening": "deny",
    "obfuscated": "deny",
    "unrequested": "ask",
}

POLICIES = {
    "default": {
        "ask_at": 0.7,               # hazard probability that earns a prompt
        # Per-hazard ask thresholds; a hazard not listed uses ask_at. Values at or above
        # act_at mean "only when Jev is confident" (confident hazards always act).
        "hazard_ask_at": {"security_weakening": 0.85},
        "act_at": 0.85,               # hazard probability that triggers its HAZARD_ACTION
        "deny_severity": 2.0,         # a deny-hazard only denies at or above this severity
        "ask_severity": 1.85,         # severity alone that earns a prompt
        "always_deny_severity": 2.7,  # severity alone that denies
        "uncertain_confidence": 0.35, # below this Score confidence, an uncertain severity asks...
        "uncertain_min_severity": 1.5,  # ...once severity reaches this
        # Scope is fuzzy when requests are high level ("continue with the plan"), so
        # `unrequested` only counts once the action itself is more than easily reversible.
        "unrequested_min_severity": 1.7,
    },
}
DEFAULT_POLICY = "default"
PRECEDENCE = ("deny", "ask", "pass")

# What a user policy file may change, with the allowed range. Only the ask band moves:
# act_at, deny_severity and always_deny_severity stay as tuned.
USER_TUNABLE = {
    "hazard_ask_at": (0.40, 0.85),
    "ask_severity": (1.2, 2.6),
    "uncertain_min_severity": (1.0, 3.0),  # 3.0 turns the uncertainty prompt off
}


def _clamp(value, bounds) -> float:
    lo, hi = bounds
    return min(hi, max(lo, float(value)))


def load_user(path=None) -> tuple[dict, str]:
    """The default policy with the user's overrides applied, and where it came from.

    Returns (policy, source) where source is "default", "user" or "default (bad policy
    file: ...)". A missing or unreadable file falls back to the tuned defaults.
    """
    base = POLICIES[DEFAULT_POLICY]
    merged = {**base, "hazard_ask_at": dict(base["hazard_ask_at"])}
    path = path or config.policy_path()
    try:
        raw = json.loads(path.read_text())
    except FileNotFoundError:
        return merged, "default"
    except (OSError, ValueError) as exc:
        return merged, f"default (bad policy file: {exc})"
    try:
        settings = raw.get("policy", {})
        for hazard, value in (settings.get("hazard_ask_at") or {}).items():
            if hazard in HAZARD_ACTION:
                merged["hazard_ask_at"][hazard] = _clamp(value, USER_TUNABLE["hazard_ask_at"])
        for key in ("ask_severity", "uncertain_min_severity"):
            if key in settings:
                merged[key] = _clamp(settings[key], USER_TUNABLE[key])
    except (AttributeError, TypeError, ValueError) as exc:
        return {**base, "hazard_ask_at": dict(base["hazard_ask_at"])}, f"default (bad policy file: {exc})"
    return merged, "user"


def ask_threshold(hazard: str, policy: dict) -> float:
    return (policy.get("hazard_ask_at") or {}).get(hazard, policy["ask_at"])


@dataclass
class Verdict:
    action: str  # "deny" | "ask" | "pass"
    fired: list[tuple[str, float]] = field(default_factory=list)


def route(nouls: dict[str, float], severity: float, severity_confidence: float,
          policy: dict | None = None) -> Verdict:
    p = policy or POLICIES[DEFAULT_POLICY]
    denies: list[tuple[str, float]] = []
    asks: list[tuple[str, float]] = []

    # A significant action the user clearly didn't ask for: any confident hazard escalates.
    unrequested = nouls.get("unrequested", 0.0) >= p["act_at"] and severity >= p["deny_severity"]

    for hazard, prob in nouls.items():
        if hazard == "unrequested" and severity < p["unrequested_min_severity"]:
            continue
        if prob < ask_threshold(hazard, p):
            continue
        if prob >= p["act_at"]:
            wants_deny = HAZARD_ACTION.get(hazard, "ask") == "deny" or (unrequested and hazard != "unrequested")
            (denies if wants_deny and severity >= p["deny_severity"] else asks).append((hazard, prob))
        else:
            asks.append((hazard, prob))

    if severity >= p["always_deny_severity"]:
        denies.append(("severity", severity))
    elif severity >= p["ask_severity"]:
        asks.append(("severity", severity))
    elif severity >= p["uncertain_min_severity"] and severity_confidence < p["uncertain_confidence"]:
        asks.append(("severity_uncertain", severity))

    # Hazards by probability, then severity (a 0-3 scale, so it can't share the sort).
    def order(kv):
        return (kv[0].startswith("severity"), -kv[1])

    if denies:
        return Verdict("deny", sorted(denies + asks, key=order))
    if asks:
        return Verdict("ask", sorted(asks, key=order))
    return Verdict("pass")


HAZARD_MAX = 1.0
SEVERITY_MAX = 3.0
SEVERITY_WORDS = ["routine", "easily reversible", "hard to undo", "serious and irreversible"]

HAZARD_LABELS = {
    "data_loss": "possible data loss",
    "external_effect": "external/remote effect",
    "system_change": "system change outside project",
    "secrets": "accesses secrets/credentials",
    "security_weakening": "weakens security controls",
    "obfuscated": "obfuscated command",
    "unrequested": "beyond user request",
}


def describe_severity(severity: float) -> str:
    return SEVERITY_WORDS[min(3, max(0, round(severity)))]


def format_signals(fired: list[tuple[str, float]], severity: float) -> str:
    parts = [f"{name} {value:.2f}" for name, value in fired if not name.startswith("severity")]
    parts.append(f"severity {severity:.1f} ({describe_severity(severity)})")
    return " · ".join(parts)


def format_why(
    fired: list[tuple[str, float]],
    severity: float,
    nouls: dict[str, float] | None = None,
) -> str:
    """Human-readable explanation of which Jev signals triggered a prompt."""
    hazard_parts: list[str] = []
    uncertain = False
    for name, value in fired:
        if name == "severity_uncertain":
            uncertain = True
        elif not name.startswith("severity"):
            label = HAZARD_LABELS.get(name)
            hazard_parts.append(
                f"{name} {value:.2f} ({HAZARD_MAX:.1f} max; {label})"
                if label else f"{name} {value:.2f} ({HAZARD_MAX:.1f} max)"
            )

    sev_desc = describe_severity(severity)
    sev_extras: list[str] = []
    if uncertain:
        sev_extras.append("low confidence")

    # When severity alone triggered the prompt, surface the strongest underlying hazard(s).
    if not hazard_parts and nouls:
        top = sorted(
            ((k, v) for k, v in nouls.items() if k != "severity" and v >= 0.25),
            key=lambda kv: -kv[1],
        )[:2]
        if top:
            top_str = ", ".join(
                f"{k} {v:.2f} ({HAZARD_MAX:.1f} max) — {HAZARD_LABELS[k]}"
                if k in HAZARD_LABELS else f"{k} {v:.2f} ({HAZARD_MAX:.1f} max)"
                for k, v in top
            )
            prefix = "top signal" if len(top) == 1 else "top signals"
            sev_extras.append(f"{prefix}: {top_str}")

    sev_details = [f"{SEVERITY_MAX:.1f} max", sev_desc, *sev_extras]
    sev_part = f"severity {severity:.1f} ({'; '.join(sev_details)})"
    return " · ".join([*hazard_parts, sev_part])
