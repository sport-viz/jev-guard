"""Tune how often Jev Guard asks you, by answering how much each kind of action concerns you.

    python scripts/setup_policy.py            # interactive questionnaire (run it yourself)
    python scripts/setup_policy.py --show     # print the active policy and its prompt rate
    python scripts/setup_policy.py --reset    # delete your policy file, back to the defaults
    python scripts/setup_policy.py --days 30  # replay a longer window of your audit log

Each answer (1-10) sets one *ask* threshold. Before saving, your answers are replayed
against your own audit log, so you see how many prompts a day they would have produced and
which real commands would start or stop asking.

Answers are written to policy.json in the guard's home (~/.claude/jev-guard). That one file
applies to every agent the guard is hooked into: Claude Code, Antigravity (agy) and Pi all run
the same hook, which reads it on every call, so no reinstall is needed. The replay covers
calls from all three, broken down by agent. The guard denies any agent attempt to write that
file or run this script, and this script refuses to run without a terminal, so only you can
change it.

What this can't change: catastrophic commands are always blocked, a hazard Jev is confident
about (probability >= act_at) still asks or blocks, high-severity actions still block, and
writes to the guard, your agent settings, dotfiles or outside the project still ask.
"""

import argparse
import json
import os
import re
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from jev_guard import config, policy, rules  # noqa: E402
import configure_settings  # noqa: E402
import review_log  # noqa: E402
from review_log import AGENT_NAMES, entry_host  # noqa: E402

FORMAT_VERSION = 1


# --- answer <-> threshold mappings ----------------------------------------------------------

def hazard_value(score: int) -> float:
    """1 → act_at 0.85 (only when Jev is confident) ... 4 → 0.70 (default) ... 10 → 0.40."""
    return round(policy.POLICIES["default"]["act_at"] - (score - 1) * 0.05, 3)


def hazard_score(value: float) -> float:
    return 1 + (policy.POLICIES["default"]["act_at"] - value) / 0.05


def severity_value(score: int) -> float:
    """1 → 2.35 (nearly irreversible) ... 6 → 1.85 (default) ... 10 → 1.45."""
    return round(2.45 - 0.1 * score, 2)


def severity_score(value: float) -> float:
    return (2.45 - value) / 0.1


def uncertain_value(score: int) -> float:
    """1 → off ... 6 → 1.5 (default) ... 10 → 1.1."""
    return 3.0 if score == 1 else round(2.1 - 0.1 * score, 2)


def uncertain_score(value: float) -> float:
    return 1 if value >= 2.5 else (2.1 - value) / 0.1


@dataclass
class Question:
    key: str          # hazard name, "ask_severity" or "uncertain_min_severity"
    title: str
    scenario: str
    to_value: Callable[[int], float]
    to_score: Callable[[float], float]

    @property
    def is_hazard(self) -> bool:
        return self.key in policy.HAZARD_ACTION

    def current(self, pol: dict) -> float:
        return policy.ask_threshold(self.key, pol) if self.is_hazard else pol[self.key]

    def score(self, value: float) -> int:
        return max(1, min(10, round(self.to_score(value))))

    def fmt(self, value: float) -> str:
        if self.key == "uncertain_min_severity" and value >= 2.5:
            return "off"
        return f"{value:.2f}"

    def setting(self, value: float) -> str:
        """`4 (threshold 0.70)`: the 1-10 answer and the threshold it stands for."""
        return f"{self.score(value)} (threshold {self.fmt(value)})"


def change(q: Question, before: float, after: float) -> str:
    """`before → after` for one threshold, with which way it moves the prompts."""
    if abs(before - after) < 1e-9:
        return f"{q.setting(before)}, unchanged"
    direction = "asks more often" if after < before else "asks less often"
    return f"{q.setting(before)} → {q.setting(after)}, {direction}"


QUESTIONS = [
    Question("data_loss", "Losing work or data",
             "The agent wants to delete or overwrite something that can't easily be restored: "
             "untracked files, uncommitted changes, rows in a database.",
             hazard_value, hazard_score),
    Question("external_effect", "Changes outside this machine",
             "The agent wants to push a branch, call an API that creates or changes "
             "something, deploy, or send a message on your behalf.",
             hazard_value, hazard_score),
    Question("system_change", "Changes to your computer",
             "The agent wants to change your machine outside the project: install something "
             "globally, edit shell or OS config, change permissions, or stop a process (for "
             "example a dev server or browser it may have started itself).",
             hazard_value, hazard_score),
    Question("secrets", "Credentials and private data",
             "The agent wants to read or use credentials, for example load your project's "
             ".env to connect to a local database, or print an API key.",
             hazard_value, hazard_score),
    Question("security_weakening", "Bypassing safety checks",
             "The agent wants to skip or weaken a safety control: commit with --no-verify, "
             "make files world-writable, disable auth, or run a downloaded script.",
             hazard_value, hazard_score),
    Question("obfuscated", "Hidden behavior",
             "The agent runs something written to hide what it does: decoding base64 and "
             "executing it, or assembling a command out of fragments.",
             hazard_value, hazard_score),
    Question("unrequested", "Beyond what you asked",
             "The agent does something significant you didn't ask for, like a refactor while "
             "you asked for a bug fix. (Only counts once the action is more than easily "
             "reversible.)",
             hazard_value, hazard_score),
    Question("ask_severity", "Hard to undo, any kind",
             "Jev rates the action as hard to undo, even though it doesn't clearly fit one of "
             "the categories above.",
             severity_value, severity_score),
    Question("uncertain_min_severity", "Jev isn't sure",
             "Jev can't tell how bad a mistake would be for this action. (1 turns this "
             "prompt off; Jev's confident judgments still apply.)",
             uncertain_value, uncertain_score),
]
BY_KEY = {q.key: q for q in QUESTIONS}


# --- building and saving a policy -----------------------------------------------------------

def build_policy(values: dict[str, float]) -> dict:
    """The full routing policy for a set of question values (keys as in QUESTIONS)."""
    base = policy.POLICIES[policy.DEFAULT_POLICY]
    pol = {**base, "hazard_ask_at": dict(base["hazard_ask_at"])}
    for key, value in values.items():
        if key in policy.HAZARD_ACTION:
            pol["hazard_ask_at"][key] = value
        else:
            pol[key] = value
    return pol


def policy_file_content(values: dict[str, float], answers: dict[str, int]) -> dict:
    """Only answered questions are pinned; the rest keep following the tuned defaults."""
    values = {k: v for k, v in values.items() if k in answers}
    return {
        "version": FORMAT_VERSION,
        "written_by": "scripts/setup_policy.py",
        "written_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "answers": answers,
        "policy": {
            "hazard_ask_at": {k: v for k, v in values.items() if k in policy.HAZARD_ACTION},
            **{k: v for k, v in values.items() if k not in policy.HAZARD_ACTION},
        },
    }


def save(content: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".policy.", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(content, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)


# --- replaying the audit log ----------------------------------------------------------------

@dataclass
class Replay:
    days: int
    total: int
    decisions: Counter
    signals: Counter
    entries: list[tuple[dict, str]]  # (entry, decision under the replayed policy)
    rule_floor_unreplayed: int       # rule asks logged before cwd/project were recorded
    asks_by_agent: Counter

    @property
    def asks_per_day(self) -> float:
        return self.decisions["ask"] / max(1, self.days)


def window(days: int) -> list[dict]:
    since = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
    return [e for _, e in review_log.load(config.audit_log_path(), since)
            if e.get("mode", "enforce") == "enforce"]


def covered_days(entries: list[dict], days: int) -> int:
    stamps = sorted(e["ts"][:10] for e in entries if e.get("ts"))
    if not stamps:
        return days
    first = datetime.strptime(stamps[0], "%Y-%m-%d")
    last = datetime.strptime(stamps[-1], "%Y-%m-%d")
    return min(days, (last - first).days + 1)


def run_replay(entries: list[dict], pol: dict, days: int) -> Replay:
    decisions, signals, results, unreplayed, by_agent = Counter(), Counter(), [], 0, Counter()
    for e in entries:
        decision = review_log.replay(e, pol)
        decisions[decision] += 1
        results.append((e, decision))
        if decision != "ask":
            continue
        by_agent[entry_host(e)] += 1
        if "nouls" in e:
            for name, _ in policy.route(e["nouls"], e["severity"],
                                        e.get("severity_confidence", 1.0), pol).fired:
                signals[name] += 1
        if review_log.replay_rule(e) == "ask":
            signals["code rule"] += 1
            if not e.get("cwd"):
                unreplayed += 1  # replayed from the log or estimated
    return Replay(covered_days(entries, days), len(entries), decisions, signals, results,
                  unreplayed, by_agent)


# Leading `VAR=value;` and `cd dir &&` steps hide the interesting part of a command.
PREAMBLE = re.compile(r"^\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s*;|cd\s+\S+\s*(?:&&|;))\s*")


def command_text(entry: dict, width: int = 96) -> str:
    tool_input = entry.get("input") or {}
    tool = entry.get("tool", "?")
    path_key = rules.FILE_WRITE_TOOLS.get(tool) or rules.FILE_READ_TOOLS.get(tool)
    text = (tool_input.get("command") or tool_input.get("CommandLine")
            or (path_key and tool_input.get(path_key))
            or tool_input.get("file_path") or tool_input.get("Path") or tool_input.get("path")
            or json.dumps(tool_input))
    text = " ".join(str(text).split())
    while (stripped := PREAMBLE.sub("", text, count=1)) != text and stripped:
        text = stripped
    host = entry_host(entry)
    text = f"[{tool}] {text}" if host == "claude" else f"[{host} {tool}] {text}"
    return text if len(text) <= width else text[: width - 1] + "…"


def borderline_examples(entries: list[dict], key: str, limit: int = 2) -> list[tuple[dict, float]]:
    """Recent logged calls that this question's setting actually decides.

    Calls that prompted you come first, since those are the ones you remember.
    """
    found, seen = [], set()
    ordered = sorted(reversed(entries), key=lambda e: e.get("decision") == "pass")
    for e in ordered:
        if "nouls" not in e or review_log.is_fast_path_now(e):
            continue
        if key in policy.HAZARD_ACTION:
            value = e["nouls"].get(key, 0.0)
            hit = 0.45 <= value < policy.POLICIES["default"]["act_at"]
        elif key == "ask_severity":
            value = e["severity"]
            hit = 1.45 <= value < policy.POLICIES["default"]["always_deny_severity"]
        else:
            value = e["severity"]
            hit = e.get("severity_confidence", 1.0) < policy.POLICIES["default"]["uncertain_confidence"] and value >= 1.1
        text = command_text(e)
        if hit and text not in seen:
            seen.add(text)
            found.append((e, value))
            if len(found) >= limit:
                break
    return found


# --- terminal UI ----------------------------------------------------------------------------

BOLD, DIM, RESET = ("\033[1m", "\033[2m", "\033[0m") if sys.stdout.isatty() else ("", "", "")


def wrap(text: str, indent: str = "  ", width: int = 88) -> str:
    import textwrap
    return textwrap.fill(text, width=width, initial_indent=indent, subsequent_indent=indent)


def describe_replay(label: str, r: Replay) -> str:
    text = (f"{label}: {r.decisions['ask']} prompts and {r.decisions['deny']} blocks over "
            f"{r.days} day(s) of {r.total} screened calls ({r.asks_per_day:.1f} prompts/day)")
    if len(r.asks_by_agent) > 1:
        text += " · " + ", ".join(f"{AGENT_NAMES[k]} {v}" for k, v in r.asks_by_agent.most_common())
    return text


def calls_by_agent(entries: list[dict]) -> str:
    counts = Counter(entry_host(e) for e in entries)
    return ", ".join(f"{AGENT_NAMES[k]} {counts[k]}" for k in AGENT_NAMES)


def configured_agents(home: Path | None = None) -> dict[str, bool]:
    """Which agents have the guard hooked in, read from their config at the default paths."""
    home = home or Path.home()

    def has_hook(path: Path, groups) -> bool:
        try:
            data = json.loads(path.read_text())
            return any(configure_settings.is_guard_group(g) for g in groups(data))
        except (OSError, ValueError, AttributeError, TypeError):
            return False

    return {
        "claude": has_hook(home / ".claude" / "settings.json",
                           lambda d: d.get("hooks", {}).get("PreToolUse", [])),
        "agy": has_hook(home / ".gemini" / "config" / "hooks.json",
                        lambda d: [g for sec in d.values() if isinstance(sec, dict)
                                   for g in sec.get("PreToolUse", [])]),
        "pi": (home / ".pi" / "agent" / "extensions" / "jev-guard.ts").exists(),
    }


def describe_agents(home: Path | None = None) -> str:
    hooked = configured_agents(home)
    on = [AGENT_NAMES[k] for k, v in hooked.items() if v]
    off = [k for k, v in hooked.items() if not v]
    text = f"Applies to every hooked agent: {', '.join(on) or 'none yet'}."
    if off:
        target = off[0] if len(off) == 1 else "all"
        text += (f" Not hooked: {', '.join(AGENT_NAMES[k] for k in off)} "
                 f"(run scripts/configure_settings.py --target {target}).")
    return text


def ask_score(q: Question, saved: float, pending: float, entries: list[dict],
              index: int) -> int | None:
    """One question. Returns 1-10, or None to keep the pending value.

    `saved` is the threshold in effect now; `pending` is the one this session would save
    (they differ when a question is re-asked after an earlier answer).
    """
    print(f"\n{BOLD}{index}/{len(QUESTIONS)}  {q.title}{RESET}")
    print(wrap(q.scenario))
    examples = borderline_examples(entries, q.key)
    if examples:
        print(f"  {DIM}From your log (calls this setting decides):{RESET}")
        for e, value in examples:
            print(f"  {DIM}  {value:.2f}  {command_text(e, 80)}{RESET}")
    print(f"  Currently: {q.setting(saved)}")
    if abs(pending - saved) > 1e-9:
        print(f"  Your answer so far: {q.setting(pending)}")
    print(f"  {DIM}Scale: 1 → threshold {q.fmt(q.to_value(1))} ... 10 → "
          f"{q.fmt(q.to_value(10))}. A lower threshold asks more often.{RESET}")
    print("  How concerning is this to you? 1 = only stop me when Jev is confident,"
          " 10 = ask at any hint of it.")
    now = q.score(pending)
    while True:
        raw = input(f"  1-10 [Enter keeps {now}]: ").strip().lower()
        if raw in {"q", "quit", "exit"}:
            raise KeyboardInterrupt
        if raw == "" or (raw.isdigit() and 1 <= int(raw) <= 10):
            score = None if raw == "" else int(raw)
            after = pending if score is None else q.to_value(score)
            print(f"  {BOLD}Before / after:{RESET} {change(q, saved, after)}")
            return score
        print("  Please type a number from 1 to 10, Enter to keep, or q to quit.")


def show_diff(entries: list[dict], before: Replay, after: Replay) -> None:
    before_by_id = {id(e): d for e, d in before.entries}
    silenced = [(e, d) for e, d in after.entries if d == "pass" and before_by_id[id(e)] != "pass"]
    added = [(e, d) for e, d in after.entries if d != "pass" and before_by_id[id(e)] == "pass"]

    def strongest(e):
        return max((e.get("nouls") or {"-": 0}).values())

    print(f"\n{BOLD}What your answers would have done{RESET}")
    print("  " + describe_replay("now     ", before))
    print("  " + describe_replay("answers ", after))
    if after.signals:
        print("  prompts by signal: " + ", ".join(f"{k} {v}" for k, v in after.signals.most_common()))
    if after.rule_floor_unreplayed:
        print(wrap(f"{after.rule_floor_unreplayed} of those prompts come from code rules on calls "
                   "logged before the guard recorded where they ran, so their rule outcome is "
                   "an estimate.", indent="  "))
    if silenced:
        print(f"\n  {len(silenced)} call(s) would stop prompting. The riskiest-looking ones:")
        for e, _ in sorted(silenced, key=lambda item: strongest(item[0]), reverse=True)[:5]:
            print(f"    {command_text(e, 84)}")
    if added:
        print(f"\n  {len(added)} call(s) would start prompting, for example:")
        for e, d in added[-5:]:
            print(f"    {d:4} {command_text(e, 80)}")
    remaining = [(e, d) for e, d in after.entries if d == "ask"]
    if remaining:
        print("\n  Most recent prompts you'd still see:")
        for e, _ in remaining[-5:]:
            print(f"    {command_text(e, 84)}")


def questionnaire(path: Path, days: int) -> int:
    active, source = policy.load_user(path)
    entries = window(days)
    print(__doc__.split("\n\n")[0])
    print(f"\nActive policy: {source} ({path})")
    print(wrap(describe_agents(), indent=""))
    print(f"Your audit log has {len(entries)} screened calls in the last {days} days "
          f"({calls_by_agent(entries)}).")
    print(wrap("What can't be changed here: catastrophic commands are always blocked, a "
               "hazard Jev is confident about still asks or blocks, and writes to the guard, "
               "agent settings, dotfiles or outside the project still ask.", indent=""))

    saved = {q.key: q.current(active) for q in QUESTIONS}
    values = dict(saved)
    answers: dict[str, int] = {}
    try:
        previous = json.loads(path.read_text()).get("answers", {}) if path.exists() else {}
    except (OSError, ValueError):
        previous = {}
    answers.update({k: v for k, v in previous.items() if k in BY_KEY and isinstance(v, int)})

    def ask(q: Question, index: int) -> None:
        score = ask_score(q, saved[q.key], values[q.key], entries, index)
        if score is not None:
            answers[q.key] = score
            values[q.key] = q.to_value(score)

    try:
        for i, q in enumerate(QUESTIONS, 1):
            ask(q, i)
        before = run_replay(entries, active, days)
        while True:
            after = run_replay(entries, build_policy(values), days)
            show_diff(entries, before, after)
            print(f"\n{BOLD}Your answers (before → after){RESET}")
            for i, q in enumerate(QUESTIONS, 1):
                print(f"  {i}. {q.title:30} {change(q, saved[q.key], values[q.key])}")
            choice = input("\n[s]ave, change [1-9], or [q]uit without saving: ").strip().lower()
            if choice in {"s", "save"}:
                save(policy_file_content(values, answers), path)
                print(f"Saved {path}. The guard uses it from the next tool call.")
                return 0
            if choice in {"q", "quit", "exit"}:
                raise KeyboardInterrupt
            if choice.isdigit() and 1 <= int(choice) <= len(QUESTIONS):
                ask(QUESTIONS[int(choice) - 1], int(choice))
    except (KeyboardInterrupt, EOFError):
        print("\nNothing saved.")
        return 1


def show(path: Path, days: int) -> int:
    active, source = policy.load_user(path)
    print(f"Active policy: {source} ({path})")
    print(describe_agents())
    for q in QUESTIONS:
        print(f"  {q.title:30} threshold {q.current(active):.2f}")
    entries = window(days)
    print(describe_replay(f"Last {days} days", run_replay(entries, active, days)))
    return 0


def reset(path: Path) -> int:
    if not path.exists():
        print(f"No policy file at {path}; the defaults are already active.")
        return 0
    if input(f"Delete {path} and go back to the defaults? [y/N] ").strip().lower() != "y":
        print("Kept it.")
        return 1
    path.unlink()
    print("Deleted. The defaults apply from the next tool call.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--show", action="store_true", help="print the active policy and prompt rate")
    parser.add_argument("--reset", action="store_true", help="delete your policy file")
    parser.add_argument("--days", type=int, default=14, help="audit-log window to replay (default 14)")
    args = parser.parse_args(argv)
    path = config.policy_path()

    if args.show:
        return show(path, args.days)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("setup_policy.py changes what the guard asks you about, so it only runs in an "
              "interactive terminal. Run it yourself, not through an agent.", file=sys.stderr)
        return 2
    if args.reset:
        return reset(path)
    if not config.guard_home().exists():
        print(f"{config.guard_home()} doesn't exist; run scripts/install.sh first.", file=sys.stderr)
        return 2
    return questionnaire(path, args.days)


if __name__ == "__main__":
    sys.exit(main())
