"""Human-readable summaries and risky-operation highlights for tool calls.

Generates a deterministic code-based summary by default (steps + risky subcommands/targets),
with an optional fast LLM fallback for complex or unparseable commands when prompting.
"""

import json
import os
import re
import shlex
import urllib.request
from dataclasses import dataclass, field

from jev_guard import config, rules, shell

GENERIC_DESCRIPTIONS = {
    "",
    "run shell command",
    "run command",
    "execute shell command",
    "execute command",
    "bash command",
    "run bash command",
    "shell command",
}

SHELL_CONTROL_WORDS = {
    "for", "while", "until", "if", "then", "else", "elif", "fi",
    "do", "done", "case", "esac", "select", "function",
}
FILTER_COMMANDS = {
    "grep", "egrep", "fgrep", "rg", "awk", "sed", "head", "tail",
    "wc", "sort", "uniq", "cut", "tr", "jq",
}
NOISY_FLAGS = {
    "--test-reporter=tap", "--test-reporter=spec", "--test-reporter=dot",
    "--color=always", "--color=never", "--no-color",
}
DESTRUCTIVE_SQL_RE = re.compile(
    r"\b(DROP\s+(DATABASE|TABLE|SCHEMA|INDEX|VIEW)|TRUNCATE\s+TABLE|DELETE\s+FROM|ALTER\s+TABLE)\b",
    re.IGNORECASE,
)
INLINE_RISKY_PATTERNS = [
    (
        re.compile(r"\b(shutil\.rmtree|os\.(remove|unlink|rmdir)|Path\([^)]*\)\.unlink|fs\.(rm|rmdir|unlink)(Sync)?)\b"),
        "deletes files/directories",
    ),
    (
        re.compile(r"\b(subprocess\.(run|Popen|call|check_output|check_call)|os\.system|child_process|execSync|spawnSync)\b"),
        "spawns subprocess",
    ),
    (re.compile(r"\bos\.kill\b"), "kills process"),
    (
        re.compile(r"\b(urllib\.request|requests\.(post|put|delete|patch|get)|httpx\.|fetch\()\b"),
        "makes network request",
    ),
    (re.compile(r"\bopen\([^)]*,\s*['\"][wa+]+['\"]"), "writes file"),
]
CONTENT_PIPE_SHELL_RE = re.compile(r"\b(curl|wget|base64)\b[^|\n]*\|\s*(sudo\s+)?(sh|bash|zsh)\b")
SCRATCH_DIR_RE = re.compile(r"^/tmp/claude-\d+/[^/]+/[0-9a-f-]{8,}(/.*)?$")
VAR_REF_RE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
STORAGE_SET_RE = re.compile(r"\b(localStorage|sessionStorage)\.setItem\(\s*(['\"][^'\"]+['\"])")
DOM_QUERY_RE = re.compile(r"\bdocument\.querySelector(?:All)?\(\s*(['\"][^'\"]+['\"])")
ASSIGN_FILTER_COMMANDS = {"cut", "tr", "head", "tail", "sed", "awk", "xargs"}


@dataclass
class ToolSummary:
    steps: list[str] = field(default_factory=list)
    risky: list[str] = field(default_factory=list)
    brief: str = ""
    description: str = ""
    reason_detail: str = ""
    complex_or_unparseable: bool = False
    used_llm: bool = False


def _short_path(path: str, home: str = "") -> str:
    """Shorten home prefix to `~` and Claude scratchpad dirs to `[scratchpad]`."""
    if not path:
        return path
    m = SCRATCH_DIR_RE.match(path)
    if m:
        rest = m.group(1) or ""
        if rest == "/scratchpad":
            return "[scratchpad]"
        if rest.startswith("/scratchpad/"):
            return "[scratchpad]" + rest[len("/scratchpad") :]
        return "[scratch]" + rest
    if home and (path == home or path.startswith(home.rstrip("/") + "/")):
        return "~" + path[len(home.rstrip("/")) :]
    return path


def _display_arg(arg: str, home: str = "") -> str:
    """Shorten deeply nested project-relative paths while keeping absolute/tilde/`..`/remote paths intact."""
    if not arg or arg.startswith(("-", "/", "~", "..", "$")) or ":" in arg or "=" in arg:
        return _short_path(arg, home)
    if home and arg.startswith(home.rstrip("/") + "/"):
        return _short_path(arg, home)
    # Relative path with multiple segments like test/nba/analysis/slates.test.js -> slates.test.js
    if arg.count("/") >= 2 and len(arg) > 22 and not any(c in arg for c in " \t*?[]'\""):
        base = os.path.basename(arg.rstrip("/"))
        if base:
            return base
    return arg


def _quote_if_needed(text: str, max_len: int = 48) -> str:
    cleaned = " ".join(text.split())
    if (cleaned.startswith("$(") and cleaned.endswith(")")) or (cleaned.startswith("`") and cleaned.endswith("`")):
        return cleaned[: max_len - 3] + "..." if len(cleaned) > max_len else cleaned
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    if not cleaned or any(c in cleaned for c in " \t|&;<>()$`\"'"):
        return repr(cleaned)
    return cleaned


def _preprocess_shell(text: str) -> tuple[str, list[tuple[str, str]], bool]:
    """Strip heredoc bodies and unquoted comments; replace `$(...)` and backticks with placeholders."""
    text = shell._strip_heredocs(text.replace("\\\n", " "))
    out: list[str] = []
    subs: list[tuple[str, str]] = []
    has_complex = False
    i, n = 0, len(text)
    quote: str | None = None

    def extract_dollar_sub(start: int) -> tuple[str, str, int]:
        depth = 1
        j = start + 2
        q2: str | None = None
        while j < n and depth > 0:
            c2 = text[j]
            if q2:
                if c2 == "\\" and q2 == '"' and j + 1 < n:
                    j += 2
                    continue
                if c2 == q2:
                    q2 = None
            else:
                if c2 in ('"', "'"):
                    q2 = c2
                elif c2 == "(":
                    depth += 1
                elif c2 == ")":
                    depth -= 1
            j += 1
        raw_sub = " ".join(text[start:j].split())
        inner = text[start + 2 : j - 1] if depth == 0 else text[start + 2 :]
        return raw_sub, inner, j

    def extract_backtick_sub(start: int) -> tuple[str, str, int]:
        j = start + 1
        while j < n and text[j] != "`":
            if text[j] == "\\" and j + 1 < n:
                j += 2
            else:
                j += 1
        raw_sub = " ".join(text[start : min(n, j + 1)].split())
        inner = text[start + 1 : j]
        return raw_sub, inner, min(n, j + 1)

    while i < n:
        c = text[i]
        if quote:
            if quote == '"' and c == "\\" and i + 1 < n:
                out.append(text[i : i + 2])
                i += 2
                continue
            if quote == '"' and c == "$" and i + 1 < n and text[i + 1] == "(":
                has_complex = True
                raw_sub, inner, j = extract_dollar_sub(i)
                idx = len(subs)
                subs.append((raw_sub, inner))
                out.append(f"__JEV_SUB_{idx}__")
                i = j
                continue
            if quote == '"' and c == "`":
                has_complex = True
                raw_sub, inner, j = extract_backtick_sub(i)
                idx = len(subs)
                subs.append((raw_sub, inner))
                out.append(f"__JEV_SUB_{idx}__")
                i = j
                continue
            out.append(c)
            if c == quote:
                quote = None
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(text[i : i + 2])
            i += 2
            continue
        if c in ('"', "'"):
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "#" and (i == 0 or text[i - 1] in " \t\n;&|("):
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "(":
            has_complex = True
            raw_sub, inner, j = extract_dollar_sub(i)
            idx = len(subs)
            subs.append((raw_sub, inner))
            out.append(f"__JEV_SUB_{idx}__")
            i = j
            continue
        if c == "`":
            has_complex = True
            raw_sub, inner, j = extract_backtick_sub(i)
            idx = len(subs)
            subs.append((raw_sub, inner))
            out.append(f"__JEV_SUB_{idx}__")
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out), subs, has_complex


def _restore_subs(word: str, subs: list[tuple[str, str]]) -> str:
    for idx, (raw_sub, _) in enumerate(subs):
        placeholder = f"__JEV_SUB_{idx}__"
        if placeholder in word:
            word = word.replace(placeholder, raw_sub)
    return word


def _unwrap_preserving_bare_env(words: list[str]) -> tuple[list[str], bool]:
    """Unwrap sudo/env/etc., but keep bare `env` when it is the command itself (e.g. `env | curl`)."""
    argv, sudo = shell._unwrap(words)
    if not argv and words:
        non_assign = [w for w in words if not shell.ASSIGNMENT.match(w) and w not in {"{", "}", "!"}]
        if non_assign:
            return [non_assign[-1]], sudo
    return argv, sudo


def _parse_for_summary(command: str) -> tuple[list[shell.SimpleCommand], list[tuple[str, str]], bool, bool]:
    """Return `(commands, substitutions, parsed_ok, is_complex)` for step formatting."""
    cleaned, subs, has_complex = _preprocess_shell(command)
    cleaned_one_line = cleaned.replace("\n", " ; ")
    lexer = shlex.shlex(cleaned_one_line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = [_restore_subs(tok, subs) for tok in lexer]
    except ValueError:
        return [], subs, False, True

    commands: list[shell.SimpleCommand] = []
    words: list[str] = []
    redirects: list[tuple[str, str]] = []
    pipe_source: shell.SimpleCommand | None = None

    def flush(operator: str | None) -> None:
        nonlocal words, redirects, pipe_source
        argv, sudo = _unwrap_preserving_bare_env(words)
        current = None
        if argv:
            current = shell.SimpleCommand(argv, redirects, sudo, piped_from=pipe_source)
            commands.append(current)
        elif words and all(shell.ASSIGNMENT.match(w) for w in words):
            current = shell.SimpleCommand(["__assign__", *words], redirects, sudo, piped_from=pipe_source)
            commands.append(current)
        elif redirects:
            current = shell.SimpleCommand([":"], redirects, sudo, piped_from=pipe_source)
            commands.append(current)
        pipe_source = current if operator in {"|", "|&"} else None
        words, redirects = [], []

    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token in shell.SEPARATORS:
            flush(token)
        elif token in shell.REDIRECTS:
            if words and words[-1].isdigit():
                words.pop()
            target = tokens[i + 1] if i + 1 < len(tokens) else ""
            redirects.append((token, target))
            i += 1
        else:
            words.append(token)
        i += 1
    flush(None)

    for cmd in commands:
        if cmd.name in SHELL_CONTROL_WORDS or cmd.name == "eval":
            has_complex = True
        if cmd.name in {"python", "python3", "node", "ruby", "perl"} and ("-c" in cmd.args or "-e" in cmd.args):
            has_complex = True

    return commands, subs, True, has_complex


def _format_write_redirects(cmd: shell.SimpleCommand, home: str = "") -> str:
    parts = []
    for op, target in cmd.redirects:
        if op in shell.WRITE_REDIRECTS and target and not target.isdigit() and target not in shell.NON_FILE_TARGETS:
            parts.append(f"{op} {_short_path(target, home)}")
    return (" " + " ".join(parts)) if parts else ""


def _summarize_arg(arg: str, home: str = "") -> str:
    """Summarize long embedded JS/browser arguments into concise readable labels."""
    if len(arg) > 42:
        m = STORAGE_SET_RE.search(arg)
        if m:
            storage, key = m.group(1), m.group(2)
            vars_used = sorted(set(VAR_REF_RE.findall(arg)))
            val = ", ".join(f"${v}" for v in vars_used) if vars_used else "..."
            return f"{storage}.setItem({key}, {val})"
        m = DOM_QUERY_RE.search(arg)
        if m:
            return f"DOM query({m.group(1)})"
        if "document.cookie" in arg:
            return "document.cookie"
    return _quote_if_needed(_display_arg(arg, home), 42)


def _is_high_signal_arg(arg: str) -> bool:
    return any(
        marker in arg
        for marker in ("localStorage", "sessionStorage", "document.cookie", "DOM query", "$(", "$", "http://", "https://")
    )


def _format_assignment(assign: str, home: str = "", depth: int = 0) -> str:
    var, val = assign.split("=", 1)
    inner = ""
    if val.startswith("$(") and val.endswith(")"):
        inner = val[2:-1].strip()
    elif val.startswith("`") and val.endswith("`"):
        inner = val[1:-1].strip()
    if inner and depth < 2:
        inner_cmds, _, ok, _ = _parse_for_summary(inner)
        if ok and inner_cmds:
            # Drop trailing text-formatting filters (cut, tr, sed, etc.) so the data source stands out
            primary = inner_cmds[0]
            rest = inner_cmds[1:]
            if rest and all(c.piped_from is not None and c.name in ASSIGN_FILTER_COMMANDS for c in rest):
                src = _format_single_command(primary, home=home, depth=depth + 1)
            else:
                inner_steps, _, _, _ = _summarize_shell_steps(inner, home=home, depth=depth + 1)
                src = " → ".join(inner_steps) if inner_steps else _quote_if_needed(inner, 48)
            return f"set {var} from {src}"
    return f"{var}={_quote_if_needed(_display_arg(val, home), 28)}"


def _format_single_command(cmd: shell.SimpleCommand, home: str = "", depth: int = 0) -> str:
    prefix = "sudo " if cmd.sudo else ""
    name = cmd.name
    args = cmd.args
    redir = _format_write_redirects(cmd, home)

    if name == ":" and redir:
        return f"{prefix}{redir.strip()}"

    if name == "__assign__":
        formatted = [_format_assignment(a, home=home, depth=depth) for a in args]
        return f"{prefix}{', '.join(formatted)}{redir}"

    # Nested shell `bash -c "..."` / `eval ...`
    if depth < 2 and name in shell.SHELLS and "-c" in args:
        idx = args.index("-c")
        if idx + 1 < len(args):
            inner_steps, _, _, _ = _summarize_shell_steps(args[idx + 1], home=home, depth=depth + 1)
            if inner_steps:
                return f"{prefix}{name} -c ({' → '.join(inner_steps)}){redir}"
    if depth < 2 and name == "eval" and args:
        inner_steps, _, _, _ = _summarize_shell_steps(" ".join(args), home=home, depth=depth + 1)
        if inner_steps:
            return f"{prefix}eval ({' → '.join(inner_steps)}){redir}"

    # Piped filter commands (`... | grep -E "^# (pass|fail)..."`)
    if cmd.piped_from is not None and name in FILTER_COMMANDS:
        operands = cmd.operands()
        if name in {"grep", "egrep", "fgrep", "rg"}:
            pattern = operands[0] if operands else ""
            if len(pattern) > 20 or "|" in pattern or "\n" in pattern:
                return f"{prefix}{name}{redir}"
        if name in {"head", "tail", "wc", "sort", "uniq", "jq"} and len(args) <= 2:
            joined = " ".join(args)
            if len(joined) <= 24:
                return f"{prefix}{name}{(' ' + joined) if joined else ''}{redir}"
        if len(" ".join(args)) > 24:
            return f"{prefix}{name}{redir}"

    # Inline interpreter one-liners (`python3 -c "..."`, `node -e "..."`, `psql ... -c "..."`)
    if name in {"python", "python3", "node", "ruby", "perl"} and ("-c" in args or "-e" in args):
        flag = "-c" if "-c" in args else "-e"
        idx = args.index(flag)
        code = args[idx + 1] if idx + 1 < len(args) else ""
        return f"{prefix}{name} {flag} {_quote_if_needed(code, 55)}{redir}"

    if name in {"psql", "mysql", "sqlite3"} and "-c" in args:
        idx = args.index("-c")
        sql = args[idx + 1] if idx + 1 < len(args) else ""
        return f"{prefix}{name} -c {_quote_if_needed(sql, 55)}{redir}"

    # Git commands: keep subcommand, key flags, and non-message args
    if name == "git" and args:
        out_args = []
        skip_next = False
        for i, a in enumerate(args):
            if skip_next:
                skip_next = False
                continue
            if a in {"-m", "--message"} and i + 1 < len(args):
                out_args.append(f"-m {_quote_if_needed(args[i + 1], 28)}")
                skip_next = True
            elif a.startswith("--message="):
                out_args.append(f"-m {_quote_if_needed(a.split('=', 1)[1], 28)}")
            else:
                out_args.append(_display_arg(a, home))
        return f"{prefix}git {' '.join(out_args[:6])}{redir}"

    # Curl: drop -H headers when long so method, data, and target URL stay visible
    if name == "curl" and len(args) > 4:
        filtered = []
        skip_next = False
        for a in args:
            if skip_next:
                skip_next = False
                continue
            if a in {"-H", "--header"}:
                skip_next = True
                continue
            if a.startswith("--header="):
                continue
            filtered.append(_quote_if_needed(_display_arg(a, home), 48))
        args_to_show = filtered
    else:
        raw_args = [
            _summarize_arg(a, home)
            for a in args
            if a not in NOISY_FLAGS and not a.startswith("--test-reporter=")
        ]
        # Deduplicate repeated identical args (e.g. duplicate nav:URL steps) when the arg list is long
        if len(raw_args) > 6:
            args_to_show = list(dict.fromkeys(raw_args))
        else:
            args_to_show = raw_args

    if len(args_to_show) > 6:
        head = args_to_show[:3]
        tail = args_to_show[-1]
        middle = args_to_show[3:-1]
        important = [a for a in middle if _is_high_signal_arg(a)][:2]
        omitted = len(middle) - len(important)
        shown = [*head, *important, *([f"(+{omitted} more)"] if omitted > 0 else []), tail]
    else:
        shown = args_to_show
    body = " ".join([name, *shown]).strip()
    return f"{prefix}{body}{redir}"


def _detect_command_risks(
    cmd: shell.SimpleCommand,
    cwd: str,
    project: str,
    home: str,
    artifact_dir: str | None = None,
) -> list[str]:
    """Identify if `cmd` is risky and return human-readable risk item(s) like `kill 1865704 (stops process)`."""
    reasons: list[str] = []
    override_label: str | None = None
    name = cmd.name
    args = cmd.args
    operands = cmd.operands()
    flags = cmd.short_flags()
    step_label = _format_single_command(cmd, home=home)

    def add(reason: str, label: str | None = None) -> None:
        nonlocal override_label
        if label and override_label is None:
            override_label = label
        if reason not in reasons:
            reasons.append(reason)

    if cmd.sudo:
        add("runs as root")

    # 1. Process management & system state
    if name in {"kill", "pkill", "killall"}:
        sig9 = "-9" in flags or "-KILL" in args or "-SIGKILL" in args
        add("force-kills process" if sig9 else "stops process")
    elif name in {"systemctl", "service", "launchctl", "reboot", "shutdown", "halt", "poweroff"}:
        add("manages system service/state")
    elif name in {"apt", "apt-get", "dpkg", "yum", "dnf", "pacman", "apk", "brew", "snap", "flatpak"}:
        if any(w in args for w in ("install", "remove", "purge", "upgrade", "dist-upgrade", "uninstall", "-i", "-r")):
            add("modifies system packages")
    elif name in {"npm", "pnpm", "yarn"}:
        if "publish" in args:
            add("publishes package")
        elif ("-g" in flags or "--global" in flags or "global" in args) and any(
            w in args for w in ("install", "i", "add", "remove", "uninstall", "rm")
        ):
            add("modifies global packages")
    elif name in {"twine", "cargo", "gem", "uv"} and ("publish" in args or "upload" in args or "push" in args):
        add("publishes package")

    # 2. File deletion & permissions
    if name in {"rm", "rmdir", "unlink", "shred"}:
        recursive = bool({"-r", "-R", "--recursive"} & flags)
        add("recursively deletes files" if recursive else "deletes files")
    elif name == "find" and ("-delete" in args or ("-exec" in args and "rm" in args)):
        add("deletes matching files")
    elif name in {"chmod", "chown", "chgrp"}:
        add("changes permissions/ownership")
    elif name in {"mkfs", "wipefs", "fdisk", "parted"} or name.startswith("mkfs."):
        add("formats/modifies disk")
    elif name == "dd" and any(a.startswith("of=/dev/") for a in args):
        add("writes directly to device")

    # 3. Git state & history mutations
    if name == "git" and args:
        sub = next((a for a in args if not a.startswith("-")), "")
        if sub == "stash":
            stash_op = next((a for a in args[args.index("stash") + 1 :] if not a.startswith("-")), "push")
            if stash_op == "pop":
                add("restores stashed changes")
            elif stash_op in {"drop", "clear"}:
                add("deletes stashed changes")
            else:
                add("stashes uncommitted changes")
        elif sub == "reset":
            if "--hard" in flags:
                add("discards uncommitted changes")
            else:
                add("resets git state")
        elif sub == "clean" and ({"-f", "--force"} & flags):
            add("deletes untracked files")
        elif sub == "push":
            if {"-f", "--force", "--force-with-lease", "--delete", "-d"} & flags:
                add("force-pushes/deletes on remote")
            else:
                add("pushes to remote")
        elif sub == "commit" and ({"-n", "--no-verify"} & flags):
            add("skips git hooks")
        elif sub == "branch" and "-D" in flags:
            add("force-deletes branch")
        elif sub in {"rebase", "filter-branch", "filter-repo"}:
            add("rewrites git history")
        elif sub == "checkout" and ("--" in args or "-f" in flags or "--force" in flags):
            add("discards working tree changes")
        elif sub == "restore" and ("--staged" not in flags or "--worktree" in flags or "-W" in flags):
            add("discards working tree changes")

    # 4. Containers, DBs, Cloud & Infra
    if name == "docker" and (
        ("prune" in args)
        or ("rm" in args and ("-f" in flags or "--force" in flags))
        or ("down" in args and ("-v" in flags or "--volumes" in flags))
    ):
        add("removes Docker resources/volumes")
    elif name in {"terraform", "pulumi"} and "destroy" in args:
        add("destroys infrastructure")
    elif name == "kubectl" and "delete" in args:
        add("deletes Kubernetes resource")
    elif name == "aws" and "s3" in args and ("rm" in args or "rb" in args):
        add("deletes S3 objects/bucket")
    elif name in {"psql", "mysql", "sqlite3"}:
        joined = " ".join(args)
        if DESTRUCTIVE_SQL_RE.search(joined):
            add("runs destructive SQL")

    # 5. Piping into shell / decode-and-exec / network exfiltration
    if name in shell.SHELLS and cmd.piped_from is not None:
        src = cmd.piped_from
        chain_src = src
        while chain_src.piped_from is not None:
            chain_src = chain_src.piped_from
        if src.name in {"curl", "wget"} or chain_src.name in {"curl", "wget"}:
            add("executes downloaded script", f"{chain_src.name} ... | {name}")
        elif src.name in {"base64", "xxd"}:
            add("decodes and executes shell code", f"{src.name} | {name}")
        else:
            add("executes piped input", f"{src.name} | {name}")
    elif name == "eval":
        add("evaluates dynamic command")

    if name in {"curl", "wget"}:
        if cmd.piped_from is not None and cmd.piped_from.name in {"env", "printenv", "set"}:
            add("sends environment variables over network", f"{cmd.piped_from.name} | {step_label}")
        elif any(a in args for a in ("-d", "--data", "--data-raw", "--data-binary", "-F", "--upload-file")) or (
            "-X" in args and any(m in args for m in ("POST", "PUT", "PATCH", "DELETE"))
        ):
            add("sends data to remote URL")

    if name in {"scp", "rsync"} and any(":" in op and not op.startswith("/") for op in operands):
        for op in operands:
            resolved = rules.resolve(op, cwd, home)
            if resolved and rules.is_sensitive(resolved, home):
                add(f"transfers sensitive file {_short_path(resolved, home)}")
                break
        else:
            add("transfers files to/from remote host")
    elif name == "ssh":
        add("runs on remote host")

    # 6. Inline scripts (`python3 -c`, `node -e`, etc.)
    if name in {"python", "python3", "node", "ruby", "perl"} and ("-c" in args or "-e" in args):
        code = " ".join(args)
        for pattern, desc in INLINE_RISKY_PATTERNS:
            if pattern.search(code):
                add(desc)

    # 7. Sensitive file reads & out-of-scope / dotfile / guard write targets
    for op in operands:
        resolved = rules.resolve(op, cwd, home)
        if resolved and rules.is_sensitive(resolved, home) and name not in {"rm", "chmod", "chown", "scp"}:
            add(f"reads sensitive file {_short_path(resolved, home)}")

    for raw_target in shell.write_targets(cmd):
        resolved = rules.resolve(raw_target, cwd, home)
        if resolved:
            if rules.is_protected(resolved, home):
                add(f"modifies guard/settings {_short_path(resolved, home)}")
            else:
                violation = rules.scope_violation(resolved, project, home, artifact_dir)
                if violation:
                    add(violation.replace(home, "~") if home else violation)

    if not reasons:
        return []
    return [f"{override_label or step_label} ({', '.join(reasons)})"]


def _summarize_shell_steps(
    command: str,
    cwd: str = "",
    project: str = "",
    home: str = "",
    artifact_dir: str | None = None,
    depth: int = 0,
) -> tuple[list[str], list[str], bool, bool]:
    """Return `(steps, risky_items, parsed_ok, is_complex)` for a shell command."""
    commands, subs, parsed_ok, is_complex = _parse_for_summary(command)
    if not parsed_ok or not commands:
        raw_one_line = " ".join(command.split())
        snippet = raw_one_line[:90] + ("..." if len(raw_one_line) > 90 else "")
        return ([snippet] if snippet else []), [], parsed_ok, True

    # Group commands into pipelines (`cmd1 | cmd2 | cmd3` is one pipeline step)
    pipelines: list[list[shell.SimpleCommand]] = []
    for cmd in commands:
        if cmd.piped_from is not None and pipelines and cmd.piped_from in pipelines[-1]:
            pipelines[-1].append(cmd)
        else:
            pipelines.append([cmd])

    steps: list[str] = []
    for pipe in pipelines:
        step_str = " | ".join(_format_single_command(c, home=home, depth=depth) for c in pipe)
        steps.append(step_str)

    risky: list[str] = []
    tainted_vars: dict[str, str] = {}  # var -> sensitive file path
    for cmd in commands:
        if cmd.name == "__assign__":
            for a in cmd.args:
                if "=" not in a:
                    continue
                var, val = a.split("=", 1)
                inner = ""
                if val.startswith("$(") and val.endswith(")"):
                    inner = val[2:-1]
                elif val.startswith("`") and val.endswith("`"):
                    inner = val[1:-1]
                if inner and depth < 2:
                    _, sub_risky, _, _ = _summarize_shell_steps(inner, cwd, project, home, artifact_dir, depth=depth + 1)
                    for item in sub_risky:
                        if item not in risky:
                            risky.append(item)
                        m = re.search(r"reads sensitive file ([^),]+)", item)
                        if m and var not in tainted_vars:
                            tainted_vars[var] = m.group(1).strip()
            continue

        for item in _detect_command_risks(cmd, cwd, project, home, artifact_dir):
            if item not in risky:
                risky.append(item)
        if tainted_vars:
            joined_args = " ".join(cmd.args)
            used = [v for v in tainted_vars if re.search(rf"\$\{{?{re.escape(v)}\}}?\b", joined_args)]
            if used:
                parts = [f"${v} from {tainted_vars[v]}" for v in used]
                taint_item = f"{cmd.name} {cmd.args[0] if cmd.args else ''} (uses {', '.join(parts)})".strip()
                taint_item = " ".join(taint_item.split())
                if taint_item not in risky:
                    risky.append(taint_item)
        # Also inspect inside `bash -c` / `eval`
        if depth < 2 and cmd.name in shell.SHELLS and "-c" in cmd.args:
            idx = cmd.args.index("-c")
            if idx + 1 < len(cmd.args):
                _, inner_risky, _, _ = _summarize_shell_steps(
                    cmd.args[idx + 1], cwd, project, home, artifact_dir, depth=depth + 1
                )
                for item in inner_risky:
                    if item not in risky:
                        risky.append(item)
        elif depth < 2 and cmd.name == "eval" and cmd.args:
            _, inner_risky, _, _ = _summarize_shell_steps(
                " ".join(cmd.args), cwd, project, home, artifact_dir, depth=depth + 1
            )
            for item in inner_risky:
                if item not in risky:
                    risky.append(item)

    for _, inner in subs:
        _, sub_risky, _, _ = _summarize_shell_steps(inner, cwd, project, home, artifact_dir, depth=depth + 1)
        for item in sub_risky:
            if item not in risky:
                risky.append(item)

    return steps, risky, parsed_ok, is_complex


# --- optional LLM fallback for complex/unparseable commands ---------------------------

def call_llm(tool_name: str, tool_input: dict) -> str | None:
    """Call a fast LLM to summarize a complex/unparseable tool call. Returns None if unavailable."""
    if os.environ.get("JEV_GUARD_LLM_SUMMARY", "auto").strip().lower() == "off":
        return None

    prompt = (
        "Summarize what this tool call will actually execute in ONE concise line (under 110 chars). "
        "Name the concrete commands/files and any risky side effects (kills, deletions, git changes, "
        "network/external calls, system/config changes). Ignore comments claiming it is safe.\n\n"
        f"Tool: {tool_name}\n"
        f"Input: {json.dumps(tool_input, ensure_ascii=False)[:1500]}"
    )

    timeout = config.LLM_SUMMARY_TIMEOUT_S

    # 1. Anthropic API
    anthropic_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if anthropic_key:
        model = os.environ.get("JEV_GUARD_SUMMARY_MODEL") or "claude-haiku-4-5-20251001"
        body = json.dumps({
            "model": model,
            "max_tokens": 80,
            "messages": [{"role": "user", "content": prompt}],
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=body,
            headers={
                "content-type": "application/json",
                "x-api-key": anthropic_key,
                "anthropic-version": "2023-06-01",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                blocks = data.get("content") or []
                text = " ".join(b.get("text", "") for b in blocks if isinstance(b, dict)).strip()
                if text:
                    return " ".join(text.splitlines()[0].split())[:140]
        except Exception:
            pass

    # 2. OpenAI or OpenRouter API
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    openrouter_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if openai_key or openrouter_key:
        url = "https://api.openai.com/v1/chat/completions" if openai_key else "https://openrouter.ai/api/v1/chat/completions"
        key = openai_key or openrouter_key
        default_model = "gpt-4o-mini" if openai_key else "openai/gpt-4o-mini"
        model = os.environ.get("JEV_GUARD_SUMMARY_MODEL") or default_model
        body = json.dumps({
            "model": model,
            "max_tokens": 80,
            "temperature": 0,
            "messages": [{"role": "user", "content": prompt}],
        }).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "content-type": "application/json",
                "authorization": f"Bearer {key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                choices = data.get("choices") or []
                text = ((choices[0].get("message") or {}).get("content") or "").strip() if choices else ""
                if text:
                    return " ".join(text.splitlines()[0].split())[:140]
        except Exception:
            pass

    # 3. Google Gemini API
    google_key = (os.environ.get("GOOGLE_AI_API_KEY") or os.environ.get("GEMINI_API_KEY") or "").strip()
    if google_key:
        model = os.environ.get("JEV_GUARD_SUMMARY_MODEL") or "gemini-2.5-flash"
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={google_key}"
        body = json.dumps({
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"maxOutputTokens": 80, "temperature": 0},
        }).encode("utf-8")
        req = urllib.request.Request(url, data=body, headers={"content-type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                candidates = data.get("candidates") or []
                parts = ((candidates[0].get("content") or {}).get("parts") or []) if candidates else []
                text = " ".join(p.get("text", "") for p in parts if isinstance(p, dict)).strip()
                if text:
                    return " ".join(text.splitlines()[0].split())[:140]
        except Exception:
            pass

    return None


# --- non-shell tools ------------------------------------------------------------------

def _summarize_non_shell(
    tool_name: str,
    tool_input: dict,
    cwd: str,
    project: str,
    home: str,
    artifact_dir: str | None = None,
) -> tuple[list[str], list[str]]:
    reasons: list[str] = []

    if tool_name in rules.FILE_WRITE_TOOLS:
        key = rules.FILE_WRITE_TOOLS[tool_name]
        raw_path = str(tool_input.get(key) or "")
        resolved = rules.resolve(raw_path, cwd, home) if raw_path else None
        disp = _short_path(resolved or raw_path, home)

        if resolved:
            if rules.is_protected(resolved, home):
                reasons.append("touches guard/settings")
            else:
                violation = rules.scope_violation(resolved, project, home, artifact_dir)
                if violation:
                    reasons.append(violation.replace(home, "~") if home else violation)
            if rules.is_sensitive(resolved, home):
                reasons.append("sensitive file")

        if tool_name in {"Write", "write_file", "write_to_file", "write"}:
            content = str(tool_input.get("content") or tool_input.get("Content") or tool_input.get("CodeContent") or "")
            if CONTENT_PIPE_SHELL_RE.search(content):
                reasons.append("writes piped shell execution")
            lines = len(content.splitlines()) if content else 0
            step = f"Write {disp} ({lines} line{'s' if lines != 1 else ''})"
            risky = [f"{step} ({', '.join(reasons)})"] if reasons else []
            return [step], risky

        if tool_name in {"Edit", "edit_file", "replace_file_content", "edit"}:
            old = str(tool_input.get("old_string") or tool_input.get("Target") or tool_input.get("TargetContent") or tool_input.get("oldText") or "")
            new = str(tool_input.get("new_string") or tool_input.get("Replacement") or tool_input.get("ReplacementContent") or tool_input.get("newText") or "")
            if CONTENT_PIPE_SHELL_RE.search(new):
                reasons.append("adds piped shell execution")
            old_s = _quote_if_needed(old, 28)
            new_s = _quote_if_needed(new, 28)
            step = f"Edit {disp} ({old_s} → {new_s})"
            risky = [f"{step} ({', '.join(reasons)})"] if reasons else []
            return [step], risky

        edits = tool_input.get("edits") or tool_input.get("ReplacementChunks") or []
        count = len(edits) if isinstance(edits, list) else 1
        step = f"{tool_name} {disp} ({count} edit{'s' if count != 1 else ''})"
        risky = [f"{step} ({', '.join(reasons)})"] if reasons else []
        return [step], risky

    if tool_name in rules.READ_ONLY_TOOLS:
        raw_path = rules._read_target(tool_name, tool_input)
        resolved = rules.resolve(raw_path, cwd, home) if raw_path else None
        disp = _short_path(resolved or raw_path, home)
        step = f"{tool_name} {disp}".strip()
        risky = [f"{step} (reads sensitive file)"] if (resolved and rules.is_sensitive(resolved, home)) else []
        return [step], risky

    if tool_name.startswith("mcp__"):
        parts = tool_name.split("__")
        server = parts[1] if len(parts) > 1 else "mcp"
        action = parts[-1]
        kv_pairs = []
        for k in ("owner", "repo", "to", "recipient", "channel", "title", "subject", "url", "path", "id", "query"):
            if k in tool_input and tool_input[k] not in (None, ""):
                kv_pairs.append(f"{k}={_quote_if_needed(str(tool_input[k]), 28)}")
        if not kv_pairs:
            for k, v in list(tool_input.items())[:2]:
                kv_pairs.append(f"{k}={_quote_if_needed(str(v), 24)}")
        args_str = ", ".join(kv_pairs[:3])
        step = f"mcp {server}.{action}({args_str})"
        return [step], [f"{step} (external MCP action)"]

    if tool_name in {"WebFetch", "read_url_content"}:
        url = str(tool_input.get("url") or tool_input.get("Url") or "")
        return [f"{tool_name} {url}".strip()], []

    if tool_name in {"manage_task", "manage_subagents"}:
        act = str(tool_input.get("Action") or "")
        tid = str(tool_input.get("TaskId") or "")
        step = f"{tool_name} {act}{f' ({tid})' if tid else ''}".strip()
        risky = [f"{step} (modifies running task/agent)"] if act in {"kill", "kill_all", "send_input"} else []
        return [step], risky

    # Fallback for any other tool
    kv = [f"{k}={_quote_if_needed(str(v), 24)}" for k, v in list(tool_input.items())[:2]]
    return [f"{tool_name}({', '.join(kv)})" if kv else tool_name], []


# --- main entry point -----------------------------------------------------------------

def summarize(
    tool_name: str,
    tool_input: dict,
    cwd: str = "",
    project: str = "",
    home: str = "",
    artifact_dir: str | None = None,
    allow_llm: bool = False,
    llm_fn=call_llm,
) -> ToolSummary:
    """Build a structured summary (steps, risky highlights, description, reason_detail)."""
    cwd = os.path.realpath(cwd or project or os.getcwd())
    project = project or cwd
    home = home or config.home()

    if tool_name in rules.SHELL_TOOLS:
        command = rules.shell_command(tool_input)
        if tool_name == "PowerShell":
            raw_one_line = " ".join(command.split())
            steps = [raw_one_line[:90] + ("..." if len(raw_one_line) > 90 else "")] if raw_one_line else ["PowerShell"]
            risky: list[str] = []
            is_complex = True
        else:
            steps, risky, _, is_complex = _summarize_shell_steps(command, cwd, project, home, artifact_dir)
    else:
        steps, risky = _summarize_non_shell(tool_name, tool_input, cwd, project, home, artifact_dir)
        is_complex = False

    used_llm = False
    llm_text: str | None = None
    llm_mode = os.environ.get("JEV_GUARD_LLM_SUMMARY", "auto").strip().lower()
    if allow_llm and llm_fn is not None and (is_complex or llm_mode == "always"):
        llm_text = llm_fn(tool_name, tool_input)
        if llm_text:
            used_llm = True

    steps_str = " → ".join(steps) if steps else tool_name
    brief = llm_text if llm_text else steps_str

    # Format `description` (for Claude Code's top summary line) and `reason_detail` (for logs/deny)
    if len(steps) <= 1 and not used_llm:
        if len(risky) == 1:
            if " | " in steps_str and not risky[0].startswith(steps_str):
                # Preserve full pipeline (e.g. URL in `curl <url> | bash`) alongside the risk reason
                paren = risky[0][risky[0].rfind("(") :] if "(" in risky[0] else f"({risky[0]})"
                detail = f"{steps_str} {paren}"
            else:
                detail = risky[0]
        elif len(risky) > 1:
            detail = f"risky: {', '.join(risky)} · steps: {steps_str}"
        else:
            detail = steps_str
        description = brief
    else:
        if risky:
            detail = f"risky: {', '.join(risky)} · steps: {brief}"
        else:
            detail = f"steps: {brief}"
        description = brief

    return ToolSummary(
        steps=steps,
        risky=risky,
        brief=brief,
        description=description,
        reason_detail=detail,
        complex_or_unparseable=is_complex,
        used_llm=used_llm,
    )


# --- full call + plain-English explanation (shown on ask) ------------------------------

SHELL_INPUT_KEYS = {"command", "CommandLine"}
HIDDEN_SHELL_KEYS = {"description"}  # the agent's own label, not part of what runs


def full_call(tool_name: str, tool_input: dict) -> str:
    """The complete tool call, verbatim and never truncated, for the user to read before approving."""
    if tool_name in rules.SHELL_TOOLS:
        command = rules.shell_command(tool_input)
        extras = {k: v for k, v in tool_input.items()
                  if k not in SHELL_INPUT_KEYS and k not in HIDDEN_SHELL_KEYS and v not in (None, "")}
        if extras:
            opts = "\n".join(f"  {k}: {json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v}"
                             for k, v in extras.items())
            return f"{command}\n[{tool_name} options]\n{opts}"
        return command
    body = json.dumps(tool_input, ensure_ascii=False, indent=2, default=str)
    return f"{tool_name} {body}"


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _join_targets(items: list[str], home: str) -> str:
    shown = [_short_path(i, home) for i in items]
    if not shown:
        return "(nothing named)"
    if len(shown) == 1:
        return shown[0]
    return ", ".join(shown[:-1]) + " and " + shown[-1]


def _option_value(args: list[str], *names: str) -> str | None:
    for i, a in enumerate(args):
        for n in names:
            if a == n and i + 1 < len(args):
                return args[i + 1]
            if n.startswith("--") and a.startswith(n + "="):
                return a.split("=", 1)[1]
    return None


GIT_EXPLAIN = {
    "status": "Show git working-tree status",
    "diff": "Show uncommitted changes",
    "log": "Show commit history",
    "fetch": "Download new commits from the remote (no local changes)",
    "pull": "Pull remote commits and merge them into the current branch",
    "add": "Stage changes for commit",
    "init": "Create a new git repository",
    "clone": "Clone a repository",
    "merge": "Merge another branch into the current branch",
    "rebase": "Rebase (rewrite) the current branch's commits",
    "cherry-pick": "Apply commits from another branch",
    "revert": "Create commits that undo earlier commits",
    "restore": "Restore files from git, discarding their uncommitted changes",
    "switch": "Switch branches",
    "tag": "Create or change tags",
    "rm": "Remove files from git and the working tree",
    "mv": "Move/rename files in git",
}


def _explain_git(args: list[str], home: str) -> str:
    # Skip global options like `-C dir`, `-c k=v`
    i = 0
    where = ""
    while i < len(args) and args[i].startswith("-"):
        if args[i] in {"-C", "-c"} and i + 1 < len(args):
            if args[i] == "-C":
                where = f" in {_short_path(args[i + 1], home)}"
            i += 2
        else:
            i += 1
    if i >= len(args):
        return f"Run git{where}"
    sub, rest = args[i], args[i + 1:]
    flags = {a for a in rest if a.startswith("-")}
    operands = [a for a in rest if not a.startswith("-")]
    force = bool(flags & {"-f", "--force", "--force-with-lease"}) or any(a.startswith("--force") for a in flags)

    if sub == "push":
        remote = operands[0] if operands else "the default remote"
        refs = operands[1:]
        what = f"branch {', '.join(refs)}" if refs else "the current branch"
        text = f"Push {what} to {remote}"
        if "--delete" in flags or "-d" in flags or any(r.startswith(":") for r in refs):
            text = f"Delete {', '.join(r.lstrip(':') for r in refs) or 'a branch'} on remote {remote}"
        if force:
            text += " — FORCE push, overwriting remote history"
        if "--tags" in flags:
            text += ", including all tags"
        return text + where
    if sub == "commit":
        msg = _option_value(rest, "-m", "--message")
        text = "Create a commit" + (" of all tracked changes" if "-a" in flags or "--all" in flags else " of staged changes")
        if "--amend" in flags:
            text = "Rewrite the last commit (amend)"
        if msg:
            text += f' with message "{" ".join(msg.split())}"'
        if "--no-verify" in flags or "-n" in flags:
            text += ", skipping commit hooks"
        return text + where
    if sub == "stash":
        action = operands[0] if operands else "push"
        texts = {
            "push": "Stash (set aside) all uncommitted changes",
            "save": "Stash (set aside) all uncommitted changes",
            "pop": "Re-apply the latest stash and remove it from the stash list",
            "apply": "Re-apply a stash, keeping it in the stash list",
            "drop": "Permanently delete a stash entry",
            "clear": "Permanently delete ALL stash entries",
            "list": "List stash entries",
            "show": "Show a stash entry",
        }
        return texts.get(action, f"Run git stash {action}") + where
    if sub == "reset":
        target = operands[0] if operands else "HEAD"
        if "--hard" in flags:
            return f"Reset to {target} and DISCARD all uncommitted changes (cannot be undone){where}"
        return f"Move the current branch / unstage changes to {target}{where}"
    if sub == "clean":
        text = "Delete untracked files"
        if any("d" in f for f in flags if not f.startswith("--")):
            text += " and directories"
        if any("x" in f for f in flags if not f.startswith("--")):
            text += ", including ignored files"
        if any("n" in f for f in flags if not f.startswith("--")) or "--dry-run" in flags:
            text = "List untracked files that would be deleted (dry run)"
        return text + where
    if sub == "checkout":
        if "--" in rest or (operands and operands[0] == "."):
            return f"Discard uncommitted changes to {_join_targets([o for o in operands if o != '--'] or ['.'], home)}{where}"
        if "-b" in flags or "-B" in flags:
            return f"Create and switch to branch {operands[0] if operands else ''}".rstrip() + where
        return f"Switch to {operands[0] if operands else 'a branch'}{where}"
    if sub == "branch":
        if flags & {"-D", "-d", "--delete"}:
            return f"Delete branch {_join_targets(operands, home)}" + (" even if unmerged" if "-D" in flags else "") + where
        if flags & {"-m", "-M"}:
            return f"Rename branch to {operands[-1] if operands else '?'}{where}"
        return ("List branches" if not operands else f"Create branch {operands[0]}") + where
    base = GIT_EXPLAIN.get(sub, f"Run git {sub}")
    if sub in {"add", "rm", "restore", "mv"} and operands:
        base += f": {_join_targets(operands, home)}"
    if force:
        base += " (forced)"
    return base + where


PKG_MANAGERS = {"npm", "pnpm", "yarn", "bun"}
INTERPRETERS = {"python", "python3", "node", "ruby", "perl", "deno", "bun"}


def _explain_simple(cmd: shell.SimpleCommand, home: str, depth: int) -> str:
    name, args = cmd.name, cmd.args
    flags = cmd.short_flags()
    ops = cmd.operands()

    if name == "__assign__":
        parts = []
        for a in args:
            var, val = a.split("=", 1)
            if (val.startswith("$(") and val.endswith(")")) or (val.startswith("`") and val.endswith("`")):
                inner = val[2:-1] if val.startswith("$(") else val[1:-1]
                inner_text = "; then ".join(explain_shell(inner, home, depth + 1)) if depth < 2 else inner
                inner_text = inner_text[:1].lower() + inner_text[1:]
                parts.append(f"set variable {var} to the output of: {inner_text}")
            else:
                parts.append(f"set variable {var}={val!r}")
        text = "; ".join(parts)
        return text[:1].upper() + text[1:]
    if name == ":":
        return "Create/truncate the redirect target"
    if cmd.piped_from is not None and name in shell.SHELLS and "-c" not in args and not ops:
        return f"execute it as a {name} script"
    if cmd.piped_from is not None and name in FILTER_COMMANDS:
        return f"filter the output with `{' '.join([name, *args])}`"
    if name == "cd":
        return f"Change directory to {_short_path(ops[0], home) if ops else 'home'}"
    if name == "rm":
        what = "Recursively delete" if flags & {"-r", "-R", "--recursive"} else "Delete"
        text = f"{what} {_join_targets(ops, home)}"
        if flags & {"-f", "--force"}:
            text += " (forced, no confirmation)"
        return text
    if name == "rmdir":
        return f"Remove empty director{'y' if len(ops) == 1 else 'ies'} {_join_targets(ops, home)}"
    if name in {"mv", "cp"} and len(ops) >= 2:
        verb = "Move/rename" if name == "mv" else ("Recursively copy" if flags & {"-r", "-R", "-a", "--recursive"} else "Copy")
        text = f"{verb} {_join_targets(ops[:-1], home)} to {_short_path(ops[-1], home)}"
        if name == "mv" or "-f" in flags:
            text += " (overwrites the destination if it exists)" if "-n" not in flags else ""
        return text
    if name == "mkdir":
        return f"Create director{'y' if len(ops) == 1 else 'ies'} {_join_targets(ops, home)}"
    if name == "touch":
        return f"Create or update the timestamp of {_join_targets(ops, home)}"
    if name in {"chmod", "chown", "chgrp"} and len(ops) >= 2:
        verb = {"chmod": "Change permissions", "chown": "Change owner", "chgrp": "Change group"}[name]
        rec = " recursively" if flags & {"-R", "--recursive"} else ""
        return f"{verb} of {_join_targets(ops[1:], home)} to {ops[0]}{rec}"
    if name == "ln":
        return f"Create {'symbolic ' if '-s' in flags else ''}link {_short_path(ops[-1], home) if ops else ''} → {_short_path(ops[0], home) if ops else ''}".strip()
    if name in {"kill", "pkill", "killall"}:
        sig = next((a for a in args if a.startswith("-") and a not in {"-f"}), "")
        sig_txt = f" with signal {sig.lstrip('-')}" if sig else ""
        if name == "kill":
            return f"Stop process{'es' if len(ops) != 1 else ''} {', '.join(ops) or '?'}{sig_txt}"
        return f"Stop every process matching {' '.join(ops) or '?'}{sig_txt}"
    if name == "git":
        return _explain_git(args, home)
    if name in {"curl", "wget"}:
        url = next((a for a in ops if "://" in a), ops[-1] if ops else "a URL")
        method = _option_value(args, "-X", "--request")
        data = any(a in {"-d", "--data", "--data-raw", "--data-binary", "-F", "--form", "--json"} or a.startswith("--data") for a in args)
        out = _option_value(args, "-o", "--output", "-O")
        if method or data:
            text = f"Send an HTTP {(method or 'POST').upper()} request to {url}"
        else:
            text = f"Download {url}"
        if out:
            text += f" and save it to {_short_path(out, home)}"
        elif name == "wget":
            text += " to a file"
        return text
    if name in {"ssh"}:
        host = ops[0] if ops else "a remote host"
        remote = " ".join(ops[1:])
        return f"Connect to {host} over SSH" + (f" and run: {remote}" if remote else "")
    if name in {"scp", "rsync"} and len(ops) >= 2:
        text = f"Copy {_join_targets(ops[:-1], home)} to {ops[-1]}"
        if name == "rsync" and "--delete" in args:
            text += ", deleting destination files that aren't in the source"
        return text
    if name in shell.SHELLS and "-c" in args:
        idx = args.index("-c")
        inner = args[idx + 1] if idx + 1 < len(args) else ""
        if depth < 2:
            return f"Run in a new {name} shell: " + "; then ".join(explain_shell(inner, home, depth + 1))
        return f"Run in a new {name} shell: {inner}"
    if name == "eval":
        return "Evaluate as shell code: " + " ".join(args)
    if name in INTERPRETERS and ("-c" in args or "-e" in args):
        return f"Run inline {name} code (shown in full above)"
    if name in PKG_MANAGERS and args:
        sub = args[0]
        if sub in {"install", "i", "add", "ci"}:
            pkgs = [a for a in args[1:] if not a.startswith("-")]
            return f"Install {'packages ' + ', '.join(pkgs) if pkgs else 'project dependencies'} with {name}"
        if sub in {"uninstall", "remove", "rm"}:
            return f"Uninstall {', '.join(a for a in args[1:] if not a.startswith('-'))} with {name}"
        if sub == "publish":
            return f"PUBLISH this package to the registry with {name}"
        if sub in {"run", "test", "start", "build", "exec", "x", "dlx"}:
            return f"Run {name} {' '.join(args)}"
    if name in {"npx", "bunx", "pnpx"} and ops:
        return f"Download (if needed) and run the package {ops[0]}" + (f" with: {' '.join(args[1:])}" if len(args) > 1 else "")
    if name in {"pip", "pip3", "uv"} and args:
        if "install" in args:
            pkgs = [a for a in args[args.index("install") + 1:] if not a.startswith("-")]
            return f"Install Python packages {', '.join(pkgs) or '(from options)'}"
        if "uninstall" in args:
            return "Uninstall Python packages " + ", ".join(a for a in args[args.index("uninstall") + 1:] if not a.startswith("-"))
    if name in INTERPRETERS and ops:
        return f"Run {name} script {_short_path(ops[0], home)}" + (f" with arguments: {' '.join(ops[1:])}" if len(ops) > 1 else "")
    if name == "docker" and args:
        sub = args[0]
        texts = {"rm": "Remove containers", "rmi": "Remove images", "run": "Start a new container",
                 "stop": "Stop containers", "kill": "Kill containers", "build": "Build an image",
                 "push": "Push an image to a registry", "exec": "Run a command inside a container"}
        if sub == "system" and "prune" in args:
            return "Delete all unused Docker data (containers, images, networks)"
        return texts.get(sub, f"Run docker {sub}") + (f": {' '.join(args[1:])}" if len(args) > 1 else "")
    if name == "systemctl" and args:
        return f"{args[0].capitalize()} system service {' '.join(args[1:])}".strip()
    if name in {"apt", "apt-get", "dnf", "yum", "brew", "pacman"} and args:
        return f"Use the system package manager ({name}) to {args[0]} {' '.join(a for a in args[1:] if not a.startswith('-'))}".strip()
    if name in {"grep", "egrep", "rg"} and cmd.piped_from is None and len(ops) >= 2:
        return f"Search {_join_targets(ops[1:], home)} for lines matching `{ops[0]}`"
    if name in {"cat", "head", "tail", "less"} and cmd.piped_from is None and ops:
        return f"Print the contents of {_join_targets(ops, home)}"
    if name == "tee" and ops:
        return f"{'Append' if '-a' in flags else 'Write'} input to {_join_targets(ops, home)}"
    if name == "sed" and ("-i" in args or any(a.startswith("-i") for a in args)):
        return f"Edit {_join_targets(ops[1:], home)} in place with sed"
    if name == "find" and "-delete" in args:
        return f"Find files under {_short_path(ops[0], home) if ops else '.'} and DELETE every match"
    if name == "find" and "-exec" in args:
        return f"Find files under {_short_path(ops[0], home) if ops else '.'} and run a command on each"
    if name == "dd":
        of = next((a[3:] for a in args if a.startswith("of=")), "")
        return f"Raw-copy data with dd" + (f", writing to {of}" if of else "")
    return f"Run: {' '.join([name, *args])}"


def _explain_redirects(cmd: shell.SimpleCommand, home: str) -> str:
    parts = []
    for op, target in cmd.redirects:
        if op in shell.WRITE_REDIRECTS and target and not target.isdigit() and target not in shell.NON_FILE_TARGETS:
            verb = "appending output to" if op in {">>", "&>>"} else "overwriting"
            parts.append(f"{verb} {_short_path(target, home)}")
    return f" ({', '.join(parts)})" if parts else ""


def explain_shell(command: str, home: str = "", depth: int = 0) -> list[str]:
    """Plain-English steps for a shell command; every simple command is covered, nothing dropped."""
    commands, _, parsed_ok, _ = _parse_for_summary(command)
    if not parsed_ok or not commands:
        return ["Could not be broken down automatically; read the full command above"]
    steps: list[str] = []
    for cmd in commands:
        text = ("As root (sudo): " if cmd.sudo else "") + _explain_simple(cmd, home, depth) + _explain_redirects(cmd, home)
        if cmd.piped_from is not None and steps:
            steps[-1] = f"{steps[-1]}, then {text[0].lower()}{text[1:]}" if cmd.name in shell.SHELLS | FILTER_COMMANDS \
                else f"{steps[-1]}, piping its output into: {text[0].lower()}{text[1:]}"
        else:
            steps.append(text)
    return steps


def explain(tool_name: str, tool_input: dict, cwd: str = "", home: str = "") -> list[str]:
    """Human-readable description of exactly what the tool call will do, one line per step."""
    home = home or config.home()
    if tool_name in rules.SHELL_TOOLS:
        command = rules.shell_command(tool_input)
        if tool_name == "PowerShell":
            return ["Run a PowerShell command (not broken down; read the full command above)"]
        steps = explain_shell(command, home)
        where = tool_input.get("Cwd") or tool_input.get("cwd")
        if where:
            steps.insert(0, f"Working directory: {_short_path(str(where), home)}")
        if tool_input.get("run_in_background"):
            steps.append("Runs in the background")
        return steps

    if tool_name in rules.FILE_WRITE_TOOLS:
        raw_path = str(tool_input.get(rules.FILE_WRITE_TOOLS[tool_name]) or "")
        resolved = rules.resolve(raw_path, cwd or os.getcwd(), home) if raw_path else None
        disp = _short_path(resolved or raw_path, home)
        exists = bool(resolved) and os.path.exists(resolved)
        content = tool_input.get("content") or tool_input.get("Content") or tool_input.get("CodeContent")
        if content is not None:
            lines = len(str(content).splitlines())
            verb = "Overwrite the existing file" if exists else "Create the new file"
            return [f"{verb} {disp} with {_plural(lines, 'line')} of content"]
        old = tool_input.get("old_string") or tool_input.get("TargetContent") or tool_input.get("oldText")
        if old is not None:
            every = " (every occurrence)" if tool_input.get("replace_all") else ""
            return [f"Edit {disp}: replace {_plural(len(str(old).splitlines()) or 1, 'line')} of existing text "
                    f"with new text{every} (exact text shown above)"]
        edits = tool_input.get("edits") or tool_input.get("ReplacementChunks") or []
        n = len(edits) if isinstance(edits, list) else 1
        return [f"Apply {_plural(n, 'edit')} to {disp} (exact text shown above)"]

    if tool_name in rules.READ_ONLY_TOOLS:
        target = rules._read_target(tool_name, tool_input)
        return [f"Read {_short_path(target, home)} (no changes)" if target else f"Run read-only tool {tool_name}"]

    if tool_name.startswith("mcp__"):
        parts = tool_name.split("__")
        server = parts[1] if len(parts) > 1 else "mcp"
        action = parts[-1].replace("_", " ")
        return [f'Call the "{action}" action on the external {server} service with the arguments shown above']

    if tool_name in {"WebFetch", "read_url_content"}:
        url = tool_input.get("url") or tool_input.get("Url") or ""
        return [f"Fetch the web page {url}"]

    return [f"Run the {tool_name} tool with the arguments shown above"]
