"""Shared helpers for the PreToolUse guard hooks. Rules live in ~/.claude/policy/rules.json (one place).

Hooks run with python -S; this module is imported from the hook's own folder.
POLICY_FILE / POLICY_TODAY env vars exist only for tests (they come from Claude Code's process env,
which tool calls cannot change).
"""
import datetime
import json
import os
import re
import sys

POLICY_FILE = os.environ.get("POLICY_FILE") or os.path.join(os.path.expanduser("~"), ".claude", "policy", "rules.json")
SHELL_TOOLS = ("Bash", "PowerShell")
FILE_TOOLS = ("Edit", "Write", "MultiEdit", "NotebookEdit")
I = re.IGNORECASE


def _log_crash(t, v, tb):
    """Hooks that crash block the tool with "No stderr output". Write the traceback where it can be read."""
    import traceback
    log = os.path.join(os.path.expanduser("~"), ".claude", "logs", "hook-errors.log")
    try:
        os.makedirs(os.path.dirname(log), exist_ok=True)
        with open(log, "a", encoding="utf-8") as f:
            f.write(f"--- {datetime.datetime.now():%Y-%m-%d %H:%M:%S} {os.path.basename(sys.argv[0])}\n")
            traceback.print_exception(t, v, tb, file=f)
    except OSError:
        pass
    sys.__excepthook__(t, v, tb)


sys.excepthook = _log_crash


def rules():
    with open(POLICY_FILE, encoding="utf-8") as f:
        return json.load(f)


def today():
    t = os.environ.get("POLICY_TODAY")
    return datetime.date.fromisoformat(t) if t else datetime.date.today()


def active(rule):
    """A rule with 'until' (inclusive ISO date) expires by itself."""
    until = rule.get("until")
    return not until or today() <= datetime.date.fromisoformat(until)


def read_input():
    data = json.load(sys.stdin)
    return data.get("tool_name") or "", data.get("tool_input") or {}


def tool_text(tool_input):
    """All tool input as one string; unescapes JSON quotes so regexes see the raw command."""
    return json.dumps(tool_input).replace('\\"', '"').replace("\\\\", "\\")


def segments(cmd):
    """Shell command split into simple commands (pipes, ;, &&, ||, newlines)."""
    return [s.strip() for s in re.split(r"\|\|?|&&|;|\r?\n", cmd) if s.strip()]


def norm_path(p):
    return (p or "").replace("\\", "/")


def decide(hook, kind, reason):
    """Print the permission decision and stop. kind: deny | ask | allow."""
    tail = {"deny": "Blocked always.", "allow": "Allowed without a prompt."}.get(kind, "Confirm only if you asked for this.")
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": kind,
        "permissionDecisionReason": f"{hook}: {reason}. {tail} (rules: {POLICY_FILE})",
    }}))
    sys.exit(0)


def run(hook, check):
    """Entry point: check(tool_name, tool_input, rules) returns (kind, reason) or None."""
    name, tin = read_input()
    hit = check(name, tin, rules())
    if hit:
        decide(hook, *hit)
