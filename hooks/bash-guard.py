"""PreToolUse guard for Bash and PowerShell.

ask  -> the user must confirm: force push, hard reset, git clean, process kills.
deny -> never: recursive delete of a drive root or the home folder.
Anything else: exit 0 with no output (normal permission flow).
"""
import json
import re
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import policy  # noqa: E402,F401  (installs the crash logger)

ASK = [
    (r"\bgit\s+push\b.*(\s--force\b|\s-f\b|--force-with-lease)", "force push"),
    (r"\bgit\s+reset\s+--hard\b", "git reset --hard"),
    (r"\bgit\s+clean\s+-\w*f", "git clean"),
    (r"\btaskkill\b", "process kill (taskkill)"),
    (r"\bStop-Process\b|\bspps\b", "process kill (Stop-Process)"),
    (r"\b(pkill|killall)\b|\bkill\s+-9\b", "process kill"),
    (r"\bwmic\b.*\bprocess\b.*\bdelete\b", "process kill (wmic)"),
]
ROOTS = r"(/|~|~/|/c/?|[A-Za-z]:\\?|[A-Za-z]:/|\$HOME|\$env:USERPROFILE)"
DENY = [
    (rf"\brm\s+-\w*r\w*\s+[\"']?{ROOTS}[\"']?(\s|$)", "recursive delete of a root or home folder"),
    (rf"\bRemove-Item\b.*-Recurse\b.*\s[\"']?{ROOTS}[\"']?(\s|$)", "recursive delete of a root or home folder"),
]


def decide(kind, reason):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": kind,
        "permissionDecisionReason": f"bash-guard: {reason}. "
        + ("Blocked always." if kind == "deny" else "Confirm only if you asked for this."),
    }}))
    sys.exit(0)


def main():
    data = json.load(sys.stdin)
    cmd = (data.get("tool_input") or {}).get("command") or ""
    for pattern, reason in DENY:
        if re.search(pattern, cmd, re.IGNORECASE):
            decide("deny", reason)
    for pattern, reason in ASK:
        if re.search(pattern, cmd, re.IGNORECASE):
            decide("ask", reason)


if __name__ == "__main__":
    main()
