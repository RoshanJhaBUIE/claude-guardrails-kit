"""One PreToolUse process for every guard: one Python start (~200 ms) per tool call instead of one per guard.

Each guard runs as its own script (runpy as __main__, same stdin), in the order of GUARDS, only when its matcher fits
the tool name. All matching guards run. Strictest decision wins: deny > ask > allow; the first guard with it gives
the exact output. Hints (additionalContext) are kept.
A blocking guard that crashes or exits non-zero makes this hook exit 2, which Claude Code treats as a block.
A non-blocking guard's failures are ignored (fail open).
"""
import contextlib
import io
import json
import os
import re
import runpy
import sys
import traceback

HOOKS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HOOKS)
# (guard file, matcher, blocking), in run order.
GUARDS = [
    (HOOKS + "/bash-guard.py", "Bash|PowerShell", True),
    (HOOKS + "/file-guard.py", "Read|Grep|Edit|Write|MultiEdit|NotebookEdit|Bash|PowerShell", True),
    (HOOKS + "/repo-lease.py", "Edit|Write|MultiEdit|NotebookEdit|Bash|PowerShell", False),  # its crash fails open
    (HOOKS + "/mission-board.py", "Edit|Write|MultiEdit|NotebookEdit|Bash|PowerShell", False),  # fails open too
]
# the settings.json matcher: union of the guard matchers, repeated top-level alternatives dropped
MATCHER = "|".join(dict.fromkeys(a for _, m, _ in GUARDS for a in re.split(r"\|(?![^(]*\))", m)))
RANK = {"allow": 1, "ask": 2, "deny": 3}


def matches(matcher, tool):
    """Plain names split on | or , match exactly; anything else is an unanchored regex search."""
    if re.fullmatch(r"[a-zA-Z0-9_|, -]+", matcher):
        return tool in [n.strip() for n in re.split(r"[|,]", matcher)]
    return re.search(matcher, tool) is not None


def run_guard(path, raw):
    """(stdout, error text or None). Runs the file exactly as `python -S path` would, in this process."""
    out, old_argv, old_stdin = io.StringIO(), sys.argv, sys.stdin
    sys.argv, sys.stdin = [path], io.StringIO(raw)
    try:
        with contextlib.redirect_stdout(out):
            runpy.run_path(path, run_name="__main__")
        err = None
    except SystemExit as e:
        err = None if e.code in (None, 0) else f"exit {e.code}"
    except BaseException:  # noqa: BLE001 - a crashing guard must block, as its own process did
        err = traceback.format_exc()
    finally:
        sys.argv, sys.stdin = old_argv, old_stdin
    return out.getvalue(), err


def fail(path, err):
    log = os.path.join(os.path.expanduser("~"), ".claude", "logs", "hook-errors.log")
    try:
        os.makedirs(os.path.dirname(log), exist_ok=True)
        with open(log, "a", encoding="utf-8") as f:
            f.write(f"--- dispatch {os.path.basename(path)}\n{err}\n")
    except OSError:
        pass
    sys.stderr.write(f"dispatch: {os.path.basename(path)} failed: {err}\n")
    sys.exit(2)  # exit 2 = Claude Code blocks the tool call and shows stderr


def main():
    raw = sys.stdin.read()
    tool = json.loads(raw).get("tool_name") or ""
    best, hints = None, []
    for path, matcher, blocking in GUARDS:
        if not matches(matcher, tool):
            continue
        out, err = run_guard(path, raw)
        try:
            res = json.loads(out) if out.strip() else None
        except ValueError:
            res, err = None, err or f"not JSON: {out[:200]}"
        if err:
            if blocking:
                fail(path, err)
            continue
        hso = (res or {}).get("hookSpecificOutput") or {}
        if hso.get("additionalContext"):
            hints.append(hso["additionalContext"])
        kind = hso.get("permissionDecision")
        if kind and (best is None or RANK.get(kind, 3) > RANK.get(best["hookSpecificOutput"]["permissionDecision"], 3)):
            best = res
    if best is None and hints:
        best = {"hookSpecificOutput": {"hookEventName": "PreToolUse"}}
    if best is not None:
        if hints:
            best["hookSpecificOutput"]["additionalContext"] = " ".join(hints)
        print(json.dumps(best))


if __name__ == "__main__":
    main()
