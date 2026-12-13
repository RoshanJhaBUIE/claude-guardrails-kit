"""Mission board: one file says which Claude session owns which mission, so two sessions do not do the same work.

Default: one local file (~/.claude/state/missions.json). Optional multi-machine mode: set MISSION_REMOTE to an ssh
host name; that host's file is then the truth, each machine keeps a copy for the fast guard check, sends every change
to the host over ssh, and refreshes its copy in the background when it is older than 5 minutes. If the host cannot be
reached, the machine works on its own copy.

A mission has guards (regexes); while a live session owns it, any other session's shell command or file edit that
matches a guard is denied.

CLI:   python mission-board.py list
       python mission-board.py add <id> "<title>" ["<guard regex>" ...]
       python mission-board.py set <id> active|finish|parked|closed     (at most MAX_ACTIVE active)
       python mission-board.py next <id> "<open item>"
       python mission-board.py claim <id> | release <id> [--force]      (run from a Claude session: the hook
                                                                         does the claim, it knows the session id)
Hook:  PreToolUse through dispatch.py; a crash fails open. Test: python3 tests/test_mission_board.py
"""
import json
import os
import re
import shlex
import subprocess
import sys
import time

F = os.environ.get("MISSION_BOARD") or os.path.join(os.path.expanduser("~"), ".claude", "state", "missions.json")
REMOTE = os.environ.get("MISSION_REMOTE", "")  # ssh host name; empty = local file only
SSH = ["ssh", "-o", "BatchMode=yes", "-o",
       "ConnectTimeout=8"]
LEASE_H = 12      # an owner not seen for this long no longer blocks anyone
MAX_ACTIVE = 10   # the finish line: close or park one before an eleventh goes active
STALE_S = 300     # local copy older than this is refreshed in the background
STATES = ("active", "finish", "parked", "closed")
CLAIM = re.compile(r"mission-board\.py[\"']?\s+(claim|release)\s+([\w.-]+)(\s+--force)?")


def load():
    try:
        return json.load(open(F, encoding="utf-8"))
    except FileNotFoundError:
        return {"missions": []}


def save(board):
    os.makedirs(os.path.dirname(F), exist_ok=True)
    with open(F + ".tmp", "w", encoding="utf-8") as f:
        json.dump(board, f, indent=1)
    os.replace(F + ".tmp", F)


def remote(*args, wait=True):
    """Run this script on the remote host. Returns its stdout, or None when it did not answer."""
    cmd = SSH + [REMOTE, "python3 ~/.claude/hooks/mission-board.py " + " ".join(shlex.quote(a) for a in args)]
    if not wait:
        flags = 0x00000008 | 0x08000000 if os.name == "nt" else 0   # detached, no window
        subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=flags)
        return None
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=25)
        return r.stdout if r.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def pull():
    out = remote("dump")
    if out:
        save(json.loads(out))
    return bool(out)


def live(m):
    return bool(m.get("owner")) and time.time() - m.get("seen", 0) < LEASE_H * 3600


def apply(board, op, mid, session, force=False, cwd=""):
    """claim / release / beat on one mission. Returns the mission that refuses it, or None."""
    for m in board["missions"]:
        if m["id"] != mid:
            continue
        mine = m.get("owner") == session
        if op == "claim":
            if live(m) and not mine:
                return m
            m.update(owner=session, seen=time.time(), cwd=cwd)
        elif op == "beat":
            if mine:
                m["seen"] = time.time()
        elif mine or force or not live(m):
            m.update(owner="", seen=0)
        else:
            return m
    return None


def deny(m, what):
    reason = (f"mission-board: {what} belongs to mission '{m['id']}' ({m['title']}), owned by session "
              f"{m['owner'][:8]} (seen {int((time.time() - m['seen']) / 60)} min ago). Do not do that mission's work. "
              "Pick other work, or ask the user; only on their say-so run "
              f"`python ~/.claude/hooks/mission-board.py release {m['id']} --force` and then claim it.")
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                             "permissionDecisionReason": reason}}))


def hook(data):
    session, tin = data.get("session_id"), data.get("tool_input") or {}
    text = " ".join(str(tin.get(k) or "") for k in ("command", "file_path", "notebook_path")).strip()
    if not session or not text:
        return
    c = CLAIM.search(text)
    if c:
        op, mid, force = c.group(1), c.group(2), bool(c.group(3))
        out = remote("apply", op, mid, session, *(["--force"] if force else [])) if REMOTE else None
        if out:                                    # the remote host decided
            res = json.loads(out)
            save(res["board"])
            return deny(res["deny"], f"this {op}") if res["deny"] else None
        board = load()                             # on the host, or it is unreachable
        refused = apply(board, op, mid, session, force, data.get("cwd") or "")
        return deny(refused, f"this {op}") if refused else save(board)
    board, beat = load(), []
    for m in board["missions"]:
        mine = m.get("owner") == session
        if live(m) and not mine and any(re.search(g, text, re.I) for g in m.get("guards", [])):
            return deny(m, "this action")
        if mine and time.time() - m["seen"] > 600:  # heartbeat, at most every 10 min
            m["seen"] = time.time()
            beat.append(m["id"])
    if beat:
        save(board)
        for mid in beat if REMOTE else []:
            remote("apply", "beat", mid, session, wait=False)
    elif REMOTE and os.path.exists(F) and time.time() - os.path.getmtime(F) > STALE_S:
        os.utime(F)                                # one refresh, not one per tool call
        subprocess.Popen([sys.executable, os.path.abspath(__file__), "pull"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=0x00000008 | 0x08000000 if os.name == "nt" else 0)


def cli(a):
    if a[0] == "dump":
        return print(json.dumps(load()))
    if a[0] == "pull":
        return print("pulled" if pull() else "remote host not reachable")
    if a[0] == "apply":                            # a client's hook calls this on the remote host
        # shortcut: no file lock, two claims in the same instant can both win; add a lock if that ever happens
        board = load()
        refused = apply(board, a[1], a[2], a[3], "--force" in a)
        if not refused:
            save(board)
        return print(json.dumps({"deny": refused, "board": board}))
    if REMOTE and a[0] in ("add", "set", "next"):  # changes go to the host, then the copy is refreshed
        if remote(*a) is None:
            sys.exit("refused by the remote host, or it is not reachable: nothing changed")
    if REMOTE and not pull():
        print("(remote host not reachable: showing the local copy)")
    board = load()
    by = {m["id"]: m for m in board["missions"]}
    if not REMOTE and a[0] == "add":
        assert a[1] not in by, "id exists"
        [re.compile(g) for g in a[3:]]             # a bad regex would crash the hook, and a crash fails open
        board["missions"].append({"id": a[1], "title": a[2], "state": "parked", "owner": "", "seen": 0,
                                  "next": "", "guards": a[3:]})
    elif not REMOTE and a[0] == "set":
        assert a[2] in STATES, f"state must be one of {STATES}"
        if a[2] == "active" and by[a[1]]["state"] != "active" and \
                sum(m["state"] == "active" for m in board["missions"]) >= MAX_ACTIVE:
            sys.exit(f"refused: {MAX_ACTIVE} missions are active already. Close or park one first.")
        by[a[1]]["state"] = a[2]
    elif not REMOTE and a[0] == "next":
        by[a[1]]["next"] = a[2]
    if not REMOTE and a[0] in ("add", "set", "next"):
        save(board)
    for m in sorted(board["missions"], key=lambda m: STATES.index(m["state"])):
        if m["state"] == "closed" and "--all" not in a:
            continue
        who = f"{m['owner'][:8]} {int((time.time() - m['seen']) / 60)}m" if live(m) else "-"
        print(f"{m['state']:7} {m['id']:22} {who:14} {m['title']} | next: {m.get('next') or '-'}")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        cli(sys.argv[1:])
    else:
        hook(json.load(sys.stdin))
