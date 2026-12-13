"""hooks/mission-board.py: a session cannot do work that belongs to a mission another live session owns.

Run: python3 tests/test_mission_board.py   (exit 0 = all pass)
"""
import json
import os
import subprocess
import sys
import tempfile

HOOKS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "hooks")
GUARD = os.path.join(HOOKS, "mission-board.py")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, MISSION_BOARD=os.path.join(tmp, "m.json"), MISSION_REMOTE="")  # no remote host in tests

        def cli(*a):
            return subprocess.run([sys.executable, "-S", GUARD, *a], capture_output=True, text=True, env=env)

        def hook(session, command):
            p = {"session_id": session, "tool_name": "Bash", "tool_input": {"command": command}, "cwd": tmp}
            r = subprocess.run([sys.executable, "-S", GUARD], input=json.dumps(p), capture_output=True, text=True,
                               env=env)
            assert r.returncode == 0, r.stderr
            return json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] if r.stdout.strip() else None

        cli("add", "split", "Move services", r"deploy-prod|registration-token")
        claim, runner = "python ~/.claude/hooks/mission-board.py claim split", "cd deploy-prod && ./config.sh"
        checks = [
            ("unowned mission blocks nobody", hook("B", runner), None),
            ("A claims", hook("A", claim), None),
            ("B cannot claim", hook("B", claim), "deny"),
            ("B cannot touch the guarded resource", hook("B", runner), "deny"),
            ("A can", hook("A", runner), None),
            ("B other work is free", hook("B", "ls"), None),
            ("B cannot release", hook("B", "python mission-board.py release split"), "deny"),
            ("A releases", hook("A", "python mission-board.py release split"), None),
            ("then B claims", hook("B", claim), None),
        ]
        remote = lambda *a: json.loads(cli("apply", *a).stdout)["deny"]
        checks += [("remote entry refuses a second owner", bool(remote("claim", "split", "C")), True),
                   ("remote entry lets the owner release", remote("release", "split", "B"), None),
                   ("a bad guard regex is refused at add", cli("add", "bad", "t", "(").returncode != 0, True)]
        for i in range(10):  # MAX_ACTIVE
            cli("add", f"m{i}", "t")
            cli("set", f"m{i}", "active")
        cli("add", "m10", "t")
        checks.append(("an eleventh active mission is refused", cli("set", "m10", "active").returncode, 1))
        fails = [f"{n}: got {g!r}, want {w!r}" for n, g, w in checks if g != w]
    print("\n".join(fails) or f"ok: {len(checks)} checks")
    return fails


def test_mission_board():
    assert not main()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
