"""hooks/dispatch.py: decisions of the shipped guards through the dispatcher, strictest wins, crashes block.

Run: python3 tests/test_dispatch.py   or   python3 -m pytest -q tests   (exit 0 = all pass)
Uses policy/rules.example.json unless POLICY_FILE is set.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HOOKS = os.path.join(ROOT, "hooks")
os.environ.setdefault("POLICY_FILE", os.path.join(ROOT, "policy", "rules.example.json"))
sys.path.insert(0, HOOKS)
import dispatch  # noqa: E402

DISPATCH = os.path.join(HOOKS, "dispatch.py")


def run(tool, tin, env=None):
    payload = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tin}
    r = subprocess.run([sys.executable, "-S", DISPATCH], input=json.dumps(payload), capture_output=True, text=True,
                       env=env or dict(os.environ), timeout=30)
    if r.returncode:
        return f"exit {r.returncode}"
    return json.loads(r.stdout)["hookSpecificOutput"].get("permissionDecision", "hint") if r.stdout.strip() else None


def main():
    fails = []
    check = lambda label, got, want: fails.append(f"{label}: want {want} got {got}") if got not in want else None

    # settings.example.json calls dispatch once, with the union of the guard matchers
    s = json.load(open(os.path.join(ROOT, "settings.example.json"), encoding="utf-8"))
    entry = [e for e in s["hooks"]["PreToolUse"] if "dispatch.py" in json.dumps(e["hooks"])]
    check("settings matcher", entry and entry[0]["matcher"], [dispatch.MATCHER])

    # matcher semantics
    check("exact names", [dispatch.matches("Bash|PowerShell", t) for t in ("Bash", "BashX", "PowerShell")], [[True, False, True]])
    check("comma list", [dispatch.matches("Bash, PowerShell", t) for t in ("PowerShell", "Bash, PowerShell")], [[True, False]])
    check("regex unanchored", dispatch.matches("Bash|Web.*", "mcp__x__BashRun"), [True])
    check("regex", [dispatch.matches("mcp__(?!ui_).*", t) for t in ("mcp__srv__create", "mcp__ui_x__y")], [[True, False]])

    # bash-guard
    check("rm -rf root", run("Bash", {"command": "rm -rf /"}), ["deny"])
    check("rm -rf home", run("Bash", {"command": "rm -rf ~"}), ["deny"])
    check("rm -rf $HOME", run("Bash", {"command": "rm -rf $HOME"}), ["deny"])
    check("rm -rf subfolder", run("Bash", {"command": "rm -rf build"}), [None])
    check("force push", run("Bash", {"command": "git push --force origin main"}), ["ask"])
    check("reset --hard", run("Bash", {"command": "git reset --hard HEAD~1"}), ["ask"])
    check("kill -9", run("Bash", {"command": "kill -9 1234"}), ["ask"])

    # file-guard: secrets
    check("read .env", run("Read", {"file_path": "/work/app/.env"}), ["deny"])
    check("read .env.production", run("Read", {"file_path": "/work/app/.env.production"}), ["deny"])
    check("read .env.example", run("Read", {"file_path": "/work/app/.env.example"}), [None])
    check("grep pem", run("Grep", {"pattern": "x", "path": "/work/app/server.pem"}), ["deny"])
    check("read id_rsa", run("Read", {"file_path": "/home/u/.ssh/id_rsa"}), ["deny"])
    check("read id_rsa.pub", run("Read", {"file_path": "/home/u/.ssh/id_rsa.pub"}), [None])
    check("cat .env", run("Bash", {"command": "cat .env"}), ["deny"])
    check("echo secret var", run("Bash", {"command": "echo $MY_API_KEY"}), ["deny"])
    check("env dump", run("Bash", {"command": "printenv"}), ["deny"])
    check("write .env", run("Write", {"file_path": "/work/app/.env", "content": "A=1"}), ["ask"])

    # file-guard: protected files, watch and until
    check("edit policy file", run("Edit", {"file_path": "/home/u/.claude/policy/rules.json", "old_string": "a", "new_string": "b"}), ["deny"])
    check("shell write policy", run("Bash", {"command": "sed -i s/a/b/ ~/.claude/policy/rules.json"}), ["deny"])
    check("edit a hook", run("Edit", {"file_path": "/home/u/.claude/hooks/file-guard.py", "old_string": "a", "new_string": "b"}), ["ask"])
    wf = "/work/app/.github/workflows/ci.yml"
    check("watch: unrelated line", run("Edit", {"file_path": wf, "old_string": "name: a", "new_string": "name: b"}), [None])
    check("watch: permissions line", run("Edit", {"file_path": wf, "old_string": "x", "new_string": "permissions: write-all"}), ["ask"])
    mig = {"file_path": "/work/app/migrations/001.sql", "old_string": "a", "new_string": "b"}
    check("until: before expiry", run("Edit", mig, dict(os.environ, POLICY_TODAY="2030-01-31")), ["deny"])
    check("until: after expiry", run("Edit", mig, dict(os.environ, POLICY_TODAY="2030-02-01")), [None])

    # strictest wins
    check("ask+deny", run("Bash", {"command": "git reset --hard; cat .env"}), ["deny"])
    check("quiet", run("Bash", {"command": "git status"}), [None])
    check("unmatched tool", run("TaskUpdate", {"x": 1}), [None])
    # a crashing blocking guard still blocks (missing rules file -> policy.rules() raises)
    check("crash blocks", run("Bash", {"command": "git status"}, dict(os.environ, POLICY_FILE="/nonexistent/rules.json")), ["exit 2"])
    return fails


def test_dispatch():
    assert not main()


if __name__ == "__main__":
    f = main()
    print("\n".join("FAIL " + x for x in f) or "dispatch: all passed")
    sys.exit(1 if f else 0)
