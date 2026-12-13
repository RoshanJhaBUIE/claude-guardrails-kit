"""hooks/repo-lease.py: two sessions in one checkout cannot touch each other's uncommitted files.

Run: python3 tests/test_repo_lease.py   (exit 0 = all pass; ~20 s)
"""
import glob
import json
import os
import subprocess
import sys
import tempfile
import time

HOOKS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "hooks")
GUARD, DISPATCH = os.path.join(HOOKS, "repo-lease.py"), os.path.join(HOOKS, "dispatch.py")


def main():
    fails = []
    with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as tmp:  # the guard skips the system Temp
        tmp = tmp.replace("\\", "/")
        repo, state = tmp + "/repo", tmp + "/state"
        env = dict(os.environ, REPO_LEASE_DIR=state)
        git = lambda *a: subprocess.run(["git", "-C", repo, *a], capture_output=True, check=True)
        os.makedirs(repo + "/ign")
        subprocess.run(["git", "init", "-q", "-b", "main", repo], check=True)
        git("config", "user.email", "test"); git("config", "user.name", "t")
        for f, body in (("a.txt", "a"), ("b.txt", "b"), (".gitignore", "ign/\n")):
            open(f"{repo}/{f}", "w").write(body)
        git("add", "."); git("commit", "-qm", "init")
        git("worktree", "add", "-q", tmp + "/wt", "-b", "side")

        def hook(session, tool, tin, cwd=repo, script=GUARD):
            payload = {"session_id": session, "tool_name": tool, "tool_input": tin, "cwd": cwd,
                       "hook_event_name": "PreToolUse"}
            r = subprocess.run([sys.executable, "-S", script], input=json.dumps(payload), capture_output=True,
                               text=True, env=env, timeout=30)
            if r.returncode:
                return f"exit {r.returncode}: {r.stderr[-300:]}"
            return json.loads(r.stdout)["hookSpecificOutput"].get("permissionDecision") if r.stdout.strip() else None

        def check(label, got, want):
            if got != want:
                fails.append(f"{label}: want {want} got {got}")

        def age(path_part, seconds):
            for f in glob.glob(state + "/*.json"):
                lease = json.load(open(f))
                if lease["path"].endswith(path_part):
                    lease["t"] = time.time() - seconds
                    json.dump(lease, open(f, "w"))

        edit = lambda s, f: hook(s, "Edit", {"file_path": f"{repo}/{f}"})
        sh = lambda s, c, cwd=repo: hook(s, "Bash", {"command": c}, cwd)

        check("A edits a.txt", edit("A", "a.txt"), None)
        open(repo + "/a.txt", "w").write("a changed by A")
        check("B edits A's dirty a.txt", edit("B", "a.txt"), "deny")
        check("B edits b.txt", edit("B", "b.txt"), None)
        check("A edits own a.txt again", edit("A", "a.txt"), None)
        check("B git stash", sh("B", "git stash"), "deny")
        check("B git stash list", sh("B", "git stash list"), None)
        check("B git add -A", sh("B", "git add -A"), "deny")
        check("B git add b.txt", sh("B", "git add b.txt"), None)
        check("B git add a.txt", sh("B", "git add a.txt"), "deny")
        check("B git commit -am", sh("B", 'git commit -am "x"'), "deny")
        check("B git commit -m", sh("B", 'git commit -m "x"'), None)
        check("B cd && git checkout", sh("B", f"cd {repo} && git checkout main", cwd=tmp), "deny")
        check("B git -C reset --hard", sh("B", f'git -C "{repo}" reset --hard', cwd=tmp), "deny")
        if os.name == "nt":
            msys = "/" + repo[0].lower() + repo[2:]  # C:/x/y -> /c/x/y
            check("B cd /c/... && git stash", sh("B", f"cd {msys} && git stash", cwd=tmp), "deny")
        check("A git stash (own lease)", sh("A", "git stash list && git status"), None)
        check("B edits in its worktree", hook("B", "Write", {"file_path": tmp + "/wt/a.txt"}), None)
        check("no session id", hook("", "Edit", {"file_path": f"{repo}/a.txt"}), None)
        check("through dispatch", hook("B", "Edit", {"file_path": f"{repo}/a.txt"}, script=DISPATCH), "deny")

        check("A writes ignored ign/x.txt", hook("A", "Write", {"file_path": f"{repo}/ign/x.txt"}), None)
        open(repo + "/ign/x.txt", "w").write("x")
        check("B edits fresh ignored file", edit("B", "ign/x.txt"), "deny")
        age("ign/x.txt", 31 * 60)
        check("B edits ignored file after 31 min", edit("B", "ign/x.txt"), None)

        git("commit", "-qam", "A commits a.txt")
        check("B edits a.txt after A committed", edit("B", "a.txt"), None)
        open(repo + "/a.txt", "w").write("a changed by B")
        check("A edits B's dirty a.txt", edit("A", "a.txt"), "deny")
        age("a.txt", 5 * 3600)
        check("A edits after B's lease went stale", edit("A", "a.txt"), None)
    for f in fails:
        print("FAIL", f)
    print(f"{'all' if not fails else len(fails)} {'pass' if not fails else 'failed'}")
    return fails


def test_repo_lease():
    assert not main()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
