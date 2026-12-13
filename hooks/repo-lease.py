"""PreToolUse guard (in dispatch.py, non-blocking): file leases in shared git checkouts.

Many sessions work in the same main checkouts (your main project clones, ~/.claude, ...). Editing a file takes a
lease on it. Another session may not edit that file, stage it, or run a git command that rewrites the working
tree (stash, checkout, switch, reset --hard, merge, pull, add -A, commit -a, ...) while the file still has
uncommitted changes and the lease is under LEASE_HOURS old. Linked worktrees (.git is a file) are isolated and
skipped. CLI: repo-lease.py release <file>  (only on the user's say-so) | repo-lease.py list
"""
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time

STATE = os.environ.get("REPO_LEASE_DIR") or os.path.join(os.path.expanduser("~"), ".claude", "state", "repo-leases")
LEASE_HOURS = 4
IGNORED_MIN = 30
SKIP = ("/.claude/projects/", "/appdata/local/temp/")  # memory and scratchpads: every session writes there
TREE_OPS = {"stash", "checkout", "switch", "restore", "clean", "merge", "rebase", "pull", "cherry-pick", "revert", "am"}
SAFE_STASH = {"list", "show"}


def norm(p):
    return os.path.normcase(os.path.abspath(p)).replace("\\", "/")


def repo_of(path):
    """Main-checkout root holding path, or None (no repo, or a linked worktree whose .git is a file)."""
    d = os.path.dirname(norm(path)) if not os.path.isdir(path) else norm(path)
    while True:
        g = os.path.join(d, ".git")
        if os.path.exists(g):
            return d if os.path.isdir(g) else None
        up = os.path.dirname(d)
        if up == d:
            return None
        d = up


def lease_file(path):
    return os.path.join(STATE, hashlib.sha1(norm(path).encode()).hexdigest() + ".json")


def dirty(repo, paths):
    """{path: status} for paths with uncommitted changes in repo; git-ignored files come back as '!!'."""
    rels = [os.path.relpath(p, repo).replace("\\", "/") for p in paths]
    r = subprocess.run(["git", "-C", repo, "status", "--porcelain", "-z", "--untracked-files=all", "--ignored",
                        "--", *rels], capture_output=True, text=True, timeout=5)
    return {norm(os.path.join(repo, e[3:])): e[:2] for e in r.stdout.split("\0") if len(e) > 3}


def foreign(session, repo, paths=None):
    """{path: lease} held by other sessions in repo, fresh and still uncommitted. paths=None: the whole repo."""
    found = {}
    if paths is None:
        try:
            names = os.listdir(STATE)
        except OSError:
            return {}
        for n in names:
            try:
                lease = json.load(open(os.path.join(STATE, n), encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if time.time() - lease.get("t", 0) > LEASE_HOURS * 3600:
                try:
                    os.remove(os.path.join(STATE, n))  # stale: prune
                except OSError:
                    pass
                continue
            if lease.get("repo") == repo and lease.get("session") != session:
                found[lease["path"]] = lease
    else:
        for p in paths:
            try:
                lease = json.load(open(lease_file(p), encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if lease.get("session") != session and time.time() - lease.get("t", 0) <= LEASE_HOURS * 3600:
                found[norm(p)] = lease
    if not found:
        return {}
    st = dirty(repo, list(found))
    # ignored files never get committed, so they are held only for IGNORED_MIN after the owner's last edit
    return {p: l for p, l in found.items()
            if p in st and (st[p] != "!!" or time.time() - l["t"] <= IGNORED_MIN * 60)}


def take(session, repo, path):
    os.makedirs(STATE, exist_ok=True)
    tmp = lease_file(path) + f".{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"session": session, "repo": repo, "path": norm(path), "t": time.time()}, f)
    os.replace(tmp, lease_file(path))  # shortcut: two sessions taking the same free file in one instant: last wins


def deny(held, what):
    lines = [f"  {p}  (session {l['session'][:8]}, last edit {int((time.time() - l['t']) / 60)} min ago)"
             for p, l in list(held.items())[:8]]
    reason = (f"repo-lease: {what} would touch uncommitted work of another live session:\n" + "\n".join(lines) +
              "\nDo not overwrite, stage, stash or discard it. Edit other files, wait until that session commits, or "
              "work in your own worktree (`git worktree add ../<name>`). If that session is finished, ask the user; only on their say-so run "
              "`python ~/.claude/hooks/repo-lease.py release <file>`.")
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                             "permissionDecisionReason": reason}}))


def git_calls(cmd, cwd):
    """(git cwd, subcommand, args) per git call in a shell command. Follows `cd X` and `git -C X`."""
    to = lambda base, p: os.path.join(base, os.path.expanduser(re.sub(r"^/([a-zA-Z])/", r"\1:/", p)))  # Git Bash /c/
    for seg in re.split(r"&&|\|\||;|\||\n", cmd):
        try:
            toks = [t.strip("'\"") for t in shlex.split(seg, posix=False)]
        except ValueError:
            toks = seg.split()
        if len(toks) >= 2 and toks[0] in ("cd", "Set-Location", "pushd"):
            cwd = to(cwd, toks[1])
            continue
        if not toks or os.path.basename(toks[0]).lower() not in ("git", "git.exe"):
            continue
        gcwd, i = cwd, 1
        while i < len(toks) and toks[i].startswith("-"):
            if toks[i] in ("-C", "-c") and i + 1 < len(toks):
                if toks[i] == "-C":
                    gcwd = to(gcwd, toks[i + 1])
                i += 1
            i += 1
        if i < len(toks):
            yield gcwd, toks[i], toks[i + 1:]


def check_git(session, gcwd, sub, args):
    repo = repo_of(gcwd if os.path.isdir(gcwd) else os.path.dirname(gcwd))
    if not repo:
        return
    paths = [norm(os.path.join(gcwd, a)) for a in args if not a.startswith("-") and a not in (".", ":/")]
    whole = (sub in TREE_OPS and not (sub == "stash" and args[:1] and args[0] in SAFE_STASH)
             or sub == "reset" and any(a in ("--hard", "--merge", "--keep") for a in args)
             or sub == "add" and (not paths or any(a in ("-A", "--all", "-u", "--update", ".", ":/") for a in args))
             or sub == "commit" and any(re.fullmatch(r"-[a-zA-Z]*a[a-zA-Z]*|--all", a) for a in args))
    if whole:
        held = foreign(session, repo)
        if held:
            return deny(held, f"`git {sub}` in {repo}") or True
    elif sub in ("add", "commit", "rm", "mv") and paths:
        held = foreign(session, repo, [p for p in paths if not os.path.isdir(p)])
        if held:
            return deny(held, f"`git {sub}`") or True


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "release":
        os.remove(lease_file(sys.argv[2]))
        return print("released", norm(sys.argv[2]))
    if len(sys.argv) > 1 and sys.argv[1] == "list":
        for n in sorted(os.listdir(STATE)) if os.path.isdir(STATE) else []:
            l = json.load(open(os.path.join(STATE, n), encoding="utf-8"))
            print(l["session"][:8], int((time.time() - l["t"]) / 60), "min", l["path"])
        return
    data = json.load(sys.stdin)
    session, tool, tin = data.get("session_id"), data.get("tool_name"), data.get("tool_input") or {}
    if not session:
        return
    if tool in ("Bash", "PowerShell"):
        for gcwd, sub, args in git_calls(tin.get("command") or "", data.get("cwd") or os.getcwd()):
            if check_git(session, gcwd, sub, args):
                return
        return  # shortcut: file writes through the shell (sed -i, Set-Content) are not leased
    path = tin.get("file_path") or tin.get("notebook_path")
    if not path or any(s in norm(path) + "/" for s in SKIP):
        return
    repo = repo_of(path)
    if not repo:
        return
    held = foreign(session, repo, [path])
    if held:
        return deny(held, f"editing {norm(path)}")
    take(session, repo, path)


if __name__ == "__main__":
    main()
