"""PreToolUse guard for secrets and protected files. Rules: policy/rules.json "secrets", "protected_files".

Secrets:
  deny -> Read/Grep of .env*, *.env, *.pem, id_rsa ... (what counts is set by file_regex; examples allowed)
  deny -> shell readers (cat, type, Get-Content, grep, open(), ...) of those files
  deny -> printing a secret env var (echo $X_API_KEY, $env:..._SECRET) or dumping the whole environment
  ask  -> Write/Edit of a secret file
Protected files (Edit/Write/MultiEdit/NotebookEdit and shell writes):
  rule decision (deny/ask); rules with 'watch' fire only when matching lines change.
"""
import os
import re

from policy import FILE_TOOLS, I, SHELL_TOOLS, active, norm_path, run, segments


def secret_files(text, s):
    return [f for f in re.findall(s["file_regex"], text, I) if not re.search(s["file_allow_regex"], f, I)]


def is_secret_path(path, s):
    return bool(path) and bool(secret_files(" " + os.path.basename(norm_path(path)), s))


def check_shell_secrets(cmd, s):
    secret_var = rf"(\$(env:)?\{{?{s['env_var_regex']}\b|environ(\.get)?\s*[\[(]\s*['\"]{s['env_var_regex']}|getenv\s*\(\s*['\"]{s['env_var_regex']})"
    for seg in segments(cmd):
        if re.search(s["env_dump_regex"], seg, I):
            return "deny", "dump of all environment variables (may print secrets)"
        if re.search(s["printer_regex"], seg, I) and (re.search(secret_var, seg)
                                                      or re.search(rf"\bprintenv\s+{s['env_var_regex']}", seg)):
            return "deny", "prints a secret environment variable"
        if re.search(s["reader_regex"], seg, I) and secret_files(seg, s):
            return "deny", (f"reads secret file {secret_files(seg, s)[0]}. Load secrets "
                            "through your secret manager or the process environment instead")
    return None


def changed_lines(old, new, watch):
    pick = lambda t: sorted(l.strip() for l in (t or "").splitlines() if re.search(watch, l, I))
    return pick(old) != pick(new)


def edit_pairs(name, tin):
    """(old, new) text pairs a file tool would change. Write compares with the file on disk."""
    if name == "Edit":
        return [(tin.get("old_string"), tin.get("new_string"))]
    if name == "MultiEdit":
        return [(e.get("old_string"), e.get("new_string")) for e in tin.get("edits") or []]
    if name == "NotebookEdit":
        return [("", tin.get("new_source"))]
    path = tin.get("file_path") or ""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            old = f.read()
    except OSError:
        old = ""
    return [(old, tin.get("content"))]


def protected(rules):
    """Protected-file rules that have not expired ('until')."""
    return [r for r in rules["protected_files"]["rules"] if active(r)]


def check_file_tool(name, tin, rules):
    path = norm_path(tin.get("file_path") or tin.get("notebook_path"))
    if is_secret_path(path, rules["secrets"]) and not any(
            re.search(r["path"], path, I) for r in protected(rules)):
        return "ask", f"writes secret file {os.path.basename(path)}"
    for r in protected(rules):
        if not re.search(r["path"], path, I):
            continue
        if "watch" in r and not any(changed_lines(o, n, r["watch"]) for o, n in edit_pairs(name, tin)):
            continue
        return r["decision"], f"{r['reason']} ({os.path.basename(path)})"
    return None


def check_shell_writes(cmd, rules):
    p = rules["protected_files"]
    for seg in segments(cmd):
        seg = re.sub(r"\d?>&\d|\d?>\s*(/dev/null|\$null|nul)", " ", seg, flags=I)
        if not re.search(p["shell_write_regex"], seg, I):
            continue
        hits = [r for r in protected(rules) if re.search(r["path"].replace("$", r"(?=[\s'\"]|$)"), norm_path(seg), I)]
        if hits:
            r = next((h for h in hits if h["decision"] == "deny"), hits[0])
            return r["decision"], f"shell write: {r['reason']}"
    return None


def check(name, tin, rules):
    s = rules["secrets"]
    if name in ("Read", "Grep"):
        if any(is_secret_path(tin.get(k), s) for k in ("file_path", "path", "glob")):
            return "deny", "reads a secret file"
    if name in FILE_TOOLS:
        return check_file_tool(name, tin, rules)
    if name in SHELL_TOOLS:
        cmd = tin.get("command") or ""
        return check_shell_secrets(cmd, s) or check_shell_writes(cmd, rules)
    return None


if __name__ == "__main__":
    run("file-guard", check)
