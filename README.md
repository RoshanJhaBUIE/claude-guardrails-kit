# claude-guardrails-kit

PreToolUse guardrails for Claude Code. Python 3.10+, standard library only.

- **One dispatcher** (`hooks/dispatch.py`) runs every guard in a single Python process, so many guards cost one process start per tool call.
- **JSON policy** (`policy/rules.json`): secret files, protected files, expiring rules. No code edits to change a rule.
- **Secret-file guard** (`file-guard.py`): blocks Read/Grep/shell reads of `.env`, `*.pem`, `id_rsa` and similar, and printing of secret environment variables.
- **Destructive-shell guard** (`bash-guard.py`): denies recursive delete of `/`, `~` or a drive root; asks before force push, `reset --hard`, `git clean`, process kills.
- **Mission board** (`mission-board.py`): one file says which session owns which piece of work. Another session that touches it is denied.
- **Repo lease** (`repo-lease.py`): a session that edits a file in a shared checkout holds a lease on it while it is uncommitted. Other sessions cannot edit or stage that file, or run `stash`, `checkout`, `reset --hard`, `add -A` and similar, until it is committed.

## Why

These are failures from running many agent sessions at once: a session reads a `.env` and prints a key; a session runs `git stash` or `git checkout` in a checkout where another session has uncommitted edits and destroys them; two sessions do the same job; a session edits its own policy file to get past a block. Each guard answers one of these.

## Install

```sh
mkdir -p ~/.claude/hooks ~/.claude/policy
cp hooks/*.py ~/.claude/hooks/
cp policy/rules.example.json ~/.claude/policy/rules.json   # then edit
```

Merge `settings.example.json` into `~/.claude/settings.json` (add its entry to `hooks.PreToolUse`). Restart Claude Code. The matcher in that file must equal `dispatch.MATCHER`; a test checks it.

To add a guard: write a script that reads the hook JSON on stdin and prints a `permissionDecision`, then add it to `GUARDS` in `dispatch.py`.

## A rule

In `policy/rules.json`, under `protected_files.rules`:

```json
{"path": "[/\\\\]migrations[/\\\\]", "decision": "deny", "until": "2030-01-31",
 "reason": "migrations are frozen until the release is out"}
```

- `path`: regex on the file path (slashes normalised to `/`).
- `decision`: `deny` or `ask`.
- `watch` (optional): fire only when a line matching this regex changes.
- `until` (optional): inclusive ISO date; the rule is ignored after it.

`secrets` holds the regexes for secret file names, shell readers and secret environment variables. `rules.example.json` has working examples of each.

## How decisions combine

Every guard whose matcher fits the tool runs. The strictest answer wins: **deny > ask > allow**. A guard with no opinion prints nothing. `ask` shows the user a confirmation; `deny` blocks the call and the reason goes back to Claude.

A blocking guard that crashes makes the dispatcher exit 2, which Claude Code treats as a block (fail closed). `repo-lease` and `mission-board` fail open on purpose: a bug there must not stop all work.

## Mission board

```sh
python3 ~/.claude/hooks/mission-board.py add deploy "Ship v2" "deploy-prod|release\.sh"
python3 ~/.claude/hooks/mission-board.py claim deploy    # run from a Claude session
python3 ~/.claude/hooks/mission-board.py list
```

While a live session owns `deploy`, any other session whose command or file path matches the guard regex is denied. Ownership expires after 12 hours without activity. `MISSION_BOARD` moves the state file. Optional: `MISSION_REMOTE=<ssh host>` keeps the truth on one host for several machines.

## Tests

```sh
POLICY_FILE=policy/rules.example.json python3 -m pytest -q tests
# or, without pytest, run each file: python3 tests/test_dispatch.py
```

The tests need `git`; the repo-lease test takes a few seconds.

## Limits

Hooks are a guardrail, not a sandbox. The checks are regexes on command text: a determined actor can get past them (`python -c`, base64, a script file that reads the secret, a symlink). Use them to stop honest mistakes by an agent, and keep real secrets and real permissions out of reach with OS-level controls. Repo lease does not see file writes made through the shell (`sed -i`, redirects). The mission board and repo lease trust the `session_id` Claude Code passes in.

## License

MIT.
