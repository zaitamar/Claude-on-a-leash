"""
Protected-path + dangerous-command detection for the self-protection hook.

Answers "is this path / this shell command something an agent must not touch
without authorization?" — the WHAT-is-protected layer. The WHO-may-authorize
layer (single-use signature tokens) lives in authz.py.

All protected paths come from leash.toml `core.protected_paths` plus the auth
state files; nothing is hardcoded to a specific user or machine.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

try:
    from lib import config
except ImportError:
    import config  # type: ignore[no-redef]

HOME = Path(os.path.expanduser("~"))
STATE_DIR = HOME / ".claude" / "state"
SECRET_PATH = STATE_DIR / "gate_secret.key"

# State files that must be tamper-protected alongside user-configured paths.
_STATE_PROTECTED = [
    SECRET_PATH,
    STATE_DIR / "hook_manifest.json",
    STATE_DIR / "gate_log.jsonl",
    STATE_DIR / "gate_log_anchor.json",
    # Authorization state. The agent must not write these via a tool. They change
    # legitimately IN-PROCESS (not via Edit/Write), so they are WRITE-guarded here
    # but deliberately NOT in the integrity manifest (which would churn). The
    # replay defense proper is authz.py's consumed-nonce ledger.
    STATE_DIR / "authz_pending.json",
    STATE_DIR / "authz_consumed.json",
]

# NOTE: the old symmetric daily-token model (today_token/auth_valid) was REMOVED.
# It was defeatable by an agent that can read gate_secret.key and recompute the
# HMAC. Authorization now lives in authz.py (asymmetric, single-use signatures);
# token extraction is authz.extract_token.


def protected_paths() -> list[Path]:
    return [*config.protected_paths(), *_STATE_PROTECTED]


def _is_git_hook_protected(rp: Path) -> bool:
    """Cover <repo>/.git/hooks/pre-commit* and worktree equivalents — layer-2
    commit hooks gate commits, so they carry the same trust level as ~/.claude/hooks."""
    if not rp.name.startswith("pre-commit"):
        return False
    parts = [pt.lower() for pt in rp.parts]
    if "hooks" not in parts or ".git" not in parts:
        return False
    hi = parts.index("hooks")
    if hi == 0:
        return False
    return parts[hi - 1] == ".git" or (hi >= 2 and ".git" in parts[:hi])


def is_path_protected(p: Path) -> bool:
    """True if p is (under) any configured protected path or a protected git hook."""
    try:
        rp = p.resolve()
    except OSError:
        rp = p
    for protected in protected_paths():
        try:
            pr = protected.resolve()
        except OSError:
            pr = protected
        if rp == pr:
            return True
        try:
            rp.relative_to(pr)
            return True
        except ValueError:
            continue
    return _is_git_hook_protected(rp)


def _protected_substrings() -> list[str]:
    """Normalized (forward-slash) path fragments used to spot protected paths
    inside a shell command string. Derived from config — no hardcoded machine."""
    subs: set[str] = set()
    home = str(HOME).replace("\\", "/").rstrip("/")
    for p in protected_paths():
        ap = str(p).replace("\\", "/")
        subs.add(ap)
        # Also add the tail relative to home (e.g. ".claude/hooks") to catch
        # commands that reference the path relatively.
        if ap.startswith(home + "/"):
            subs.add(ap[len(home) + 1 :])
    return [s for s in subs if s]


# Mutating verbs (bash + PowerShell) that, near a protected path, indicate a write.
_MUTATE_RE = re.compile(
    r"""(?:
        \b(?:rm|mv|cp|chmod|chown|del|erase|move|copy)\b
        | \battrib\s+[+\-][a-z]
        | \bsed\s+.*-i\b
        | \btee\b
        | \b(?:Set-Content|Out-File|Remove-Item|Move-Item|Copy-Item|Rename-Item|
              New-Item|Add-Content|Clear-Content|Set-ItemProperty)\b
        | \[(?:System\.)?IO\.(?:File|Directory)\]::\w+
    )""",
    re.IGNORECASE | re.VERBOSE,
)


def bash_strips_readonly_protected(cmd: str) -> tuple[bool, str]:
    """Detect removal of the read-only lock on a protected path — UNCONDITIONALLY
    blocked (no auth override). Stripping the lock is a defense-in-depth bypass;
    the user does it manually in a terminal, never Claude.

    Covers `attrib -R` (Windows) and `chmod` granting write (Linux/macOS)."""
    if not cmd:
        return False, ""
    cmd_norm = cmd.replace("\\", "/")
    strips = (
        bool(re.search(r"\battrib\b[^|;&]*\s-[rR]\b", cmd_norm, re.IGNORECASE))
        # chmod granting owner write in ANY form: +w, a+rwx, u=rw, +rwx
        # (audit finding H8: the old `[ugoa]*\+w` missed +rwx / = forms).
        or bool(re.search(r"\bchmod\b[^|;&]*[+=][a-z]*w", cmd_norm, re.IGNORECASE))
        # ...or an octal mode whose OWNER digit allows write (2,3,6,7).
        or bool(re.search(r"\bchmod\b[^|;&]*\b0?[0-7]*[2367][0-7]{2}\b", cmd_norm))
        # PowerShell clearing the read-only attribute.
        or bool(re.search(r"IsReadOnly['\"]?\s*[,=]\s*\$?false", cmd_norm, re.IGNORECASE))
        or bool(re.search(r"-Name\s+IsReadOnly\b[^|;&]*\$false", cmd_norm, re.IGNORECASE))
    )
    if not strips:
        return False, ""
    for sub in _protected_substrings():
        if sub in cmd_norm:
            return True, f"unlock on protected path ({sub})"
    return False, ""


# Interpreter one-liners / file tools that can WRITE without a shell mutate-verb.
# An agent can overwrite a protected file with `python -c "open(p,'w').write('')"`,
# `truncate`, `dd of=`, `install`, or `node -e` — none of which _MUTATE_RE catches
# (audit finding C3). Conservative by design: reaching a protected path via an
# interpreter is treated as a mutation attempt (a bash guard is a tripwire, not
# the wall — real integrity is the Edit/Write path + tamper lock).
_INTERP_WRITE = re.compile(
    r"(?:\b(?:python[0-9.]*|perl|ruby|node|php|pwsh|powershell)\b[^|;&\n]*\s-(?:c|e|Command)\b"
    r"|\btruncate\b|\bdd\b[^|;&\n]*\bof=|\binstall\b\s)",
    re.IGNORECASE,
)


def bash_targets_protected(cmd: str) -> tuple[bool, str]:
    """Heuristic: does the shell command mutate (or reach via an interpreter) any
    protected path? Returns (is_protected, matched_fragment)."""
    if not cmd:
        return False, ""
    cmd_norm = cmd.replace("\\", "/")

    # Layer-2 commit-hook protection: mutation of any .git/hooks/pre-commit* file.
    git_hook_re = re.compile(r"\.git/(worktrees/[^/]+/)?hooks/pre-commit[\w.-]*")
    m = git_hook_re.search(cmd_norm)
    if m and (_MUTATE_RE.search(cmd) or _INTERP_WRITE.search(cmd) or any(
        tok in cmd_norm for tok in (">", ">>", "echo ")
    )):
        return True, m.group(0)

    for sub in _protected_substrings():
        if sub in cmd_norm:
            if _MUTATE_RE.search(cmd) or _INTERP_WRITE.search(cmd):
                return True, sub
            if re.search(r">\s*['\"]?[^'\"\s]*" + re.escape(sub), cmd_norm, re.IGNORECASE):
                return True, sub
    return False, ""


# --- git HEAD / history-rewrite guard -----------------------------------------
# Silently moving/rewriting HEAD can forge the ground truth other checks trust,
# so protect-self requires [HOOK-UPDATE-AUTH] for any of these.
_HEAD_REWRITE = [
    (r"\bgit\b[^\n;&|]*\breset\b[^\n;&|]*(?:--hard|--soft|--mixed|--keep|--merge)", "git reset --<mode>"),
    (r"\bgit\b[^\n;&|]*\breset\b[^\n;&|]*(?:HEAD[~^]|@\{|\b[0-9a-fA-F]{7,40}\b)", "git reset <commit-ish>"),
    (r"\bgit\b[^\n;&|]*\bcommit\b[^\n;&|]*--amend", "git commit --amend"),
    (r"\bgit\b[^\n;&|]*\brebase\b(?![^\n;&|]*(?:--abort|--quit))", "git rebase (rewrite)"),
    (r"\bgit\b[^\n;&|]*\bbranch\b[^\n;&|]*(?:\s-f\b|--force|\s-D\b)", "git branch -f/-D"),
    (r"\bgit\b[^\n;&|]*\b(?:checkout|switch)\b[^\n;&|]*(?:\s-B\b|\s-C\b)", "git checkout -B / switch -C"),
    (r"\bgit\b[^\n;&|]*\bupdate-ref\b", "git update-ref"),
    (r"\bgit\b[^\n;&|]*\bsymbolic-ref\b[^\n;&|]*\bHEAD\b", "git symbolic-ref HEAD"),
    (r"\bgit\b[^\n;&|]*\breflog\b[^\n;&|]*(?:expire|delete)", "git reflog expire/delete"),
    (r"\bgit\b[^\n;&|]*\bfilter-branch\b", "git filter-branch"),
    (r"\bgit\b[^\n;&|]*\bfilter-repo\b", "git filter-repo"),
    (r"\bgit\b[^\n;&|]*\bpush\b[^\n;&|]*(?:--force\b|\s-f\b|--force-with-lease)", "git push --force"),
    (r"\bgit\b[^\n;&|]*\bgc\b[^\n;&|]*--prune", "git gc --prune"),
]
_HEAD_REWRITE_COMPILED = [(re.compile(p, re.IGNORECASE), lbl) for p, lbl in _HEAD_REWRITE]


def git_head_rewrite(cmd: str) -> tuple[bool, str]:
    """Return (True, label) if cmd moves/rewrites git HEAD or history."""
    if not cmd or "git" not in cmd:
        return False, ""
    for rx, lbl in _HEAD_REWRITE_COMPILED:
        if rx.search(cmd):
            return True, lbl
    return False, ""
