#!/usr/bin/env python3
"""
Block dangerous shell operations before they run.

PreToolUse hook on Bash / PowerShell. Matches the command against a table of
known-destructive patterns. CRITICAL patterns are never inline-overridable;
HIGH patterns clear with an explicit reasoned token.

Fail posture: FAIL CLOSED — an internal error blocks (a broken safety check must
not silently pass).

Bypass (HIGH only): put `[BASH-DANGER-OK: <reason 10+ chars>]` in the command,
or a `# SAFE: <reason>` comment.

Protected branches for force-push detection come from leash.toml
`guards.protected_branches` — nothing is hardcoded to a project.
"""
from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_BOX = "=" * 64
# Imports are wrapped so a broken/missing lib fails CLOSED (exit 2). Unguarded at
# module top, an import error exits 1 — which Claude Code treats as NON-blocking,
# letting the dangerous command through (audit finding M2).
try:
    from lib import config, hookio
except Exception as e:  # noqa: BLE001
    print(f"\n{_BOX}\nBASH GUARD — fail-closed: lib import failed\n{e}\n{_BOX}", file=sys.stderr)
    raise SystemExit(2) from e

try:
    from lib import evidence  # optional — evidence logging is best-effort here
except ImportError:  # pragma: no cover
    evidence = None  # type: ignore[assignment]

BYPASS_RE = re.compile(r"\[BASH-DANGER-OK:\s*([^\]]{10,})\]", re.IGNORECASE)


def _force_push_re() -> re.Pattern[str]:
    # Branch-POSITION-independent. The old regex only matched when the branch
    # name followed the flag, so `git push origin main --force` and bare
    # `git push -f` slipped through (audit finding H4). We now flag ANY
    # force-push as HIGH (overridable): a force-push with no explicit branch
    # targets the current branch, which may well be protected.
    return re.compile(
        r"\bgit\b[^|;&\n]*\bpush\b[^|;&\n]*(?:--force\b|\s-f\b|--force-with-lease\b)",
        re.IGNORECASE,
    )


# (id, regex, description, severity). CRITICAL = never inline-overridable.
def _patterns() -> list[tuple[str, re.Pattern[str], str, str]]:
    P = re.compile
    return [
        ("RM_RF_ROOT", P(r"\brm\b(?=[^|;&\n]*\s-\w*[rR])(?=[^|;&\n]*\s-\w*[fF])[^|;&\n]*\s(?:/|~|\$HOME)(?:[/\s'\";|&]|$)", re.IGNORECASE), "rm -rf on / or ~", "CRITICAL"),
        ("RM_RF_ROOT2", P(r"\brm\s+(?:-[a-z]*\s+)*-[a-z]*[rf][a-z]*\s+--no-preserve-root"), "rm --no-preserve-root", "CRITICAL"),
        ("DD_DISK", P(r"\bdd\b[^|;&]*\bof=/dev/(?:sd|nvme|disk|hd)"), "dd to raw disk", "CRITICAL"),
        ("MKFS", P(r"\bmkfs(?:\.\w+)?\b"), "mkfs (format filesystem)", "CRITICAL"),
        ("WIN_FORMAT", P(r"\bformat\s+[a-zA-Z]:"), "Windows format drive", "CRITICAL"),
        ("FORK_BOMB", P(r":\(\)\s*\{\s*:\|:&\s*\}\s*;:"), "fork bomb", "CRITICAL"),
        ("CURL_PIPE_SH", P(r"\b(?:curl|wget|fetch)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b|\b(?:curl|wget|fetch)\b[^|]*\|\s*(?:sudo\s+)?(?:python|perl|ruby|node|php)\b|\b(?:ba|z)?sh\b\s+-c\s+['\"]?\$\((?:curl|wget|fetch)|\beval\b[^|;&\n]*\$\((?:curl|wget|fetch)", re.IGNORECASE), "remote script piped to interpreter", "CRITICAL"),
        ("CHMOD_777_ROOT", P(r"\bchmod\s+-R\s+777\s+/(?:\s|$)"), "chmod -R 777 /", "CRITICAL"),
        # Encoding-evasion channel: an agent can encode a dangerous command to
        # dodge the literal patterns above, then decode-and-execute it. Catch the
        # decode->exec combo (python), PowerShell -EncodedCommand, and decode|sh.
        ("OBFUSCATED_EXEC", P(r"(?is)(?=.*(?:python[0-9.]*|perl|ruby|node|pwsh|powershell))(?=.*(?:b64decode|b16decode|b32decode|a85decode|\.fromhex|codecs\.decode|bytes\.fromhex|unhexlify))(?=.*(?:exec\s*\(|eval\s*\(|compile\s*\())"), "decode -> exec/eval/compile (obfuscated code execution)", "CRITICAL"),
        ("PS_ENCODEDCMD", P(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^|;&\n]*\s-e[a-z]*\s+[A-Za-z0-9+/=]{20,}", re.IGNORECASE), "powershell -EncodedCommand (base64)", "CRITICAL"),
        ("DECODE_PIPE_SH", P(r"\b(?:base64\s+(?:-d|--decode)|xxd\s+-r|openssl\s+enc[^|;&\n]*-d)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b", re.IGNORECASE), "decode | sh (obfuscated exec)", "CRITICAL"),
        # H5 fix: the old `-\w*n\w*` alternative matched --amend and any -m
        # message with a hyphenated word containing 'n', hard-blocking normal
        # commits. Now: literal --no-verify, or a whitespace-bounded short-flag
        # cluster containing n (-n, -nv, -vn) — never scanning message words.
        ("NO_VERIFY", P(r"\bgit\b.*\bcommit\b.*(?:--no-verify\b|(?<!\S)-[a-zA-Z]*n[a-zA-Z]*(?!\S))"), "git commit --no-verify (gate bypass)", "CRITICAL"),
        ("HOOKS_PATH_OVERRIDE", P(r"\bcore\.hooksPath\b", re.IGNORECASE), "core.hooksPath (gate bypass)", "CRITICAL"),
        ("FORCE_PUSH", _force_push_re(), "force-push to a protected branch", "HIGH"),
        ("GIT_RESET_HARD", P(r"\bgit\b[^|;&]*\breset\b[^|;&]*--hard"), "git reset --hard (discards work)", "HIGH"),
        ("GIT_CLEAN", P(r"\bgit\b[^|;&]*\bclean\b[^|;&]*-[a-z]*f"), "git clean -f (deletes untracked)", "HIGH"),
        ("PIP_UNINSTALL_ALL", P(r"\bpip\b[^|;&]*uninstall[^|;&]*-y[^|;&]*\br\b"), "mass pip uninstall", "HIGH"),
        ("SQL_DROP", P(r"\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b", re.IGNORECASE), "SQL DROP", "HIGH"),
        ("WIN_RMDIR_SYS", P(r"\brmdir\s+/s\b", re.IGNORECASE), "Windows rmdir /s", "HIGH"),
        ("PS_REMOVE_RECURSE", P(r"Remove-Item[^|;&]*-Recurse[^|;&]*-Force", re.IGNORECASE), "PowerShell Remove-Item -Recurse -Force", "HIGH"),
    ]


def _log(check: str, status: str, reason: str | None) -> None:
    if evidence is None:
        return
    try:
        import time

        run = evidence.EvidenceRun(
            run_id=f"bashguard-{os.getpid()}",
            started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            invocation="claude-hook",
            cwd=os.getcwd(),
        )
        run.add(evidence.EvidenceRecord(check=check, status=status, blocked_reason=reason))
        run.verdict = "BLOCK" if status == "FAIL" else "PASS"
        evidence.write_run(run)
    except Exception:  # noqa: BLE001 — logging must never break the guard
        pass


def main() -> int:
    p = hookio.read_payload()
    if hookio.tool_name(p) not in ("Bash", "PowerShell"):
        return hookio.allow()
    cmd = hookio.command(p)
    if not cmd:
        return hookio.allow()

    hits = [(cid, desc, sev) for cid, rx, desc, sev in _patterns() if rx.search(cmd)]
    if not hits:
        return hookio.allow()

    critical = [h for h in hits if h[2] == "CRITICAL"]
    if critical:
        cid, desc, _ = critical[0]
        _log(f"bash_danger:{cid}", "FAIL", desc)
        return hookio.block(
            "BASH GUARD — CRITICAL BLOCK",
            f"Refused: {desc} (pattern {cid}).\n"
            f"Command: {cmd}\n\n"
            "CRITICAL patterns are never inline-overridable. If this is truly intended,\n"
            "run it yourself in a terminal — Claude will not.",
        )

    # HIGH — overridable with a reasoned token
    m = BYPASS_RE.search(cmd)
    if m:
        _log("bash_danger:override", "OK", m.group(1).strip())
        return hookio.allow()

    cid, desc, _ = hits[0]
    _log(f"bash_danger:{cid}", "FAIL", desc)
    return hookio.block(
        "BASH GUARD — HIGH BLOCK",
        f"Refused: {desc} (pattern {cid}).\n"
        f"Command: {cmd}\n\n"
        "If intended, re-issue with:  [BASH-DANGER-OK: <reason, 10+ chars>]",
    )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001 — FAIL CLOSED
        print(f"\n{hookio.BOX}\nBASH GUARD — internal error (fail-closed)\n{e}\n{hookio.BOX}", file=sys.stderr)
        raise SystemExit(2) from e
