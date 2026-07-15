# Security & Trust Model

Claude on a Leash runs Python in your Claude Code process on every tool call, and (in hard
mode) makes files on your machine hard to change. That is a lot of power. This document is the
contract: what it does, what it can't do, and — most importantly — **how you always get out.**

---

## 1. What you are trusting

The hooks are code that runs on your machine. Before you install:

- Every hook is small, dependency-light, and readable. Read `hooks/core/*.py` yourself.
- Hooks touch only: your git repo, `~/.claude/state/` (evidence log + keys), and (hard mode)
  `~/.claude/hooks/` + `settings.json`. **No network I/O** — grep for `urllib`, `requests`,
  `socket`, `http` yourself. `subprocess` is used only to run local tools you configured (git,
  `ssh-keygen` for signing, your linters) — grep it and check every call site.
- No telemetry. The evidence log is local and never leaves your machine.

If any of that stops being true, it's a bug — file it.

## 2. Threat model

The adversary this defends against is **the agent's own opportunism**, not an external attacker.
The goal: an agent working in your repo cannot silently take the cheap way out.

| Threat | Defense |
|--------|---------|
| `git commit --no-verify` to skip checks | Refused at the gate AND the bash guard (never bypassable) |
| `core.hooksPath=` to detour the shim | Refused (never bypassable) |
| Deleting the failing test to go green | Blocked; requires explicit `[GATE-OVERRIDE: reason=...]` |
| Committing a secret | Blocked (never bypassable) |
| **Editing the hooks to neuter a check** | Blocked in hard mode: read-only + signed manifest + a single-use authorization signature (§3) |
| `rm -rf`, `reset --hard`, `clean -f` losing work | Guarded; auto-snapshot to `refs/snapshots/` first |

This is **not** a defense against a malicious human with shell access to your box. Anyone at your
terminal can turn it off (see §4). That is by design — the human holds the leash.

## 3. Hard mode (`tamper_lock = true`) — how the lock works

1. **Read-only attribute** on every protected file (`attrib +R` / `chmod a-w`).
2. **Signed manifest** (`hook_manifest.json`): SHA-256 of each protected file, HMAC-signed with
   a local secret. Every hook verifies it first; a mismatch fails **closed** with
   `HOOK-TAMPER-DETECTED`.
3. **Single-use authorization signature**: to legitimately edit a protected file you run
   `python authorize.py sign` **in your own terminal**. The blocking hook printed a random
   *nonce*; `authorize.py` signs it and prints a token, which you paste as
   `[HOOK-UPDATE-AUTH: <token>]`. Signing needs your **passphrase-encrypted** key (mode 1, entered
   interactively) or an **off-box** key (mode 2) — so Claude, whose shell is non-interactive and
   which lacks your passphrase, cannot produce it. The token is **single-use**, bound to that one
   operation, and invalid once consumed, superseded, or expired. Verification uses only the
   **public** key. Configure via leash.toml `[auth]`.

Two different secrets are involved, and the distinction matters:
- The **signing key** (asymmetric) is what makes authorization *unforgeable*. Its private half is
  passphrase-encrypted or off-box; the hook holds only the public half.
- `~/.claude/state/gate_secret.key` (symmetric) signs the integrity **manifest** and evidence log.
  A read-capable agent *can* read it — so treat the manifest as tamper-**evidence**, not an
  unbreakable seal. What actually stops an agent from rewriting a hook is the write-guard (it
  cannot edit protected files without a valid authorization signature it cannot forge). Back up
  both keys; losing `gate_secret.key` just means re-running `rebuild_manifest.py`.

## 4. Getting out — always available, never through Claude

Recovery is a **first-class feature**, run from your own terminal. It never depends on Claude
cooperating.

### 4.1 Clean uninstall (planned — not yet built)
`python uninstall.py` will reverse everything (read-only attributes, shims, settings.json
registrations). **It does not exist yet.** Until it ships, use the manual recovery in §4.2 —
which always works and needs nothing from this project.

### 4.2 Manual emergency recovery (if uninstall.py is unavailable)
```bash
# Windows
attrib -R %USERPROFILE%\.claude\hooks\*.py
attrib -R %USERPROFILE%\.claude\hooks\lib\*.py
attrib -R %USERPROFILE%\.claude\settings.json

# Linux / macOS
chmod -R u+w ~/.claude/hooks ~/.claude/settings.json
```
Then either:
- edit `~/.claude/settings.json` to remove the hook registrations, or
- restore from the timestamped backup the installer made at `~/.claude/backups/<ts>/`.

### 4.3 Per-repo escape
The gate is a git pre-commit shim. To disable for one repo without uninstalling globally, remove
`.git/hooks/pre-commit` (your original is preserved at `.git/hooks/pre-commit.user`).

> If you can reach a terminal, you can always take the leash off in under a minute. If you can't,
> that's a bug in this document — tell us.

## 5. Fail-closed vs fail-open

Each hook declares its failure posture in its docstring:

- **Fail-closed** (block on internal error): commit gate, self-protection, destructive-bash
  guard. A broken safety check must not silently pass.
- **Fail-open** (allow on internal error): pre-flight warnings, auto-snapshot, lint feedback. A
  bug in a *convenience* hook must never brick your shell.

We treat a fail-closed hook that crashes as a **release-blocking bug**, because it can wedge your
workflow. Report it and use §4 to recover in the meantime.

## 6. Reporting

Security issues: open a GitHub issue (or private advisory for anything sensitive). Because there's
no network surface and no privilege escalation beyond your own files, most reports will be
"hook crashes / false-positive blocks" — still worth filing; a false block that can't be cleared
is a real defect.
