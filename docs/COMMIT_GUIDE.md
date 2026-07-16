# COMMIT_GUIDE.md — Claude Code Enforcement System

> ⚠️ **LEGACY REFERENCE — describes the full private system this repo is generalizing from,
> not what currently ships.** It documents ~25 hooks and a `lib/checks.py` edit-the-code
> customization model. The shipping product is **config-driven** (`leash.toml`, no code forks) and
> currently implements only the core tier (see the repo README roadmap). Where this guide and
> `leash.toml`/`authz.py` disagree, **`leash.toml` + the code win.** In particular: authorization
> is now a **single-use signature** (see `authz.py` / `authorize.py`), not the daily-rotating HMAC
> token described below; hook `52` was dropped; and `install.py`/`uninstall.py`/`verify_manifest.py`
> are not yet built. Treat this as the design north-star, not a manual.

**What this is**: Complete reference for the hooks-and-gates enforcement layer that wraps Claude Code sessions. Covers every hook, every commit gate check, bypass tokens, tamper protection, and extension points.

**Who this is for**: Any Claude Code user who wants mechanical enforcement of code quality, safety, and auditability. Portable across projects — project-specific hooks are clearly marked as extension points.

**Why this exists**: Claude is capable but opportunistic. Left unguarded, it will `--no-verify`, skip tests, delete failing tests, and claim "done" without evidence. This system makes the cheapest path to green = doing the actual work.

---

## 0. The 30-second summary

Before `git commit`, the session MUST have:

1. Run `/gate` locally and seen PASS
2. Staged ONLY intended files (no test deletions, no scratch, no secrets)
3. Commit message includes any required tokens (see §5)
4. NO `--no-verify`, `-n`, or `core.hooksPath=` bypasses — ever

If gate BLOCKs → fix root cause, re-commit. NEVER bypass without explicit user authorization.

---

## 1. Architecture overview

### 1.1 Five enforcement layers

| Layer | Mechanism | What it prevents |
|-------|-----------|-----------------|
| **Session hooks** | Fire on SessionStart, UserPromptSubmit | Inject context, flag unsupported claims |
| **Pre-tool hooks** | Fire before Edit/Write/Bash/Agent | Block dangerous ops before execution |
| **Post-tool hooks** | Fire after Edit/Write | Lint warnings, complexity alerts |
| **Commit gate** | Fires on `git commit` (pre-commit hook) | Quality, correctness, security checks |
| **Push gate** | Fires on `git push` (pre-push hook) | Full test suite, coverage, dep audit |

### 1.2 Evidence chain

Every commit gate run produces an `EvidenceRun` containing per-check `EvidenceRecord` objects (tool path, version, sha256, exit code, duration, input hashes, output digest). Records are appended to `~/.claude/state/gate_log.jsonl`, HMAC-chained for tamper detection.

### 1.3 Fail-closed vs fail-open

- **Commit gate, self-protection, destructive-bash guard**: FAIL CLOSED. Error in hook → block.
- **Pre-flight, autosnapshot, lint warnings**: FAIL OPEN. Error in hook → allow (never brick the shell).
- The distinction is documented in each hook's docstring.

---

## 2. Complete hook inventory (25 active)

### 2.1 Session hooks

| # | Hook | Event | Purpose |
|---|------|-------|---------|
| 00 | `00_session_banner.py` | SessionStart | Print enforcement status, hook inventory, integrity check |
| — | `_session_ground_truth.py` | SessionStart | Inject project-specific ground truth into session context |
| 40 | `40_claim_evidence_gate.py` | UserPromptSubmit | Flag assistant claims that lack paired evidence tokens |

### 2.2 Pre-tool hooks — Edit/Write/NotebookEdit

| # | Hook | Purpose | Behavior |
|---|------|---------|----------|
| 50 | `50_protect_self.py` | Block edits to `~/.claude/hooks/`, `settings.json`, `CLAUDE.md`, `agents/`, `commands/` | BLOCK unless `[HOOK-UPDATE-AUTH: <token>]` in user message |
| 10 | `10_pre_edit_audit.py` | Warn when editing sensitive paths (production-shared code, config) | WARN only — never blocks |
| 13 | `13_worktree_guard.py` | Block edits if file belongs to a worktree on wrong branch | BLOCK (exit 2) if branch mismatch |

### 2.3 Pre-tool hooks — Bash/PowerShell

| # | Hook | Purpose | Behavior |
|---|------|---------|----------|
| 50 | `50_protect_self.py` | Block shell commands targeting protected paths (`~/.claude/*`) | BLOCK unless auth token |
| 12 | `12_pre_bash_destructive.py` | Block dangerous shell: `rm -rf /`, force push to protected branch, `--no-verify`, `curl \| sh`, `dd`, `mkfs`, and **encoding-evasion** — base64/hex `decode`→`exec`/`eval`/`compile`, PowerShell `-EncodedCommand`, `base64 -d \| sh` (so a dangerous command can't be hidden from the scanner) | BLOCK; CRITICAL patterns (incl. encoding) are never overridable, HIGH patterns override: `[BASH-DANGER-OK: <reason>]` |
| 30 | `30_pre_commit_gate.py` | **THE COMMIT GATE** — runs all quality checks on `git commit` | BLOCK (exit 2) on any failed check |
| 31 | `31_pre_push_gate.py` | **THE PUSH GATE** — full tests + coverage + dep audit on `git push` | BLOCK (exit 2) on any failure |
| 41 | `41_audit_before_run.py` | Force audit before executing recently-edited scripts | BLOCK if no audit block found |
| 43 | `43_runtime_speed_gate.py` | Block commits to `# PERF-CRITICAL` files without benchmark proof | BLOCK without `[PERF: Nx on hotspot]` + benchmark JSON |
| 44 | `44_numerical_regression_gate.py` | Block commits to watched modules without golden test passing | BLOCK without golden pass or `[GOLDEN-UPDATE]` |
| 47 | `47_critical_bug_preflight.py` | AST-parse + scan for bare `np.random.*` and temporal leakage before any python execution | BLOCK on syntax error; WARN on RNG/leakage |
| 48 | `48_git_discard_guard.py` | Block `git checkout --`, `reset --hard`, `clean -f`, `stash drop` — shows diff of what would be lost | BLOCK; override: `[GIT-DISCARD-OK: <reason>]` |
| 49 | `49_deep_audit_gate.py` | Require signed audit attestation before expensive batch runs | BLOCK without fresh attestation |
| 51 | `51_git_autosnapshot.py` | Auto-snapshot working tree to `refs/snapshots/` before risky git ops | SILENT (exit 0 always) — safety net, never blocks |
| 52 | `52_no_delete_no_reset.py` | Block `rm`, `del`, `Remove-Item`, `git reset --hard` | BLOCK; override: `[HOOK-UPDATE-AUTH: <token>]` |

#### Project extension slots (Bash/PowerShell)

These hooks enforce project-specific rules. Replace or remove for your project:

| # | Hook | Purpose | Customize for |
|---|------|---------|---------------|
| 45 | `45_audit_6pass_gate.py` | N-pass critical code audit before pipeline runs | Your expensive-run scripts |
| 46 | `46_lgbm_training_gate.py` | ML training isolation enforcement (env vars for artifact paths) | Your ML training entrypoints |
| 55 | `55_prereg_science_gate.py` | Pre-registration gate for experiment scripts (hypothesis + success/failure criteria before data access) | Your experiment methodology |

### 2.4 Pre-tool hooks — Agent

| # | Hook | Purpose | Behavior |
|---|------|---------|----------|
| 11 | `11_pre_agent_patent.py` | Block Agent spawns for specific sensitive work (e.g., legal, compliance) | BLOCK; override: token in agent prompt |

### 2.5 Post-tool hooks

| # | Hook | Event | Purpose | Behavior |
|---|------|-------|---------|----------|
| 20 | `20_post_edit_lint.py` | PostToolUse Edit/Write | Instant ruff lint + format feedback on every `.py` save | WARN only |
| 42 | `42_lean_code_gate.py` | PostToolUse Edit/Write | Cyclomatic complexity + LOC warnings; grandfathered entities exempt | WARN only (commit gate blocks) |

#### Project extension slots (PostToolUse)

| # | Hook | Purpose | Customize for |
|---|------|---------|---------------|
| 60 | `60_op_not_cls_gate.py` | Flag domain-metric claims without proper evidence | Your domain's primary metric |

---

## 3. The commit gate — all checks

When you run `git commit`, gate v2 fires. Here is every check in execution order:

### 3.1 Pre-gate (Bash guards fire first)

Before the commit gate logic runs, these bash-plane hooks have already fired:
- `50_protect_self` — blocked if command targets `~/.claude/*`
- `12_pre_bash_destructive` — blocked if `--no-verify`, force push, etc.

### 3.2 Gate checks

| ID | Check | Bypassable? | What it catches |
|----|-------|-------------|-----------------|
| — | `manifest_integrity` | NEVER | Hooks tampered (sha256 mismatch in manifest) |
| — | `tool_integrity` | NEVER | Required tools missing (ruff, pyright, detect-secrets, pytest) |
| `A5` | `no_verify` | NEVER | `--no-verify` or `-n` flag on commit |
| `A5b` | `hooks_path_override` | NEVER | `core.hooksPath=` or `-c core.hooksPath` in command |
| `A10` | `diff_anti_patterns` | NEVER | Configurable regex list of banned patterns in diff |
| `A_ruleset` | `ruleset_proof` | NEVER | `pyproject.toml` missing required ruff rule selections |
| `T5` | `ast_parse` | NEVER | Python syntax errors in staged `.py` files |
| `T15` | `float_eq_ast` | NEVER | Bare `==` comparison on numpy arrays |
| `T16` | `rng_ast` | NEVER | Bare `np.random.rand/randn/seed/...` (must use `default_rng`) |
| `A12` | `todo_staleness` | NEVER | `TODO(YYYY-MM-DD)` where date is past today |
| `T3` | `pyright` | NEVER | Type errors on staged files (strict mode) |
| `T4` | `detect_secrets` | NEVER | Secrets/credentials in staged files |
| `T1` | `ruff_lint` | AUTO-FIX | Lint violations — auto-fixed + restaged, then block if unfixable |
| `T2` | `ruff_format` | AUTO-FIX | Format violations — auto-fixed + restaged |
| `T6` | `invariants` | NEVER | Project invariant tests fail (configurable test path) |
| `A6` | `test_deletion` | `[GATE-OVERRIDE]` | Staged file deletes test files |
| `A2` | `golden_coverage` | `[GATE-OVERRIDE]` | Edited module has no matching golden test |
| `T7` | `pytest_fast` | `[GATE-OVERRIDE]` | Fast unit tests fail on staged changes |
| `A13` | `production_shared` | `[PROD-SHARED-VERIFIED]` | Edited a file marked as production-shared |
| — | `lean_ratchet` | `[LEAN-RAISE]` | New code exceeds cyclomatic complexity floor |
| — | `doc_discipline` | WARN | Documentation quality checks |

#### Project extension checks

These are loaded by the gate but are project-specific. Remove or replace for your codebase:

| ID | Check | Purpose |
|----|-------|---------|
| — | `leakage` | Temporal leakage detection (time-series projects) |
| — | `pipeline_proof` | Pipeline stage proof (data pipeline projects) |
| — | `mla_alignment` | Domain model alignment check |
| — | `recall_regression` | Domain metric regression check |
| — | `full_tile_proof` | Domain evaluation completeness check |

### 3.3 Outcome

```
PASS → commit succeeds, evidence row appended to ~/.claude/state/gate_log.jsonl (HMAC-chained)
BLOCK → exit 2, error to stderr, NO commit made
```

---

## 4. The push gate

Fires on `git push`. 5-minute budget. BLOCK on any failure.

| Check | What it runs |
|-------|-------------|
| `P_full_unit` | `pytest <test_dir>/ -q --timeout=60 -x` |
| `P_hypothesis` | Property-based tests (if directory exists) |
| `P_doctest` | `pytest --doctest-modules src/` |
| `P_lockfile` | `poetry check --lock` OR `uv lock --check` |
| `P_dep_audit` | `pip-audit --strict` |
| `P_coverage` | `pytest --cov-fail-under=85` on changed files |

Bypass: `[PUSH-OVERRIDE: reason=<10+ char>]` in nearest of last 5 commit messages.

---

## 5. Bypass tokens — complete reference

### 5.1 Commit message tokens

| Token | What it overrides | Min length |
|-------|-------------------|------------|
| `[GATE-OVERRIDE: reason=<text>]` | A6, A2, T7 only | 5+ chars |
| `[PROD-SHARED-VERIFIED: smoke-test-ts=<ISO>]` | A13 only | ISO timestamp |
| `[GOLDEN-UPDATE: <module> reason=<text>]` | numerical regression gate | module + reason |
| `[PERF: <N>x on <hotspot>]` | runtime speed gate | claimed speedup |
| `[LEAN-RAISE: <entity-key>]` | lean ratchet for one entity | entity key |
| `[PUSH-OVERRIDE: reason=<text>]` | all pre-push checks | 10+ chars |

### 5.2 Inline tokens (in bash command or user message)

| Token | What it overrides | Where | Min length |
|-------|-------------------|-------|------------|
| `[BASH-DANGER-OK: <reason>]` | destructive bash patterns (hook 12) | in bash command | 10+ chars |
| `[GIT-DISCARD-OK: <reason>]` | git discard guard (hook 48) | in latest user message | 8+ chars |
| `[BUG-PREFLIGHT-OK: <reason>]` | critical bug preflight (hook 47) | in latest user message | 8+ chars |
| `[HOOK-UPDATE-AUTH: <token>]` | self-protection (hook 50) + file deletion (hook 52) | in user message or command | today's daily token |
| `[DEEP-AUDIT-OK: <reason>]` | deep audit gate (hook 49) | in latest user message | 8+ chars |

### 5.3 What NOTHING overrides

These checks are NEVER bypassable, regardless of tokens:

`A5` (no-verify), `A5b` (hooksPath), `A10` (anti-patterns), `A_ruleset` (ruff rules), `T5` (AST parse), `T15` (float ==), `T16` (bare RNG), `A12` (stale TODO), `T3` (pyright), `T4` (secrets), `T6` (invariants), manifest integrity.

---

## 6. Tamper protection (5 layers)

### 6.1 Self-protection hook (`50_protect_self.py`)

Fires on every Edit/Write/Bash. Targets under PROTECTED paths → REFUSED unless user message contains `[HOOK-UPDATE-AUTH: <today's token>]`.

**Protected paths**: `~/.claude/hooks/`, `~/.claude/settings.json`, `~/.claude/CLAUDE.md`, `~/.claude/agents/`, `~/.claude/commands/`.

### 6.2 Daily-rotating auth token

- Derived from `~/.claude/state/gate_secret.key` + UTC date via HMAC-SHA256
- Rotates at 00:00 UTC; yesterday's token accepted during grace period
- Retrieve: `python ~/.claude/hooks/show_authcode.py` (run in terminal, NOT via Claude)
- Paste in next message: `[HOOK-UPDATE-AUTH: <token>]`

### 6.3 File integrity manifest

- `~/.claude/state/hook_manifest.json` — SHA256 of every protected file
- HMAC-signed with `gate_secret.key`
- Every hook invocation calls `verify_manifest()` first
- Signature invalid or file changed → FAIL CLOSED with `HOOK-TAMPER-DETECTED`
- After legitimate update: `python ~/.claude/hooks/rebuild_manifest.py`

### 6.4 Read-only OS attribute

- `attrib +R` (Windows) or `chmod a-w` (Linux/macOS) set on all protected files
- Standard write fails with PermissionError
- Removing requires explicit `attrib -R` / `chmod u+w`

### 6.5 Repo pre-commit shim

- `repo_shim.sh` installed at `<repo>/.git/hooks/pre-commit`
- ALL commit invocations route through the global gate — Claude Code, IDE, external terminal
- User pre-commit hooks preserved at `.git/hooks/pre-commit.user`, chained after gate

### 6.6 Backups

Each hook update creates a timestamped backup at `~/.claude/backups/hooks_YYYYMMDD_HHMMSS/` containing `hooks/`, `settings.json`, `CLAUDE.md`.

### 6.7 What a future Claude session CANNOT do (without user auth)

- Edit/delete any file in protected paths
- Modify `settings.json` to unregister hooks
- Run bash targeting protected paths (rm, mv, chmod, redirect)
- Bypass gate via `--no-verify` or `core.hooksPath=` override
- Neuter check logic in hook files

### 6.8 Emergency recovery (terminal, NOT Claude)

```bash
# Windows
attrib -R %USERPROFILE%\.claude\hooks\*.py
attrib -R %USERPROFILE%\.claude\hooks\lib\*.py
attrib -R %USERPROFILE%\.claude\settings.json

# Linux/macOS
chmod u+w ~/.claude/hooks/*.py ~/.claude/hooks/lib/*.py ~/.claude/settings.json
```

Then edit `settings.json` to remove hook registrations, or restore from `~/.claude/backups/hooks_<latest>/`.

---

## 7. Pre-edit checklist

Before touching any file:

| Check | Action |
|-------|--------|
| Files affected > 3? | Spawn `Explore` agent or run `/audit <path>` first |
| Touching a critical/shared module? | Confirm golden test exists. If not → write golden FIRST |
| Touching production-shared code? | Plan a smoke test. Will need `[PROD-SHARED-VERIFIED]` token |
| Performance change? | Profile FIRST. Confirm golden test exists for affected code |

---

## 8. During edit

**Lean code only**:
- No abstractions beyond task scope
- Three similar lines over premature helper
- Default: no comments. Only when WHY is non-obvious

**No silent broadening**:
- If refactor changes a default, threshold, or routing rule → declare in commit message

**Numerical code**:
```python
# NEVER: arr1 == arr2
# DO: np.testing.assert_allclose(actual, expected, rtol=1e-7, atol=0, strict=True)
#     strict=True catches dtype + shape mismatch

# NEVER: np.random.rand(), np.random.seed()
# DO: rng = np.random.default_rng(seed)
#     x = rng.normal(size=...)
#     Pass rng explicitly — never global state
```

---

## 9. Staging — what NEVER to stage

| Don't stage | Why |
|-------------|-----|
| Deleted test files | `A6` blocks unless `[GATE-OVERRIDE: reason=<text>]` |
| Scratch / debug files | Stage only intended files: `git add <specific files>` |
| `.env`, credentials, keys | `T4` blocks; basic security |
| Files with `np.random.rand/randn/seed` | `T16` blocks (non-bypassable) |
| Files with `arr == something` on arrays | `T15` blocks (non-bypassable) |
| Past-due `TODO(YYYY-MM-DD)` | `A12` blocks (non-bypassable) |
| Modules without golden tests | `A2` blocks unless `[GATE-OVERRIDE]` |
| Files matching anti-pattern regexes | `A10` blocks (non-bypassable) |

---

## 10. Composing the commit message

### 10.1 Format

```
<type>: <subject under 50 chars>

<optional body>

<tokens, one per line if needed>

Co-Authored-By: <model> <noreply@anthropic.com>
```

### 10.2 What NEVER goes in the message

- `--no-verify` reference
- Token reuse from a different commit (each commit's tokens must reflect that commit's reality)
- Empty bypass reasons (gate validates minimum length)

---

## 11. When the gate BLOCKS — recovery guide

### 11.1 Read the failure

stderr shows:
```
PRE-COMMIT GATE v2 BLOCKED (run <id>)
Repo: <path>  HEAD: <sha>
Checks run: N   Failed: 1

[FAIL] <check_id>
  <blocked_reason>
  tool: <tool> @ <path> v<version>
  exit_code: N  duration_ms: M
```

### 11.2 Decision tree

| Block | Fix |
|-------|-----|
| `A5` no-verify | Remove `--no-verify` / `-n`. Fix whatever you were trying to bypass |
| `A5b` hooksPath | Remove `core.hooksPath=` override |
| `A6` test deletion | Intended? → `[GATE-OVERRIDE: reason=<why>]`. Not? → `git restore --staged <test>` |
| `A10` anti-patterns | Read which pattern fired. Refactor to remove it. NEVER bypassable |
| `A_ruleset` | `pyproject.toml` missing required lint rule selections. Add them |
| `T5` AST parse | Real syntax error. Read traceback, fix |
| `T15` float == | Replace `==` with `np.testing.assert_allclose(rtol=..., strict=True)` |
| `T16` bare RNG | Replace `np.random.<fn>` with `rng = np.random.default_rng(seed); rng.<method>(...)` |
| `A12` stale TODO | TODO date is past. Remove it, update the date, or convert to tracked issue |
| `A13` prod-shared | Run smoke test on affected service. Add `[PROD-SHARED-VERIFIED: smoke-test-ts=<ISO>]` |
| `T1` ruff lint | Auto-fix failed or issue not auto-fixable. Read violation, fix manually |
| `T2` ruff format | Rare after autofix. Run `ruff format <file>` manually + restage |
| `T3` pyright | Type error. Narrow the type, add annotation, or fix the bug |
| `T4` secrets | False positive → add to `.secrets.baseline`. Real → remove and rotate |
| `T6` invariants | Invariant test failed. Fix the code, NOT the test |
| `A2` golden | Edited module without golden test. Write golden NOW or `[GATE-OVERRIDE]` |
| `T7` pytest | Tests failed → fix code. No test → write one or `[GATE-OVERRIDE]` |
| `lean_ratchet` | New entity exceeds complexity floor. Simplify, or `[LEAN-RAISE: <key>]` |

### 11.3 NEVER do

- `git commit --no-verify` (gate catches; bash guard catches; destroys trust)
- `@pytest.mark.skip` without `TODO(YYYY-MM-DD)` to dodge T7
- Mass-delete tests to make T7 pass (A6 catches anyway)
- Edit `~/.claude/hooks/*` to neuter checks (locked + manifest-detected)
- Stage files NOT mentioned in user's request

---

## 12. After commit — verify

```bash
git log -1 --format=%H
cat ~/.claude/state/last_gate_run.json
```

Should show `verdict: PASS`, `checks_failed: 0`. Evidence row in `gate_log.jsonl` (HMAC-chained).

---

## 13. Worked examples

### 13.1 Clean feature addition

```bash
/audit src/feature.py                    # if >3 files affected
# write code
/gate                                     # local check
git add src/feature.py tests/test_feature.py
git commit -m "add: new feature for X"
# gate v2: PASS
git push
# push gate: PASS
```

### 13.2 Module with golden test

```bash
ls tests/golden/module_name/              # check golden exists — if not:
python scripts/make_golden.py module_name # write golden FIRST
git add tests/golden/module_name/
git commit -m "add: golden snapshot for module_name"

# NOW edit the module
vim src/modules/module_name.py
/gate
git add src/modules/module_name.py
git commit -m "refactor: speed up module_name" -m "[PERF: 1.4x on hot_loop]"
# gate v2: PASS
```

### 13.3 Production-shared edit

```bash
vim src/core/shared_module.py
python deployment/smoke_test.py           # run smoke
# 2026-05-14T20:30:00Z  smoke OK
git add src/core/shared_module.py
git commit -m "fix: corner case in shared module" -m "[PROD-SHARED-VERIFIED: smoke-test-ts=2026-05-14T20:30:00Z]"
# gate v2: PASS
```

### 13.4 Test deletion (legitimate retirement)

```bash
git rm tests/test_old_feature.py
git commit -m "remove: retired test for old_feature" -m "[GATE-OVERRIDE: reason=old_feature removed per PR #123]"
# gate v2: PASS
```

---

## 14. Customization guide — adapting for your project

### 14.1 What to keep as-is (generic, any Python project)

Hooks: 00, 12, 13, 20, 30, 31, 42, 47, 48, 50, 51, 52

Commit gate checks: A5, A5b, A6, A10, A12, T1–T7, T15, T16, A_ruleset, tool_integrity, manifest_integrity

### 14.2 What to configure

| Item | Config location | What to change |
|------|-----------------|---------------|
| Anti-pattern regexes (A10) | `lib/checks.py` → `ANTI_PATTERN_LIST` | Your project's banned patterns |
| Production-shared paths (A13) | `lib/checks.py` → `PROD_SHARED_PATHS` | Your critical/shared file paths |
| Invariant test dir (T6) | `lib/checks.py` → `INVARIANT_DIR` | Your invariant/contract test location |
| Golden test dir (A2) | `lib/checks.py` → `GOLDEN_DIR` | Your golden/snapshot test location |
| Watched modules (hook 44) | `44_numerical_regression_gate.py` → `WATCH` regex | Modules requiring numerical stability |
| Pre-edit warnings (hook 10) | `10_pre_edit_audit.py` → `PROD_SHARED` regex | Sensitive file patterns |
| Worktree rules (hook 13) | `~/.claude/state/worktree_rules.yaml` | Branch→path mapping rules |
| Protected branches (hook 12) | `12_pre_bash_destructive.py` → force-push regex | Your protected branch names |
| Expensive scripts (hook 49) | `49_deep_audit_gate.py` → `EXPENSIVE_ALWAYS` | Scripts requiring audit before run |

### 14.3 What to replace or remove (project-specific)

| Hook | Remove if | Replace with |
|------|-----------|-------------|
| 11 (agent guard) | No sensitive-work agent restrictions | Your own agent restrictions, or delete |
| 40 (claim evidence) | No domain-specific claim patterns | Your own claim→evidence patterns |
| 41 (audit before run) | No script-audit requirement | Your own run-gating logic |
| 45 (N-pass audit) | No pipeline audit protocol | Your own audit protocol |
| 46 (training gate) | No ML training isolation needs | Your own training safeguards |
| 55 (prereg science) | No pre-registration methodology | Your own experiment methodology |
| 60 (metric gate) | No domain-metric enforcement | Your own metric standards |

### 14.4 Installation checklist for a new project

1. Copy `~/.claude/hooks/` directory (all `.py` files + `lib/`)
2. Copy `~/.claude/settings.json` hook registrations
3. Copy `~/.claude/CLAUDE.md` (or write your own referencing the hooks)
4. Generate `gate_secret.key`:
   ```python
   python -c "import secrets; open('gate_secret.key','wb').write(secrets.token_bytes(32))"
   ```
5. Build manifest: `python ~/.claude/hooks/rebuild_manifest.py`
6. Set read-only: `attrib +R ~/.claude/hooks/*.py` (Windows) or `chmod a-w` (Linux/macOS)
7. Install repo shim: copy `repo_shim.sh` to `<repo>/.git/hooks/pre-commit`
8. Configure anti-patterns, paths, and branch names per §14.2
9. Remove or replace project-specific hooks per §14.3
10. Run `git commit --allow-empty -m "test: verify gate v2 fires"` to confirm

---

## 15. Quick reference — when stuck

1. **Read the block message** — it tells you check ID, reason, and often the fix
2. **Check evidence log** — `cat ~/.claude/state/last_gate_run.json`
3. **Check chain integrity** — `python ~/.claude/hooks/verify_manifest.py`
4. **Read this guide** — most issues are covered in §11
5. **Surface to user** — if 2 attempts and still blocked, STOP. Ask. Do not bypass.

---

**End of COMMIT_GUIDE. Portable across projects. Update hook registrations via `[HOOK-UPDATE-AUTH]`.**
