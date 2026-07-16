# Architecture — how Claude on a Leash works

This is the current, honest picture: the idea, the pieces that exist **today**, how the
single-use authorization works, and what isn't built yet. For the threat model and how to
get out, see [SECURITY.md](SECURITY.md). ([COMMIT_GUIDE.md](COMMIT_GUIDE.md) is a deeper but
*legacy/aspirational* reference — where it disagrees with this file or the code, trust the code.)

## The idea

A coding agent is capable but **opportunistic**: left unguarded it will `--no-verify`, skip
tests, delete the failing test, or claim "done" without evidence — because those are the
locally-cheapest paths to a green checkmark. This project is a layer of **Claude Code hooks**
that removes those cheap paths, so the shortest route left is the honest one. Hooks are
*mechanical*: they run in the Claude Code process on real events and can **refuse** a tool call
(exit code 2). A refused `git commit --no-verify` doesn't happen — that's the leash.

## How a hook decides

Claude Code runs a hook and passes the tool call as JSON on stdin. The hook signals:

- **exit 0** → allow (stdout is informational; on SessionStart, stdout is injected context)
- **exit 2** → block; stderr is fed back to the model as the reason
- **exit 0 + stderr** → warn (non-blocking)

Each hook declares a fail posture: safety-critical hooks **fail closed** (an internal error
blocks); convenience hooks **fail open** (an error never bricks your shell). See each file's
docstring.

## Three tiers (config-driven)

You adapt everything in one file, `leash.toml` — you never fork hook code.

- **`hooks/core/`** — language-agnostic (destructive-command guard, secrets, etc.).
- **`hooks/lang/`** — per-language packs (Python first).
- **`hooks/domain/`** — opt-in heavy extensions (e.g. ML: golden tests, numerical regression).

Every check reads its behavior from `leash.toml`; `hooks/lib/config.py` loads it.

## What exists in this repo today

| Piece | File(s) | State |
|-------|---------|-------|
| Destructive-command guard | `hooks/core/12_pre_bash_destructive.py` | **working** — blocks `rm -rf /`, `--no-verify`, `curl\|sh`, force-push to a protected branch, and **encoding-evasion** (base64/hex `decode`→`exec`/`eval`, PowerShell `-EncodedCommand`, `base64 -d \| sh`) so a dangerous command can't be hidden from the scanner |
| Authorization core | `hooks/lib/authz.py` | **built + tested** — single-use, action-bound signature tokens |
| Signing backends | `hooks/lib/crypto_backends.py` | ssh-keygen (no dep) + `cryptography` (Ed25519) |
| Your signer | `authorize.py` | **built** — `setup` / `sign`, interactive; refuses in a non-interactive shell |
| Config loader | `hooks/lib/config.py` | reads `leash.toml`; fails closed on a broken config |
| Evidence log | `hooks/lib/evidence.py` | HMAC-chained `gate_log.jsonl` + truncation anchor |
| Tamper manifest | `hooks/lib/manifest.py` | SHA-256 + HMAC signature over protected files |
| Protected-path detection | `hooks/lib/auth.py` | which paths/commands are off-limits |
| Shared hook I/O | `hooks/lib/hookio.py` | stdin parsing + block/warn/allow helpers |
| Settings template | `settings/settings.template.json` | how hooks are registered |

**Not built yet:** `install.py`/`uninstall.py`, the self-protection hook that *consumes* `authz`
to gate protected-file edits, the full commit gate, language packs beyond the Python lib, and the
`examples/`. This repo is the **core + the authorization design**, not a finished installable
product.

## The centerpiece: single-use authorization

The reason the auth layer is asymmetric is a hard truth: **hooks run as the same OS user as the
agent.** Any file a hook can read to verify a *symmetric* token, the agent can also read and
recompute. So symmetric secrets can't keep a shell-capable agent out. `authz` fixes this:

1. A blocking hook mints a random **nonce** bound to the specific action (`tool|path`), prints it,
   and persists one pending challenge.
2. You run `python authorize.py sign` in your terminal. It signs the nonce with a
   **passphrase-encrypted** private key (mode 1) or an **off-box** key (mode 2) and prints a token.
3. You paste `[HOOK-UPDATE-AUTH: <token>]`. The hook verifies the signature with the **public**
   key only, checks the nonce isn't in the consumed-ledger, then **consumes it**.

Why the agent can't forge it:
- Verification uses only the public key; signing needs the private key + your passphrase, entered
  **interactively** — and the agent's shell is non-interactive, so it can't complete the prompt.
- The token is **single-use** (consumed-nonce ledger with a check-and-set lock) and **action-bound**,
  so even a token you paste in chat — which the agent can see — can't be replayed or reused.
- The public verify-material is required to be under a valid signed manifest, so the agent can't
  swap in its own keypair.

`authz` was verified end-to-end for both backends: single-use, no-replay, action-binding, expiry,
and the security property that a passphrase-protected key cannot be signed non-interactively.

## Honest ceiling

None of this makes the system unbypassable by a *determined* same-user shell agent — it can write
a script that toggles file permissions and overwrites a hook. Closing that needs the OS (an ACL /
read-only mount owned by a different principal) or a sandbox, not hooks. The value here is
**removing the cheap, silent bypasses and making any remaining one conspicuous and evidence-leaving**
— not cryptographic impossibility. See SECURITY.md §"honest residual".

## Bypasses are explicit

There's no blanket "skip checks." Some checks are never bypassable (no-verify, secrets, syntax).
The rest take a **reasoned, minimum-length token** so every override is a deliberate, logged
decision — e.g. `[GATE-OVERRIDE: reason=…]` or `[BASH-DANGER-OK: …]`.
