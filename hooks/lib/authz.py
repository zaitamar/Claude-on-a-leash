"""
Authorization core: single-use, action-bound tokens (a signature over a nonce).

Flow (modes 1 and 2):
  1. A blocking hook calls begin_challenge(action) -> mints a random nonce bound
     to `action` (a STABLE identity of the operation, e.g. "Edit|<abspath>"),
     persists it as the single pending challenge, prints the nonce in its banner.
  2. The human signs (nonce, action) with authorize.py (mode 1: local passphrase
     key; mode 2: off-box device) and pastes [HOOK-UPDATE-AUTH: <token>].
  3. On retry the hook calls verify_and_consume(token, action):
       - pending challenge must exist, be unexpired, and be for THIS action,
       - the verify material must be tamper-locked (valid signed manifest),
       - the nonce must not already be in the consumed ledger,
       - the signature must verify against the public key,
       - on success the nonce is recorded in the ledger (single-use) and the
         pending challenge is deleted.

Guarantees, stated honestly:
  - An agent cannot FORGE a token: verification uses only the public key; signing
    needs the passphrase-encrypted private key (mode 1, interactive) or an off-box
    key (mode 2). The verify material is refused unless it is under a valid signed
    manifest, so an agent cannot swap in its own keypair.
  - A token is single-use: consumed via a nonce ledger with a check-and-set under
    a lock, so it cannot be replayed even if the (agent-writable) pending file is
    restored, and cannot be double-spent by concurrent hooks.
  - A token is invalid once consumed, superseded by a new challenge, or expired.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import time
from pathlib import Path

try:
    from lib import config, crypto_backends, manifest
except ImportError:
    import config  # type: ignore[no-redef]
    import crypto_backends  # type: ignore[no-redef]
    import manifest  # type: ignore[no-redef]

STATE_DIR = Path(os.path.expanduser("~")) / ".claude" / "state"
PENDING_PATH = STATE_DIR / "authz_pending.json"
LEDGER_PATH = STATE_DIR / "authz_consumed.json"
LEDGER_CAP = 2000

TOKEN_RE = re.compile(r"\[HOOK-UPDATE-AUTH:\s*([A-Za-z0-9_\-=]{8,})\s*\]")
_KNOWN_BACKENDS = {"ssh", "cryptography"}


def mode() -> int:
    try:
        return int(config.get("auth.mode", 0))
    except (TypeError, ValueError):
        return 0


def enforcing() -> bool:
    """True when a valid token is REQUIRED to touch protected files.

    Fails CLOSED: if the config could not be parsed we cannot trust that the user
    intended mode 0, so we enforce (a stray TOML edit must not silently disable
    the leash)."""
    if config.had_error():
        return True
    return mode() >= 1


def extract_token(text: str) -> str | None:
    if not text:
        return None
    m = TOKEN_RE.search(text)
    return m.group(1) if m else None


def canonical_action(tool: str, target: str) -> str:
    """Stable identity of a protected operation. MUST be a pure function of stable
    inputs — never embed content, timestamps, or pids, or the block-time and
    retry-time actions will differ and authorization can never succeed."""
    try:
        norm = os.path.normcase(str(Path(target).resolve()))
    except OSError:
        norm = os.path.normcase(target)
    return f"{tool}|{norm}"


def _canonical_msg(nonce: str, action: str) -> bytes:
    return (nonce + "\n" + action).encode("utf-8")


def _verify_material(backend: str) -> Path:
    key = "auth.allowed_signers" if backend == "ssh" else "auth.public_key"
    return config.expand(config.get(key))


def _material_locked() -> bool:
    """The verify material must be under a VALID SIGNED manifest, else an agent
    could have overwritten the public key with its own. verify_manifest()['ok']
    is True only when the signature is valid AND every protected file (which
    includes the verify material — see config.protected_paths) is unchanged."""
    try:
        return bool(manifest.verify_manifest().get("ok"))
    except (OSError, ValueError):
        return False


# ── single pending challenge ────────────────────────────────────────────────
def begin_challenge(action: str) -> str:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    nonce = secrets.token_hex(16)
    ttl = int(config.get("auth.challenge_ttl", 600))
    PENDING_PATH.write_text(
        json.dumps(
            {
                "nonce": nonce,
                "action": action,
                "backend": crypto_backends.resolve_backend(config.get("auth.backend", "auto")),
                "created": int(time.time()),
                "expires": int(time.time()) + ttl,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return nonce


def pending() -> dict | None:
    if not PENDING_PATH.exists():
        return None
    try:
        return json.loads(PENDING_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _consume_pending() -> None:
    try:
        PENDING_PATH.unlink(missing_ok=True)
    except OSError:
        pass


# ── consumed-nonce ledger (single-use, race-safe) ────────────────────────────
def _lock():
    """Best-effort exclusive lock over the ledger. Returns the lock path or None."""
    lock = LEDGER_PATH.with_suffix(".lock")
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            return lock
        except FileExistsError:
            try:
                if time.time() - lock.stat().st_mtime > 30:
                    lock.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            time.sleep(0.02)
    return None


def _load_ledger() -> list[str]:
    if not LEDGER_PATH.exists():
        return []
    try:
        data = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _in_ledger(nonce: str) -> bool:
    return nonce in _load_ledger()


def _commit_consume(nonce: str) -> bool:
    """Check-and-set: record `nonce` as consumed iff not already present. Returns
    True if THIS call consumed it (won the race), False if it was already used."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    lock = _lock()
    try:
        ledger = _load_ledger()
        if nonce in ledger:
            return False
        ledger.append(nonce)
        LEDGER_PATH.write_text(json.dumps(ledger[-LEDGER_CAP:]), encoding="utf-8")
        return True
    finally:
        if lock is not None:
            lock.unlink(missing_ok=True)


def verify_and_consume(token: str | None, action: str) -> tuple[bool, str]:
    """Verify `token` authorizes `action`, then consume it. Returns (ok, reason).
    Only definitive success consumes the nonce; retryable failures (wrong action,
    bad signature) leave the challenge so the human can retry within the TTL."""
    if not token:
        return False, "no token provided"
    p = pending()
    if p is None:
        return False, "no pending challenge (attempt the operation to mint one)"
    if int(time.time()) > int(p.get("expires", 0)):
        _consume_pending()
        return False, "challenge expired — a new one is minted on retry"
    if p.get("action") != action:
        return False, (
            f"token authorizes a different operation ({p.get('action')!r}), "
            f"not {action!r}"
        )
    if enforcing() and not _material_locked():
        return False, (
            "verify material is not tamper-locked: set core.tamper_lock=true and run "
            "`python hooks/rebuild_manifest.py`. Refusing to trust an unprotected public key."
        )
    nonce = p.get("nonce", "")
    if _in_ledger(nonce):
        return False, "token already used (single-use)"
    backend = p.get("backend")
    if backend not in _KNOWN_BACKENDS:
        return False, f"unknown backend in challenge: {backend!r}"
    try:
        _, _, verify = crypto_backends.get(backend)
        ok = verify(_verify_material(backend), _canonical_msg(nonce, p["action"]), token)
    except (RuntimeError, ValueError, OSError, KeyError, TypeError) as e:
        return False, f"verification error: {e}"
    if not ok:
        return False, "signature did not verify against the protected public key"
    if not _commit_consume(nonce):
        return False, "token already used (raced)"
    _consume_pending()
    return True, "authorized (single-use token consumed)"
