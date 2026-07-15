"""
Config loader for Claude on a Leash.

Single source of truth: leash.toml. Every hook reads its behavior from here
instead of hardcoding it, so users adapt the system by editing one TOML file —
never by forking hook code.

Search order for the config file (first hit wins):
  1. $LEASH_CONFIG env var (absolute path)
  2. ~/.claude/leash.toml         (installed location)
  3. ./leash.toml                 (repo-local, for development)

Anything omitted from the file falls back to DEFAULTS below. Access via:
  from lib import config
  if config.get("gate.block_no_verify"): ...
  paths = config.protected_paths()

Requires Python 3.11+ (stdlib tomllib) or the `tomli` backport.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - older interpreters
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]

HOME = Path(os.path.expanduser("~"))

# Defaults mirror the shipped leash.toml. Keep the two in sync.
DEFAULTS: dict[str, Any] = {
    "core": {
        "enabled": True,
        "tamper_lock": False,
        "protected_paths": [
            "~/.claude/hooks/",
            "~/.claude/settings.json",
            "~/.claude/CLAUDE.md",
        ],
        "evidence_log": "~/.claude/state/gate_log.jsonl",
    },
    "auth": {
        "mode": 0,
        "backend": "auto",
        "private_key": "~/.claude/state/leash_authz_ed25519",
        "public_key": "~/.claude/state/leash_authz_ed25519.pub",
        "allowed_signers": "~/.claude/state/leash_authz_allowed_signers",
        "challenge_ttl": 600,
    },
    "gate": {
        "block_no_verify": True,
        "block_secrets": True,
        "todo_staleness": True,
        "anti_patterns": [],
        "secrets_cmd": "",
        "block_test_deletion": True,
    },
    "guards": {
        "destructive_bash": True,
        "git_discard": True,
        "autosnapshot": True,
        "protected_branches": ["main", "master"],
    },
    "push": {"enabled": True, "coverage_min": 85, "dep_audit": True},
    "session": {"banner": True, "claim_evidence": False},
    "lang": {
        "python": {
            "enabled": False,
            "lint": "ruff check",
            "format_check": "ruff format --check",
            "typecheck": "pyright",
            "test_cmd": "pytest -x -q",
            "test_dir": "tests",
            "forbid_bare_rng": True,
            "forbid_float_eq": True,
        },
        "js": {
            "enabled": False,
            "lint": "eslint",
            "format_check": "prettier --check .",
            "typecheck": "tsc --noEmit",
            "test_cmd": "npm test",
        },
    },
    "domain": {
        "ml": {
            "enabled": False,
            "golden_dir": "tests/golden",
            "watch": [],
            "prereg": False,
        }
    },
}

_cache: dict[str, Any] | None = None
_load_error: bool = False


def _config_path() -> Path | None:
    env = os.environ.get("LEASH_CONFIG")
    if env and Path(env).is_file():
        return Path(env)
    for cand in (HOME / ".claude" / "leash.toml", Path.cwd() / "leash.toml"):
        if cand.is_file():
            return cand
    return None


def _deep_merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load(force: bool = False) -> dict[str, Any]:
    """Return the merged config (defaults <- file). Cached after first call."""
    global _cache, _load_error
    if _cache is not None and not force:
        return _cache
    merged = DEFAULTS
    err = False
    path = _config_path()
    if path is not None and tomllib is None:
        err = True
        print(
            "[leash] WARNING: leash.toml found but no TOML parser available "
            "(need Python 3.11+ or `tomli`). Your config is being IGNORED; "
            "running on built-in DEFAULTS.",
            file=sys.stderr,
        )
    elif path is not None:
        try:
            with open(path, "rb") as f:
                merged = _deep_merge(DEFAULTS, tomllib.load(f))
        except (OSError, tomllib.TOMLDecodeError) as e:
            # A security config that fails to parse must NOT silently weaken to
            # defaults (audit finding M5/D1). Warn loudly; security-path callers
            # (see authz.enforcing) treat had_error() as fail-closed.
            err = True
            print(
                f"[leash] WARNING: could not parse {path}: {e}. Falling back to "
                "DEFAULTS — protection may be weaker than you intend.",
                file=sys.stderr,
            )
            merged = DEFAULTS
    _cache = merged
    _load_error = err
    return merged


def had_error() -> bool:
    """True if a config file exists but could not be loaded/parsed. Security-path
    callers should fail CLOSED when this is true (see authz.enforcing)."""
    load()
    return _load_error


def get(dotted: str, default: Any = None) -> Any:
    """Dotted lookup, e.g. get('lang.python.enabled'). Falls back to `default`."""
    node: Any = load()
    for part in dotted.split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return default
    return node


def expand(p: str) -> Path:
    """Expand ~ and env vars in a config path string."""
    return Path(os.path.expandvars(os.path.expanduser(p)))


def protected_paths() -> list[Path]:
    """Absolute protected paths (tamper layer).

    ALWAYS includes the active config file itself: the file that governs
    protection must protect itself, or an agent could edit leash.toml to empty
    the protected set / set enabled=false and disable everything without any
    authorization (audit finding C2)."""
    paths = [expand(p) for p in get("core.protected_paths", [])]
    cfg = _config_path()
    if cfg is not None:
        paths.append(cfg)
    env = os.environ.get("LEASH_CONFIG")
    if env:
        paths.append(Path(env))
    # Auth verify-material MUST be write-protected: if an agent could overwrite
    # the public key / allowed_signers, it could install its own keypair and
    # forge tokens. Include the private key too (mode 1).
    for k in ("auth.public_key", "auth.allowed_signers", "auth.private_key"):
        v = get(k)
        if v:
            paths.append(expand(v))
    seen: set[str] = set()
    out: list[Path] = []
    for p in paths:
        k = str(p)
        if k not in seen:
            seen.add(k)
            out.append(p)
    return out


def enabled() -> bool:
    return bool(get("core.enabled", True))
