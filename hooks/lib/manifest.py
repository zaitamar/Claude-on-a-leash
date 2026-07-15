"""
File-integrity manifest for the tamper layer (hard mode).

build_manifest() walks the configured protected paths, computes SHA-256 of each
file, signs the whole manifest with HMAC (gate_secret.key), and writes
~/.claude/state/hook_manifest.json.

verify_manifest() recomputes and compares, returning missing/changed/added
files and whether the signature is valid. Hooks call it fail-closed in hard mode.

Protected roots come from leash.toml `core.protected_paths` — not hardcoded — so
the tamper layer covers exactly what each user chooses to lock.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from pathlib import Path

try:
    from lib import config
except ImportError:
    import config  # type: ignore[no-redef]

HOME = Path(os.path.expanduser("~"))
STATE_DIR = HOME / ".claude" / "state"
MANIFEST_PATH = STATE_DIR / "hook_manifest.json"
SECRET_PATH = STATE_DIR / "gate_secret.key"

SKIP_DIRS = {
    "__pycache__", ".ruff_cache", ".pytest_cache", ".mypy_cache",
    ".tox", ".nox", ".coverage", ".coverage_html", "htmlcov",
    ".hypothesis", "node_modules", ".git", ".venv",
}
SKIP_SUFFIXES = {".pyc", ".pyo", ".log", ".tmp"}


def _roots() -> list[Path]:
    """Configured protected paths, plus the signing key itself."""
    roots = list(config.protected_paths())
    roots.append(SECRET_PATH)
    return roots


def _hash_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _walk_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    if not root.exists():
        return []
    out: list[Path] = []
    for sub in sorted(root.rglob("*")):
        if sub.is_file():
            if any(part in SKIP_DIRS for part in sub.parts):
                continue
            if sub.suffix in SKIP_SUFFIXES:
                continue
            out.append(sub)
    return out


def _secret() -> bytes:
    return SECRET_PATH.read_bytes().strip() if SECRET_PATH.exists() else b""


def _collect() -> dict[str, str]:
    files: dict[str, str] = {}
    for root in _roots():
        for p in _walk_files(root):
            files[str(p).replace("\\", "/")] = _hash_file(p)
    return files


def build_manifest() -> dict:
    files = _collect()
    manifest = {
        "version": 1,
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "files": files,
    }
    body = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(_secret(), body, hashlib.sha256).hexdigest() if _secret() else "NO-SECRET"
    manifest["_signature"] = sig
    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def verify_manifest() -> dict:
    if not MANIFEST_PATH.exists():
        return {"ok": False, "reason": "no manifest", "signature_valid": False,
                "missing": [], "changed": [], "added": []}
    try:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        # Return the full dict shape on every path so callers indexing
        # ["changed"] etc. never KeyError (audit finding L1).
        return {"ok": False, "reason": f"manifest parse: {e}", "signature_valid": False,
                "missing": [], "changed": [], "added": []}

    expected_sig = manifest.pop("_signature", None)
    body = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    secret = _secret()
    # No secret => the manifest is UNSIGNED and cannot be trusted. Otherwise an
    # attacker who deletes the key could write `"_signature": ""` and have it
    # verify as valid (audit finding H6). Fail closed.
    signature_valid = bool(secret) and expected_sig == hmac.new(secret, body, hashlib.sha256).hexdigest()

    expected_files = manifest.get("files", {})
    actual_files = _collect()

    missing = [p for p in expected_files if p not in actual_files]
    added = [p for p in actual_files if p not in expected_files]
    changed = [
        p for p in expected_files
        if p in actual_files and expected_files[p] != actual_files[p]
    ]
    ok = signature_valid and not missing and not changed and not added
    return {
        "ok": ok,
        "signature_valid": signature_valid,
        "missing": missing,
        "added": added,
        "changed": changed,
        "expected_count": len(expected_files),
        "actual_count": len(actual_files),
    }
