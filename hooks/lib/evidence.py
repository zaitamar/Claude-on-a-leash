"""
Evidence framework for the commit gate.

Each check produces an EvidenceRecord. Records are appended to an HMAC-chained
gate_log.jsonl so tampering is detectable: each record's HMAC covers
(record_canonical_json || prev_hmac), so reordering or insertion breaks the
chain and verify_log() reports the first broken index.

This is the "hard evidence of done" — a local, tamper-evident record of exactly
which checks ran, with what tool, and the result. No network, no telemetry.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

try:
    from lib import config
except ImportError:  # allow standalone use / direct execution
    import config  # type: ignore[no-redef]

STATE_DIR = Path(os.path.expanduser("~")) / ".claude" / "state"
STATE_DIR.mkdir(parents=True, exist_ok=True)

LOG_PATH = config.expand(config.get("core.evidence_log", str(STATE_DIR / "gate_log.jsonl")))
SECRET_PATH = STATE_DIR / "gate_secret.key"
LAST_RUN_PATH = STATE_DIR / "last_gate_run.json"
# Anchor: a running (count, last_hmac) signed with the secret. Lets verify_log
# detect truncation/rollback of the log (audit finding H7). The anchor file is
# also write-guarded (auth._STATE_PROTECTED) so an agent cannot rewrite it via a
# tool; against accidental/partial truncation it is the detector.
ANCHOR_PATH = STATE_DIR / "gate_log_anchor.json"


def _get_secret() -> bytes:
    if SECRET_PATH.exists():
        return SECRET_PATH.read_bytes().strip()
    key = secrets.token_bytes(32)
    SECRET_PATH.write_bytes(key)
    try:
        os.chmod(SECRET_PATH, 0o600)
    except OSError:
        pass
    return key


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    try:
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
    except OSError:
        return "ERR"
    return h.hexdigest()


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


@dataclass
class EvidenceRecord:
    check: str
    status: str  # "OK" | "FAIL" | "SKIP" | "AUTOFIX" | "ERROR"
    blocked_reason: str | None = None
    tool: dict | None = None
    inputs: list[dict] = field(default_factory=list)
    exit_code: int | None = None
    duration_ms: int | None = None
    output_digest: str | None = None
    output_excerpt: str | None = None
    autofix: dict | None = None
    notes: str | None = None
    ts: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))


@dataclass
class EvidenceRun:
    run_id: str
    started_at: str
    invocation: str  # "claude-hook" | "repo-shim"
    cwd: str
    repo: str | None = None
    head_sha: str | None = None
    commit_msg_digest: str | None = None
    invocation_argv_digest: str | None = None
    records: list[EvidenceRecord] = field(default_factory=list)
    verdict: str = "PENDING"  # "PASS" | "BLOCK" | "ERROR"
    block_summary: str | None = None

    def add(self, r: EvidenceRecord) -> EvidenceRecord:
        self.records.append(r)
        return r

    def any_fail(self) -> bool:
        return any(r.status in ("FAIL", "ERROR") for r in self.records)

    def first_fail(self) -> EvidenceRecord | None:
        for r in self.records:
            if r.status in ("FAIL", "ERROR"):
                return r
        return None


def _last_hmac() -> str:
    """Read the LAST complete JSONL record, return its _hmac. Robust to any line
    size — seeks backwards from EOF until a full line is available."""
    if not LOG_PATH.exists():
        return ""
    try:
        with open(LOG_PATH, "rb") as f:
            f.seek(0, os.SEEK_END)
            sz = f.tell()
            if sz == 0:
                return ""
            chunk = 8192
            buf = b""
            offset = sz
            while offset > 0:
                read = min(chunk, offset)
                offset -= read
                f.seek(offset)
                buf = f.read(read) + buf
                stripped = buf.rstrip(b"\n")
                if b"\n" in stripped or offset == 0:
                    break
                chunk *= 2
                if chunk > 16 * 1024 * 1024:  # 16 MB safety
                    break
        text = buf.decode("utf-8", errors="ignore")
        lines = [ln for ln in text.splitlines() if ln.strip()]
        if not lines:
            return ""
        try:
            return json.loads(lines[-1]).get("_hmac", "")
        except json.JSONDecodeError:
            return ""
    except OSError:
        return ""


def _acquire_log_lock(timeout: float = 5.0):
    """Exclusive lock on LOG_PATH to serialize concurrent writes (prev_hmac race)."""
    import time as _t

    lock_file = LOG_PATH.with_suffix(".lock")
    deadline = _t.monotonic() + timeout
    while _t.monotonic() < deadline:
        try:
            fd = os.open(str(lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            return lock_file
        except FileExistsError:
            try:
                st = lock_file.stat()
                if _t.time() - st.st_mtime > 30:  # stale lock
                    lock_file.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            _t.sleep(0.05)
    return None  # gave up


def _release_log_lock(lock_file) -> None:
    if lock_file is not None:
        try:
            lock_file.unlink(missing_ok=True)
        except OSError:
            pass


def _anchor_sign(secret: bytes, count: int, last_hmac: str) -> str:
    return hmac.new(secret, f"{count}:{last_hmac}".encode("utf-8"), hashlib.sha256).hexdigest()


def _read_anchor() -> dict | None:
    if not ANCHOR_PATH.exists():
        return None
    try:
        return json.loads(ANCHOR_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _update_anchor(secret: bytes, last_hmac: str) -> None:
    prev = _read_anchor()
    count = int(prev.get("count", 0)) + 1 if prev else 1
    ANCHOR_PATH.write_text(
        json.dumps({"count": count, "last_hmac": last_hmac, "sig": _anchor_sign(secret, count, last_hmac)}),
        encoding="utf-8",
    )


def write_run(run: EvidenceRun) -> Path:
    """Append run as one JSONL line, HMAC-chained to the previous line."""
    lock = _acquire_log_lock()
    try:
        secret = _get_secret()
        prev = _last_hmac()
        payload = asdict(run)
        payload["_prev_hmac"] = prev
        body = _canon(payload)
        mac = hmac.new(secret, body + prev.encode("utf-8"), hashlib.sha256).hexdigest()
        line = body[:-1] + b',"_hmac":"' + mac.encode("ascii") + b'"}' + bytes([10])
        with open(LOG_PATH, "ab") as f:
            f.write(line)
        LAST_RUN_PATH.write_text(
            json.dumps(
                {
                    "run_id": run.run_id,
                    "verdict": run.verdict,
                    "started_at": run.started_at,
                    "ts_written": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "repo": run.repo,
                    "head_sha": run.head_sha,
                    "block_summary": run.block_summary,
                    "checks_run": len(run.records),
                    "checks_failed": sum(1 for r in run.records if r.status in ("FAIL", "ERROR")),
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        _update_anchor(secret, mac)
        return LOG_PATH
    finally:
        _release_log_lock(lock)


def verify_log() -> dict:
    """Replay the HMAC chain. Return {ok, first_break, count[, reason]}."""
    if not LOG_PATH.exists():
        return {"ok": True, "first_break": None, "count": 0}
    secret = _get_secret()
    prev = ""
    count = 0
    with open(LOG_PATH, "rb") as f:
        for i, line in enumerate(f):
            try:
                obj = json.loads(line)
                mac = obj.pop("_hmac", None)
                expected_prev = obj.pop("_prev_hmac", "")
                if expected_prev != prev:
                    return {"ok": False, "first_break": i, "count": count, "reason": "prev_hmac_mismatch"}
                body = _canon(obj | {"_prev_hmac": prev})
                want = hmac.new(secret, body + prev.encode("utf-8"), hashlib.sha256).hexdigest()
                if mac != want:
                    return {"ok": False, "first_break": i, "count": count, "reason": "hmac_mismatch"}
                prev = mac
                count += 1
            except (json.JSONDecodeError, ValueError, KeyError) as e:
                return {"ok": False, "first_break": i, "count": count, "reason": f"parse:{e}"}
    # Anchor check: detect truncation/rollback (log shorter than, or not ending at,
    # the last signed anchor). A valid anchor whose count/last_hmac disagree with the
    # replayed chain means records were removed or the tail was rewritten.
    anchor = _read_anchor()
    if anchor is not None:
        want_sig = _anchor_sign(secret, int(anchor.get("count", -1)), anchor.get("last_hmac", ""))
        if anchor.get("sig") == want_sig:
            if count < int(anchor.get("count", 0)) or prev != anchor.get("last_hmac", ""):
                return {"ok": False, "first_break": count, "count": count,
                        "reason": "anchor_mismatch (truncation/rollback)",
                        "anchored": True, "anchor_count": anchor.get("count")}
    return {"ok": True, "first_break": None, "count": count, "anchored": anchor is not None}
