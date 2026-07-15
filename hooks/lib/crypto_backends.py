"""
Signing backends for the authorization layer.

Two interchangeable Ed25519 backends, selected by leash.toml `auth.backend`:

  - "ssh"          : shells out to ssh-keygen -Y sign/verify. No pip dependency;
                     ssh ships with Git-for-Windows, macOS, and Linux.
  - "cryptography" : uses the `cryptography` pip library in-process.

Each backend exposes the same interface:
    available() -> bool
    keygen(priv, pub, allowed_signers, passphrase: bytes|None) -> None   # user-run setup
    sign(priv, nonce: bytes, passphrase: bytes|None) -> str               # returns token payload
    verify(verify_material, nonce: bytes, payload: str) -> bool

The security model does NOT depend on hiding these. It depends on the signing
key being passphrase-encrypted (mode 1) or off-box (mode 2): possession of the
public verify-material is useless for forging a signature.
"""
from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

_NS = "leash"  # ssh signature namespace
_PRINCIPAL = "leash"


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s.encode("ascii"))


# ─────────────────────────── cryptography backend ───────────────────────────
def crypto_available() -> bool:
    try:
        import cryptography  # noqa: F401
        return True
    except ImportError:
        return False


def crypto_keygen(priv: Path, pub: Path, _allowed: Path | None, passphrase: bytes | None) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    enc = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase
        else serialization.NoEncryption()
    )
    priv.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            enc,
        )
    )
    try:
        os.chmod(priv, 0o600)
    except OSError:
        pass
    pub.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def crypto_sign(priv: Path, nonce: bytes, passphrase: bytes | None) -> str:
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_private_key(priv.read_bytes(), password=passphrase)
    return "C" + _b64e(key.sign(nonce))


def crypto_verify(pub: Path, nonce: bytes, payload: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization

    if not payload.startswith("C"):
        return False
    try:
        key = serialization.load_pem_public_key(pub.read_bytes())
        key.verify(_b64d(payload[1:]), nonce)
        return True
    except (InvalidSignature, ValueError, OSError):
        return False


# ─────────────────────────────── ssh backend ────────────────────────────────
def ssh_available() -> bool:
    return shutil.which("ssh-keygen") is not None


def ssh_is_encrypted(priv: Path) -> bool:
    """True if the ssh private key is passphrase-encrypted. We probe by trying to
    read the public half with an EMPTY passphrase: it succeeds only for an
    UNENCRYPTED key. An unencrypted signing key is a hole — an agent could read it
    and sign — so setup refuses one."""
    cp = _ssh("-y", "-f", str(priv), "-P", "", timeout=10)
    return cp.returncode != 0


def _ssh(*args: str, stdin: bytes | None = None, timeout: float | None = None,
         env: dict | None = None) -> subprocess.CompletedProcess:
    # timeout matters on the VERIFY path (runs inside a hook, must never hang).
    # sign/keygen are interactive (authorize.py) and pass timeout=None.
    try:
        return subprocess.run(
            ["ssh-keygen", *args],
            input=stdin,
            capture_output=True,
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(list(args), 124, b"", b"ssh-keygen timed out")


def ssh_keygen(priv: Path, pub: Path, allowed: Path | None, passphrase: bytes | None) -> None:
    # -N "" for a passphraseless key ONLY when passphrase is empty (test/dev).
    # A real setup passes passphrase=None so ssh-keygen prompts interactively.
    if priv.exists():
        priv.unlink()
    args = ["-t", "ed25519", "-f", str(priv), "-C", "leash-authz"]
    if passphrase is not None:
        args += ["-N", passphrase.decode() if passphrase else ""]
    cp = _ssh(*args)
    if cp.returncode != 0:
        raise RuntimeError(f"ssh-keygen failed: {cp.stderr.decode(errors='ignore')}")
    # ssh-keygen writes <priv>.pub; mirror it to the configured pub path + build
    # the allowed_signers file.
    generated_pub = priv.with_suffix(priv.suffix + ".pub") if priv.suffix else Path(str(priv) + ".pub")
    pub_line = generated_pub.read_text(encoding="utf-8").strip()
    # newline="\n": some ssh-keygen builds reject CRLF in allowed_signers on Windows.
    pub.write_text(pub_line + "\n", encoding="utf-8", newline="\n")
    if allowed is not None:
        allowed.write_text(f"{_PRINCIPAL} {pub_line}\n", encoding="utf-8", newline="\n")


def ssh_sign(priv: Path, nonce: bytes, passphrase: bytes | None) -> str:
    # Force the on-disk key + its passphrase to be required: drop SSH_AUTH_SOCK so
    # a reachable ssh-agent holding the key can't sign silently (audit H2), and
    # SSH_ASKPASS_REQUIRE=never forces the TTY prompt rather than an askpass helper.
    # ssh-keygen -Y sign then prompts for the passphrase on the TTY: an interactive
    # user succeeds; a non-interactive shell (Claude) has no TTY and no passphrase.
    env = {k: v for k, v in os.environ.items() if k != "SSH_AUTH_SOCK"}
    env["SSH_ASKPASS_REQUIRE"] = "never"
    with tempfile.TemporaryDirectory() as td:
        msg = Path(td) / "nonce"
        msg.write_bytes(nonce)
        cp = _ssh("-Y", "sign", "-f", str(priv), "-n", _NS, str(msg), env=env)
        if cp.returncode != 0:
            raise RuntimeError(f"ssh sign failed: {cp.stderr.decode(errors='ignore')}")
        sig = (Path(str(msg) + ".sig")).read_bytes()
    return "S" + _b64e(sig)


def ssh_verify(allowed: Path, nonce: bytes, payload: str) -> bool:
    if not payload.startswith("S"):
        return False
    try:
        sig = _b64d(payload[1:])
    except (ValueError, OSError):
        return False
    with tempfile.TemporaryDirectory() as td:
        sigf = Path(td) / "nonce.sig"
        sigf.write_bytes(sig)
        cp = _ssh(
            "-Y", "verify", "-f", str(allowed),
            "-I", _PRINCIPAL, "-n", _NS, "-s", str(sigf),
            stdin=nonce, timeout=20,
        )
        return cp.returncode == 0


# ─────────────────────────────── dispatch ───────────────────────────────────
_BACKENDS = {
    "ssh": (ssh_available, ssh_keygen, ssh_sign, ssh_verify),
    "cryptography": (crypto_available, crypto_keygen, crypto_sign, crypto_verify),
}


def resolve_backend(name: str) -> str:
    """Resolve 'auto' to the first available backend; validate an explicit one."""
    if name == "auto":
        if ssh_available():
            return "ssh"
        if crypto_available():
            return "cryptography"
        raise RuntimeError("no signing backend available (need ssh-keygen or `cryptography`)")
    if name not in _BACKENDS:
        raise ValueError(f"unknown auth backend: {name}")
    if not _BACKENDS[name][0]():
        raise RuntimeError(f"auth backend '{name}' selected but not available")
    return name


def get(name: str):
    """Return (keygen, sign, verify) for a resolved backend name."""
    _, kg, sg, vf = _BACKENDS[name]
    return kg, sg, vf
