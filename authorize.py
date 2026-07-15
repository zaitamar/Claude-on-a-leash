#!/usr/bin/env python3
"""
Authorize a protected operation — run this in YOUR OWN terminal (never via Claude).

Subcommands:
  setup [--backend B]         Mode 1: generate a PASSPHRASE-encrypted signing key.
  setup --import-pubkey FILE  Mode 2: import only a PUBLIC key (no private key is
                              written here). Generate the private key OFF-BOX and
                              copy its .pub / allowed-signers line to FILE.
  sign                        Sign the local pending challenge -> print the token.
  sign --nonce N --action A   Off-box (mode 2): sign a challenge read from the
                              leash machine's banner, on the device holding the key.
  status                      Show the pending challenge, if any.

Then paste into your next Claude message:   [HOOK-UPDATE-AUTH: <token>]

The token is single-use and bound to that one operation: consumed on first use,
superseded by any new challenge, invalid once expired. Claude cannot produce it —
signing needs your passphrase (entered interactively) or your off-box key.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "hooks"))
from lib import authz, config, crypto_backends  # noqa: E402

_PRINCIPAL = "leash"  # must match crypto_backends._PRINCIPAL


def _paths():
    return (
        config.expand(config.get("auth.private_key")),
        config.expand(config.get("auth.public_key")),
        config.expand(config.get("auth.allowed_signers")),
    )


def cmd_setup(args) -> int:
    priv, pub, allowed = _paths()
    pub.parent.mkdir(parents=True, exist_ok=True)
    backend = crypto_backends.resolve_backend(args.backend or config.get("auth.backend", "auto"))

    if args.import_pubkey:  # mode 2: import public key only, no private key here
        try:
            line = open(args.import_pubkey, encoding="utf-8").read().strip()
        except OSError as e:
            print(f"Cannot read {args.import_pubkey}: {e}", file=sys.stderr)
            return 1
        pub.write_text(line + "\n", encoding="utf-8", newline="\n")
        if backend == "ssh":
            allowed.write_text(f"{_PRINCIPAL} {line}\n", encoding="utf-8", newline="\n")
        print(f"Imported public key -> {pub}")
        if priv.exists():
            print(f"WARNING: a private key still exists at {priv}. For mode 2 it must "
                  "NOT be on this machine — delete it.", file=sys.stderr)
        print("\nNext: set auth.mode=2 in leash.toml, then run "
              "`python hooks/rebuild_manifest.py`.")
        return 0

    # mode 1: generate a local, passphrase-encrypted key
    if int(config.get("auth.mode", 0)) == 2:
        print("auth.mode is 2 (off-box): do NOT generate a private key here. Use "
              "`setup --import-pubkey FILE` with a key made on your other device.",
              file=sys.stderr)
        return 1
    if not sys.stdin.isatty():
        print("REFUSED: key generation needs an interactive terminal for the passphrase.",
              file=sys.stderr)
        return 1
    print(f"Generating a {backend} Ed25519 key at {priv}")
    keygen, _, _ = crypto_backends.get(backend)
    try:
        if backend == "cryptography":
            pw = getpass.getpass("Choose a key passphrase: ")
            if not pw:
                print("Refusing an empty passphrase in mode 1 — it would let Claude "
                      "read the key and sign. Use a real passphrase (or mode 2).",
                      file=sys.stderr)
                return 1
            if pw != getpass.getpass("Confirm passphrase: "):
                print("Passphrases did not match.", file=sys.stderr)
                return 1
            keygen(priv, pub, allowed, pw.encode())
        else:
            # ssh-keygen prompts for (and should require) a passphrase itself.
            print("ssh-keygen will prompt for a passphrase — DO NOT leave it empty.")
            keygen(priv, pub, allowed, None)
            if not crypto_backends.ssh_is_encrypted(priv):
                priv.unlink(missing_ok=True)
                print("REFUSED: the ssh key was created WITHOUT a passphrase. An "
                      "unprotected key lets Claude read and sign with it. Re-run and "
                      "set a passphrase (or use mode 2 / the cryptography backend).",
                      file=sys.stderr)
                return 1
    except Exception as e:  # noqa: BLE001
        print(f"Key generation failed: {e}", file=sys.stderr)
        return 1
    print(f"Wrote public key: {pub}")
    if allowed.exists():
        print(f"Wrote allowed_signers: {allowed}")
    print("\nNext:\n  1. set  auth.mode = 1  and  core.tamper_lock = true  in leash.toml"
          "\n  2. run  python hooks/rebuild_manifest.py   (locks the key material)")
    return 0


def cmd_status(args) -> int:
    p = authz.pending()
    if not p:
        print("No pending challenge.")
        return 0
    print(f"Pending challenge:\n  action : {p.get('action')}\n  nonce  : {p.get('nonce')}\n"
          f"  backend: {p.get('backend')}\n  expires: {p.get('expires')}")
    return 0


def cmd_sign(args) -> int:
    if not sys.stdin.isatty():
        print("REFUSED: authorize.py must run in an interactive terminal. It needs a "
              "passphrase, which is never entered through a non-interactive shell — so "
              "a coding agent cannot produce a token by running this.", file=sys.stderr)
        return 1
    if args.nonce and args.action:  # off-box: challenge supplied by hand
        nonce, action = args.nonce, args.action
        backend = crypto_backends.resolve_backend(config.get("auth.backend", "auto"))
    else:
        p = authz.pending()
        if not p:
            print("No pending challenge. Attempt the protected operation first (or pass "
                  "--nonce/--action from the leash machine's banner).", file=sys.stderr)
            return 1
        nonce, action = p["nonce"], p["action"]
        backend = p.get("backend") or crypto_backends.resolve_backend(config.get("auth.backend", "auto"))

    priv, _, _ = _paths()
    print("You are authorizing this operation:")
    print(f"    {action}")
    print(f"  nonce: {nonce}")
    if not priv.exists():
        print(f"\nPrivate key not found at {priv}. In mode 2, run this on the device "
              "that holds your key.", file=sys.stderr)
        return 1
    try:
        _, sign, _ = crypto_backends.get(backend)
        msg = authz._canonical_msg(nonce, action)
        if backend == "cryptography":
            pw = getpass.getpass("Key passphrase: ")
            token = sign(priv, msg, pw.encode() if pw else None)
        else:
            token = sign(priv, msg, None)  # ssh-keygen prompts on the TTY
    except Exception as e:  # noqa: BLE001
        print(f"Signing failed: {e}", file=sys.stderr)
        return 1
    print("\nPaste this into your next Claude message:\n")
    print(f"  [HOOK-UPDATE-AUTH: {token}]\n")
    print("(single-use — consumed on first use, superseded by a new challenge, "
          "invalid once expired)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Authorize a protected operation (run in your terminal).")
    sub = ap.add_subparsers(dest="cmd")
    s = sub.add_parser("setup", help="generate (mode 1) or import (mode 2) key material")
    s.add_argument("--backend", choices=["ssh", "cryptography", "auto"], default=None)
    s.add_argument("--import-pubkey", dest="import_pubkey", default=None,
                   help="mode 2: import only this public key file; write no private key")
    s.set_defaults(func=cmd_setup)
    sub.add_parser("status", help="show the pending challenge").set_defaults(func=cmd_status)
    sg = sub.add_parser("sign", help="sign the pending (or a supplied) challenge")
    sg.add_argument("--nonce", default=None)
    sg.add_argument("--action", default=None)
    sg.set_defaults(func=cmd_sign)
    args = ap.parse_args()
    if not getattr(args, "func", None):
        args.func = cmd_sign
        args.nonce = args.action = None
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
