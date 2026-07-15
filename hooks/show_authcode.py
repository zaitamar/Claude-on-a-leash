#!/usr/bin/env python3
"""
DEPRECATED shim — kept so old docs/commands still resolve.

The old daily-rotating HMAC token was removed: an agent that can read
gate_secret.key could recompute it, so it never actually kept Claude out.
Authorization is now a SINGLE-USE SIGNATURE produced by authorize.py.

This just points you there and shows any pending challenge.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import authz  # noqa: E402


def main() -> int:
    print("The daily-token model was removed. Authorize via authorize.py:")
    print("  python authorize.py setup    # one-time: create your signing key")
    print("  python authorize.py sign     # sign the pending challenge -> token")
    p = authz.pending()
    if p:
        print(f"\nPending challenge:\n  action: {p.get('action')}\n  nonce : {p.get('nonce')}")
    else:
        print("\nNo pending challenge right now.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
