#!/usr/bin/env python3
"""
Rebuild the file-integrity manifest after a legitimate hook/config change.

Run this in your terminal after you have (with authorization) edited a protected
file, so the tamper layer's manifest matches the new known-good state. Then
re-apply the read-only lock (see docs/SECURITY.md).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import manifest  # noqa: E402


def main() -> int:
    m = manifest.build_manifest()
    n = len(m.get("files", {}))
    signed = m.get("_signature") not in (None, "NO-SECRET")
    print(f"Manifest rebuilt: {n} files tracked. Signed: {signed}")
    if not signed:
        print("WARNING: no gate_secret.key — manifest is unsigned (tamper lock inactive).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
