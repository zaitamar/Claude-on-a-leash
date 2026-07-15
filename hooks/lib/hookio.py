"""
Shared hook I/O + output protocol for Claude Code hooks.

The live system reimplemented stdin parsing in six places; this centralizes it.

Claude Code hook signalling (exit-code protocol):
  ALLOW : exit 0. stdout is informational (SessionStart: stdout = injected context).
  BLOCK : exit 2. Claude aborts the tool call and feeds STDERR back as the reason.
  WARN  : exit 0 + a stderr message (non-blocking).

Hooks receive the tool call as JSON on stdin.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

BOX = "=" * 64


def read_payload() -> dict:
    """Parse the stdin JSON payload. Fail-open to {} on any parse error —
    callers decide their own fail posture from there."""
    try:
        data = sys.stdin.read()
        return json.loads(data) if data.strip() else {}
    except (json.JSONDecodeError, ValueError, OSError):
        return {}


def tool_name(p: dict) -> str:
    return p.get("tool_name", "") or ""


def tool_input(p: dict) -> dict:
    return p.get("tool_input", {}) or {}


def command(p: dict) -> str:
    return tool_input(p).get("command", "") or ""


def file_targets(p: dict) -> list[str]:
    ti = tool_input(p)
    return [ti[k] for k in ("file_path", "notebook_path") if ti.get(k)]


def new_content(p: dict) -> str:
    ti = tool_input(p)
    return " ".join(str(ti.get(k, "")) for k in ("new_string", "content"))


def latest_user_text(p: dict) -> str:
    """Best-effort latest user turn: inline keys first, then the transcript JSONL.
    Used to read user-only override tokens (Claude cannot forge the user turn)."""
    inline = p.get("user_message") or p.get("user_prompt") or ""
    tp = p.get("transcript_path")
    if not tp or not Path(tp).exists():
        return inline
    last = inline
    try:
        with open(tp, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if obj.get("type") != "user" and (obj.get("message", {}) or {}).get("role") != "user":
                    continue
                msg = obj.get("message", obj)
                content = msg.get("content", "")
                if isinstance(content, str):
                    last = content
                elif isinstance(content, list):
                    last = " ".join(
                        b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text"
                    )
    except OSError:
        return inline
    return last or inline


def block(title: str, detail: str) -> int:
    """Print a boxed block banner to stderr and return exit code 2."""
    print(f"\n{BOX}\n{title}\n{BOX}\n{detail}\n{BOX}", file=sys.stderr)
    return 2


def warn(msg: str) -> int:
    print(msg, file=sys.stderr)
    return 0


def allow() -> int:
    return 0
