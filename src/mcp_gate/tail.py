"""``mcp-gate tail``: read an audit log as plain lines (plain or chained, tolerant of damage)."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from typing import Any, TextIO

_CHAIN_FIELDS = {"seq", "ts", "prev", "record", "hash"}


def uk_time(ts: Any) -> str:
    """``2026-12-30T15:30:01.123Z`` as ``30/12/2026 15:30:01`` (UTC, 24-hour)."""
    if not isinstance(ts, str):
        return "?"
    try:
        when = datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return ts
    return when.strftime("%d/%m/%Y %H:%M:%S")


def _short(value: Any, limit: int = 100) -> str:
    text = json.dumps(value, ensure_ascii=True, separators=(",", ":"), default=str)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def describe(rec: dict[str, Any]) -> str:
    """One line for one runlog record."""
    kind = rec.get("kind")
    if kind == "run_start":
        labels = rec.get("labels") if isinstance(rec.get("labels"), dict) else {}
        return (
            f"RUN START  agent={rec.get('agent')} server={labels.get('server')} "
            f"mode={labels.get('mode')}"
        )
    if kind == "tool_call":
        return f"CALL       {rec.get('tool')} {_short(rec.get('args'))}"
    if kind == "approval":
        return f"DECISION   {rec.get('decision')} (rule: {rec.get('rule')}, by: {rec.get('by')})"
    if kind == "tool_result":
        verdict = "ok" if rec.get("ok") else "FAILED"
        hidden = rec.get("redacted") or []
        extra = f", {len(hidden)} redacted" if hidden else ""
        error = f": {rec.get('error')}" if rec.get("error") else ""
        return f"RESULT     {verdict}{extra}{error}"
    if kind == "run_end":
        return f"RUN END    {rec.get('status')}"
    return f"{str(kind).upper()}  {_short({k: v for k, v in rec.items() if k not in ('v', 'run')})}"


def format_line(line: str) -> str:
    """Render one log line; a line that is not usable is shown as damaged, never raised."""
    try:
        obj = json.loads(line)
    except ValueError:
        return f"?? unreadable line: {_short(line, 80)}"
    if not isinstance(obj, dict):
        return f"?? unreadable line: {_short(line, 80)}"
    if set(obj) == _CHAIN_FIELDS and isinstance(obj["record"], dict):
        rec = obj["record"]
    else:
        rec = obj
    return f"{rec.get('seq', obj.get('seq', '?')):>4}  {uk_time(rec.get('ts'))}  {describe(rec)}"


def last_lines(path: str, count: int) -> list[str]:
    with open(path, encoding="utf-8", errors="replace") as handle:
        lines = [ln for ln in handle.read().split("\n") if ln.strip()]
    return lines[-count:] if count > 0 else []


def follow(
    path: str,
    *,
    start_at_end: bool = True,
    interval: float = 0.3,
    should_stop: Callable[[], bool] = lambda: False,
) -> Iterator[str]:
    """Yield lines as they are appended (complete lines only), until ``should_stop``."""
    with open(path, "rb") as handle:
        if start_at_end:
            handle.seek(0, os.SEEK_END)
        pending = b""
        while not should_stop():
            chunk = handle.read()
            if not chunk:
                time.sleep(interval)
                continue
            pending += chunk
            *done, pending = pending.split(b"\n")
            for line in done:
                if line.strip():
                    yield line.decode("utf-8", errors="replace")


def run_tail(path: str, count: int, follow_on: bool, out: TextIO) -> int:
    try:
        lines = last_lines(path, count)
    except OSError as exc:
        out.write(f"mcp-gate: cannot read {path}: {exc.strerror}\n")
        return 2
    for line in lines:
        out.write(format_line(line) + "\n")
    out.flush()
    if follow_on:
        try:
            for line in follow(path):
                out.write(format_line(line) + "\n")
                out.flush()
        except KeyboardInterrupt:
            pass
    return 0
