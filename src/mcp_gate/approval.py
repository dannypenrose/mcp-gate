"""Human approval on the controlling terminal.

The prompt goes to ``/dev/tty``, never to stdout (which carries the MCP protocol) and never
to stdin (which the client owns). With no terminal, the answer is deny: a gate that
approves because nobody could be asked is not a gate.
"""

from __future__ import annotations

import errno
import json
import os
import select
import termios
import threading
import time
from dataclasses import dataclass
from typing import Any

MAX_ARGS_SHOWN = 4000


@dataclass(frozen=True)
class Answer:
    """``allow`` is the verdict; ``reason`` explains any fallback or refusal."""

    allow: bool
    always: bool = False
    reason: str = ""


def render_args(args: Any, limit: int = MAX_ARGS_SHOWN) -> str:
    """Arguments as one ASCII-only line, so a hostile value cannot move the cursor or fake text."""
    text = json.dumps(args, ensure_ascii=True, sort_keys=True, default=str)
    if len(text) > limit:
        return f"{text[:limit]} ... [{len(text) - limit} more characters not shown]"
    return text


def parse_answer(text: str) -> Answer:
    """Only an explicit yes allows. Blank means the default, which is no."""
    word = text.strip().lower()
    if word in ("y", "yes"):
        return Answer(True)
    if word in ("a", "always"):
        return Answer(True, always=True)
    if word in ("", "n", "no"):
        return Answer(False, reason="refused")
    return Answer(False, reason="invalid_answer")


class Approver:
    """Asks one question at a time. Safe to call from several threads."""

    def __init__(self, timeout: float = 120.0, *, tty_path: str = "/dev/tty") -> None:
        # tty_path exists for tests only. It is deliberately not a command-line option or an
        # environment variable, so nothing the agent controls can redirect the question.
        self.timeout = timeout
        self._tty_path = tty_path
        self._lock = threading.Lock()

    def ask(self, tool: str, args: Any, rule: str, stop: threading.Event | None = None) -> Answer:
        stop = stop or threading.Event()
        with self._lock:
            if stop.is_set():
                return Answer(False, reason="cancelled")
            try:
                fd = os.open(self._tty_path, os.O_RDWR | os.O_NOCTTY)
            except OSError:
                return Answer(False, reason="no_tty")
            try:
                return self._ask_on(fd, tool, args, rule, stop)
            except OSError as exc:
                # EIO: the terminal went away or is not in the foreground (SIGTTIN is ignored).
                code = "tty_unavailable" if exc.errno in (errno.EIO, errno.ENOTTY) else "tty_error"
                return Answer(False, reason=code)
            finally:
                os.close(fd)

    def _ask_on(self, fd: int, tool: str, args: Any, rule: str, stop: threading.Event) -> Answer:
        try:
            # Drop anything typed ahead of time, so a stray "y" cannot answer for the human.
            termios.tcflush(fd, termios.TCIFLUSH)
        except termios.error:
            return Answer(False, reason="no_tty")
        prompt = (
            "\n[mcp-gate] approval needed\n"
            f"  tool: {json.dumps(tool)}\n"
            f"  rule: {json.dumps(rule)}\n"
            f"  args: {render_args(args)}\n"
            "Allow? [y]es / [n]o / [a]lways this session (default no): "
        )
        os.write(fd, prompt.encode("ascii"))
        deadline = None if self.timeout <= 0 else time.monotonic() + self.timeout
        buf = b""
        while b"\n" not in buf:
            if stop.is_set():
                os.write(fd, b"\n[mcp-gate] cancelled by the client\n")
                return Answer(False, reason="cancelled")
            wait = 0.25
            if deadline is not None:
                left = deadline - time.monotonic()
                if left <= 0:
                    os.write(fd, b"\n[mcp-gate] no answer in time: denied\n")
                    return Answer(False, reason="timeout")
                wait = min(wait, left)
            ready, _, _ = select.select([fd], [], [], wait)
            if not ready:
                continue
            chunk = os.read(fd, 1024)
            if not chunk:
                return Answer(False, reason="eof")
            buf += chunk
            if len(buf) > 4096:
                return Answer(False, reason="invalid_answer")
        line = buf.split(b"\n", 1)[0].decode("utf-8", errors="replace")
        if "\x04" in line:  # Ctrl-D at the start of a line
            return Answer(False, reason="eof")
        return parse_answer(line)
