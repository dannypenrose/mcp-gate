"""JSON-RPC 2.0 line framing and message parsing for MCP over stdio.

MCP's stdio transport is one JSON message per line. Everything here is strict on
purpose: a message mcp-gate cannot read with certainty is refused, never guessed at.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, NamedTuple

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
SERVER_ERROR = -32000

DEFAULT_MAX_BYTES = 16 * 1024 * 1024


class FrameError(ValueError):
    """A message that cannot be accepted. ``code`` is the JSON-RPC error code to answer with."""

    def __init__(self, code: int, message: str, msg_id: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.msg_id = msg_id


class Frame(NamedTuple):
    """One unit from the line buffer: a complete line, or a problem with the stream."""

    kind: str  # "line", "oversize" or "incomplete"
    data: bytes


class LineBuffer:
    """Splits a byte stream into lines, tolerating reads that cut a line anywhere.

    A line longer than ``max_bytes`` is reported once as ``oversize`` and the rest of it
    is discarded up to the next newline. Bytes left over at end of stream are reported as
    ``incomplete`` rather than treated as a message, since the writer never finished them.
    """

    def __init__(self, max_bytes: int = DEFAULT_MAX_BYTES) -> None:
        self._max = max_bytes
        self._buf = bytearray()
        self._discarding = False

    def feed(self, data: bytes) -> list[Frame]:
        frames: list[Frame] = []
        while data:
            if self._discarding:
                nl = data.find(b"\n")
                if nl < 0:
                    return frames
                data = data[nl + 1 :]
                self._discarding = False
                continue
            nl = data.find(b"\n")
            if nl < 0:
                self._buf += data
                if len(self._buf) > self._max:
                    frames.append(Frame("oversize", b""))
                    self._buf.clear()
                    self._discarding = True
                return frames
            self._buf += data[:nl]
            data = data[nl + 1 :]
            line = bytes(self._buf)
            self._buf.clear()
            if len(line) > self._max:
                frames.append(Frame("oversize", b""))
                continue
            line = line.removesuffix(b"\r")
            if line.strip():
                frames.append(Frame("line", line))
        return frames

    def finish(self) -> list[Frame]:
        """Call at end of stream."""
        leftover = bytes(self._buf).strip()
        self._buf.clear()
        was_discarding, self._discarding = self._discarding, False
        if was_discarding or leftover:
            return [Frame("incomplete", leftover)]
        return []


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _no_constants(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def parse(line: bytes) -> Any:
    """Parse one line as strict JSON.

    Duplicate object keys are refused: two parsers can read ``{"name": "a", "name": "b"}``
    differently, and a policy decision made on one reading must hold for the other.
    """
    try:
        text = line.decode("utf-8")
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except UnicodeDecodeError as exc:
        raise FrameError(PARSE_ERROR, f"message is not valid UTF-8: {exc.reason}") from exc
    except ValueError as exc:
        raise FrameError(PARSE_ERROR, f"message is not valid JSON: {exc}") from exc
    except RecursionError as exc:
        raise FrameError(PARSE_ERROR, "message is nested too deeply") from exc


@dataclass(frozen=True)
class Message:
    """A classified JSON-RPC message (never a batch)."""

    kind: str  # "request", "notification" or "response"
    id: Any  # None for notifications; may also be None for a request with a null id
    method: str | None
    params: Any
    obj: dict[str, Any]


def _valid_id(value: Any) -> bool:
    return (
        value is None
        or isinstance(value, str)
        or (isinstance(value, (int, float)) and not isinstance(value, bool))
    )


def id_key(value: Any) -> tuple[str, Any]:
    """A hashable key for a request id. ``1`` and ``1.0`` match; ``1`` and ``"1"`` do not."""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, str):
        return ("s", value)
    if value is None:
        return ("n", None)
    return ("i", value)


def classify(obj: Any) -> Message:
    """Classify a parsed single message; raise ``FrameError`` if it is not a valid one."""
    if not isinstance(obj, dict):
        raise FrameError(INVALID_REQUEST, "message must be a JSON object")
    msg_id = obj.get("id") if "id" in obj else None
    safe_id = msg_id if _valid_id(msg_id) else None
    if obj.get("jsonrpc") != "2.0":
        raise FrameError(INVALID_REQUEST, 'missing or wrong "jsonrpc" (must be "2.0")', safe_id)
    if "id" in obj and not _valid_id(obj["id"]):
        raise FrameError(INVALID_REQUEST, "id must be a string, a number or null")
    if "method" in obj:
        method = obj["method"]
        if not isinstance(method, str) or not method:
            raise FrameError(INVALID_REQUEST, "method must be a non-empty string", safe_id)
        params = obj.get("params")
        if params is not None and not isinstance(params, (dict, list)):
            raise FrameError(INVALID_REQUEST, "params must be an object or an array", safe_id)
        kind = "request" if "id" in obj else "notification"
        return Message(kind, msg_id, method, params, obj)
    if "result" in obj or "error" in obj:
        if "id" not in obj:
            raise FrameError(INVALID_REQUEST, "response has no id")
        if "result" in obj and "error" in obj:
            raise FrameError(INVALID_REQUEST, "response has both result and error", safe_id)
        return Message("response", msg_id, None, None, obj)
    raise FrameError(INVALID_REQUEST, "not a request, notification or response", safe_id)


def error_response(msg_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": err}


def encode(obj: Any) -> bytes:
    """Serialise a message as one compact line."""
    text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    try:
        return text.encode("utf-8") + b"\n"
    except UnicodeEncodeError:
        # A lone surrogate (from a \ud800 escape) cannot be written as UTF-8; keep it escaped.
        text = json.dumps(obj, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
        return text.encode("ascii") + b"\n"
