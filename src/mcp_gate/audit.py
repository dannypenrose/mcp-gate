"""Audit log: runlog v1 JSONL, optionally wrapped in a chainlog-compatible hash chain.

Every line is one JSON object with ``v``, ``run``, ``seq``, ``ts`` and ``kind``. With
``chain=True`` each line is wrapped as chainlog writes it (``seq``, ``ts``, ``prev``,
``record``, ``hash``), so ``chainlog verify`` checks the file directly. The chain code
here is a small vendored copy of chainlog's append, kept byte-compatible with it.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any

GENESIS = "0" * 64
_CHAIN_FIELDS = {"seq", "ts", "prev", "record", "hash"}


class AuditError(Exception):
    """The audit log cannot be written (or safely extended)."""


def canonical_bytes(obj: Any) -> bytes:
    """Sorted keys, no whitespace, UTF-8, NaN and Infinity rejected (chainlog's form)."""
    try:
        text = json.dumps(
            obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
        return text.encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise AuditError(f"record is not canonical JSON: {exc}") from exc


def _now_ms() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _now_us() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def shape(value: Any) -> Any:
    """Describe a value without its content (for ``--no-content``)."""
    size = len(json.dumps(value, ensure_ascii=False, default=str).encode("utf-8"))
    if isinstance(value, dict):
        return {"type": "object", "keys": sorted(map(str, value)), "bytes": size}
    if isinstance(value, list):
        return {"type": "array", "items": len(value), "bytes": size}
    return {"type": type(value).__name__, "bytes": size}


def _last_line(fd: int) -> bytes | None:
    """The last line of the file, or None if empty. Raises if it ends without a newline."""
    size = os.lseek(fd, 0, os.SEEK_END)
    if size == 0:
        return None
    os.lseek(fd, size - 1, os.SEEK_SET)
    if os.read(fd, 1) != b"\n":
        raise AuditError("the audit log ends with a partial line; repair it before appending")
    pos, data = size - 1, b""
    while pos > 0 and b"\n" not in data:
        step = min(65536, pos)
        pos -= step
        os.lseek(fd, pos, os.SEEK_SET)
        data = os.read(fd, step) + data
    return data.rsplit(b"\n", 1)[-1]


class AuditLog:
    """Appends runlog v1 events to a file. Safe for several threads and processes."""

    def __init__(self, path: str | os.PathLike[str], *, chain: bool = False, content: bool = True):
        self.path = os.fspath(path)
        self.chain = chain
        self.content = content
        self.run_id = str(uuid.uuid4())
        self._check_existing()

    def _open(self) -> int:
        fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _check_existing(self) -> None:
        """Fail now, not on the first call, if the file cannot be extended in this mode."""
        try:
            fd = self._open()
        except OSError as exc:
            raise AuditError(f"cannot open audit log {self.path}: {exc.strerror}") from exc
        try:
            self._next_state(fd)
        finally:
            os.close(fd)

    def _next_state(self, fd: int) -> tuple[int, str]:
        """(next seq, previous chain hash) read from the file's last line."""
        last = _last_line(fd)
        if last is None:
            return 0, GENESIS
        try:
            obj = json.loads(last)
            if not isinstance(obj, dict):
                raise ValueError("not an object")
            if self.chain:
                if set(obj) != _CHAIN_FIELDS:
                    raise ValueError("not a chainlog line")
                return int(obj["seq"]) + 1, str(obj["hash"])
            if obj.get("v") != 1 or "_chain" in obj or set(obj) == _CHAIN_FIELDS:
                raise ValueError("not a runlog v1 line")
            return int(obj["seq"]) + 1, GENESIS
        except (ValueError, KeyError, TypeError) as exc:
            mode = "chained (--chain)" if self.chain else "plain (no --chain)"
            raise AuditError(
                f"{self.path} does not end in a {mode} runlog line; "
                "use a new file, or match the mode it was started with"
            ) from exc

    def event(
        self,
        kind: str,
        *,
        id: str | None = None,  # noqa: A002 - the runlog field is called id
        parent: str | None = None,
        actor: str | None = None,
        meta: dict[str, Any] | None = None,
        **fields: Any,
    ) -> dict[str, Any]:
        """Append one event and return the runlog record that was written."""
        try:
            fd = self._open()
        except OSError as exc:
            raise AuditError(f"cannot open audit log {self.path}: {exc.strerror}") from exc
        try:
            seq, prev = self._next_state(fd)
            rec: dict[str, Any] = {
                "v": 1,
                "run": self.run_id,
                "seq": seq,
                "ts": _now_ms(),
                "kind": kind,
            }
            if id is not None:
                rec["id"] = id
            if parent is not None:
                rec["parent"] = parent
            if actor is not None:
                rec["actor"] = actor
            if meta:
                rec["meta"] = meta
            rec.update({k: v for k, v in fields.items() if v is not None})
            if self.chain:
                line = {"seq": seq, "ts": _now_us(), "prev": prev, "record": rec}
                line["hash"] = hashlib.sha256(
                    canonical_bytes({k: line[k] for k in ("seq", "ts", "prev", "record")})
                ).hexdigest()
                data = canonical_bytes(line) + b"\n"
            else:
                data = canonical_bytes(rec) + b"\n"
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
            return rec
        except OSError as exc:
            raise AuditError(f"cannot write audit log {self.path}: {exc.strerror}") from exc
        finally:
            os.close(fd)

    def new_id(self) -> str:
        return str(uuid.uuid4())

    def content_or_shape(self, value: Any) -> Any:
        return value if self.content else shape(value)
