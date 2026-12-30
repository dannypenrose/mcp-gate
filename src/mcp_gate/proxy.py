"""The gate: a stdio proxy that sits between an MCP client and an MCP server.

The client talks to mcp-gate as if it were the server. Every ``tools/call`` is decided by
the policy (and, for ``ask``, by a person on the terminal) before it reaches the real server;
every result passes through redaction on the way back. Everything else is passed along
untouched. Whatever cannot be understood with certainty is refused.
"""

from __future__ import annotations

import os
import select
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from . import __version__, jsonrpc, redact
from .approval import Approver, render_args
from .audit import AuditError, AuditLog
from .jsonrpc import FrameError, LineBuffer, Message, id_key
from .policy import Decision, Policy

GRACE_SECONDS = 3.0


@dataclass
class _Entry:
    """A request from the client that has not been answered yet."""

    msg_id: Any
    kind: str  # "call" (forwarded tools/call), "other" (forwarded request), "ask" (waiting)
    call_id: str = ""
    tool: str = ""
    started: float = field(default_factory=time.monotonic)
    cancel: threading.Event = field(default_factory=threading.Event)


def _text_result(text: str, is_error: bool) -> dict[str, Any]:
    return {"isError": is_error, "content": [{"type": "text", "text": text}]}


def _denial_text(decision: Decision, reason: str) -> str:
    rule = decision.rule
    if reason == "no_tty":
        why = "approval is needed but there is no terminal to ask on"
    elif reason == "timeout":
        why = "nobody answered the approval prompt in time"
    elif reason in ("refused", "invalid_answer"):
        why = "the person at the terminal did not approve it"
    elif reason == "cancelled":
        why = "the request was cancelled"
    elif reason == "dry_run_no_prompt":
        why = "dry-run never asks, so a call that needs approval is not run"
    elif decision.rule == "policy-error":
        why = decision.reason or "the policy could not be evaluated"
    else:
        why = "the policy denies it"
    return f"Denied by mcp-gate ({why}; rule: {rule})"


class Gate:
    def __init__(
        self,
        *,
        command: list[str],
        policy: Policy,
        audit: AuditLog,
        approver: Approver,
        dry_run: bool = False,
        server_name: str = "",
        agent_name: str = "unknown",
        max_message_bytes: int = jsonrpc.DEFAULT_MAX_BYTES,
        in_fd: int = 0,
        out_fd: int = 1,
    ) -> None:
        self.command = command
        self.policy = policy
        self.audit = audit
        self.approver = approver
        self.dry_run = dry_run
        self.server_name = server_name or os.path.basename(command[0])
        self.agent_name = agent_name
        self.max_bytes = max_message_bytes
        self._in_fd = in_fd
        self._out_fd = out_fd
        self._proc: subprocess.Popen[bytes] | None = None
        self._lock = threading.Lock()  # guards _inflight and _grants
        self._out_lock = threading.Lock()
        self._srv_lock = threading.Lock()
        self._inflight: dict[tuple[str, Any], _Entry] = {}
        self._grants: set[tuple[str, str]] = set()
        self._workers: list[threading.Thread] = []
        self._wake_r, self._wake_w = os.pipe()
        self._client_eof = False
        self._server_gone = threading.Event()
        self._signal: int | None = None
        self._reader: threading.Thread | None = None

    # --- output helpers ------------------------------------------------------------------------

    def _warn(self, text: str) -> None:
        try:
            sys.stderr.write(f"mcp-gate: {text}\n")
            sys.stderr.flush()
        except OSError:
            pass

    def _write_all(self, fd: int, data: bytes) -> bool:
        view = memoryview(data)
        try:
            while view:
                view = view[os.write(fd, view) :]
        except OSError:
            return False
        return True

    def _to_client(self, data: bytes) -> None:
        with self._out_lock:
            self._write_all(self._out_fd, data)  # a client that has gone cannot be told

    def _reply(self, msg_id: Any, result: dict[str, Any]) -> None:
        self._to_client(jsonrpc.encode({"jsonrpc": "2.0", "id": msg_id, "result": result}))

    def _reply_error(self, msg_id: Any, code: int, message: str) -> None:
        self._to_client(jsonrpc.encode(jsonrpc.error_response(msg_id, code, message)))

    def _to_server(self, data: bytes) -> bool:
        proc = self._proc
        if proc is None or proc.stdin is None:
            return False
        with self._srv_lock:
            try:
                proc.stdin.write(data)
                proc.stdin.flush()
            except (OSError, ValueError):
                return False
        return True

    # --- audit helpers -------------------------------------------------------------------------

    def _log(self, kind: str, **kw: Any) -> dict[str, Any] | None:
        """Write an event; on failure warn and carry on (used where the call is already settled)."""
        try:
            return self.audit.event(kind, **kw)
        except AuditError as exc:
            self._warn(f"audit log write failed: {exc}")
            return None

    def _protocol_error(self, side: str, error: str) -> None:
        self._log("mcp-gate.protocol_error", actor="proxy", side=side, error=error)

    def _log_args(self, args: Any) -> Any:
        try:
            shown, _ = redact.apply(self.policy.redactions, args, pointers=False)
        except Exception:  # noqa: BLE001 - never log what could not be redacted
            return {"unavailable": "arguments could not be redacted for the log"}
        return self.audit.content_or_shape(shown)

    # --- in-flight bookkeeping -----------------------------------------------------------------

    def _register(self, msg_id: Any, kind: str, **kw: Any) -> _Entry | None:
        key = id_key(msg_id)
        with self._lock:
            if key in self._inflight:
                return None
            entry = _Entry(msg_id, kind, **kw)
            self._inflight[key] = entry
            return entry

    def _take(self, entry: _Entry) -> bool:
        """Remove ``entry``; only the caller that gets True may answer it."""
        key = id_key(entry.msg_id)
        with self._lock:
            if self._inflight.get(key) is entry:
                del self._inflight[key]
                return True
        return False

    # --- finishing a call without the server --------------------------------------------------

    def _finish_local(
        self,
        msg_id: Any,
        call_id: str,
        text: str,
        *,
        entry: _Entry | None = None,
        reply: bool = True,
        meta: dict[str, Any] | None = None,
        is_error: bool = True,
    ) -> None:
        if entry is not None and not self._take(entry):
            return
        result = _text_result(text, is_error)
        self._log(
            "tool_result",
            id=self.audit.new_id(),
            parent=call_id,
            actor="proxy",
            ok=not is_error,
            output=self.audit.content_or_shape(result),
            redacted=[],
            error=text if is_error else None,
            meta=meta,
        )
        if reply:
            self._reply(msg_id, result)

    def _finish_error(self, entry: _Entry, code: int, message: str) -> None:
        if not self._take(entry):
            return
        if entry.kind in ("call", "ask"):
            self._log(
                "tool_result",
                id=self.audit.new_id(),
                parent=entry.call_id,
                actor="proxy",
                ok=False,
                output=None,
                redacted=[],
                error=message,
            )
        self._reply_error(entry.msg_id, code, message)

    # --- the client side -----------------------------------------------------------------------

    def _client_bytes(self, lines: LineBuffer, data: bytes) -> None:
        for frame in lines.feed(data):
            self._client_frame(frame)

    def _client_frame(self, frame: jsonrpc.Frame) -> None:
        if frame.kind == "oversize":
            self._protocol_error("client", f"message larger than {self.max_bytes} bytes")
            self._reply_error(None, jsonrpc.INVALID_REQUEST, "message too large")
            return
        if frame.kind == "incomplete":
            self._protocol_error("client", "stream ended in the middle of a message")
            return
        try:
            obj = jsonrpc.parse(frame.data)
        except FrameError as exc:
            self._protocol_error("client", str(exc))
            self._reply_error(None, exc.code, str(exc))
            return
        if isinstance(obj, list):
            self._client_batch(obj, frame.data)
            return
        try:
            msg = jsonrpc.classify(obj)
        except FrameError as exc:
            self._protocol_error("client", str(exc))
            self._reply_error(exc.msg_id, exc.code, str(exc))
            return
        self._client_message(msg, frame.data)

    def _client_batch(self, items: list[Any], raw: bytes) -> None:
        if not items:
            self._reply_error(None, jsonrpc.INVALID_REQUEST, "empty batch")
            return
        msgs: list[Message] = []
        problems: list[tuple[Any, str]] = []
        for item in items:
            try:
                msgs.append(jsonrpc.classify(item))
            except FrameError as exc:
                problems.append((exc.msg_id, str(exc)))
        if not problems and not any(m.method == "tools/call" for m in msgs):
            self._forward_plain_batch(msgs, raw)
            return
        why = (
            "a batch that contains tools/call is not supported by mcp-gate; send calls one by one"
            if not problems
            else "invalid message in batch"
        )
        self._protocol_error("client", why)
        replies = [
            jsonrpc.error_response(m.id, jsonrpc.INVALID_REQUEST, why)
            for m in msgs
            if m.kind == "request"
        ] + [jsonrpc.error_response(i, jsonrpc.INVALID_REQUEST, text) for i, text in problems]
        self._to_client(jsonrpc.encode(replies or jsonrpc.error_response(None, -32600, why)))

    def _forward_plain_batch(self, msgs: list[Message], raw: bytes) -> None:
        entries = []
        for m in msgs:
            if m.kind == "request":
                entry = self._register(m.id, "other")
                if entry is None:
                    self._reply_error(m.id, jsonrpc.INVALID_REQUEST, "request id already in use")
                    return
                entries.append(entry)
        if not self._to_server(raw + b"\n"):
            for entry in entries:
                self._finish_error(entry, jsonrpc.SERVER_ERROR, "the MCP server is not running")

    def _client_message(self, msg: Message, raw: bytes) -> None:
        if msg.method == "tools/call":
            self._handle_call(msg)
            return
        if msg.kind == "request":
            entry = self._register(msg.id, "other")
            if entry is None:
                self._reply_error(msg.id, jsonrpc.INVALID_REQUEST, "request id already in use")
                return
            if not self._to_server(raw + b"\n"):
                self._finish_error(entry, jsonrpc.SERVER_ERROR, "the MCP server is not running")
            return
        if msg.method == "notifications/cancelled" and isinstance(msg.params, dict):
            with self._lock:
                waiting = self._inflight.get(id_key(msg.params.get("requestId")))
            if waiting is not None and waiting.kind == "ask":
                waiting.cancel.set()  # never reached the server, so the server is not told
                return
        self._to_server(raw + b"\n")

    # --- tools/call ----------------------------------------------------------------------------

    def _handle_call(self, msg: Message) -> None:
        if msg.kind == "notification":
            self._protocol_error("client", "tools/call sent without an id; dropped")
            return
        params = msg.params
        if (
            not isinstance(params, dict)
            or not isinstance(params.get("name"), str)
            or not params["name"]
            or not isinstance(params.get("arguments", {}), dict)
        ):
            self._reply_error(
                msg.id,
                jsonrpc.INVALID_PARAMS,
                "tools/call needs params.name (a string) and optional params.arguments (an object)",
            )
            return
        tool: str = params["name"]
        args: dict[str, Any] = params.get("arguments", {})
        with self._lock:
            if id_key(msg.id) in self._inflight:
                busy = True
            else:
                busy = False
        if busy:
            self._reply_error(msg.id, jsonrpc.INVALID_REQUEST, "request id already in use")
            return
        decision = self.policy.decide(tool, args)
        call_id = self.audit.new_id()
        try:
            self.audit.event(
                "tool_call",
                id=call_id,
                actor="agent",
                tool=tool,
                server=self.server_name,
                args=self._log_args(args),
            )
        except AuditError as exc:
            self._warn(f"audit log write failed, call refused: {exc}")
            self._reply(
                msg.id, _text_result("Denied by mcp-gate (the audit log cannot be written)", True)
            )
            return

        if decision.action == "deny":
            self._decided(call_id, decision, "deny", "policy")
            self._finish_local(msg.id, call_id, _denial_text(decision, ""))
            return
        if self.dry_run:
            self._dry_run(msg, call_id, tool, args, decision)
            return
        if decision.action == "allow":
            if not self._decided(call_id, decision, "allow", "policy", strict=True):
                self._finish_local(
                    msg.id, call_id, "Denied by mcp-gate (the audit log cannot be written)"
                )
                return
            entry = self._register(msg.id, "call", call_id=call_id, tool=tool)
            if entry is None:
                self._finish_local(msg.id, call_id, "Denied by mcp-gate (request id in use)")
                return
            self._forward(entry, msg)
            return
        self._ask(msg, call_id, tool, args, decision)

    def _decided(
        self,
        call_id: str,
        decision: Decision,
        outcome: str,
        by: str,
        *,
        meta: dict[str, Any] | None = None,
        strict: bool = False,
    ) -> bool:
        fields: dict[str, Any] = {
            "id": self.audit.new_id(),
            "parent": call_id,
            "actor": "human" if by == "human" else "proxy",
            "decision": outcome,
            "rule": decision.rule,
            "by": by,
            "meta": meta,
        }
        if strict:
            try:
                self.audit.event("approval", **fields)
            except AuditError as exc:
                self._warn(f"audit log write failed, call refused: {exc}")
                return False
            return True
        return self._log("approval", **fields) is not None

    def _forward(self, entry: _Entry, msg: Message) -> None:
        if self._server_gone.is_set() or not self._to_server(jsonrpc.encode(msg.obj)):
            self._finish_error(entry, jsonrpc.SERVER_ERROR, "the MCP server is not running")

    def _dry_run(
        self, msg: Message, call_id: str, tool: str, args: dict[str, Any], decision: Decision
    ) -> None:
        meta: dict[str, Any] = {"dry_run": True, "policy_action": decision.action}
        if decision.action == "ask":
            meta["reason"] = "dry_run_no_prompt"
            self._decided(call_id, decision, "ask_deny", "policy", meta=meta)
            self._finish_local(
                msg.id,
                call_id,
                _denial_text(decision, "dry_run_no_prompt"),
                meta={"dry_run": True},
            )
            return
        self._decided(call_id, decision, "allow", "policy", meta=meta)
        text = (
            f"[mcp-gate dry-run] would have called {tool} with arguments {render_args(args, 500)}"
        )
        self._finish_local(msg.id, call_id, text, is_error=False, meta={"dry_run": True})

    def _ask(
        self, msg: Message, call_id: str, tool: str, args: dict[str, Any], decision: Decision
    ) -> None:
        grant = (decision.rule, tool)
        with self._lock:
            granted = grant in self._grants
        if granted:
            entry = self._register(msg.id, "call", call_id=call_id, tool=tool)
            if entry is None:
                self._finish_local(msg.id, call_id, "Denied by mcp-gate (request id in use)")
                return
            if not self._decided(
                call_id, decision, "ask_allow", "human", meta={"session_grant": True}, strict=True
            ):
                self._finish_local(
                    msg.id,
                    call_id,
                    "Denied by mcp-gate (the audit log cannot be written)",
                    entry=entry,
                )
                return
            self._forward(entry, msg)
            return
        entry = self._register(msg.id, "ask", call_id=call_id, tool=tool)
        if entry is None:
            self._finish_local(msg.id, call_id, "Denied by mcp-gate (request id in use)")
            return
        worker = threading.Thread(
            target=self._ask_worker, args=(msg, entry, args, decision), daemon=True
        )
        self._workers = [w for w in self._workers if w.is_alive()] + [worker]
        worker.start()

    def _ask_worker(
        self, msg: Message, entry: _Entry, args: dict[str, Any], decision: Decision
    ) -> None:
        answer = self.approver.ask(entry.tool, args, decision.rule, entry.cancel)
        if answer.allow:
            outcome, by, meta = "ask_allow", "human", None
            if answer.always:
                meta = {"always": True}
                with self._lock:
                    self._grants.add((decision.rule, entry.tool))
        else:
            # No terminal, a timeout and a refusal are all "the policy asked and nobody allowed".
            by = "human" if answer.reason in ("refused", "invalid_answer") else "policy"
            outcome, meta = "ask_deny", {"reason": answer.reason}
        logged = self._decided(entry.call_id, decision, outcome, by, meta=meta, strict=answer.allow)
        if answer.allow and logged:
            with self._lock:
                alive = self._inflight.get(id_key(entry.msg_id)) is entry
                if alive:
                    entry.kind = "call"
            if alive:
                self._forward(entry, msg)
            return
        if answer.allow:
            self._finish_local(
                entry.msg_id,
                entry.call_id,
                "Denied by mcp-gate (the audit log cannot be written)",
                entry=entry,
            )
            return
        self._finish_local(
            entry.msg_id,
            entry.call_id,
            _denial_text(decision, answer.reason),
            entry=entry,
            reply=answer.reason != "cancelled",
        )

    # --- the server side -----------------------------------------------------------------------

    def _server_loop(self) -> None:
        proc = self._proc
        assert proc is not None and proc.stdout is not None  # noqa: S101 - set by run()
        fd = proc.stdout.fileno()
        lines = LineBuffer(self.max_bytes)
        while True:
            try:
                data = os.read(fd, 65536)
            except OSError:
                break
            if not data:
                break
            for frame in lines.feed(data):
                self._server_frame(frame)
        for frame in lines.finish():
            self._server_frame(frame)
        self._on_server_gone()

    def _server_frame(self, frame: jsonrpc.Frame) -> None:
        if frame.kind != "line":
            self._protocol_error("server", f"unusable output from the server ({frame.kind})")
            return
        try:
            obj = jsonrpc.parse(frame.data)
        except FrameError as exc:
            self._protocol_error("server", str(exc))
            return
        if isinstance(obj, list):
            out = [o for o in (self._server_message(x, None) for x in obj) if o is not None]
            if out:
                self._to_client(jsonrpc.encode(out))
            return
        out_obj = self._server_message(obj, frame.data)
        if out_obj is not None:
            self._to_client(out_obj if isinstance(out_obj, bytes) else jsonrpc.encode(out_obj))

    def _server_message(self, obj: Any, raw: bytes | None) -> Any:
        """Return what to send the client (bytes if untouched, an object if changed), or None."""
        try:
            msg = jsonrpc.classify(obj)
        except FrameError as exc:
            self._protocol_error("server", str(exc))
            return None
        if msg.kind != "response":
            return raw + b"\n" if raw is not None else obj
        with self._lock:
            entry = self._inflight.get(id_key(msg.id))
        if entry is None or entry.kind == "ask":
            if entry is not None:
                self._protocol_error("server", "response to a request that was never forwarded")
                return None
            return raw + b"\n" if raw is not None else obj  # a reply to a server-made request
        if not self._take(entry):
            return None
        if entry.kind == "other":
            return raw + b"\n" if raw is not None else obj
        return self._tool_response(entry, msg)

    def _tool_response(self, entry: _Entry, msg: Message) -> dict[str, Any]:
        obj = dict(msg.obj)
        field_name = "result" if "result" in obj else "error"
        ok = field_name == "result" and not (
            isinstance(obj["result"], dict) and obj["result"].get("isError") is True
        )
        pointers: list[str] = []
        try:
            if self.policy.redactions:
                obj[field_name], pointers = redact.apply(
                    self.policy.redactions, obj[field_name], pointers=field_name == "result"
                )
        except Exception as exc:  # noqa: BLE001 - never pass on what could not be redacted
            self._warn(f"redaction failed, result withheld: {exc}")
            obj = jsonrpc.error_response(
                msg.id, jsonrpc.INTERNAL_ERROR, "mcp-gate could not redact this result; withheld"
            )
            field_name, ok, pointers = "error", False, []
        error_text = None
        if field_name == "error":
            err = obj["error"]
            code = err.get("code") if isinstance(err, dict) else None
            text = err.get("message") if isinstance(err, dict) else None
            error_text = f"{code}: {text}"
        elif not ok:
            error_text = "the tool reported an error (isError)"
        self._log(
            "tool_result",
            id=self.audit.new_id(),
            parent=entry.call_id,
            actor="tool",
            ok=ok,
            output=self.audit.content_or_shape(obj[field_name]) if field_name == "result" else None,
            redacted=pointers,
            error=error_text,
            meta={"duration_ms": int((time.monotonic() - entry.started) * 1000)},
        )
        return obj

    def _on_server_gone(self) -> None:
        self._server_gone.set()
        with self._lock:
            entries = list(self._inflight.values())
        for entry in entries:
            entry.cancel.set()
            self._finish_error(entry, jsonrpc.SERVER_ERROR, "the MCP server exited")
        os.write(self._wake_w, b"x")

    # --- running -------------------------------------------------------------------------------

    def run(self) -> int:
        try:
            self._proc = subprocess.Popen(  # noqa: S603 - running the server is the whole job
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                start_new_session=True,  # no controlling terminal, so it cannot read approvals
            )
        except OSError as exc:
            self._warn(f"cannot start the MCP server {self.command[0]!r}: {exc.strerror or exc}")
            self._log(
                "run_end", actor="proxy", status="error", meta={"reason": "server_start_failed"}
            )
            return 127
        self._log(
            "run_start",
            actor="proxy",
            agent=self.agent_name,
            labels={
                "server": self.server_name,
                "mode": "dry-run" if self.dry_run else "enforce",
                "policy": self.policy.source,
                "policy_sha256": self.policy.sha256,
            },
            meta={"mcp_gate": __version__},
        )
        installed = self._install_signals()
        self._reader = threading.Thread(target=self._server_loop, daemon=True)
        self._reader.start()
        try:
            self._client_loop()
        finally:
            code, status = self._shutdown()
            self._restore_signals(installed)
        self._log("run_end", actor="proxy", status=status, meta={"exit_code": code})
        return code

    def _client_loop(self) -> None:
        lines = LineBuffer(self.max_bytes)
        while not self._server_gone.is_set() and self._signal is None:
            try:
                ready, _, _ = select.select([self._in_fd, self._wake_r], [], [])
            except (OSError, ValueError, InterruptedError):
                continue
            if self._wake_r in ready:
                break
            try:
                data = os.read(self._in_fd, 65536)
            except InterruptedError:
                continue
            except OSError:
                data = b""
            if not data:
                self._client_eof = True
                for frame in lines.finish():
                    self._client_frame(frame)
                return
            self._client_bytes(lines, data)

    def _shutdown(self) -> tuple[int, str]:
        proc = self._proc
        assert proc is not None  # noqa: S101 - set by run()
        with self._lock:
            waiting = [e for e in self._inflight.values() if e.kind == "ask"]
        for entry in waiting:
            entry.cancel.set()
        for worker in list(self._workers):
            worker.join(timeout=2)
        spontaneous = self._server_gone.is_set() and not self._client_eof and self._signal is None
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass
        if self._signal is None and not spontaneous:
            self._wait(proc, GRACE_SECONDS)
        self._stop_server(proc)
        if self._reader is not None:
            self._reader.join(timeout=5)
        with self._lock:
            leftover = list(self._inflight.values())
        for entry in leftover:
            self._finish_error(entry, jsonrpc.SERVER_ERROR, "the MCP server exited")
        rc = proc.returncode if proc.returncode is not None else 1
        if self._signal is not None:
            return 128 + self._signal, "cancelled"
        if spontaneous:
            return (rc if rc > 0 else 128 - rc if rc < 0 else 1), "error"
        return (128 - rc if rc < 0 else rc), "ok" if rc == 0 else "error"

    @staticmethod
    def _wait(proc: subprocess.Popen[bytes], seconds: float) -> None:
        try:
            proc.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            pass

    def _stop_server(self, proc: subprocess.Popen[bytes]) -> None:
        """End the server and anything it started (it leads its own process group)."""
        for sig, seconds in ((signal.SIGTERM, 2.0), (signal.SIGKILL, 2.0)):
            try:
                os.killpg(proc.pid, sig)
            except (ProcessLookupError, PermissionError):
                pass
            self._wait(proc, seconds)
            if proc.poll() is not None:
                break
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass

    def _install_signals(self) -> dict[int, Any]:
        if threading.current_thread() is not threading.main_thread():
            return {}
        saved: dict[int, Any] = {}

        def stop(signum: int, _frame: Any) -> None:
            self._signal = signum
            try:
                os.write(self._wake_w, b"x")
            except OSError:
                pass

        for sig in (signal.SIGINT, signal.SIGTERM):
            saved[sig] = signal.signal(sig, stop)
        # A background job touching the terminal would otherwise stop the whole gate.
        for sig in (signal.SIGTTIN, signal.SIGTTOU):
            saved[sig] = signal.signal(sig, signal.SIG_IGN)
        return saved

    @staticmethod
    def _restore_signals(saved: dict[int, Any]) -> None:
        for sig, handler in saved.items():
            signal.signal(sig, handler)
