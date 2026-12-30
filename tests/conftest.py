from __future__ import annotations

import fcntl
import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import termios
import threading
import time
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).parent
FAKE_SERVER = str(HERE / "fake_server.py")
TIMEOUT = 15


def read_log(path: Path) -> list[dict[str, Any]]:
    """The runlog records in an audit file, unwrapping chainlog lines if it is chained."""
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        obj = json.loads(line)
        out.append(obj["record"] if set(obj) == {"seq", "ts", "prev", "record", "hash"} else obj)
    return out


class GateProc:
    """mcp-gate in front of the fake server, driven the way an MCP client would."""

    def __init__(
        self,
        tmp: Path,
        policy: str,
        *,
        tty: bool = False,
        flags: tuple[str, ...] = (),
        server: list[str] | None = None,
        server_env: dict[str, str] | None = None,
    ) -> None:
        self.tmp = tmp
        self.policy_path = tmp / "policy.yaml"
        self.policy_path.write_text(policy, encoding="utf-8")
        self.log_path = tmp / "audit.jsonl"
        self.received_path = tmp / "received.jsonl"
        self.pid_path = tmp / "server.pid"
        env = dict(os.environ)
        env["FAKE_MCP_RECEIVED"] = str(self.received_path)
        env["FAKE_MCP_PIDFILE"] = str(self.pid_path)
        env.update(server_env or {})
        cmd = [
            sys.executable,
            "-m",
            "mcp_gate",
            "run",
            "--policy",
            str(self.policy_path),
            "--log",
            str(self.log_path),
            *flags,
            "--",
            *(server or [sys.executable, FAKE_SERVER]),
        ]
        self.master = -1
        kwargs: dict[str, Any] = {}
        if tty:
            self.master, slave = os.openpty()

            def adopt_terminal() -> None:
                os.setsid()
                fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

            kwargs["preexec_fn"] = adopt_terminal
            kwargs["pass_fds"] = (slave,)
        else:
            kwargs["start_new_session"] = True  # no controlling terminal at all
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            **kwargs,
        )  # noqa: S603
        if tty:
            os.close(slave)
        self._lines: queue.Queue[bytes | None] = queue.Queue()
        self.stdout_lines: list[bytes] = []
        threading.Thread(target=self._pump, daemon=True).start()
        self._next_id = 100
        self.tty_text = ""
        if tty:
            # Always drain the terminal: a process that leads a session cannot finish exiting on
            # macOS while output it wrote to its terminal is still unread.
            threading.Thread(target=self._drain_tty, daemon=True).start()

    def _drain_tty(self) -> None:
        master = self.master
        while True:
            try:
                data = os.read(master, 4096)
            except OSError:
                return
            if not data:
                return
            self.tty_text += data.decode("utf-8", "replace")

    def _pump(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self._lines.put(line)
        self._lines.put(None)

    # --- protocol --------------------------------------------------------------------------

    def send_raw(self, data: bytes) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send(self, obj: Any) -> None:
        self.send_raw(json.dumps(obj).encode() + b"\n")

    def recv(self, timeout: float = TIMEOUT) -> Any:
        try:
            line = self._lines.get(timeout=timeout)
        except queue.Empty:
            pytest.fail(f"no reply from mcp-gate within {timeout}s (tty so far: {self.tty_text!r})")
        assert line is not None, f"mcp-gate closed its output (stderr: {self.stderr_text()})"
        self.stdout_lines.append(line)
        return json.loads(line)

    def expect_silence(self, seconds: float = 0.6) -> None:
        try:
            line = self._lines.get(timeout=seconds)
        except queue.Empty:
            return
        pytest.fail(f"expected no output but got {line!r}")

    def request(self, method: str, params: Any = None, *, msg_id: Any = None) -> Any:
        if msg_id is None:
            self._next_id += 1
            msg_id = self._next_id
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        reply = self.recv()
        assert reply["id"] == msg_id
        return reply

    def call(
        self, tool: str, arguments: dict[str, Any] | None = None, *, msg_id: Any = None
    ) -> Any:
        return self.request(
            "tools/call", {"name": tool, "arguments": arguments or {}}, msg_id=msg_id
        )

    def start_call(self, tool: str, arguments: dict[str, Any], msg_id: Any) -> None:
        self.send(
            {
                "jsonrpc": "2.0",
                "id": msg_id,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            }
        )

    def initialize(self) -> Any:
        reply = self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return reply

    # --- the terminal ------------------------------------------------------------------------

    def tty_wait_for(self, text: str, timeout: float = TIMEOUT) -> str:
        deadline = time.monotonic() + timeout
        while text not in self.tty_text:
            if time.monotonic() > deadline:
                pytest.fail(f"never saw {text!r} on the terminal; saw {self.tty_text!r}")
            time.sleep(0.02)
        return self.tty_text

    def tty_type(self, text: str) -> None:
        os.write(self.master, text.encode())

    # --- finishing ---------------------------------------------------------------------------

    def received(self) -> list[dict[str, Any]]:
        if not self.received_path.exists():
            return []
        return [json.loads(x) for x in self.received_path.read_text().splitlines()]

    def records(self) -> list[dict[str, Any]]:
        return read_log(self.log_path)

    def stderr_text(self) -> str:
        return self._stderr if hasattr(self, "_stderr") else ""

    def close(self, timeout: float = TIMEOUT) -> int:
        """Close the client side the way a client does, then wait for mcp-gate to finish."""
        if self.proc.stdin and not self.proc.stdin.closed:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
        try:
            rc = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            pytest.fail("mcp-gate did not exit after its client closed")
        while True:  # drain what is left so every line is checked
            line = self._lines.get(timeout=5)
            if line is None:
                break
            self.stdout_lines.append(line)
        assert self.proc.stderr is not None
        self._stderr = self.proc.stderr.read().decode("utf-8", "replace")
        return rc

    def terminate(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
        if self.master >= 0:
            master, self.master = self.master, -1
            try:
                os.close(master)
            except OSError:
                pass


@pytest.fixture
def make_gate(tmp_path: Path):
    made: list[GateProc] = []

    def factory(policy: str, **kw: Any) -> GateProc:
        gate = GateProc(tmp_path, policy, **kw)
        made.append(gate)
        return gate

    yield factory
    for gate in made:
        gate.terminate()
    for gate in made:  # never leave a fake server behind
        if gate.pid_path.exists():
            try:
                os.kill(int(gate.pid_path.read_text()), signal.SIGKILL)
            except (ProcessLookupError, ValueError):
                pass


@pytest.fixture(scope="session")
def chainlog_cmd() -> list[str]:
    exe = shutil.which("chainlog", path=str(Path(sys.executable).parent))
    if exe is None:
        pytest.skip(
            "chainlog is not installed in this environment "
            "(uv pip install git+https://github.com/dannypenrose/chainlog@v0.1.0)"
        )
    return [exe]
