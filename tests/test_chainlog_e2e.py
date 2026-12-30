"""The audit log is tamper evident when it goes through chainlog.

Two routes are checked, both against the real `chainlog verify`:
  1. `--chain` writes chainlog lines itself.
  2. A plain runlog is wrapped afterwards with `chainlog import-mcp-gate`.
The tests skip, with the reason, when chainlog is not installed in this environment.
"""

from __future__ import annotations

import json
import subprocess

import pytest
from conftest import TIMEOUT, read_log
from runlog_spec import validate_log

pytestmark = pytest.mark.e2e

POLICY = """
version: 1
default: deny
rules:
  - id: ok
    tool: echo
    action: allow
"""


def chainlog(cmd, *args):
    return subprocess.run(  # noqa: S603
        [*cmd, *args], capture_output=True, text=True, timeout=TIMEOUT, check=False
    )


def drive(gate):
    gate.initialize()
    assert gate.call("echo", {"text": "one"})["result"]["isError"] is False
    assert gate.call("read_file", {"path": "/tmp/x"})["result"]["isError"] is True
    assert gate.close() == 0
    return gate.log_path


def test_a_chained_log_verifies(make_gate, chainlog_cmd):
    gate = make_gate(POLICY, flags=("--chain",))
    log = drive(gate)
    done = chainlog(chainlog_cmd, "verify", str(log))
    assert done.returncode == 0, done.stdout + done.stderr
    validate_log(read_log(log))


def test_a_plain_log_wrapped_by_chainlog_verifies(make_gate, chainlog_cmd, tmp_path):
    gate = make_gate(POLICY)
    log = drive(gate)
    chained = tmp_path / "chained.jsonl"
    done = chainlog(chainlog_cmd, "import-mcp-gate", str(log), "--out", str(chained))
    assert done.returncode == 0, done.stdout + done.stderr
    assert chainlog(chainlog_cmd, "verify", str(chained)).returncode == 0
    assert read_log(chained) == read_log(log)


def test_editing_a_chained_log_is_caught(make_gate, chainlog_cmd):
    gate = make_gate(POLICY, flags=("--chain",))
    log = drive(gate)
    lines = log.read_text(encoding="utf-8").splitlines()
    target = next(i for i, line in enumerate(lines) if '"decision":"deny"' in line)
    obj = json.loads(lines[target])
    obj["record"]["decision"] = "allow"  # someone rewrites history
    lines[target] = json.dumps(obj, separators=(",", ":"), sort_keys=True)
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert chainlog(chainlog_cmd, "verify", str(log)).returncode == 1


def test_a_deleted_line_is_caught(make_gate, chainlog_cmd):
    gate = make_gate(POLICY, flags=("--chain",))
    log = drive(gate)
    lines = log.read_text(encoding="utf-8").splitlines()
    del lines[3]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert chainlog(chainlog_cmd, "verify", str(log)).returncode == 1


def test_a_chained_log_keeps_growing_across_runs(make_gate, chainlog_cmd):
    first = make_gate(POLICY, flags=("--chain",))
    log = drive(first)
    first.terminate()
    second = make_gate(POLICY, flags=("--chain",))
    second.call("echo", {"text": "again"})
    second.close()
    assert chainlog(chainlog_cmd, "verify", str(log)).returncode == 0
    assert len({r["run"] for r in read_log(log)}) == 2
