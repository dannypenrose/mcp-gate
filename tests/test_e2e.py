"""End to end: mcp-gate in front of a real stdio MCP server, driven like a client.

Every test starts the real `python -m mcp_gate run ... -- python tests/fake_server.py` and talks
JSON-RPC to it. The terminal for `ask` is a real pseudo-terminal that becomes the gate's
controlling terminal, so `/dev/tty` behaves as it does for a person.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time

import pytest
from conftest import FAKE_SERVER, TIMEOUT
from runlog_spec import validate_log

POLICY = """
version: 1
default: ask
rules:
  - id: no-etc
    tool: read_file
    when:
      path: {under_path: /etc}
    action: deny
  - id: reads
    tool: read_file
    action: allow
  - id: safe
    tool: echo
    action: allow
  - id: sums
    tool: add
    action: allow
  - id: leaky
    tool: get_secret
    action: allow
  - id: never-crash
    tool: crash
    action: deny
redact:
  - id: keys
    pattern: 'sk-[A-Za-z0-9-]+'
  - id: token-field
    pointer: /structuredContent/token
"""

pytestmark = pytest.mark.e2e

ALLOW_ALL = "version: 1\ndefault: allow\n"
ASK_ALL = "version: 1\ndefault: ask\n"


def text_of(reply):
    return reply["result"]["content"][0]["text"]


def finish(gate, *, complete=True):
    """Close the client side, check the exit, the stdout and the log; return the records."""
    rc = gate.close()
    assert rc == 0, gate.stderr_text()
    for line in gate.stdout_lines:
        json.loads(line)  # stdout carries nothing but JSON-RPC
    records = gate.records()
    validate_log(records, complete=complete)
    return records


def kinds(records, kind):
    return [r for r in records if r["kind"] == kind]


# --- passing traffic through ----------------------------------------------------------------


def test_initialise_and_list_tools_pass_through(make_gate):
    gate = make_gate(POLICY)
    init = gate.initialize()
    assert init["result"]["serverInfo"]["name"] == "fake"
    tools = gate.request("tools/list")
    assert {t["name"] for t in tools["result"]["tools"]} >= {"echo", "read_file", "get_secret"}
    assert gate.request("ping")["result"] == {}
    records = finish(gate)
    assert records[0]["kind"] == "run_start"
    assert records[-1] == {**records[-1], "kind": "run_end", "status": "ok"}
    assert not kinds(records, "tool_call")


@pytest.mark.parametrize("msg_id", [7, "abc-1", 1.5, 0, "", 2**40])
def test_ids_of_every_type_come_back_unchanged(make_gate, msg_id):
    gate = make_gate(POLICY)
    reply = gate.call("echo", {"text": "hi"}, msg_id=msg_id)
    assert reply["id"] == msg_id
    assert type(reply["id"]) is type(msg_id)
    assert text_of(reply) == "hi"
    finish(gate)


def test_a_server_error_reaches_the_client_untouched(make_gate):
    gate = make_gate(POLICY)
    reply = gate.request("no/such/method")
    assert reply["error"]["code"] == -32601
    finish(gate)


# --- allow and deny -------------------------------------------------------------------------


def test_an_allowed_call_reaches_the_server_and_is_logged(make_gate):
    gate = make_gate(POLICY)
    gate.initialize()
    reply = gate.call("add", {"a": 2, "b": 3})
    assert text_of(reply) == "5"
    records = finish(gate)
    (call,) = kinds(records, "tool_call")
    (approval,) = kinds(records, "approval")
    (result,) = kinds(records, "tool_result")
    assert call["tool"] == "add" and call["args"] == {"a": 2, "b": 3}
    assert approval["decision"] == "allow" and approval["rule"] == "sums"
    assert approval["by"] == "policy" and approval["parent"] == call["id"]
    assert result["ok"] is True and result["parent"] == call["id"]
    assert gate.received() == [{"arguments": {"a": 2, "b": 3}, "name": "add"}]


def test_a_denied_call_never_reaches_the_server(make_gate):
    gate = make_gate(POLICY)
    gate.initialize()
    reply = gate.call("read_file", {"path": "/etc/passwd"})
    assert reply["result"]["isError"] is True
    assert "Denied by mcp-gate" in text_of(reply) and "no-etc" in text_of(reply)
    assert gate.received() == []
    records = finish(gate)
    (approval,) = kinds(records, "approval")
    (result,) = kinds(records, "tool_result")
    assert approval["decision"] == "deny" and approval["rule"] == "no-etc"
    assert result["ok"] is False and result["actor"] == "proxy"


def test_the_same_tool_is_allowed_with_other_arguments(make_gate):
    gate = make_gate(POLICY)
    assert "contents of /tmp/x" in text_of(gate.call("read_file", {"path": "/tmp/x"}))
    assert "Denied" in text_of(gate.call("read_file", {"path": "/etc/../etc/hosts"}))
    finish(gate)


def test_an_unknown_tool_falls_to_the_default(make_gate):
    gate = make_gate(POLICY)  # default ask, and there is no tty
    reply = gate.call("delete_everything", {})
    assert reply["result"]["isError"] is True
    assert gate.received() == []
    finish(gate)


def test_default_allow_lets_anything_through(make_gate):
    gate = make_gate(ALLOW_ALL)
    assert "contents of x" in text_of(gate.call("read_file", {"path": "x"}))
    records = finish(gate)
    assert kinds(records, "approval")[0]["rule"] == "default"


# --- ask ------------------------------------------------------------------------------------


def test_ask_approved_at_the_terminal(make_gate):
    gate = make_gate(ASK_ALL, tty=True)
    gate.start_call("echo", {"text": "hello"}, 5)
    shown = gate.tty_wait_for("Allow?")
    assert "echo" in shown and "hello" in shown
    gate.tty_type("y\n")
    reply = gate.recv()
    assert reply["id"] == 5 and text_of(reply) == "hello"
    records = finish(gate)
    (approval,) = kinds(records, "approval")
    assert approval["decision"] == "ask_allow" and approval["by"] == "human"
    assert gate.received() == [{"arguments": {"text": "hello"}, "name": "echo"}]


def test_ask_refused_at_the_terminal(make_gate):
    gate = make_gate(ASK_ALL, tty=True)
    gate.start_call("echo", {"text": "hello"}, 5)
    gate.tty_wait_for("Allow?")
    gate.tty_type("n\n")
    reply = gate.recv()
    assert reply["result"]["isError"] is True and "Denied by mcp-gate" in text_of(reply)
    assert gate.received() == []
    records = finish(gate)
    (approval,) = kinds(records, "approval")
    assert approval["decision"] == "ask_deny" and approval["by"] == "human"
    assert approval["meta"]["reason"] == "refused"


def test_pressing_enter_alone_refuses(make_gate):
    gate = make_gate(ASK_ALL, tty=True)
    gate.start_call("echo", {"text": "x"}, 1)
    gate.tty_wait_for("Allow?")
    gate.tty_type("\n")
    assert gate.recv()["result"]["isError"] is True
    assert gate.received() == []
    finish(gate)


def test_a_nonsense_answer_refuses(make_gate):
    gate = make_gate(ASK_ALL, tty=True)
    gate.start_call("echo", {"text": "x"}, 1)
    gate.tty_wait_for("Allow?")
    gate.tty_type("maybe\n")
    assert gate.recv()["result"]["isError"] is True
    records = finish(gate)
    assert kinds(records, "approval")[0]["meta"]["reason"] == "invalid_answer"


def test_always_covers_the_rest_of_the_session_for_that_rule_and_tool(make_gate):
    gate = make_gate(
        """
version: 1
default: deny
rules:
  - id: no-etc
    tool: read_file
    when: {path: {under_path: /etc}}
    action: deny
  - id: ask-reads
    tool: read_file
    action: ask
  - id: ask-echo
    tool: echo
    action: ask
""",
        tty=True,
    )
    gate.start_call("read_file", {"path": "/tmp/a"}, 1)
    gate.tty_wait_for("Allow?")
    gate.tty_type("a\n")
    assert "contents of /tmp/a" in text_of(gate.recv())
    # the second call is not asked about
    assert "contents of /tmp/b" in text_of(gate.call("read_file", {"path": "/tmp/b"}))
    # a deny rule still wins over the session grant
    assert "Denied" in text_of(gate.call("read_file", {"path": "/etc/passwd"}))
    # a different tool under the same ask rule is a fresh question
    gate.start_call("echo", {"text": "again"}, 4)
    gate.tty_wait_for("again")
    gate.tty_type("n\n")
    assert gate.recv()["result"]["isError"] is True
    records = finish(gate)
    approvals = kinds(records, "approval")
    assert [a["decision"] for a in approvals] == ["ask_allow", "ask_allow", "deny", "ask_deny"]
    assert approvals[0]["meta"].get("always") is True
    assert approvals[1]["meta"].get("session_grant") is True and approvals[1]["by"] == "human"


def test_ask_without_a_terminal_fails_closed(make_gate):
    gate = make_gate(ASK_ALL)
    reply = gate.call("echo", {"text": "hello"})
    assert reply["result"]["isError"] is True and "no terminal" in text_of(reply)
    assert gate.received() == []
    records = finish(gate)
    (approval,) = kinds(records, "approval")
    assert approval["decision"] == "ask_deny" and approval["by"] == "policy"
    assert approval["meta"]["reason"] == "no_tty"


def test_ask_times_out_and_denies(make_gate):
    gate = make_gate(ASK_ALL, tty=True, flags=("--ask-timeout", "1"))
    started = time.monotonic()
    gate.start_call("echo", {"text": "slow"}, 1)
    reply = gate.recv()
    assert time.monotonic() - started < 10
    assert reply["result"]["isError"] is True
    assert gate.received() == []
    records = finish(gate)
    assert kinds(records, "approval")[0]["meta"]["reason"] == "timeout"


def test_other_traffic_flows_while_a_call_waits_for_the_person(make_gate):
    gate = make_gate(ASK_ALL, tty=True)
    gate.start_call("echo", {"text": "wait"}, 1)
    gate.tty_wait_for("Allow?")
    assert gate.request("ping")["result"] == {}
    gate.tty_type("y\n")
    assert text_of(gate.recv()) == "wait"
    finish(gate)


def test_a_reused_id_is_refused_while_the_first_waits(make_gate):
    gate = make_gate(ASK_ALL, tty=True)
    gate.start_call("echo", {"text": "first"}, 9)
    gate.tty_wait_for("Allow?")
    gate.start_call("echo", {"text": "second"}, 9)
    reply = gate.recv()
    assert reply["error"]["code"] == -32600
    gate.tty_type("y\n")
    assert text_of(gate.recv()) == "first"
    assert [c["arguments"]["text"] for c in gate.received()] == ["first"]
    finish(gate)


def test_cancelling_while_waiting_denies_without_asking_further(make_gate):
    gate = make_gate(ASK_ALL, tty=True)
    gate.start_call("echo", {"text": "never"}, 3)
    gate.tty_wait_for("Allow?")
    gate.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 3}})
    time.sleep(1.0)
    gate.tty_type("y\n")
    gate.expect_silence(1.0)
    assert gate.received() == []
    records = finish(gate)
    assert kinds(records, "approval")[0]["decision"] == "ask_deny"


# --- dry-run --------------------------------------------------------------------------------


def test_dry_run_forwards_nothing_and_never_prompts(make_gate):
    gate = make_gate(POLICY, tty=True, flags=("--dry-run",))
    allowed = gate.call("add", {"a": 1, "b": 1})
    assert "dry-run" in text_of(allowed) and "add" in text_of(allowed)
    denied = gate.call("read_file", {"path": "/etc/passwd"})
    assert "Denied" in text_of(denied)
    asked = gate.call("delete_everything", {})
    assert asked["result"]["isError"] is True
    assert gate.received() == []
    assert gate.tty_text == ""
    records = finish(gate)
    approvals = kinds(records, "approval")
    assert [a["decision"] for a in approvals] == ["allow", "deny", "ask_deny"]
    assert approvals[0]["meta"]["dry_run"] is True
    assert approvals[2]["meta"]["reason"] == "dry_run_no_prompt"
    assert all(r["meta"].get("dry_run") for r in kinds(records, "tool_result")[:1])


def test_dry_run_still_passes_non_call_traffic(make_gate):
    gate = make_gate(POLICY, flags=("--dry-run",))
    assert gate.initialize()["result"]["serverInfo"]["name"] == "fake"
    assert "tools" in gate.request("tools/list")["result"]
    finish(gate)


# --- redaction ------------------------------------------------------------------------------


def test_secrets_are_redacted_before_the_client_sees_them(make_gate):
    gate = make_gate(POLICY)
    reply = gate.call("get_secret", {})
    raw = b"".join(gate.stdout_lines)
    assert b"sk-test-1234567890abcdef" not in raw and b"tok-fake-9999" not in raw
    assert text_of(reply) == "key=[REDACTED] ok"
    assert reply["result"]["structuredContent"] == {"token": "[REDACTED]", "note": "hello"}
    records = finish(gate)
    log_bytes = gate.log_path.read_bytes()
    assert b"sk-test-1234567890abcdef" not in log_bytes and b"tok-fake-9999" not in log_bytes
    (result,) = kinds(records, "tool_result")
    assert result["redacted"]
    assert result["ok"] is True


# --- failing closed -------------------------------------------------------------------------


def test_a_server_crash_mid_call_is_reported_to_the_client(make_gate):
    gate = make_gate(ALLOW_ALL)
    gate.initialize()
    reply = gate.call("crash", {})
    assert reply["error"]["code"] == -32000
    gate.close()  # the exit code is the gate's own business; the log is what matters
    records = gate.records()
    validate_log(records)
    assert records[-1]["kind"] == "run_end" and records[-1]["status"] == "error"
    (result,) = kinds(records, "tool_result")
    assert result["ok"] is False


def test_the_gate_ends_when_the_server_dies_and_says_so_in_the_log(make_gate):
    gate = make_gate(ALLOW_ALL)
    assert gate.call("crash", {})["error"]["code"] == -32000
    assert gate.proc.wait(timeout=TIMEOUT) != 0  # the server's death is not a clean exit
    records = gate.records()
    validate_log(records)
    assert records[-1]["status"] == "error"


def test_malformed_json_is_answered_not_forwarded(make_gate):
    gate = make_gate(ALLOW_ALL)
    gate.send_raw(b"{this is not json\n")
    reply = gate.recv()
    assert reply["error"]["code"] == -32700 and reply["id"] is None
    assert "contents of x" in text_of(gate.call("read_file", {"path": "x"}))  # still alive
    records = finish(gate)
    assert any(r["kind"] == "mcp-gate.protocol_error" for r in records)


def test_duplicate_keys_cannot_smuggle_a_second_tool_name(make_gate):
    gate = make_gate(POLICY)
    line = (
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call",'
        b'"params":{"name":"add","name":"crash","arguments":{}}}\n'
    )
    gate.send_raw(line)
    reply = gate.recv()
    assert "error" in reply
    assert gate.received() == []
    finish(gate)


def test_a_wrong_jsonrpc_version_is_rejected(make_gate):
    gate = make_gate(ALLOW_ALL)
    gate.send({"jsonrpc": "1.0", "id": 1, "method": "tools/call", "params": {"name": "echo"}})
    assert "error" in gate.recv()
    assert gate.received() == []
    finish(gate)


def test_a_line_written_in_pieces_is_read_as_one_message(make_gate):
    gate = make_gate(POLICY)
    msg = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "echo", "arguments": {"text": "pieces"}},
            }
        ).encode()
        + b"\n"
    )
    for i in range(0, len(msg), 7):
        gate.send_raw(msg[i : i + 7])
        time.sleep(0.01)
    assert text_of(gate.recv()) == "pieces"
    finish(gate)


def test_two_messages_in_one_write_are_both_answered(make_gate):
    gate = make_gate(POLICY)
    one = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    two = {"jsonrpc": "2.0", "id": 2, "method": "ping"}
    gate.send_raw(json.dumps(one).encode() + b"\n" + json.dumps(two).encode() + b"\n")
    assert {gate.recv()["id"], gate.recv()["id"]} == {1, 2}
    finish(gate)


def test_invalid_call_params_are_rejected_with_invalid_params(make_gate):
    gate = make_gate(ALLOW_ALL)
    for params in (None, [], {"arguments": {}}, {"name": 5}, {"name": "echo", "arguments": []}):
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
        if params is not None:
            msg["params"] = params
        gate.send(msg)
        assert gate.recv()["error"]["code"] == -32602
    assert gate.received() == []
    finish(gate)


def test_a_tools_call_notification_is_dropped_and_logged(make_gate):
    gate = make_gate(ALLOW_ALL)
    gate.send({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "echo"}})
    gate.expect_silence()
    assert gate.request("ping")["result"] == {}
    assert gate.received() == []
    records = finish(gate)
    assert any(r["kind"] == "mcp-gate.protocol_error" for r in records)


def test_a_batch_containing_a_call_is_refused_item_by_item(make_gate):
    gate = make_gate(ALLOW_ALL)
    gate.send(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo"}},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        ]
    )
    reply = gate.recv()
    assert isinstance(reply, list) and {r["id"] for r in reply} == {1, 2}
    assert all(r["error"]["code"] == -32600 for r in reply)
    assert gate.received() == []
    finish(gate)


def test_a_plain_batch_passes_through(make_gate):
    gate = make_gate(ALLOW_ALL)
    gate.send(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        ]
    )
    reply = gate.recv()
    assert isinstance(reply, list) and {r["id"] for r in reply} == {1, 2}
    finish(gate)


def test_an_empty_batch_is_invalid(make_gate):
    gate = make_gate(ALLOW_ALL)
    gate.send([])
    assert gate.recv()["error"]["code"] == -32600
    finish(gate)


def test_a_reply_that_is_not_json_from_the_server_is_dropped_and_logged(make_gate):
    gate = make_gate(ALLOW_ALL)
    reply = gate.call("bad_output", {})
    assert text_of(reply) == "after bad output"
    records = finish(gate)
    assert any(r["kind"] == "mcp-gate.protocol_error" for r in records)


def test_an_oversize_message_is_refused_and_the_gate_carries_on(make_gate):
    gate = make_gate(ALLOW_ALL, flags=("--max-message-bytes", "2000"))
    gate.send_raw(b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"' + b"x" * 5000 + b'"}\n')
    assert gate.recv()["error"]["code"] == -32600
    assert gate.request("ping")["result"] == {}
    finish(gate)


# --- the command line fails closed ----------------------------------------------------------


def run_cli(*args, cwd=None):
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "mcp_gate", *args],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        cwd=cwd,
        check=False,
        stdin=subprocess.DEVNULL,
    )


def test_a_bad_policy_stops_the_gate_before_the_server_starts(tmp_path):
    (tmp_path / "bad.yaml").write_text("version: 1\nrules: [oops\n")
    marker = tmp_path / "started"
    script = tmp_path / "server.py"
    script.write_text(f"open({str(marker)!r}, 'w').write('x')\n")
    done = run_cli(
        "run",
        "--policy",
        str(tmp_path / "bad.yaml"),
        "--log",
        str(tmp_path / "a.jsonl"),
        "--",
        sys.executable,
        str(script),
    )
    assert done.returncode == 2 and done.stdout == ""
    assert not marker.exists()


def test_a_missing_policy_stops_the_gate(tmp_path):
    done = run_cli(
        "run",
        "--policy",
        str(tmp_path / "nope.yaml"),
        "--log",
        str(tmp_path / "a.jsonl"),
        "--",
        sys.executable,
        FAKE_SERVER,
    )
    assert done.returncode == 2


def test_a_server_that_cannot_start_exits_127(tmp_path):
    (tmp_path / "p.yaml").write_text(ALLOW_ALL)
    done = run_cli(
        "run",
        "--policy",
        str(tmp_path / "p.yaml"),
        "--log",
        str(tmp_path / "a.jsonl"),
        "--",
        str(tmp_path / "no-such-server"),
    )
    assert done.returncode == 127


def test_a_log_that_cannot_be_written_stops_the_gate(tmp_path):
    (tmp_path / "p.yaml").write_text(ALLOW_ALL)
    done = run_cli(
        "run",
        "--policy",
        str(tmp_path / "p.yaml"),
        "--log",
        str(tmp_path / "no-dir" / "a.jsonl"),
        "--",
        sys.executable,
        FAKE_SERVER,
    )
    assert done.returncode == 2


# --- the audit log --------------------------------------------------------------------------


def test_no_content_logs_shapes_not_values(make_gate):
    gate = make_gate(ALLOW_ALL, flags=("--no-content",))
    gate.call("echo", {"text": "private words"})
    finish(gate)
    assert b"private words" not in gate.log_path.read_bytes()


def test_a_second_run_continues_the_same_file(make_gate, tmp_path):
    first = make_gate(ALLOW_ALL)
    first.call("echo", {"text": "one"})
    first.close()
    first.terminate()
    count = len(first.records())
    second = make_gate(ALLOW_ALL)
    second.call("echo", {"text": "two"})
    second.close()
    records = second.records()
    assert len(records) > count
    assert len({r["run"] for r in records}) == 2
    assert [r["seq"] for r in records] == list(range(len(records)))


def test_every_run_writes_one_start_and_one_end(make_gate):
    gate = make_gate(POLICY)
    gate.initialize()
    gate.call("echo", {"text": "a"})
    gate.call("read_file", {"path": "/etc/hosts"})
    records = finish(gate)
    assert [r["kind"] for r in records].count("run_start") == 1
    assert [r["kind"] for r in records].count("run_end") == 1
    assert records[0]["agent"]


def test_the_log_file_is_private(make_gate):
    gate = make_gate(ALLOW_ALL)
    gate.call("echo", {"text": "a"})
    finish(gate)
    assert gate.log_path.stat().st_mode & 0o777 == 0o600


# --- stopping -------------------------------------------------------------------------------


def test_sigterm_ends_the_run_as_cancelled_and_stops_the_server(make_gate):
    gate = make_gate(ALLOW_ALL)
    gate.initialize()
    server_pid = int(gate.pid_path.read_text())
    gate.proc.send_signal(signal.SIGTERM)
    rc = gate.proc.wait(timeout=TIMEOUT)
    assert rc == 128 + signal.SIGTERM
    records = gate.records()
    validate_log(records)
    assert records[-1]["status"] == "cancelled"
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.kill(server_pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        pytest.fail("the server was left running")


def test_a_server_that_exits_by_itself_ends_the_run(make_gate):
    gate = make_gate(ALLOW_ALL, server=[sys.executable, "-c", "pass"])
    deadline = time.monotonic() + TIMEOUT
    while gate.proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.1)
    assert gate.proc.poll() is not None
    gate.close()
    records = gate.records()
    validate_log(records)
    assert records[-1]["kind"] == "run_end"
