from __future__ import annotations

import io
import json
import threading
import time

from mcp_gate import tail
from mcp_gate.audit import AuditLog


def write_run(path, *, chain=False):
    log = AuditLog(path, chain=chain)
    log.event("run_start", actor="proxy", agent="demo", labels={"server": "fs", "mode": "enforce"})
    cid = log.new_id()
    log.event("tool_call", id=cid, actor="agent", tool="read_file", args={"path": "/etc/hosts"})
    log.event("approval", parent=cid, actor="proxy", decision="deny", rule="etc", by="policy")
    log.event("tool_result", parent=cid, actor="proxy", ok=False, error="denied", redacted=["/a"])
    log.event("run_end", actor="proxy", status="ok")


def render(path, count=20):
    out = io.StringIO()
    assert tail.run_tail(str(path), count, False, out) == 0
    return out.getvalue()


def test_uk_time_is_day_first_24_hour_utc():
    assert tail.uk_time("2026-12-30T15:30:01.123Z") == "30/12/2026 15:30:01"
    assert tail.uk_time("2027-01-04T09:05:00.000Z") == "04/01/2027 09:05:00"


def test_uk_time_copes_with_rubbish():
    assert tail.uk_time(None) == "?"
    assert tail.uk_time("yesterday") == "yesterday"


def test_a_plain_log_reads_as_one_line_per_event(tmp_path):
    write_run(tmp_path / "a.jsonl")
    lines = render(tmp_path / "a.jsonl").splitlines()
    assert len(lines) == 5
    assert "RUN START" in lines[0] and "agent=demo server=fs mode=enforce" in lines[0]
    assert 'CALL       read_file {"path":"/etc/hosts"}' in lines[1]
    assert "DECISION   deny (rule: etc, by: policy)" in lines[2]
    assert "RESULT     FAILED, 1 redacted: denied" in lines[3]
    assert "RUN END    ok" in lines[4]


def test_a_chained_log_reads_the_same_as_a_plain_one(tmp_path):
    write_run(tmp_path / "a.jsonl")
    write_run(tmp_path / "c.jsonl", chain=True)
    strip = lambda text: [ln[ln.index("  ", 25) :] for ln in text.splitlines()]  # noqa: E731
    assert strip(render(tmp_path / "a.jsonl")) == strip(render(tmp_path / "c.jsonl"))


def test_only_the_last_n_lines_are_shown(tmp_path):
    write_run(tmp_path / "a.jsonl")
    lines = render(tmp_path / "a.jsonl", count=2).splitlines()
    assert len(lines) == 2 and "RUN END" in lines[1]


def test_a_damaged_line_is_shown_as_damaged_not_raised(tmp_path):
    path = tmp_path / "a.jsonl"
    write_run(path)
    with path.open("a") as handle:
        handle.write("{broken\n[1,2]\n")
    lines = render(path).splitlines()
    assert lines[-2].startswith("?? unreadable line") and lines[-1].startswith("?? unreadable line")


def test_an_unknown_kind_still_prints(tmp_path):
    path = tmp_path / "a.jsonl"
    AuditLog(path).event("mcp-gate.protocol_error", note="bad line")
    assert "MCP-GATE.PROTOCOL_ERROR" in render(path)


def test_a_missing_file_is_an_error_not_a_traceback(tmp_path):
    out = io.StringIO()
    assert tail.run_tail(str(tmp_path / "none.jsonl"), 5, False, out) == 2
    assert "cannot read" in out.getvalue()


def test_follow_yields_lines_as_they_are_appended_and_only_complete_ones(tmp_path):
    path = tmp_path / "a.jsonl"
    path.write_text('{"v":1,"seq":0,"kind":"x.a"}\n')
    stop = threading.Event()
    got: list[str] = []

    def reader():
        for line in tail.follow(str(path), interval=0.05, should_stop=stop.is_set):
            got.append(line)

    thread = threading.Thread(target=reader)
    thread.start()
    time.sleep(0.2)
    with path.open("a") as handle:
        handle.write('{"v":1,"seq":1,"kind":"x.b"}')  # no newline yet
        handle.flush()
        time.sleep(0.3)
        assert got == []
        handle.write("\n")
    deadline = time.monotonic() + 3
    while not got and time.monotonic() < deadline:
        time.sleep(0.05)
    stop.set()
    thread.join(3)
    assert [json.loads(x)["seq"] for x in got] == [1]
