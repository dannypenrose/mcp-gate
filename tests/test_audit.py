from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import threading

import pytest
from runlog_spec import validate_log

from mcp_gate.audit import GENESIS, AuditError, AuditLog, canonical_bytes, shape


def read(path):
    return [json.loads(x) for x in path.read_text().splitlines()]


class TestPlainLog:
    def test_writes_one_canonical_json_line_per_event(self, tmp_path):
        log = AuditLog(tmp_path / "a.jsonl")
        log.event("run_start", agent="x", labels={})
        line = (tmp_path / "a.jsonl").read_bytes()
        assert line.endswith(b"\n") and line.count(b"\n") == 1
        rec = json.loads(line)
        assert line[:-1] == canonical_bytes(rec)

    def test_numbers_events_from_zero_and_shares_one_run_id(self, tmp_path):
        log = AuditLog(tmp_path / "a.jsonl")
        for _ in range(3):
            log.event("x.custom")
        recs = read(tmp_path / "a.jsonl")
        assert [r["seq"] for r in recs] == [0, 1, 2]
        assert {r["run"] for r in recs} == {log.run_id}

    def test_timestamps_are_rfc3339_utc_with_milliseconds(self, tmp_path):
        AuditLog(tmp_path / "a.jsonl").event("x.custom")
        assert re.fullmatch(
            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", read(tmp_path / "a.jsonl")[0]["ts"]
        )

    def test_a_full_run_validates_against_the_runlog_spec(self, tmp_path):
        log = AuditLog(tmp_path / "a.jsonl")
        log.event("run_start", actor="proxy", agent="a", labels={"server": "s"})
        cid = log.new_id()
        log.event("tool_call", id=cid, actor="agent", tool="echo", args={"a": 1})
        log.event("approval", parent=cid, actor="proxy", decision="allow", rule="r", by="policy")
        log.event("tool_result", parent=cid, actor="tool", ok=True, output={}, redacted=[])
        log.event("run_end", actor="proxy", status="ok")
        validate_log(read(tmp_path / "a.jsonl"))

    def test_optional_fields_are_left_out_when_not_given(self, tmp_path):
        AuditLog(tmp_path / "a.jsonl").event("x.custom", error=None)
        rec = read(tmp_path / "a.jsonl")[0]
        assert set(rec) == {"v", "run", "seq", "ts", "kind"}

    def test_a_falsy_but_real_field_is_kept(self, tmp_path):
        AuditLog(tmp_path / "a.jsonl").event("tool_result", ok=False, output=0, redacted=[])
        rec = read(tmp_path / "a.jsonl")[0]
        assert rec["ok"] is False and rec["output"] == 0 and rec["redacted"] == []

    def test_unicode_is_written_as_utf8_not_escaped(self, tmp_path):
        AuditLog(tmp_path / "a.jsonl").event("x.custom", note="é 日本")
        assert "é 日本".encode() in (tmp_path / "a.jsonl").read_bytes()

    def test_the_file_is_private_to_the_user(self, tmp_path):
        AuditLog(tmp_path / "a.jsonl").event("x.custom")
        assert stat.S_IMODE(os.stat(tmp_path / "a.jsonl").st_mode) == 0o600

    def test_a_new_run_continues_the_numbering_of_an_existing_file(self, tmp_path):
        AuditLog(tmp_path / "a.jsonl").event("x.custom")
        second = AuditLog(tmp_path / "a.jsonl")
        second.event("x.custom")
        recs = read(tmp_path / "a.jsonl")
        assert [r["seq"] for r in recs] == [0, 1]
        assert recs[0]["run"] != recs[1]["run"]

    def test_nan_is_refused_rather_than_written(self, tmp_path):
        log = AuditLog(tmp_path / "a.jsonl")
        with pytest.raises(AuditError):
            log.event("x.custom", n=float("nan"))
        assert (tmp_path / "a.jsonl").read_bytes() == b""

    def test_concurrent_writers_never_interleave_or_repeat_a_number(self, tmp_path):
        path = tmp_path / "a.jsonl"
        logs = [AuditLog(path) for _ in range(4)]

        def work(log):
            for _ in range(25):
                log.event("x.custom", pad="p" * 500)

        threads = [threading.Thread(target=work, args=(lg,)) for lg in logs]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        recs = read(path)
        assert sorted(r["seq"] for r in recs) == list(range(100))


class TestExistingFileChecks:
    def test_refuses_a_file_that_ends_in_a_partial_line(self, tmp_path):
        path = tmp_path / "a.jsonl"
        path.write_bytes(b'{"v":1,"seq":0')
        with pytest.raises(AuditError, match="partial line"):
            AuditLog(path)

    def test_refuses_a_file_whose_last_line_is_not_runlog(self, tmp_path):
        path = tmp_path / "a.jsonl"
        path.write_text("hello\n")
        with pytest.raises(AuditError, match="runlog"):
            AuditLog(path)

    def test_refuses_to_mix_chain_and_plain(self, tmp_path):
        path = tmp_path / "a.jsonl"
        AuditLog(path, chain=True).event("x.custom")
        with pytest.raises(AuditError, match="plain"):
            AuditLog(path)
        other = tmp_path / "b.jsonl"
        AuditLog(other).event("x.custom")
        with pytest.raises(AuditError, match="chained"):
            AuditLog(other, chain=True)

    def test_refuses_a_path_that_cannot_be_opened(self, tmp_path):
        with pytest.raises(AuditError, match="cannot open"):
            AuditLog(tmp_path / "missing-dir" / "a.jsonl")

    def test_refuses_a_directory(self, tmp_path):
        with pytest.raises(AuditError):
            AuditLog(tmp_path)

    def test_an_empty_existing_file_is_fine(self, tmp_path):
        path = tmp_path / "a.jsonl"
        path.write_bytes(b"")
        AuditLog(path).event("x.custom")
        assert read(path)[0]["seq"] == 0


class TestChainedLog:
    def test_each_line_links_to_the_hash_of_the_one_before(self, tmp_path):
        log = AuditLog(tmp_path / "c.jsonl", chain=True)
        for _ in range(3):
            log.event("x.custom")
        lines = read(tmp_path / "c.jsonl")
        assert lines[0]["prev"] == GENESIS
        assert lines[1]["prev"] == lines[0]["hash"]
        assert lines[2]["prev"] == lines[1]["hash"]

    def test_the_hash_is_sha256_of_the_canonical_body(self, tmp_path):
        AuditLog(tmp_path / "c.jsonl", chain=True).event("x.custom")
        line = read(tmp_path / "c.jsonl")[0]
        body = {k: line[k] for k in ("seq", "ts", "prev", "record")}
        assert line["hash"] == hashlib.sha256(canonical_bytes(body)).hexdigest()

    def test_the_runlog_record_sits_under_record_with_the_chain_seq(self, tmp_path):
        AuditLog(tmp_path / "c.jsonl", chain=True).event("run_start", agent="a", labels={})
        line = read(tmp_path / "c.jsonl")[0]
        assert set(line) == {"seq", "ts", "prev", "record", "hash"}
        assert line["record"]["kind"] == "run_start" and line["record"]["seq"] == line["seq"]

    def test_a_new_run_extends_the_chain_it_finds(self, tmp_path):
        AuditLog(tmp_path / "c.jsonl", chain=True).event("x.custom")
        AuditLog(tmp_path / "c.jsonl", chain=True).event("x.custom")
        lines = read(tmp_path / "c.jsonl")
        assert lines[1]["prev"] == lines[0]["hash"] and lines[1]["seq"] == 1

    def test_chain_timestamps_have_microseconds_like_chainlog(self, tmp_path):
        AuditLog(tmp_path / "c.jsonl", chain=True).event("x.custom")
        assert re.fullmatch(
            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z", read(tmp_path / "c.jsonl")[0]["ts"]
        )


class TestContent:
    def test_shape_describes_without_revealing(self):
        assert shape({"secret": "hunter2"}) == {"type": "object", "keys": ["secret"], "bytes": 21}
        assert shape([1, 2, 3])["items"] == 3
        assert shape("hunter2") == {"type": "str", "bytes": 9}
        assert "hunter2" not in json.dumps(shape({"k": "hunter2"})).replace("keys", "")

    def test_no_content_mode_swaps_values_for_shapes(self, tmp_path):
        log = AuditLog(tmp_path / "a.jsonl", content=False)
        assert log.content_or_shape({"a": "x"})["type"] == "object"
        assert AuditLog(tmp_path / "b.jsonl").content_or_shape({"a": "x"}) == {"a": "x"}
