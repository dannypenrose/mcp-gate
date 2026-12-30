"""A validator for runlog v1, written from the spec in the open-source portfolio plan.

chainlog does not ship a schema file yet, so this is the check the tests hold the audit log to.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
ACTORS = {"agent", "human", "tool", "proxy", "monitor"}
DECISIONS = {"allow", "deny", "ask_allow", "ask_deny"}
BY = {"policy", "human"}
STATUS = {"ok", "error", "cancelled"}
CORE = {"v", "run", "seq", "ts", "kind", "id", "parent", "actor", "meta"}


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_record(rec: dict[str, Any]) -> None:
    assert rec.get("v") == 1 and _is_int(rec["v"]), f"v must be the integer 1: {rec}"
    assert uuid.UUID(rec["run"]).version == 4, f"run must be a UUID4: {rec}"
    assert _is_int(rec["seq"]) and rec["seq"] >= 0, f"seq must be an integer from 0: {rec}"
    assert isinstance(rec["ts"], str) and TS.match(rec["ts"]), f"bad ts: {rec['ts']!r}"
    assert isinstance(rec["kind"], str) and rec["kind"], f"bad kind: {rec}"
    for key in ("id", "parent"):
        assert key not in rec or isinstance(rec[key], str), f"{key} must be a string: {rec}"
    assert "actor" not in rec or rec["actor"] in ACTORS, f"bad actor: {rec}"
    assert "meta" not in rec or isinstance(rec["meta"], dict), f"meta must be an object: {rec}"
    kind = rec["kind"]
    if kind == "run_start":
        assert isinstance(rec["agent"], str)
        assert isinstance(rec["labels"], dict)
    elif kind == "tool_call":
        assert isinstance(rec["tool"], str) and rec["tool"]
        assert "args" in rec
        assert "id" in rec
    elif kind == "tool_result":
        assert isinstance(rec["ok"], bool)
        assert isinstance(rec["redacted"], list)
        assert all(isinstance(p, str) and p.startswith("/") for p in rec["redacted"])
        assert "error" not in rec or isinstance(rec["error"], str)
        assert "parent" in rec
    elif kind == "approval":
        assert rec["decision"] in DECISIONS, rec
        assert isinstance(rec["rule"], str) and rec["rule"]
        assert rec["by"] in BY
        assert "parent" in rec
    elif kind == "run_end":
        assert rec["status"] in STATUS, rec


def validate_log(records: list[dict[str, Any]], *, complete: bool = True) -> None:
    """Check every record and the relationships between them.

    ``complete`` also requires run_start first, run_end last and a result for every call.
    """
    assert records, "the log is empty"
    runs = {r["run"] for r in records}
    assert len(runs) == 1, f"one run per log in these tests, got {runs}"
    for expected, rec in enumerate(records):
        validate_record(rec)
        assert rec["seq"] == expected, f"seq must count up by one: {rec['seq']} at line {expected}"
    calls = {r["id"]: r for r in records if r["kind"] == "tool_call"}
    for rec in records:
        if rec["kind"] in ("approval", "tool_result"):
            assert rec["parent"] in calls, f"{rec['kind']} points at no tool_call: {rec}"
    if complete:
        assert records[0]["kind"] == "run_start"
        assert records[-1]["kind"] == "run_end"
        for call_id in calls:
            results = [r for r in records if r["kind"] == "tool_result" and r["parent"] == call_id]
            assert len(results) == 1, f"call {call_id} has {len(results)} results"
            decisions = [r for r in records if r["kind"] == "approval" and r["parent"] == call_id]
            assert len(decisions) == 1, f"call {call_id} has {len(decisions)} decisions"
