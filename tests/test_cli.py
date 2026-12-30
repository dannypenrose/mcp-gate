from __future__ import annotations

import json
import subprocess
import sys

import pytest

from mcp_gate import __version__

POLICY = """\
version: 1
default: ask
rules:
  - id: etc
    tool: read_file
    when: {path: {under_path: /etc}}
    action: deny
  - id: reads
    tool: read_*
    action: allow
redact:
  - id: keys
    pattern: 'sk-[A-Za-z0-9]+'
"""


def mcp_gate(*args, **kw):
    return subprocess.run(
        [sys.executable, "-m", "mcp_gate", *args],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        **kw,
    )


@pytest.fixture
def policy_file(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text(POLICY)
    return path


class TestCheck:
    def test_prints_the_rules_and_sample_decisions(self, policy_file):
        out = mcp_gate("check", str(policy_file))
        assert out.returncode == 0
        assert "reads" in out.stdout and "etc" in out.stdout and "keys" in out.stdout
        assert "Policy is valid." in out.stdout

    def test_answers_the_calls_you_give_it(self, policy_file):
        out = mcp_gate(
            "check",
            str(policy_file),
            "--call",
            '{"tool":"read_file","args":{"path":"/etc/passwd"}}',
            "--call",
            '{"tool":"read_file","args":{"path":"/tmp/x"}}',
            "--call",
            '{"tool":"delete_everything"}',
        )
        assert out.returncode == 0
        table = out.stdout.split("Decisions for the calls you gave")[1]
        rows = [
            ln.split()
            for ln in table.splitlines()
            if ln.strip().startswith(("read_file", "delete"))
        ]
        verdicts = [(r[0], r[-2], r[-1]) for r in rows]
        assert verdicts == [
            ("read_file", "deny", "etc"),
            ("read_file", "allow", "reads"),
            ("delete_everything", "ask", "default"),
        ]

    def test_exits_2_on_a_bad_policy(self, tmp_path):
        bad = tmp_path / "bad.yaml"
        bad.write_text("version: 7\n")
        out = mcp_gate("check", str(bad))
        assert out.returncode == 2 and "version must be 1" in out.stderr
        assert "Policy is valid" not in out.stdout

    def test_exits_2_on_a_missing_file(self, tmp_path):
        out = mcp_gate("check", str(tmp_path / "nope.yaml"))
        assert out.returncode == 2 and "cannot read policy" in out.stderr

    @pytest.mark.parametrize(
        "call", ["not json", "[]", '{"args":{}}', '{"tool":"x","args":5}', '{"tool":"x","extra":1}']
    )
    def test_exits_2_on_a_bad_call(self, policy_file, call):
        out = mcp_gate("check", str(policy_file), "--call", call)
        assert out.returncode == 2 and out.stderr.startswith("mcp-gate:")


class TestRun:
    def test_needs_a_server_command(self, policy_file, tmp_path):
        out = mcp_gate("run", "--policy", str(policy_file), "--log", str(tmp_path / "a.jsonl"))
        assert out.returncode == 2 and "after --" in out.stderr

    def test_a_bad_policy_stops_before_anything_starts(self, tmp_path):
        bad = tmp_path / "bad.yaml"
        bad.write_text("rules: nope\n")
        marker = tmp_path / "started"
        out = mcp_gate(
            "run", "--policy", str(bad), "--log", str(tmp_path / "a.jsonl"), "--",
            sys.executable, "-c", f"open({str(marker)!r}, 'w')",
        )  # fmt: skip
        assert out.returncode == 2 and "policy error" in out.stderr
        assert not marker.exists()
        assert not (tmp_path / "a.jsonl").exists()

    def test_a_missing_policy_stops_before_anything_starts(self, tmp_path):
        out = mcp_gate(
            "run", "--policy", str(tmp_path / "none.yaml"), "--log", str(tmp_path / "a.jsonl"),
            "--", sys.executable, "-c", "pass",
        )  # fmt: skip
        assert out.returncode == 2

    def test_an_unusable_log_stops_before_anything_starts(self, policy_file, tmp_path):
        out = mcp_gate(
            "run", "--policy", str(policy_file), "--log", str(tmp_path / "no" / "a.jsonl"),
            "--", sys.executable, "-c", "pass",
        )  # fmt: skip
        assert out.returncode == 2 and "cannot open audit log" in out.stderr

    def test_a_server_that_cannot_start_exits_127_and_is_logged(self, policy_file, tmp_path):
        log = tmp_path / "a.jsonl"
        out = mcp_gate(
            "run", "--policy", str(policy_file), "--log", str(log), "--", "/no/such/server-binary",
            input="",
        )  # fmt: skip
        assert out.returncode == 127
        kinds = [json.loads(x)["kind"] for x in log.read_text().splitlines()]
        assert kinds[-1] == "run_end"

    @pytest.mark.parametrize(
        "flags",
        [["--ask-timeout", "-1"], ["--ask-timeout", "abc"], ["--max-message-bytes", "0"]],
    )
    def test_refuses_nonsense_numbers(self, policy_file, tmp_path, flags):
        out = mcp_gate(
            "run", "--policy", str(policy_file), "--log", str(tmp_path / "a.jsonl"), *flags,
            "--", sys.executable, "-c", "pass",
        )  # fmt: skip
        assert out.returncode == 2

    def test_server_arguments_that_look_like_options_are_left_alone(self, policy_file, tmp_path):
        out = mcp_gate(
            "run", "--policy", str(policy_file), "--log", str(tmp_path / "a.jsonl"), "--",
            sys.executable, "-c", "import sys; print(sys.argv[1:])", "--policy", "--dry-run",
            input="",
        )  # fmt: skip
        assert out.returncode == 0
        assert out.stdout == ""  # the server's stray output is not valid JSON-RPC, so it is dropped


class TestGeneral:
    def test_version(self):
        out = mcp_gate("--version")
        assert out.returncode == 0 and __version__ in out.stdout

    def test_no_command_is_a_usage_error(self):
        assert mcp_gate().returncode == 2

    def test_help_works(self):
        for args in (["--help"], ["run", "--help"], ["check", "--help"], ["tail", "--help"]):
            out = mcp_gate(*args)
            assert out.returncode == 0 and "usage:" in out.stdout
