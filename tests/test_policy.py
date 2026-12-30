from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from mcp_gate.policy import PolicyError, load_policy, normalise_path, parse_policy, sample_calls


def pol(text: str):
    return parse_policy(text)


BASIC = """
version: 1
default: ask
rules:
  - id: reads
    tool: read_*
    action: allow
  - id: no-secrets
    tool: read_file
    when: {path: {under_path: /etc}}
    action: deny
"""


class TestMatchingOrder:
    def test_first_matching_rule_wins(self):
        policy = pol(
            "version: 1\nrules:\n"
            "  - {id: a, tool: read_file, action: allow}\n"
            "  - {id: b, tool: read_file, action: deny}\n"
        )
        d = policy.decide("read_file", {})
        assert (d.action, d.rule) == ("allow", "a")

    def test_an_earlier_broad_rule_shadows_a_later_narrow_one(self):
        policy = pol(BASIC)
        assert policy.decide("read_file", {"path": "/etc/passwd"}).action == "allow"

    def test_a_narrow_rule_placed_first_wins(self):
        policy = pol(
            "version: 1\nrules:\n"
            "  - {id: deny-etc, tool: read_file, when: {path: {under_path: /etc}}, action: deny}\n"
            "  - {id: reads, tool: 'read_*', action: allow}\n"
        )
        assert policy.decide("read_file", {"path": "/etc/passwd"}).rule == "deny-etc"
        assert policy.decide("read_file", {"path": "/tmp/x"}).rule == "reads"

    def test_no_match_falls_to_the_default_and_names_it(self):
        d = pol("version: 1\ndefault: deny").decide("anything", {})
        assert (d.action, d.rule) == ("deny", "default")

    def test_the_default_default_is_ask(self):
        assert pol("version: 1").decide("x", {}).action == "ask"

    def test_an_empty_rule_list_is_valid(self):
        assert pol("version: 1\nrules: []").decide("x", {}).action == "ask"


class TestToolNames:
    def test_exact_name_must_match_whole_name(self):
        policy = pol("version: 1\ndefault: deny\nrules:\n  - {id: a, tool: read, action: allow}\n")
        assert policy.decide("read", {}).action == "allow"
        assert policy.decide("read_file", {}).action == "deny"
        assert policy.decide("Read", {}).action == "deny"

    @pytest.mark.parametrize(
        ("glob", "name", "hit"),
        [
            ("fs_*", "fs_read", True),
            ("fs_*", "other_fs_read", False),
            ("*_read", "fs_read", True),
            ("?s_read", "fs_read", True),
            ("[ab]x", "ax", True),
            ("[ab]x", "cx", False),
            ("*", "anything", True),
        ],
    )
    def test_globs(self, glob, name, hit):
        policy = pol(
            f"version: 1\ndefault: deny\nrules:\n  - {{id: a, tool: '{glob}', action: allow}}\n"
        )
        assert (policy.decide(name, {}).action == "allow") is hit


class TestConditions:
    def test_equals_compares_values_of_the_same_type(self):
        policy = pol(
            "version: 1\ndefault: deny\nrules:\n"
            "  - {id: a, tool: t, when: {n: {equals: 1}}, action: allow}\n"
        )
        assert policy.decide("t", {"n": 1}).action == "allow"
        assert policy.decide("t", {"n": "1"}).action == "deny"
        assert policy.decide("t", {"n": True}).action == "deny"

    def test_equals_does_not_treat_true_as_one(self):
        policy = pol(
            "version: 1\ndefault: deny\nrules:\n"
            "  - {id: a, tool: t, when: {flag: {equals: true}}, action: allow}\n"
        )
        assert policy.decide("t", {"flag": True}).action == "allow"
        assert policy.decide("t", {"flag": 1}).action == "deny"

    def test_glob_on_an_argument(self):
        policy = pol(
            "version: 1\ndefault: deny\nrules:\n"
            "  - {id: a, tool: t, when: {name: {glob: '*.txt'}}, action: allow}\n"
        )
        assert policy.decide("t", {"name": "a.txt"}).action == "allow"
        assert policy.decide("t", {"name": "a.txt.exe"}).action == "deny"

    def test_regex_searches_rather_than_anchors(self):
        policy = pol(
            "version: 1\ndefault: allow\nrules:\n"
            "  - {id: a, tool: run, when: {cmd: {regex: 'rm\\s+-rf'}}, action: deny}\n"
        )
        assert policy.decide("run", {"cmd": "sudo rm  -rf /"}).action == "deny"
        assert policy.decide("run", {"cmd": "ls"}).action == "allow"

    def test_several_operators_on_one_argument_must_all_hold(self):
        policy = pol(
            "version: 1\ndefault: deny\nrules:\n"
            "  - id: a\n    tool: t\n    action: allow\n"
            "    when: {p: {glob: '/tmp/*', regex: '\\.log$'}}\n"
        )
        assert policy.decide("t", {"p": "/tmp/a.log"}).action == "allow"
        assert policy.decide("t", {"p": "/tmp/a.txt"}).action == "deny"

    def test_several_arguments_must_all_hold(self):
        policy = pol(
            "version: 1\ndefault: deny\nrules:\n"
            "  - id: a\n    tool: t\n    action: allow\n"
            "    when: {x: {equals: 1}, y: {equals: 2}}\n"
        )
        assert policy.decide("t", {"x": 1, "y": 2}).action == "allow"
        assert policy.decide("t", {"x": 1}).action == "deny"

    def test_a_missing_argument_never_satisfies_a_condition(self):
        policy = pol(
            "version: 1\ndefault: deny\nrules:\n"
            "  - {id: a, tool: t, when: {p: {glob: '*'}}, action: allow}\n"
        )
        assert policy.decide("t", {}).action == "deny"

    def test_a_non_string_never_satisfies_a_string_operator(self):
        policy = pol(
            "version: 1\ndefault: deny\nrules:\n"
            "  - {id: a, tool: t, when: {p: {glob: '*'}}, action: allow}\n"
        )
        assert policy.decide("t", {"p": 5}).action == "deny"
        assert policy.decide("t", {"p": None}).action == "deny"

    def test_dotted_names_reach_into_nested_arguments(self):
        policy = pol(
            "version: 1\ndefault: deny\nrules:\n"
            "  - {id: a, tool: t, when: {opts.mode: {equals: safe}}, action: allow}\n"
        )
        assert policy.decide("t", {"opts": {"mode": "safe"}}).action == "allow"
        assert policy.decide("t", {"opts": {"mode": "x"}}).action == "deny"
        assert policy.decide("t", {"opts": "safe"}).action == "deny"

    def test_a_literal_dotted_key_is_found_first(self):
        policy = pol(
            "version: 1\ndefault: deny\nrules:\n"
            "  - {id: a, tool: t, when: {a.b: {equals: 1}}, action: allow}\n"
        )
        assert policy.decide("t", {"a.b": 1}).action == "allow"

    def test_a_list_argument_matches_if_any_item_does(self):
        policy = pol(
            "version: 1\ndefault: allow\nrules:\n"
            "  - {id: a, tool: t, when: {paths: {under_path: /etc}}, action: deny}\n"
        )
        assert policy.decide("t", {"paths": ["/tmp/a", "/etc/passwd"]}).action == "deny"
        assert policy.decide("t", {"paths": ["/tmp/a"]}).action == "allow"


class TestUnderPath:
    def policy(self, base: str):
        return pol(
            "version: 1\ndefault: allow\nrules:\n"
            f"  - {{id: a, tool: t, when: {{p: {{under_path: '{base}'}}}}, action: deny}}\n"
        )

    def test_the_directory_itself_and_anything_below_it_match(self, tmp_path):
        policy = self.policy(str(tmp_path))
        assert policy.decide("t", {"p": str(tmp_path)}).action == "deny"
        assert policy.decide("t", {"p": str(tmp_path / "a" / "b")}).action == "deny"

    def test_a_sibling_with_the_same_prefix_does_not_match(self, tmp_path):
        (tmp_path / "data").mkdir()
        (tmp_path / "data-other").mkdir()
        policy = self.policy(str(tmp_path / "data"))
        assert policy.decide("t", {"p": str(tmp_path / "data-other" / "f")}).action == "allow"

    def test_dot_dot_cannot_escape_or_dodge(self, tmp_path):
        (tmp_path / "safe").mkdir()
        (tmp_path / "secret").mkdir()
        policy = self.policy(str(tmp_path / "secret"))
        sneaky = str(tmp_path / "safe" / ".." / "secret" / "key")
        assert policy.decide("t", {"p": sneaky}).action == "deny"

    def test_a_symlink_into_the_directory_is_followed(self, tmp_path):
        (tmp_path / "secret").mkdir()
        (tmp_path / "secret" / "key").write_text("k")
        link = tmp_path / "innocent"
        link.symlink_to(tmp_path / "secret")
        policy = self.policy(str(tmp_path / "secret"))
        assert policy.decide("t", {"p": str(link / "key")}).action == "deny"

    def test_a_home_shorthand_is_expanded(self, monkeypatch, tmp_path):
        monkeypatch.setenv("HOME", str(tmp_path))
        policy = self.policy("~/.ssh")
        assert policy.decide("t", {"p": "~/.ssh/id_ed25519"}).action == "deny"
        assert policy.decide("t", {"p": str(tmp_path / ".ssh" / "id")}).action == "deny"

    def test_a_path_that_does_not_exist_yet_still_matches(self, tmp_path):
        policy = self.policy(str(tmp_path))
        assert policy.decide("t", {"p": str(tmp_path / "new" / "file")}).action == "deny"

    def test_a_relative_path_is_taken_from_the_working_directory(self, monkeypatch, tmp_path):
        (tmp_path / "secret").mkdir()
        monkeypatch.chdir(tmp_path)
        policy = self.policy(str(tmp_path / "secret"))
        assert policy.decide("t", {"p": "secret/key"}).action == "deny"

    @pytest.mark.skipif(sys.platform != "darwin", reason="case folding applies on macOS only")
    def test_case_differences_do_not_dodge_a_rule_on_macos(self, tmp_path):
        policy = self.policy(str(tmp_path / "Secret"))
        assert policy.decide("t", {"p": str(tmp_path / "SECRET" / "k")}).action == "deny"

    def test_a_nul_byte_makes_the_decision_a_denial(self):
        d = self.policy("/etc").decide("t", {"p": "/tmp/a\x00/etc"})
        assert (d.action, d.rule) == ("deny", "policy-error")

    def test_the_root_directory_covers_everything(self):
        assert self.policy("/").decide("t", {"p": "/anything/at/all"}).action == "deny"

    def test_normalise_path_is_absolute(self):
        assert os.path.isabs(normalise_path("somewhere/relative"))


class TestFailClosed:
    def test_an_error_while_deciding_denies(self):
        policy = pol(
            "version: 1\ndefault: allow\nrules:\n"
            "  - {id: a, tool: read_file, when: {path: {under_path: /etc}}, action: deny}\n"
        )
        d = policy.decide("read_file", {"path": "/etc/x\x00"})
        assert (d.action, d.rule) == ("deny", "policy-error")
        assert "NUL" in d.reason


class TestValidation:
    @pytest.mark.parametrize(
        ("text", "fragment"),
        [
            ("", "mapping"),
            ("- a\n- b", "mapping"),
            ("default: allow", "version must be 1"),
            ("version: 2", "version must be 1"),
            ("version: true", "version must be 1"),
            ("version: 1\ndefault: maybe", "default must be"),
            ("version: 1\nextra: 1", "unknown top-level"),
            ("version: 1\nrules: nope", "rules must be a list"),
            ("version: 1\nrules: [5]", "must be a mapping"),
            ("version: 1\nrules: [{id: a, tool: t}]", "missing 'action'"),
            ("version: 1\nrules: [{id: a, action: allow}]", "missing 'tool'"),
            ("version: 1\nrules: [{tool: t, action: allow}]", "missing 'id'"),
            ("version: 1\nrules: [{id: a, tool: t, action: sure}]", "action must be"),
            ("version: 1\nrules: [{id: a, tool: t, action: allow, colour: red}]", "unknown key"),
            ("version: 1\nrules: [{id: a, tool: '', action: allow}]", "tool must be"),
            (
                "version: 1\nrules: [{id: a, tool: t, action: allow},\n"
                " {id: a, tool: u, action: deny}]",
                "already used",
            ),
            ("version: 1\nrules: [{id: default, tool: t, action: allow}]", "reserved"),
            ("version: 1\nrules: [{id: policy-error, tool: t, action: allow}]", "reserved"),
            ("version: 1\nrules: [{id: a, tool: t, action: allow, when: []}]", "when must be"),
            ("version: 1\nrules: [{id: a, tool: t, action: allow, when: {}}]", "when must be"),
            (
                "version: 1\nrules: [{id: a, tool: t, action: allow, when: {p: 5}}]",
                "mapping of operators",
            ),
            (
                "version: 1\nrules: [{id: a, tool: t, action: allow, when: {p: {contains: x}}}]",
                "unknown operator",
            ),
            (
                "version: 1\nrules: [{id: a, tool: t, action: allow, when: {p: {regex: '('}}}]",
                "not a valid regex",
            ),
            (
                "version: 1\nrules: [{id: a, tool: t, action: allow, when: {p: {glob: 5}}}]",
                "non-empty string",
            ),
            ("version: 1\nredact: nope", "redact must be a list"),
            ("version: 1\nredact: [{id: r}]", "exactly one of"),
            ("version: 1\nredact: [{id: r, pattern: a, pointer: /a}]", "exactly one of"),
            ("version: 1\nredact: [{id: r, pattern: '('}]", "not a valid regex"),
            ("version: 1\nredact: [{id: r, pointer: a}]", "JSON pointer"),
            ("version: 1\nredact: [{id: r, pointer: '/a~2'}]", "JSON pointer"),
            ("version: 1\nredact: [{pattern: a}]", "id must be"),
            ("version: 1\nredact: [{id: r, pattern: a, flags: i}]", "unknown key"),
            (
                "version: 1\nrules: [{id: r, tool: t, action: allow}]\n"
                "redact: [{id: r, pattern: a}]",
                "already used",
            ),
            ("version: 1\nversion: 1", "duplicate key"),
            ("version: 1\nrules: [{id: a, id: b, tool: t, action: allow}]", "duplicate key"),
            ("version: [", "not valid YAML"),
            ("version: 1\nrules: &a [*a]", "mapping|list|rules"),
        ],
    )
    def test_refuses_a_bad_policy_and_says_why(self, text, fragment):
        with pytest.raises(PolicyError, match=fragment):
            parse_policy(text)

    def test_yaml_tags_that_build_python_objects_are_refused(self):
        with pytest.raises(PolicyError):
            parse_policy("version: 1\nrules: !!python/object/apply:os.system ['true']")

    def test_errors_name_the_source(self):
        with pytest.raises(PolicyError, match="my-policy.yaml"):
            parse_policy("version: 2", source="my-policy.yaml")


class TestLoading:
    def test_loads_a_file_and_records_its_hash(self, tmp_path):
        path = tmp_path / "p.yaml"
        path.write_text(BASIC)
        policy = load_policy(path)
        assert len(policy.sha256) == 64
        assert policy.source == str(path)

    def test_the_same_content_gives_the_same_hash(self, tmp_path):
        a, b = tmp_path / "a.yaml", tmp_path / "b.yaml"
        a.write_text(BASIC)
        b.write_text(BASIC)
        assert load_policy(a).sha256 == load_policy(b).sha256

    def test_a_missing_file_is_an_error(self, tmp_path):
        with pytest.raises(PolicyError, match="cannot read policy"):
            load_policy(tmp_path / "nope.yaml")

    def test_a_directory_is_an_error(self, tmp_path):
        with pytest.raises(PolicyError):
            load_policy(tmp_path)

    def test_a_non_utf8_file_is_an_error(self, tmp_path):
        path = tmp_path / "p.yaml"
        path.write_bytes(b"version: 1\n# \xff\xfe\n")
        with pytest.raises(PolicyError, match="UTF-8"):
            load_policy(path)

    def test_an_oversize_file_is_an_error(self, tmp_path):
        path = tmp_path / "p.yaml"
        path.write_text("version: 1\n" + "# pad\n" * 300000)
        with pytest.raises(PolicyError, match="larger than"):
            load_policy(path)

    def test_the_shipped_examples_load(self):
        examples = Path(__file__).parent.parent / "examples"
        files = sorted(examples.glob("*.yaml")) if examples.exists() else []
        for path in files:
            load_policy(path)


def test_sample_calls_include_an_unlisted_tool():
    calls = sample_calls(pol(BASIC))
    assert ("some_unlisted_tool", {}) in calls
    assert any(tool.startswith("read_") for tool, _ in calls)
