from __future__ import annotations

import copy
import re

from mcp_gate import redact
from mcp_gate.redact import REDACTED, RedactRule


def rx(pattern: str) -> RedactRule:
    return RedactRule("r", pattern=re.compile(pattern))


def ptr(pointer: str) -> RedactRule:
    return RedactRule("p", pointer=pointer)


def test_regex_replaces_every_match_in_every_string():
    value = {"content": [{"type": "text", "text": "a sk-AAAA1111 and sk-BBBB2222"}]}
    out, changed = redact.apply([rx(r"sk-[A-Za-z0-9]+")], value)
    assert out["content"][0]["text"] == f"a {REDACTED} and {REDACTED}"
    assert changed == ["/content/0/text"]


def test_regex_reaches_nested_lists_and_objects():
    value = {"a": {"b": ["x", {"c": "secret-1"}]}}
    out, changed = redact.apply([rx(r"secret-\d")], value)
    assert out == {"a": {"b": ["x", {"c": REDACTED}]}}
    assert changed == ["/a/b/1/c"]


def test_regex_leaves_keys_and_non_strings_alone():
    value = {"secret-1": 5, "ok": True, "n": None}
    out, changed = redact.apply([rx(r"secret-\d")], value)
    assert out == value and changed == []


def test_pointer_replaces_the_value_it_names_whatever_its_type():
    value = {"structuredContent": {"token": "abc", "n": 1}, "list": [1, 2, 3]}
    out, changed = redact.apply([ptr("/structuredContent/token"), ptr("/list/1")], value)
    assert out["structuredContent"]["token"] == REDACTED
    assert out["list"] == [1, REDACTED, 3]
    assert changed == ["/list/1", "/structuredContent/token"]


def test_pointer_can_replace_a_whole_object():
    out, _ = redact.apply([ptr("/structuredContent")], {"structuredContent": {"a": 1}})
    assert out == {"structuredContent": REDACTED}


def test_pointer_to_a_missing_place_changes_nothing():
    value = {"a": {"b": 1}}
    out, changed = redact.apply([ptr("/a/z"), ptr("/q/r"), ptr("/a/b/c"), ptr("/x/9")], value)
    assert out == value and changed == []


def test_pointer_escapes_slashes_and_tildes_in_keys():
    value = {"a/b": {"c~d": "secret"}}
    out, changed = redact.apply([ptr("/a~1b/c~0d")], value)
    assert out == {"a/b": {"c~d": REDACTED}}
    assert changed == ["/a~1b/c~0d"]


def test_pointers_can_be_switched_off_for_error_bodies():
    value = {"a": "x"}
    out, changed = redact.apply([ptr("/a")], value, pointers=False)
    assert out == value and changed == []


def test_the_input_is_never_modified():
    value = {"a": ["secret-1", {"b": "secret-2"}], "c": "keep"}
    before = copy.deepcopy(value)
    redact.apply([rx(r"secret-\d"), ptr("/c")], value)
    assert value == before


def test_regex_and_pointer_can_both_report_the_same_place_once():
    _, changed = redact.apply([rx("sec"), ptr("/a")], {"a": "secret"})
    assert changed == ["/a"]


def test_no_rules_returns_an_equal_copy():
    value = {"a": [1, 2]}
    out, changed = redact.apply([], value)
    assert out == value and out is not value and changed == []


def test_a_top_level_string_is_reported_at_the_root():
    out, changed = redact.apply([rx("x")], "axb")
    assert out == f"a{REDACTED}b" and changed == ["/"]


def test_valid_pointer():
    assert redact.valid_pointer("/a/b")
    assert redact.valid_pointer("/a~0b~1c")
    assert not redact.valid_pointer("a/b")
    assert not redact.valid_pointer("/a~2b")
    assert not redact.valid_pointer("/a~")
