"""Policy: ordered rules that turn a tool call into allow, ask or deny.

A policy file that cannot be read, parsed or fully validated is an error, never a
partial policy: mcp-gate refuses to start rather than guess what was meant.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .redact import RedactRule, valid_pointer

ACTIONS = ("allow", "ask", "deny")
OPERATORS = ("equals", "glob", "regex", "under_path")
MAX_POLICY_BYTES = 1024 * 1024
_TOP_KEYS = {"version", "default", "rules", "redact"}
_RULE_KEYS = {"id", "tool", "when", "action"}
_REDACT_KEYS = {"id", "pattern", "pointer"}


class PolicyError(ValueError):
    """The policy file is not valid."""


@dataclass(frozen=True)
class Condition:
    key: str
    op: str
    value: Any
    regex: re.Pattern[str] | None = None


@dataclass(frozen=True)
class Rule:
    id: str
    tool: str
    action: str
    conditions: tuple[Condition, ...] = ()


@dataclass(frozen=True)
class Decision:
    action: str
    rule: str
    reason: str = ""


@dataclass(frozen=True)
class Policy:
    default: str = "ask"
    rules: tuple[Rule, ...] = ()
    redactions: tuple[RedactRule, ...] = ()
    sha256: str = ""
    source: str = ""

    def decide(self, tool: str, args: dict[str, Any] | None = None) -> Decision:
        """First matching rule wins; no match falls to ``default``. Any error denies."""
        args = args or {}
        try:
            for rule in self.rules:
                if fnmatch.fnmatchcase(tool, rule.tool) and all(
                    _holds(c, args) for c in rule.conditions
                ):
                    return Decision(rule.action, rule.id)
            return Decision(self.default, "default")
        except Exception as exc:  # noqa: BLE001 - any failure while evaluating must deny
            return Decision("deny", "policy-error", f"policy evaluation failed: {exc}")


# --- evaluating conditions ---------------------------------------------------------------------


def _lookup(args: dict[str, Any], key: str) -> tuple[bool, Any]:
    """Find ``key`` in the arguments; ``a.b`` reaches into nested objects."""
    if key in args:
        return True, args[key]
    node: Any = args
    for part in key.split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return False, None
    return True, node


def _fold(path: str) -> str:
    # macOS volumes are case-insensitive by default, so /Users/x/.SSH is /Users/x/.ssh.
    return path.casefold() if sys.platform == "darwin" else path


def normalise_path(path: str) -> str:
    """Expand ``~``, make absolute, resolve ``..`` and symlinks, so spellings cannot dodge a rule."""
    if "\x00" in path:
        raise ValueError("path contains a NUL byte")
    return _fold(os.path.realpath(os.path.expanduser(path)))


def _under(path: str, base: str) -> bool:
    base = base.rstrip(os.sep) or os.sep
    return path == base or path.startswith(base if base == os.sep else base + os.sep)


def _equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    return bool(a == b)


def _one(cond: Condition, value: Any) -> bool:
    if cond.op == "equals":
        return _equal(value, cond.value)
    if not isinstance(value, str):
        return False
    if cond.op == "glob":
        return fnmatch.fnmatchcase(value, cond.value)
    if cond.op == "regex":
        return cond.regex is not None and cond.regex.search(value) is not None
    if cond.op == "under_path":
        return _under(normalise_path(value), normalise_path(cond.value))
    raise ValueError(f"unknown operator {cond.op}")


def _holds(cond: Condition, args: dict[str, Any]) -> bool:
    """True if the argument satisfies the condition. A list satisfies it if any item does."""
    found, value = _lookup(args, cond.key)
    if not found:
        return False
    if _one(cond, value):
        return True
    if isinstance(value, list):
        return any(_one(cond, item) for item in value)
    return False


# --- loading -----------------------------------------------------------------------------------


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate keys (PyYAML keeps the last one silently)."""


def _construct_mapping(loader: _StrictLoader, node: yaml.MappingNode, deep: bool = False) -> Any:
    loader.flatten_mapping(node)
    seen: set[Any] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            duplicate = key in seen
            seen.add(key)
        except TypeError as exc:
            raise PolicyError(f"line {key_node.start_mark.line + 1}: unusable key") from exc
        if duplicate:
            raise PolicyError(f"line {key_node.start_mark.line + 1}: duplicate key {key!r}")
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def load_policy(path: str | os.PathLike[str]) -> Policy:
    """Read and validate a policy file."""
    p = Path(path)
    try:
        if p.stat().st_size > MAX_POLICY_BYTES:
            raise PolicyError(f"{p}: policy file is larger than {MAX_POLICY_BYTES} bytes")
        raw = p.read_bytes()
    except OSError as exc:
        raise PolicyError(f"cannot read policy {p}: {exc.strerror or exc}") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyError(f"{p}: policy is not valid UTF-8") from exc
    return parse_policy(text, source=str(p), sha256=hashlib.sha256(raw).hexdigest())


def parse_policy(text: str, *, source: str = "<policy>", sha256: str = "") -> Policy:
    try:
        data = yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - SafeLoader subclass
    except PolicyError as exc:
        raise PolicyError(f"{source}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise PolicyError(f"{source}: not valid YAML: {exc}") from exc
    try:
        return _build(data, source, sha256)
    except PolicyError as exc:
        raise PolicyError(f"{source}: {exc}") from exc


def _is_str(value: Any) -> bool:
    return isinstance(value, str) and value != ""


def _build(data: Any, source: str, sha256: str) -> Policy:
    if not isinstance(data, dict):
        raise PolicyError("a policy must be a mapping with version, default, rules and redact")
    unknown = set(data) - _TOP_KEYS
    if unknown:
        raise PolicyError(f"unknown top-level key(s): {', '.join(sorted(map(str, unknown)))}")
    if data.get("version") != 1 or isinstance(data.get("version"), bool):
        raise PolicyError("version must be 1")
    default = data.get("default", "ask")
    if default not in ACTIONS:
        raise PolicyError(f"default must be one of {', '.join(ACTIONS)}")
    raw_rules = data.get("rules", [])
    if raw_rules is None:
        raw_rules = []
    if not isinstance(raw_rules, list):
        raise PolicyError("rules must be a list")
    ids: set[str] = set()
    rules = []
    for i, raw in enumerate(raw_rules, start=1):
        rule = _build_rule(raw, i)
        if rule.id in ids or rule.id in ("default", "policy-error"):
            raise PolicyError(f"rule {i}: id {rule.id!r} is already used or reserved")
        ids.add(rule.id)
        rules.append(rule)
    raw_redact = data.get("redact", [])
    if raw_redact is None:
        raw_redact = []
    if not isinstance(raw_redact, list):
        raise PolicyError("redact must be a list")
    redactions = []
    for i, raw in enumerate(raw_redact, start=1):
        red = _build_redaction(raw, i)
        if red.id in ids:
            raise PolicyError(f"redact {i}: id {red.id!r} is already used")
        ids.add(red.id)
        redactions.append(red)
    return Policy(default, tuple(rules), tuple(redactions), sha256, source)


def _build_rule(raw: Any, n: int) -> Rule:
    if not isinstance(raw, dict):
        raise PolicyError(f"rule {n}: must be a mapping")
    unknown = set(raw) - _RULE_KEYS
    if unknown:
        raise PolicyError(f"rule {n}: unknown key(s): {', '.join(sorted(map(str, unknown)))}")
    for key in ("id", "tool", "action"):
        if key not in raw:
            raise PolicyError(f"rule {n}: missing {key!r}")
    if not _is_str(raw["id"]):
        raise PolicyError(f"rule {n}: id must be a non-empty string")
    rid = raw["id"]
    if not _is_str(raw["tool"]):
        raise PolicyError(f"rule {rid!r}: tool must be a non-empty string (exact name or glob)")
    if raw["action"] not in ACTIONS:
        raise PolicyError(f"rule {rid!r}: action must be one of {', '.join(ACTIONS)}")
    conditions: list[Condition] = []
    when = raw.get("when")
    if when is not None:
        if not isinstance(when, dict) or not when:
            raise PolicyError(f"rule {rid!r}: when must be a non-empty mapping")
        for key, ops in when.items():
            if not _is_str(key):
                raise PolicyError(f"rule {rid!r}: argument names in when must be strings")
            if not isinstance(ops, dict) or not ops:
                raise PolicyError(
                    f"rule {rid!r}: when.{key} must be a mapping of operators "
                    f"({', '.join(OPERATORS)})"
                )
            for op, value in ops.items():
                conditions.append(_build_condition(rid, key, op, value))
    return Rule(rid, raw["tool"], raw["action"], tuple(conditions))


def _build_condition(rid: str, key: str, op: Any, value: Any) -> Condition:
    where = f"rule {rid!r}: when.{key}.{op}"
    if op not in OPERATORS:
        raise PolicyError(f"rule {rid!r}: unknown operator {op!r} (use {', '.join(OPERATORS)})")
    if op == "equals":
        return Condition(key, op, value)
    if not _is_str(value):
        raise PolicyError(f"{where} must be a non-empty string")
    if op == "regex":
        try:
            return Condition(key, op, value, re.compile(value))
        except re.error as exc:
            raise PolicyError(f"{where} is not a valid regex: {exc}") from exc
    if op == "under_path" and "\x00" in value:
        raise PolicyError(f"{where} contains a NUL byte")
    return Condition(key, op, value)


def _build_redaction(raw: Any, n: int) -> RedactRule:
    if not isinstance(raw, dict):
        raise PolicyError(f"redact {n}: must be a mapping")
    unknown = set(raw) - _REDACT_KEYS
    if unknown:
        raise PolicyError(f"redact {n}: unknown key(s): {', '.join(sorted(map(str, unknown)))}")
    if not _is_str(raw.get("id")):
        raise PolicyError(f"redact {n}: id must be a non-empty string")
    rid = raw["id"]
    has_pattern, has_pointer = "pattern" in raw, "pointer" in raw
    if has_pattern == has_pointer:
        raise PolicyError(f"redact {rid!r}: give exactly one of pattern or pointer")
    if has_pattern:
        if not _is_str(raw["pattern"]):
            raise PolicyError(f"redact {rid!r}: pattern must be a non-empty string")
        try:
            return RedactRule(rid, pattern=re.compile(raw["pattern"]))
        except re.error as exc:
            raise PolicyError(f"redact {rid!r}: pattern is not a valid regex: {exc}") from exc
    if not isinstance(raw["pointer"], str) or not valid_pointer(raw["pointer"]):
        raise PolicyError(f"redact {rid!r}: pointer must be a JSON pointer starting with '/'")
    return RedactRule(rid, pointer=raw["pointer"])


# --- the `check` command's tables -------------------------------------------------------------


def describe_rule(rule: Rule) -> str:
    """One line describing a rule's argument conditions."""
    if not rule.conditions:
        return ""
    return " and ".join(f"{c.key} {c.op} {c.value}" for c in rule.conditions)


def sample_calls(policy: Policy) -> list[tuple[str, dict[str, Any]]]:
    """Sample calls built from the rules, plus one tool no rule names."""
    calls: list[tuple[str, dict[str, Any]]] = []
    for rule in policy.rules:
        tool = re.sub(r"\[[^\]]*\]", "x", rule.tool).replace("*", "example").replace("?", "x")
        args: dict[str, Any] = {}
        for c in rule.conditions:
            if c.op == "equals":
                args[c.key] = c.value
            elif c.op == "under_path":
                args[c.key] = c.value.rstrip("/") + "/file.txt"
            elif c.op == "glob":
                args[c.key] = c.value.replace("*", "example").replace("?", "x")
        calls.append((tool, args))
        if args:
            calls.append((tool, {}))
    calls.append(("some_unlisted_tool", {}))
    seen: set[str] = set()
    unique = []
    for tool, args in calls:
        key = f"{tool}|{sorted(args.items(), key=str)}"
        if key not in seen:
            seen.add(key)
            unique.append((tool, args))
    return unique
