"""Output redaction: regex or JSON pointer rules, replaced with ``[REDACTED]``."""

from __future__ import annotations

import copy
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

REDACTED = "[REDACTED]"


@dataclass(frozen=True)
class RedactRule:
    id: str
    pattern: re.Pattern[str] | None = None
    pointer: str | None = None


def escape_token(token: str) -> str:
    """RFC 6901 escaping for one pointer token."""
    return token.replace("~", "~0").replace("/", "~1")


def _unescape_token(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


def apply(
    rules: Iterable[RedactRule], value: Any, *, pointers: bool = True
) -> tuple[Any, list[str]]:
    """Return a redacted copy of ``value`` and the JSON pointers that were changed.

    Regex rules run on every string in the value. Pointer rules replace whatever sits at the
    pointer (when ``pointers`` is true). The input is never modified.
    """
    rules = list(rules)
    out = copy.deepcopy(value)
    changed: list[str] = []
    regexes = [r.pattern for r in rules if r.pattern is not None]
    if regexes:
        out = _walk(out, regexes, "", changed)
    if pointers:
        for rule in rules:
            if rule.pointer is not None and _replace_pointer(out, rule.pointer):
                changed.append(rule.pointer)
    return out, sorted(set(changed))


def _walk(node: Any, regexes: list[re.Pattern[str]], path: str, changed: list[str]) -> Any:
    if isinstance(node, str):
        new = node
        for rx in regexes:
            new = rx.sub(REDACTED, new)
        if new != node:
            changed.append(path or "/")
        return new
    if isinstance(node, list):
        return [_walk(v, regexes, f"{path}/{i}", changed) for i, v in enumerate(node)]
    if isinstance(node, dict):
        return {k: _walk(v, regexes, f"{path}/{escape_token(k)}", changed) for k, v in node.items()}
    return node


def _replace_pointer(root: Any, pointer: str) -> bool:
    tokens = [_unescape_token(t) for t in pointer.split("/")[1:]]
    node = root
    for token in tokens[:-1]:
        node = _child(node, token)
        if node is _MISSING:
            return False
    last = tokens[-1]
    if isinstance(node, dict) and last in node:
        node[last] = REDACTED
        return True
    if isinstance(node, list) and last.isdigit() and int(last) < len(node):
        node[int(last)] = REDACTED
        return True
    return False


_MISSING = object()


def _child(node: Any, token: str) -> Any:
    if isinstance(node, dict):
        return node.get(token, _MISSING)
    if isinstance(node, list) and token.isdigit() and int(token) < len(node):
        return node[int(token)]
    return _MISSING


def valid_pointer(pointer: str) -> bool:
    """A JSON pointer must start with ``/`` and use only the ``~0`` and ``~1`` escapes."""
    if not pointer.startswith("/"):
        return False
    return re.search(r"~(?![01])", pointer) is None
