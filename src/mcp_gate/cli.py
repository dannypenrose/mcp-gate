"""Command line: ``mcp-gate run``, ``mcp-gate check`` and ``mcp-gate tail``."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, TextIO

from . import __version__, jsonrpc
from .approval import Approver
from .audit import AuditError, AuditLog
from .policy import Policy, PolicyError, describe_rule, load_policy, sample_calls
from .proxy import Gate
from .tail import run_tail

EXIT_USAGE = 2


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        self.print_usage(sys.stderr)
        sys.stderr.write(f"mcp-gate: {message}\n")
        raise SystemExit(EXIT_USAGE)


def _non_negative(text: str) -> float:
    try:
        value = float(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number") from exc
    if value != value or value < 0 or value == float("inf"):
        raise argparse.ArgumentTypeError("must be a number of seconds, 0 or more")
    return value


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number") from exc
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="mcp-gate",
        description="A policy, a human check and an audit log in front of any stdio MCP server.",
    )
    parser.add_argument("--version", action="version", version=f"mcp-gate {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)

    run = sub.add_parser(
        "run",
        usage="mcp-gate run --policy FILE --log FILE [options] -- SERVER_COMMAND [ARGS...]",
        help="run an MCP server behind the gate",
        description="Run an MCP server behind the gate. Everything after -- is the server command.",
    )
    run.add_argument("--policy", required=True, metavar="FILE", help="policy YAML file")
    run.add_argument("--log", required=True, metavar="FILE", help="audit log (JSONL), appended to")
    run.add_argument("--chain", action="store_true", help="hash-chain the log (chainlog format)")
    run.add_argument(
        "--dry-run",
        action="store_true",
        help="log calls and answer 'would have called'; nothing reaches the server",
    )
    run.add_argument(
        "--ask-timeout",
        type=_non_negative,
        default=120.0,
        metavar="SECONDS",
        help="deny an approval prompt left unanswered this long (default 120; 0 waits forever)",
    )
    run.add_argument("--server-name", default="", metavar="NAME", help="server name for the log")
    run.add_argument(
        "--agent-name", default="unknown", metavar="NAME", help="agent name for the log"
    )
    run.add_argument(
        "--no-content",
        action="store_true",
        help="log only the shape and size of arguments and results, not their content",
    )
    run.add_argument(
        "--max-message-bytes",
        type=_positive_int,
        default=jsonrpc.DEFAULT_MAX_BYTES,
        metavar="N",
        help=f"refuse any message longer than this (default {jsonrpc.DEFAULT_MAX_BYTES})",
    )

    check = sub.add_parser(
        "check",
        help="validate a policy and print what it decides",
        description="Validate a policy file and print its decision table.",
    )
    check.add_argument("policy", metavar="POLICY.yaml")
    check.add_argument(
        "--call",
        action="append",
        default=[],
        metavar="JSON",
        help='a call to evaluate, e.g. \'{"tool": "read_file", "args": {"path": "/etc/hosts"}}\'',
    )

    tail = sub.add_parser("tail", help="show an audit log", description="Show an audit log.")
    tail.add_argument("log", metavar="AUDIT.jsonl")
    tail.add_argument("-n", type=int, default=20, metavar="N", help="lines to show (default 20)")
    tail.add_argument("-f", "--follow", action="store_true", help="keep showing new lines")
    return parser


def _fail(text: str) -> int:
    sys.stderr.write(f"mcp-gate: {text}\n")
    return EXIT_USAGE


def main(argv: list[str] | None = None) -> int:
    args_in = list(sys.argv[1:] if argv is None else argv)
    command: list[str] = []
    if args_in and args_in[0] == "run" and "--" in args_in:
        split = args_in.index("--")
        args_in, command = args_in[:split], args_in[split + 1 :]
    ns = build_parser().parse_args(args_in)
    if ns.command == "check":
        return cmd_check(ns.policy, ns.call, sys.stdout)
    if ns.command == "tail":
        return run_tail(ns.log, ns.n, ns.follow, sys.stdout)
    if not command:
        return _fail("run needs the server command after --, e.g. -- python server.py")
    return cmd_run(ns, command)


def cmd_run(ns: argparse.Namespace, command: list[str]) -> int:
    try:
        policy = load_policy(ns.policy)
    except PolicyError as exc:
        return _fail(f"policy error: {exc}")
    try:
        audit = AuditLog(ns.log, chain=ns.chain, content=not ns.no_content)
    except AuditError as exc:
        return _fail(str(exc))
    gate = Gate(
        command=command,
        policy=policy,
        audit=audit,
        approver=Approver(ns.ask_timeout),
        dry_run=ns.dry_run,
        server_name=ns.server_name,
        agent_name=ns.agent_name,
        max_message_bytes=ns.max_message_bytes,
    )
    return gate.run()


# --- check ---------------------------------------------------------------------------------------


def _table(rows: list[list[str]], out: TextIO) -> None:
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for n, row in enumerate(rows):
        out.write("  " + "  ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)).rstrip())
        out.write("\n")
        if n == 0:
            out.write("  " + "  ".join("-" * w for w in widths) + "\n")


def _parse_call(text: str) -> tuple[str, dict[str, Any]]:
    try:
        obj = jsonrpc.parse(text.encode("utf-8"))
    except jsonrpc.FrameError as exc:
        raise ValueError(f"--call is not valid JSON: {exc}") from exc
    if not isinstance(obj, dict) or not isinstance(obj.get("tool"), str) or not obj["tool"]:
        raise ValueError('--call must be an object like {"tool": "name", "args": {...}}')
    extra = set(obj) - {"tool", "args"}
    if extra or not isinstance(obj.get("args", {}), dict):
        raise ValueError("--call takes only tool (string) and args (object)")
    return obj["tool"], obj.get("args", {})


def _describe(policy: Policy, out: TextIO) -> None:
    out.write(f"Policy {policy.source} (sha256 {policy.sha256[:12]})\n")
    out.write(f"Default for calls no rule matches: {policy.default}\n\n")
    if policy.rules:
        out.write("Rules, checked in order; the first match wins\n")
        rows = [["#", "id", "tool", "arguments", "action"]]
        for n, rule in enumerate(policy.rules, start=1):
            rows.append([str(n), rule.id, rule.tool, describe_rule(rule) or "(any)", rule.action])
        _table(rows, out)
    else:
        out.write("No rules: every call gets the default.\n")
    out.write("\n")
    if policy.redactions:
        out.write("Redactions, applied to tool results\n")
        rows = [["id", "kind", "match"]]
        for red in policy.redactions:
            if red.pattern is not None:
                rows.append([red.id, "regex", red.pattern.pattern])
            else:
                rows.append([red.id, "pointer", str(red.pointer)])
        _table(rows, out)
    else:
        out.write("No redactions: tool results are passed on as they are.\n")
    out.write("\n")


def cmd_check(path: str, calls: list[str], out: TextIO) -> int:
    try:
        policy = load_policy(path)
        wanted = [_parse_call(c) for c in calls]
    except PolicyError as exc:
        return _fail(f"policy error: {exc}")
    except ValueError as exc:
        return _fail(str(exc))
    _describe(policy, out)
    given = bool(wanted)
    out.write("Decisions for the calls you gave\n" if given else "Decisions for sample calls\n")
    rows = [["tool", "arguments", "decision", "rule"]]
    for tool, args in wanted or sample_calls(policy):
        decision = policy.decide(tool, args)
        shown = json.dumps(args, ensure_ascii=True, sort_keys=True)
        rows.append(
            [
                tool,
                shown if len(shown) <= 60 else shown[:57] + "...",
                decision.action,
                decision.rule,
            ]
        )
    _table(rows, out)
    out.write("\nPolicy is valid.\n")
    return 0
