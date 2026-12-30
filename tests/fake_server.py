"""A small real MCP server over stdio, used by the end-to-end tests.

Tools: echo, add, read_file, get_secret, crash, bad_output, big_reply.
Every tools/call it actually receives is appended to the file in FAKE_MCP_RECEIVED, so a
test can prove that a denied call never arrived.
"""

import json
import os
import sys

RECEIVED = os.environ.get("FAKE_MCP_RECEIVED")
PIDFILE = os.environ.get("FAKE_MCP_PIDFILE")
if PIDFILE:
    with open(PIDFILE, "w", encoding="utf-8") as handle:
        handle.write(str(os.getpid()))

TOOLS = [
    {"name": name, "description": f"fake {name}", "inputSchema": {"type": "object"}}
    for name in ("echo", "add", "read_file", "get_secret", "crash", "bad_output", "big_reply")
]


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def text(value, is_error=False):
    return {"content": [{"type": "text", "text": value}], "isError": is_error}


def call(name, args):
    if name == "echo":
        return text(str(args.get("text", "")))
    if name == "add":
        return text(str(args.get("a", 0) + args.get("b", 0)))
    if name == "read_file":
        return text(f"contents of {args.get('path')}")
    if name == "get_secret":
        return {
            "content": [{"type": "text", "text": "key=sk-test-1234567890abcdef ok"}],
            "structuredContent": {"token": "tok-fake-9999", "note": "hello"},
            "isError": False,
        }
    if name == "crash":
        os._exit(3)
    if name == "bad_output":
        sys.stdout.write("this is not json\n")
        sys.stdout.flush()
        return text("after bad output")
    if name == "big_reply":
        return text("x" * 5000)
    return text(f"unknown tool {name}", True)


def handle(msg):
    """The reply to one message, or None for a notification."""
    method, mid = msg.get("method"), msg.get("id")
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake", "version": "1"},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg["params"]
        if RECEIVED:
            with open(RECEIVED, "a", encoding="utf-8") as handle_:
                handle_.write(json.dumps(params, sort_keys=True) + "\n")
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": call(params["name"], params.get("arguments", {})),
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if mid is not None:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "no such method"}}
    return None


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if isinstance(msg, list):
        replies = [r for r in map(handle, msg) if r is not None]
        if replies:
            send(replies)
    else:
        reply = handle(msg)
        if reply is not None:
            send(reply)
