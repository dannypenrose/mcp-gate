"""A tiny stdio MCP server for the demo. Fake data only; nothing here touches your files."""

import json
import sys

TOOLS = ["read_file", "send_email", "get_config"]


def reply(msg_id, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}) + "\n")
    sys.stdout.flush()


def text(value):
    return {"content": [{"type": "text", "text": value}], "isError": False}


for line in sys.stdin:
    msg = json.loads(line)
    method, msg_id = msg.get("method"), msg.get("id")
    if msg_id is None:
        continue
    if method == "initialize":
        reply(
            msg_id,
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "demo", "version": "1"},
            },
        )
    elif method == "tools/list":
        reply(msg_id, {"tools": [{"name": n, "inputSchema": {"type": "object"}} for n in TOOLS]})
    elif method == "tools/call":
        name, args = msg["params"]["name"], msg["params"].get("arguments", {})
        if name == "read_file":
            reply(msg_id, text(f"(pretend contents of {args.get('path')})"))
        elif name == "send_email":
            reply(msg_id, text(f"sent to {args.get('to')}"))
        else:
            reply(msg_id, text("api_key = sk-demo-4f9a1c7e2b is set"))
