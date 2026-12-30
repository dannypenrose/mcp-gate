"""A scripted MCP client for the demo: four tool calls through mcp-gate, replies printed.

Run it from a terminal (see demo.sh). The approval question appears on the terminal itself, so a
person can answer it while this script's own output stays clean.
"""

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
CALLS = [
    ("read_file", {"path": "/home/demo/notes.txt"}),
    ("read_file", {"path": "/etc/passwd"}),
    ("send_email", {"to": "boss@example.com", "body": "Quarterly numbers attached."}),
    ("get_config", {}),
]

gate = subprocess.Popen(
    [
        sys.executable,
        "-m",
        "mcp_gate",
        "run",
        "--policy",
        str(HERE / "policy.yaml"),
        "--log",
        "demo-audit.jsonl",
        "--server-name",
        "demo-server",
        "--agent-name",
        "demo-agent",
        "--",
        sys.executable,
        str(HERE / "demo_server.py"),
    ],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    text=True,
)


def ask(msg_id, method, params):
    request = {"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params}
    gate.stdin.write(json.dumps(request) + "\n")
    gate.stdin.flush()
    return json.loads(gate.stdout.readline())["result"]


ask(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
for n, (tool, args) in enumerate(CALLS, start=2):
    print(f"\nagent> {tool} {json.dumps(args)}")
    result = ask(n, "tools/call", {"name": tool, "arguments": args})
    flag = "BLOCKED" if result["isError"] else "ok"
    print(f"gate>  [{flag}] {result['content'][0]['text']}")
gate.stdin.close()
gate.wait()
