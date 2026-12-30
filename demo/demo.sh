#!/usr/bin/env bash
# The demo shown in docs/demo.gif. Run it from the repo root in a real terminal:
#   pip install -e .   (in a virtualenv), then   ./demo/demo.sh
set -euo pipefail
cd "$(dirname "$0")/.."
rm -f demo-audit.jsonl
python demo/client.py
echo
echo "--- the audit log ---"
mcp-gate tail demo-audit.jsonl -n 20
