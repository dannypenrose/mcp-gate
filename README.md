# mcp-gate

A small seatbelt for MCP servers: it sits between an AI agent and a stdio MCP server, applies a policy to every tool call, asks you first when the policy says so, and writes a tamper-evident audit log.

<!-- demo.gif goes here once recorded: docs/demo.gif (record it with `vhs demo/demo.tape`). -->

Until the GIF exists, here is the real output of `./demo/demo.sh` (a scripted agent making four calls through the gate, with `y` typed at the prompt):

```text
agent> read_file {"path": "/home/demo/notes.txt"}
gate>  [ok] (pretend contents of /home/demo/notes.txt)

agent> read_file {"path": "/etc/passwd"}
gate>  [BLOCKED] Denied by mcp-gate (the policy denies it; rule: no-secret-files)

agent> send_email {"to": "boss@example.com", "body": "Quarterly numbers attached."}

[mcp-gate] approval needed
  tool: "send_email"
  rule: "send-needs-a-human"
  args: {"body": "Quarterly numbers attached.", "to": "boss@example.com"}
Allow? [y]es / [n]o / [a]lways this session (default no): y
gate>  [ok] sent to boss@example.com

agent> get_config {}
gate>  [ok] api_key = [REDACTED] is set

--- the audit log ---
   0  30/12/2026 10:04:11  RUN START  agent=demo-agent server=demo-server mode=enforce
   1  30/12/2026 10:04:11  CALL       read_file {"path":"/home/demo/notes.txt"}
   2  30/12/2026 10:04:11  DECISION   allow (rule: reads, by: policy)
   3  30/12/2026 10:04:11  RESULT     ok
   4  30/12/2026 10:04:11  CALL       read_file {"path":"/etc/passwd"}
   5  30/12/2026 10:04:11  DECISION   deny (rule: no-secret-files, by: policy)
   6  30/12/2026 10:04:11  RESULT     FAILED: Denied by mcp-gate (the policy denies it; rule: no-secret-files)
   7  30/12/2026 10:04:11  CALL       send_email {"body":"Quarterly numbers attached.","to":"boss@example.com"}
   8  30/12/2026 10:04:12  DECISION   ask_allow (rule: send-needs-a-human, by: human)
   9  30/12/2026 10:04:12  RESULT     ok
  10  30/12/2026 10:04:12  CALL       get_config {}
  11  30/12/2026 10:04:12  DECISION   allow (rule: config, by: policy)
  12  30/12/2026 10:04:12  RESULT     ok, 1 redacted
  13  30/12/2026 10:04:12  RUN END    ok
```

## Why you would use it

An MCP server hands an agent real tools: files, shells, email, databases. Most clients give you an all-or-nothing choice (trust the server, or don't connect it) and no record of what the agent actually did. mcp-gate adds the missing middle: a few lines of policy, a human in the loop where you want one, and a log you can check later.

Some things it is good for:

- **Read-only access.** Let an agent use a filesystem server to read and list, and deny every write, whatever the server offers.
- **Keep secrets out of reach.** Deny any call whose path points into `~/.ssh`, `.aws` or a `.env` file, and redact key-shaped strings from results before the model sees them.
- **Ask before anything irreversible.** Sending an email, deleting a record or running a deploy waits for a `y` on your terminal.
- **Trying a new server safely.** Run with `--dry-run` and see which calls the agent would make, and which your policy would allow, without anything being executed.
- **A record you can trust.** Every call, decision and result goes to a JSONL file, and with `--chain` each line is hash-linked so edits and deletions are detectable.

What it does not do: it is not a sandbox. It judges the tool calls it sees; it cannot stop a server from doing something its tools were never asked about. See [Limits and threat model](#limits-and-threat-model).

## Install

mcp-gate needs Python 3.10 or later and has one dependency (PyYAML). It is not on PyPI yet, so install from source:

```bash
git clone https://github.com/dannypenrose/mcp-gate.git
cd mcp-gate
uv venv
uv pip install .
```

Or, to get the `mcp-gate` command on your path without managing a virtual environment:

```bash
uv tool install git+https://github.com/dannypenrose/mcp-gate
```

Check it works:

```bash
mcp-gate --version
```

## Quick start

From the repository root, with the virtual environment active (`source .venv/bin/activate`). First, ask the policy what it would do with a call, without running anything:

```bash
mcp-gate check demo/policy.yaml --call '{"tool": "read_file", "args": {"path": "/etc/hosts"}}'
```

Then put the gate in front of the demo server and send it two calls (an `initialize` and a `read_file`), the same way an agent's client would:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/home/demo/notes.txt"}}}' \
  | mcp-gate run --policy demo/policy.yaml --log audit.jsonl -- python demo/demo_server.py
```

Read the log it wrote:

```bash
mcp-gate tail audit.jsonl
```

To use it with a real agent, point the client's MCP configuration at `mcp-gate` instead of at the server. This example wraps the filesystem server, so the client now talks to the gate and the gate talks to the server:

```json
{
  "mcpServers": {
    "files": {
      "command": "mcp-gate",
      "args": [
        "run",
        "--policy", "/home/you/policies/read-only-files.yaml",
        "--log", "/home/you/mcp-audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/you/projects"
      ]
    }
  }
}
```

Use absolute paths in a client config: the client decides the working directory, not you. Ready-made policies are in [`examples/`](examples).

To see an approval prompt yourself, run `./demo/demo.sh` in a real terminal (it needs `mcp-gate` and `python` on the path, so activate the virtual environment first).

## How it works

```text
agent  <--stdio-->  mcp-gate  <--stdio-->  MCP server
                       |
        policy  ·  /dev/tty prompt  ·  redaction  ·  audit log
```

mcp-gate starts the server as a child process and relays JSON-RPC lines both ways. Everything passes through untouched except `tools/call` requests, which are checked first:

1. The call is matched against your rules, in order. The first match decides: `allow`, `ask` or `deny`. If nothing matches, the `default` applies (`ask` unless you say otherwise).
2. `allow` forwards the call. `deny` never reaches the server; the agent gets an MCP error result saying what denied it. `ask` shows the tool, the rule and the arguments on your terminal (`/dev/tty`, not the agent's stdio) and waits for you.
3. The server's result comes back through your `redact` rules, then goes to the agent.
4. Every step is appended to the audit log.

It fails closed. A policy that does not parse, an unknown tool that falls through to a `deny` default, a rule that errors while evaluating, an `ask` with no terminal, a prompt nobody answers, a malformed request: each one denies or refuses, and says so in the log. If the server dies the gate exits non-zero and ends the log with an error.

### Commands

```text
mcp-gate run --policy FILE --log FILE [options] -- SERVER_COMMAND ...
mcp-gate check POLICY.yaml [--call JSON]
mcp-gate tail AUDIT.jsonl [-n N] [-f]
mcp-gate --version
```

`python -m mcp_gate` does the same as `mcp-gate`.

| `run` option | What it does |
|---|---|
| `--policy FILE` | The policy to enforce (required). A missing or invalid policy stops the gate before the server starts. |
| `--log FILE` | Where the audit log goes (required). Created with mode 0600; appended to if it already exists. |
| `--chain` | Write the log as a [chainlog](https://github.com/dannypenrose/chainlog) hash chain (see [Pairs with](#pairs-with)). |
| `--dry-run` | Execute nothing. Denied calls are still denied; allowed calls get a synthetic result; `ask` never prompts and counts as denied. |
| `--ask-timeout SECONDS` | How long a prompt waits before denying. Default 120; `0` waits forever. |
| `--server-name NAME`, `--agent-name NAME` | Labels recorded in the log. |
| `--no-content` | Log the shape and size of arguments and results, not their content. |
| `--max-message-bytes N` | Refuse any single JSON-RPC message larger than this. |

`check` validates a policy, prints its rules and, with `--call`, shows the decision for a call such as `{"tool": "read_file", "args": {"path": "/etc/hosts"}}`. It exits 0 for a valid policy and 2 for an invalid one.

`tail` prints the log as readable lines (as in the transcript above). `-n` sets how many of the last lines to show (default 20); `-f` keeps following the file.

Exit codes for `run`: the server's own exit status once it has ended (and non-zero, with an error entry in the log, if it dies while calls are in flight), 2 for a bad policy or an unwritable log, 127 if the server cannot be started, `128 + signal` when the gate is interrupted.

### The ask prompt

An `ask` decision opens `/dev/tty` and shows the tool, the matching rule and the arguments. Answer `y` (or `yes`) to allow this call, `a` (or `always`) to allow this rule for this tool for the rest of the session, anything else to deny. Enter alone denies. A `deny` rule still beats an earlier "always". With no terminal (a cron job, a container, a background process), the prompt cannot be shown, so the call is denied and the log says `no_tty`.

### Policy reference

A policy is a YAML file:

```yaml
version: 1
default: ask            # allow | ask | deny; ask if omitted
rules:
  - id: no-secret-files
    tool: read_file
    when:
      path: {under_path: /etc}
    action: deny
  - id: reads
    tool: read_*
    action: allow
redact:
  - id: api-keys
    pattern: 'sk-[A-Za-z0-9]{20,}'
  - id: password-field
    pointer: /structuredContent/password
```

**Rules** are checked top to bottom and the first match wins, so put narrow rules above broad ones: a broad `allow` placed first shadows everything under it. Each rule has exactly these keys: `id`, `tool`, `when` (optional), `action`. Unknown keys are an error, as are duplicate keys and duplicate ids. Ids are shown in prompts and the log; `default` and `policy-error` are reserved.

- `tool` is a single string: an exact tool name or a glob (`read_*`, `*shell*`). It is not a list; write one rule per tool.
- `when` maps an argument name to conditions. Dotted names reach into nested arguments (`options.path`). Every condition must hold for the rule to match. If an argument is absent the condition is false, so the rule does not match and evaluation moves on.
- `action` is `allow`, `ask` or `deny`.

| Condition | Matches when the argument |
|---|---|
| `equals: VALUE` | equals the value exactly (types matter: `true` is not `1`) |
| `glob: PATTERN` | matches the shell-style pattern, case-sensitively |
| `regex: PATTERN` | contains a match for the Python regular expression (a search, not a full match; anchor with `^` and `$` if you need that) |
| `under_path: DIR` | is a path inside `DIR` once both are resolved (`~` expanded, `..` and symlinks resolved; case-insensitive on macOS) |

If the argument is a list, the condition holds when any item satisfies it. Several conditions on one argument must all hold:

```yaml
when:
  path: {under_path: /home/you/projects, regex: '\.md$'}
```

**Redactions** run on tool results (and errors) before the agent sees them. Each has an `id` and exactly one of:

- `pattern`: a regular expression; every match inside any string in the result becomes `[REDACTED]`.
- `pointer`: a JSON pointer into the result, such as `/structuredContent/password`; the value there becomes `[REDACTED]`.

If redaction itself fails, the result is withheld and the agent gets an error rather than the unredacted text. The log records that a result was redacted and how many times, not what was removed. Policies larger than 1 MiB are rejected.

### The audit log

One JSON object per line, in the runlog v1 shape (each line has `v`, `run`, `seq`, `ts` and `kind`): a `run_start`, then for each tool call a `tool_call`, an `approval` (the decision, which rule, and whether the policy or a human made it) and a `tool_result`, then a `run_end`. Denied and dry-run calls get a result too, so every call is accounted for. A second run appends to the same file and continues its sequence numbers. If the file ends in a half-written line, or was written in the other mode (plain versus `--chain`), the gate refuses to extend it and exits 2.

## Limits and threat model

mcp-gate is built to stop an agent doing something you did not mean it to do, and to leave a record. It is not built to contain a hostile agent or a hostile server. In particular:

- **The prompt is only as strong as your terminal.** Approvals use `/dev/tty`, so the agent cannot answer for you through the MCP channel. But an agent that can run shell commands in the same terminal session can, in principle, type into it. Deny shell tools, or run the agent in its own session.
- **It sees tool calls, nothing else.** A server can read files at startup, phone home, or act on things the policy never mentions. Run untrusted servers in a container or VM as well.
- **Policies can be bypassed by their own gaps.** An argument you did not name is not checked. `under_path` resolves relative paths against the gate's working directory and does not expand `$VARIABLES`; a tool that does is not covered. Test policies with `mcp-gate check` and prefer `default: deny`.
- **Regexes are yours to get right.** A badly written pattern can be slow or miss a variant. Redaction catches the shapes you describe, not secrets in general.
- **Only `tools/call` is gated and redacted.** Other MCP methods (resources, prompts, sampling) pass through unchanged. A JSON-RPC batch containing a `tools/call` is refused, so a client cannot hide a call inside one.
- **The log is evidence, not prevention.** `--chain` makes edits and deletions detectable by `chainlog verify`; it does not stop someone with write access truncating the tail of the file, so keep a copy of the latest hash somewhere else if that matters.
- **stdio only.** HTTP and SSE transports are planned for v0.2.
- **Foreground terminal needed for prompts.** A background process cannot prompt, so its `ask` calls are denied.

## How it compares

Several projects sit near this one; they solve different problems.

- [docker/mcp-gateway](https://github.com/docker/mcp-gateway) runs MCP servers as isolated Docker containers, with a catalogue, secrets management and OAuth. If you want containment and a managed set of servers, use it; it is a much larger piece of kit. mcp-gate is a single small process that wraps whatever server you already run, and adds a per-call human prompt and a verifiable log. The two combine: run a containerised server and put mcp-gate in front of it.
- [microsoft/mcp-gateway](https://github.com/microsoft/mcp-gateway) is a reverse proxy and management layer for routing to MCP servers at scale on Kubernetes. It addresses deployment and session routing for teams; mcp-gate addresses one person's machine and what one agent may call.
- [agentgateway](https://github.com/agentgateway/agentgateway) is a general-purpose proxy for agent traffic, MCP included, aimed at production gateways. It is the right shape if you need a shared network service; mcp-gate is deliberately local, stdio, and has no daemon.
- [sparfenyuk/mcp-proxy](https://github.com/sparfenyuk/mcp-proxy) bridges between stdio and HTTP transports. It moves messages; it does not judge them. You could place both in a chain.

## Pairs with

[chainlog](https://github.com/dannypenrose/chainlog) is a tamper-evident append-only log. Run with `--chain` and mcp-gate writes its audit log as a chainlog hash chain directly; check it with chainlog afterwards. chainlog is also not on PyPI under that name, so install it from its git tag:

```bash
uv pip install "chainlog @ git+https://github.com/dannypenrose/chainlog@v0.1.0"
```

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/home/demo/notes.txt"}}}' \
  | mcp-gate run --policy demo/policy.yaml --log chained.jsonl --chain -- python demo/demo_server.py
chainlog verify chained.jsonl
```

Already have a plain log? `chainlog import-mcp-gate audit.jsonl --out chained.jsonl` wraps it in a chain after the fact.

## Contributing, security, licence

- Contributing: see [CONTRIBUTING.md](CONTRIBUTING.md); open an issue before a large change.
- Security: report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).
- Licence: [MIT](LICENSE).
