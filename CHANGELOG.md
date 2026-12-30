# Changelog

All notable changes to this project are recorded here, in the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.

## [Unreleased]

## [0.1.0] - 2026-12-30

First release.

### Added

- A stdio proxy that sits between an MCP client and server and relays JSON-RPC unchanged,
  except for `tools/call`, which is checked first.
- YAML policies: ordered rules on tool name (exact or glob) and argument conditions
  (`equals`, `glob`, `regex`, `under_path`), with `allow`, `ask` and `deny` actions and a
  configurable default (`ask` if unset).
- Terminal approval on `/dev/tty`: yes, no or "always for this session", with a timeout.
  It denies when there is no terminal.
- Output redaction by regular expression or JSON pointer.
- An audit log of every call, decision and result in runlog v1, with an optional hash chain
  (`--chain`) that `chainlog verify` accepts.
- `--dry-run`, `--no-content`, `--ask-timeout` and `--max-message-bytes` options.
- `mcp-gate check` to validate a policy and test calls against it, and `mcp-gate tail` to
  read an audit log.
- Example policies and a scripted demo.

[Unreleased]: https://github.com/dannypenrose/mcp-gate/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/dannypenrose/mcp-gate/releases/tag/v0.1.0
