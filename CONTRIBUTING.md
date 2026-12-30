# Contributing

Thanks for taking a look. Small, focused changes are easiest to review.

## Before you start

Open an issue first for anything bigger than a typo or a small fix, so we can agree the direction before you spend time on it. mcp-gate is deliberately small: stdio proxy, policy, approval, redaction, audit log. Features that turn it into a general gateway are unlikely to fit.

## Set up

You need [uv](https://docs.astral.sh/uv/) and Python 3.10 or later.

```bash
git clone https://github.com/dannypenrose/mcp-gate.git
cd mcp-gate
uv sync
```

`uv sync` creates `.venv` and installs mcp-gate in editable mode with pytest, ruff and chainlog (used by the end-to-end tests that verify the audit log).

## Check your change

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

Run `uv run ruff format .` to fix formatting. The end-to-end tests (`uv run pytest -m e2e`) start the real gate in front of a small stdio MCP server in `tests/fake_server.py`; a change to the proxy, approval or audit code should come with one.

## Pull requests

- One logical change per pull request, with tests.
- Add a line under Unreleased in `CHANGELOG.md` for anything a user would notice.
- Update the README when a command, option or policy key changes.
- Write in UK English, and keep the code boring: the gate fails closed, and clever is the enemy of that.

By contributing you agree your work is released under the [MIT licence](LICENSE). Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
