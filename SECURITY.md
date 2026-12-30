# Security policy

## Supported versions

Only the latest minor release receives security fixes. Today that is 0.1.x.

## Reporting a vulnerability

Please report vulnerabilities privately, not as a public issue or pull request.

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Include the version (`mcp-gate --version`), the policy and command line involved (with anything private removed), and the steps to reproduce.

You will get an acknowledgement within a week. This is a small project maintained by one person, so fixes are made as soon as is practical, and I will tell you what I find and when a fix is released. Please allow time for a fix before disclosing publicly.

## What counts

mcp-gate is a policy and audit layer, not a sandbox (see "Limits and threat model" in the README). These are in scope:

- A tool call that a correct policy should deny or ask about, but which reaches the server.
- A way for an agent to answer an approval prompt itself, or to make an `ask` decision resolve without a human.
- Redaction that lets a matching value through to the client.
- An audit log that does not record a call, or that `--chain` fails to make tamper-evident.
- Crashes or hangs that can be triggered from the agent side of the connection.

Behaviour already listed under the README's limits (for example, a server doing something outside its tool calls) is a known limit, not a vulnerability, though a suggestion to document it better is welcome as a normal issue.
