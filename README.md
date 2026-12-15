# MCP Guard
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-rxlee123-mcp-guard-mcp-server-9a35515a/badge.svg)](https://www.tensorblock.co/mcp/servers/github-rxlee123-mcp-guard-mcp-server-9a35515a)


<img src="assets/logo-400.png" alt="MCP Guard logo" width="96" height="96">

**Official MCP Registry:** `io.github.rxlee123/mcp-guard-mcp-server`

**Four offline, zero-runtime-dependency MCP security and migration checks.** Inspect tool manifests, review breaking API drift, detect leaked credentials, and enforce a least-privilege policy before deploying an MCP server. Python 3.10+, MIT, stdio JSON-RPC.

- Repository: https://github.com/rxlee123/mcp-guard-mcp-server
- Tools directory: https://rxlee123.github.io/tools/
- License: MIT

## Glama listing

[![rxlee123/mcp-guard-mcp-server MCP server](https://glama.ai/mcp/servers/rxlee123/mcp-guard-mcp-server/badges/score.svg)](https://glama.ai/mcp/servers/rxlee123/mcp-guard-mcp-server)

Deploy or inspect the server from its Glama listing, or try it without installing anything in the [MCP Inspector](https://glama.ai/mcp/inspector).

## Tools

| Tool | Purpose |
|---|---|
| `scan_mcp_manifest` | Lints `tools/list` and `mcp.json` for missing `inputSchema`, unbounded string inputs, risky shell/filesystem/network capabilities, and prompt-injection text such as `<IMPORTANT>`, “ignore previous”, or exfiltration hints. |
| `diff_mcp_tools` | Finds removed tools, newly required parameters, changed/narrowed types, and removed enum values between old/new `tools/list` payloads. |
| `scan_agent_secrets` | Finds common AWS, GitHub, OpenAI, Anthropic, Stripe, bearer and private-key credentials in text. Output includes type and character offsets only; it never returns matched secret values. |
| `audit_mcp_policy` | Applies optional tool allowlists and read-only/network-egress rules; returns structured SARIF-style findings plus a remediation checklist. |

All analysis runs locally and deterministically. No telemetry, API keys, network access, or third-party runtime dependencies. The secret scanner is a heuristic and should supplement, not replace, a dedicated secret-management process.

## Run

```sh
python3 -m pip install .
mcp-guard
```

Or with Docker:

```sh
docker build -t mcp-guard .
docker run --rm -i mcp-guard
```

To use the published image instead of building locally, select `mcp-guard` in the [MCP Multi-Client Config Generator](https://rxlee123.github.io/tools/mcp-client-config-generator.html) and copy the JSON for your client.

The process speaks newline-delimited JSON-RPC over stdin/stdout. Configure `mcp-guard` as a stdio MCP server in your client. Send `initialize`, then `notifications/initialized`; invoke tools via `tools/call`. Input examples are passed inline as JSON arguments (no file access is performed by the server).

### Example: call a tool

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_agent_secrets","arguments":{"text":"Authorization: Bearer exampletoken1234567890"}}}
```

### Local verification

```sh
python3 -m unittest discover -s tests -v
```

## Distribution

MCP Registry and GHCR metadata: [`server.json`](server.json). Container: `ghcr.io/rxlee123/mcp-guard-mcp-server:1.0.2`.

## More MCP tooling

Before deployment, review your server’s threat model with the [MCP Server Security & Threat-Model Readiness Auditor](https://rxlee123.github.io/tools/mcp-security-auditor.html).

To distinguish a malformed `tools/call` exchange from a policy denial, inspect a redacted trace in the [MCP JSON-RPC Debugger](https://rxlee123.github.io/tools/mcp-jsonrpc-debugger.html) or [lint JSONL offline with Python](https://gist.github.com/rxlee123/b56d9a56025f1196ecb3f33c78b92141).

Browse the RannyX tools directory: [https://rxlee123.github.io/tools/](https://rxlee123.github.io/tools/).

Try the free interactive [MCP Guard Policy Simulator](https://rxlee123.github.io/tools/mcp-guard-policy-simulator.html) in your browser — no install, upload, or account required.

To review tool documentation separately from policy checks, score `tools/list` JSON in the [MCP TDQS Scorer](https://rxlee123.github.io/tools/mcp-tdqs-scorer.html) or run the [offline Python CLI](https://gist.github.com/rxlee123/2a8983b7045db001c60e654a8358eb1c).

Check local tool descriptions with the [prompt injection and MCP tool poisoning smoke test](https://gist.github.com/rxlee123/c5d8839dae4f93d50e09e2a28606ee0e).

Use [mcp_concurrency_audit.py](https://gist.github.com/rxlee123/141a40d74fc64af9a9d3bf39735cdded) to estimate how retries affect queue saturation.

To test when a client should stop calling a tool, simulate the loop in the [Agent Tool-Loop Budget Guard](https://rxlee123.github.io/tools/agent-tool-loop-budget-guard.html).

Set spending limits for agent loops with [agent_loop_budget_guard.py](https://gist.github.com/rxlee123/fda7178725326624666e65be56c3cc01).
Compare retry budgets in the [MCP Concurrency & Timeout Planner](https://rxlee123.github.io/tools/mcp-latency-concurrency-planner.html).

- **MCP Guard & Eval Pro Kit — $15:** [Gumroad](https://rxlee3.gumroad.com/l/qbytca)
- **5-in-1 Suite — $39:** [Gumroad](https://rxlee3.gumroad.com/l/qklfjg)
- **7-in-1 All-Access Suite — $49:** [Gumroad](https://rxlee3.gumroad.com/l/memccg) · Save $80 compared with buying all seven kits separately.

## GitHub topics

`mcp`, `mcp-server`, `model-context-protocol`, `security`, `secret-scanning`, `prompt-injection`, `json-rpc`, `schema-diff`

## Disclosure

Maintained under the RannyX alias. This project performs static checks on input text and does not execute tools or contact their hosts.
