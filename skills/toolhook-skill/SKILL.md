---
name: toolhook
description: Expose private databases, local stdio MCP servers, and internal OpenAPI services to Cloud AI Agents (Claude Web/iOS, ChatGPT, Vapi, n8n Cloud) with read-only locks, local PII scrubbing, OAuth 2.1 DCR, and Telegram HITL approvals.
---

# ToolHook Agent Skill

Use the `toolhook` CLI with `--json` and `--detach` so commands return structured NDJSON immediately without blocking.

## Diagnostic Check (No Auth Required)

```bash
npx toolhook check https://example.com/mcp --json
```

## Local Environment Check

```bash
toolhook doctor --json
```

## Connect a Private Database Safely

```bash
toolhook connect postgres://readonly@127.0.0.1:5432/prod \
  --read-only \
  --mask-columns=ssn,phone,email,card_last4 \
  --detach \
  --json
```

On success, parse the first NDJSON line containing `"event": "tunnel_ready"` for `mcp_url`, `vapi_url`, `inspector`, and `token_estimate`.

On failure, parse `error_code`, `message`, and execute `fix_command` if appropriate.
