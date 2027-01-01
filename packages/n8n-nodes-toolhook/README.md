# n8n-nodes-toolhook

Official n8n community node for [ToolHook](https://toolhook.dev) — safely call private databases, local MCP tools, and internal APIs from n8n Cloud without opening firewall ports, complete with local read-only protection and 1-tap write approvals.

## Supported Operations

1. **List MCP Tools** (`POST /mcp` JSON-RPC `tools/list`)
2. **Call MCP Tool** (`POST /mcp` JSON-RPC `tools/call` with structured `pending_human_approval` / `HITL_DENIED` handling)
3. **Call OpenAPI Action** (`POST /actions/{toolName}` with `x-toolhook-trace-id` capture)

## Credentials

Create a **ToolHook API** credential with:
- **Tunnel Endpoint URL**: `https://<slug>.run.toolhook.dev` (or your white-label custom domain)
- **Scoped Bearer Token**: `th_live_...` least-privilege token created in the ToolHook Console
- **Agent Platform Header**: defaults to `n8n`

## Local Tests

```bash
npm test
```

## License

Licensed under the [Apache License, Version 2.0](./LICENSE). Copyright 2026–2027 ToolHook.
