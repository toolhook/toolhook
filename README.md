# ToolHook

**Zero-Port Private Tunnel, Zero-Config OAuth 2.1, and Open-Source Local Guardrails for AI Agent Tools.**

Connect **Claude Web / iOS, ChatGPT, Cursor Cloud, Vapi, Retell AI, and n8n Cloud** to private databases (`PostgreSQL`, `MySQL`), local `stdio` MCP servers, and internal APIs in seconds — with transaction-locked `READ ONLY` enforcement, local PII redaction, and 1-tap Telegram/Slack write approvals.

- Website: [https://toolhook.dev](https://toolhook.dev)
- Free Remote MCP OAuth 2.1 Tester: [https://tunnelmcp.dev](https://tunnelmcp.dev)

## Quick Diagnostic Check (v0.0.1)

Diagnose any remote MCP endpoint for HTTPS, CORS preflight, RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata, PKCE `S256`, and RFC 7591 Dynamic Client Registration (DCR):

```bash
npx toolhook check https://example.com/mcp
```

Zero dependencies. Requires Node.js 18+.

## Roadmap (Local Edge — Apache-2.0)

- **v0.1**: Zero-inbound encrypted tunnel, Postgres read-only + local PII masking, `stdio` MCP remote bridge, OAuth 2.1 + DCR, Vapi/Retell webhooks, Telegram write approvals, local `:4040` inspector & replay.
- **v0.2**: OpenAPI auto-import, MySQL/SQLite adapters, Context Diet virtual meta-tools, Slack approvals, Agency workspaces & custom CNAME domains, official `Claude Code` skill.

## Security Model

Database credentials, API secrets, `READ ONLY` SQL locks, and PII scrubbing run 100% locally inside this open-source client before data ever enters the encrypted tunnel.

## License

[Apache-2.0](./LICENSE)
