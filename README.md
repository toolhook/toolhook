# ToolHook (Open-Source Local Edge — Apache-2.0)

**Connect private databases, local `stdio` MCP tools, and internal APIs safely to Cloud AI Agents in 10 seconds.**

ToolHook gives **Claude Web & iOS, ChatGPT, Cursor Cloud, Vapi, Retell AI, and n8n Cloud** fast, controlled access to private `PostgreSQL`, `MySQL`, and `SQLite` databases, local `stdio` MCP servers, internal OpenAPI services, and Markdown `SKILL.md` playbooks—without opening inbound firewall ports or migrating your domain's DNS.

- **Website:** [https://toolhook.dev](https://toolhook.dev)
- **Documentation & Web Console Guide:** [https://toolhook.dev/docs/](https://toolhook.dev/docs/)
- **Free Remote MCP OAuth 2.1 Tester:** [https://tunnelmcp.dev](https://tunnelmcp.dev)

## Why Builders & AI Agencies Use ToolHook

- **Credentials & Unmasked Data Stay Local:** Database passwords live exclusively on your server. Queries run inside enforced `READ ONLY` database sessions with row limits, and sensitive fields (SSNs, phone numbers, emails, payment cards, API keys) are masked in local memory *before* responses leave your machine.
- **Zero-Setup OAuth 2.1 + Dual Voice & Chat Endpoints:** Every tunnel automatically serves a ready-to-connect `/mcp` endpoint (for Claude, ChatGPT, and Cursor) alongside a low-latency `/vapi` webhook (for Vapi and Retell voice agents).
- **1-Tap Mobile Approvals for Writes:** Allow AI agents to read freely while pausing sensitive write actions (such as refunds, cancellations, or script runs) for a 1-tap Approve / Deny on Telegram, Slack, or the Web Console—with voice-safe responses so live phone calls never time out.
- **Local Debugging & Multi-Client Delivery:** Inspect and replay requests locally at `http://127.0.0.1:4040`, onboard client servers without SSH keys (`--enroll`), and manage isolated client Workspaces from [app.toolhook.dev](https://app.toolhook.dev).

## Quick Start

Requires Node.js 18+ for `npx` (or install the standalone binary via `curl -fsSL https://get.toolhook.dev/install.sh | sh` or `brew install toolhook/tap/toolhook`):

```bash
# 1. Test any remote MCP URL for HTTPS, CORS, and OAuth 2.1 compatibility
npx toolhook check https://example.com/mcp

# 2. Connect a private PostgreSQL database in read-only mode with local PII masking
npx toolhook connect postgres://readonly@127.0.0.1:5432/prod \
  --read-only \
  --mask-columns=ssn,phone,email

# 3. Expose a local stdio MCP server as an authenticated remote HTTPS endpoint
npx toolhook expose --mcp "npx -y @modelcontextprotocol/server-filesystem ./docs"
```

## Repository Structure (Pure Rust + `rustls`, Zero OpenSSL)

| Crate | Responsibility |
|---|---|
| `toolhook-cli` | Main `toolhook` CLI (`connect`, `expose`, `up`, `login`, `check`, `doctor`, `logs`, `upgrade`, `demo`) |
| `toolhook-guardrails` | Database read-only enforcement (PostgreSQL, MySQL, SQLite), local PII masking, and rate/error circuit breakers |
| `toolhook-mcp-bridge` | Clean-environment `stdio` MCP supervisor, OpenAPI adapter, database adapters, and local `SKILL.md` playbook server |
| `toolhook-inspector` | Local-only `127.0.0.1:4040` live request inspector and read-only replay UI |
| `toolhook-check` | Remote MCP HTTPS, CORS, and OAuth 2.1 / Dynamic Client Registration diagnostic engine |
| `toolhook-wire` | Typed encrypted tunnel framing, policy verification, and human-approval receipt checks |
| `toolhook-i18n` | Multi-language message catalog (`en` default, extensible to additional locales) |

## Build & Verify Locally

```bash
cargo test --workspace
cargo run -p toolhook-cli -- doctor --json
```

Official release binaries include SHA-256 checksums and GitHub Actions Sigstore build attestations:

```bash
gh attestation verify toolhook --repo toolhook/toolhook
```

## Local Safety Guarantees

- **Strict Inbound Command Boundary:** Connected `Local Edge` clients only accept structured tool invocations, health checks, freeze signals, and signed policy updates—never arbitrary shell commands or raw port-forwarding traffic.
- **One-Way Cloud Policy Tightening:** Team rules configured in the ToolHook Web Console can add extra masked columns, narrow allowed tables, or lower rate limits, but can never turn off a local `READ ONLY` database lock or weaken local PII rules.
- **Secret-Safe Markdown Playbooks (`--skills`):** Local `SKILL.md` folders are sandboxed to their directory and scrubbed of secrets and private IP addresses locally before being served to agents.

See [Security & Data Privacy](https://toolhook.dev/docs/security-and-privacy/) and [Policies & Guardrails](https://toolhook.dev/docs/policies-and-guardrails/) for full technical details.

## License & Trademarks

- Source code is licensed under the [Apache License, Version 2.0](./LICENSE) — approved for commercial and internal production use.
- See [NOTICE](./NOTICE) and [TRADEMARK.md](./TRADEMARK.md) for trademark terms (third parties may not use ToolHook branding to offer competing hosted SaaS or commercial support).
- Contributions are welcome under DCO 1.1; see [CONTRIBUTING.md](./CONTRIBUTING.md).
