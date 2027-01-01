# ToolHook Local Edge

[![CI](https://github.com/toolhook/toolhook/actions/workflows/ci.yml/badge.svg)](https://github.com/toolhook/toolhook/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-10B981.svg)](./LICENSE)
[![npm version](https://img.shields.io/npm/v/toolhook.svg?color=10B981)](https://www.npmjs.com/package/toolhook)
[![Docs](https://img.shields.io/badge/docs-toolhook.dev-09090B.svg)](https://toolhook.dev/docs/)
[![Status](https://img.shields.io/badge/status-status.toolhook.dev-10B981.svg)](https://status.toolhook.dev)

**Connect private databases, local `stdio` MCP tools, and internal APIs safely to cloud AI agents in 10 seconds.**

ToolHook gives **Claude Web & iOS, ChatGPT, Cursor Cloud, Vapi, Retell AI, and n8n Cloud** fast, controlled access to private `PostgreSQL`, `MySQL`, and `SQLite` databases, local `stdio` MCP servers, internal OpenAPI services, and Markdown `SKILL.md` playbooks—without opening inbound firewall ports or migrating your domain's DNS.

- **Website:** [https://toolhook.dev](https://toolhook.dev)
- **Documentation & Console Guide:** [https://toolhook.dev/docs/](https://toolhook.dev/docs/)
- **Community Discussions:** [https://github.com/toolhook/toolhook/discussions](https://github.com/toolhook/toolhook/discussions)
- **System Status:** [https://status.toolhook.dev](https://status.toolhook.dev)
- **Remote MCP OAuth 2.1 Tester:** [https://tunnelmcp.dev](https://tunnelmcp.dev)

## Local Trust Boundary

```text
  [ Private DB / stdio MCP / OpenAPI ] <--- stays inside your VPC / machine
                  |
     [ ToolHook Local Edge (Rust) ]    <--- READ ONLY lock + PII redaction in local RAM
                  |                         (outbound QUIC/WSS 443 only — zero open ports)
       [ ToolHook Edge Relay ]         <--- OAuth 2.1 PKCE, DCR, /mcp & /vapi endpoints
                  |
  [ Claude / ChatGPT / Vapi / n8n ]
```

## Why Engineering Teams & AI Agencies Use ToolHook

- **Credentials & Unmasked Data Stay Local:** Database passwords live exclusively on your machine. Queries run inside database-enforced `READ ONLY` sessions with row limits, and sensitive fields (SSNs, phone numbers, emails, payment cards, API keys) are redacted in local memory *before* responses traverse the tunnel.
- **Zero-Setup OAuth 2.1 + Dual Voice & Chat Endpoints:** Every tunnel automatically serves a ready-to-connect `/mcp` endpoint (RFC 9728, RFC 8414, PKCE `S256`, Dynamic Client Registration) alongside a low-latency `/vapi` webhook for Vapi and Retell voice agents.
- **1-Tap Mobile Approvals for Writes:** Allow AI agents to read freely while pausing sensitive write actions (such as refunds, cancellations, or mutations) for a cryptographically signed Ed25519 Approve / Deny on Telegram, Slack, Discord, or the Web Console.
- **Local Debugging & Multi-Client Delivery:** Inspect and replay requests locally at `http://127.0.0.1:4040`, onboard client servers without SSH keys (`toolhook up --enroll`), and manage isolated client Workspaces from [app.toolhook.dev](https://app.toolhook.dev).

## Quick Start

Run directly via `npx` (Node.js 18+), Homebrew, the standalone binary installer, or the distroless GHCR container image:

```bash
# Option A: Zero-install via npx (downloads & SHA-256 verifies the native Rust binary)
npx toolhook --version

# Option B: Homebrew (macOS & Linux)
brew install toolhook/tap/toolhook

# Option C: Standalone binary installer (macOS & Linux, x64 / arm64)
curl -fsSL https://get.toolhook.dev/install.sh | sh

# Option D: Distroless multi-arch container (~4 MB, FROM scratch, non-root UID 65532)
docker run --rm ghcr.io/toolhook/toolhook:latest --version
```

Connect your first local source:

```bash
# 1. Diagnose any remote MCP URL for HTTPS, CORS, and OAuth 2.1 compatibility (no login required)
npx toolhook check https://example.com/mcp

# 2. Authorize your machine in 1 click via browser approval
npx toolhook login

# 3. Connect a private PostgreSQL database in read-only mode with local PII masking
npx toolhook connect postgres://readonly@127.0.0.1:5432/prod \
  --read-only \
  --mask-columns=ssn,phone,email

# 4. Or expose a local stdio MCP server as an authenticated remote HTTPS endpoint
npx toolhook expose --mcp "npx -y @modelcontextprotocol/server-filesystem ./docs"
```

## CLI Subcommands

| Command | Description |
|---|---|
| `toolhook login` | Authorize the CLI in 1 click via browser approval (`https://app.toolhook.dev/device`) |
| `toolhook connect <dsn>` | Connect a `PostgreSQL`, `MySQL`, or `SQLite` database with local `READ ONLY` & PII masking |
| `toolhook expose` | Expose a local `--mcp "<cmd>"` server (cleanroom isolated) or `--openapi <spec>` service |
| `toolhook up` | Run declarative guardrails from `toolhook.yaml` or enroll via `--enroll <token>` |
| `toolhook check <url>` | Diagnose remote MCP HTTPS, CORS, RFC 9728, RFC 8414 PKCE `S256`, and RFC 7591 DCR |
| `toolhook doctor` | Verify local clock skew, loopback inspector port `:4040`, and environment readiness |
| `toolhook status` / `stop` / `pause` | Inspect, gracefully pause (`CLIENT_GOODBYE`), or stop detached `--detach` daemons |
| `toolhook logs` | Tail or stream redacted tool-call telemetry from the local `127.0.0.1:4040` Inspector |
| `toolhook demo` | Launch a zero-setup synthetic SQLite sandbox with PII masking and `:4040` Inspector |
| `toolhook upgrade` | Verify `SHA-256` checksums and atomically update standalone binaries or `SKILL.md` |
| `toolhook feedback` | Submit explicit one-line feedback from the terminal (zero background telemetry) |

## Repository Structure (Pure Rust + `rustls`, Zero OpenSSL)

| Crate | Responsibility |
|---|---|
| `toolhook-cli` | Main `toolhook` CLI (`connect`, `expose`, `up`, `login`, `check`, `doctor`, `status`, `stop`, `pause`, `logs`, `upgrade`, `demo`, `feedback`) |
| `toolhook-guardrails` | Database read-only enforcement (PostgreSQL, MySQL, SQLite), local PII masking, and rate/error circuit breakers |
| `toolhook-mcp-bridge` | Clean-environment `stdio` MCP supervisor, OpenAPI adapter, database adapters, and local `SKILL.md` playbook server |
| `toolhook-inspector` | Local-only `127.0.0.1:4040` live request inspector and read-only replay UI |
| `toolhook-check` | Remote MCP HTTPS, CORS, and OAuth 2.1 / Dynamic Client Registration diagnostic engine |
| `toolhook-wire` | Typed encrypted tunnel framing, policy verification, and human-approval receipt checks |
| `toolhook-i18n` | Typed BCP-47 message catalog (`en`, `de`, `es`, `fr`) |

## Build & Verify Locally

```bash
cargo test --workspace
cargo run -p toolhook-cli -- doctor --json
```

Official release binaries are published with SHA-256 checksums at `https://get.toolhook.dev/releases/v1.2.0/SHA256SUMS`.

## Local Safety Guarantees

- **Strict Inbound Command Boundary:** Connected Local Edge clients only accept typed tool invocations, health checks, freeze signals, and signed guardrail overlays—never arbitrary shell commands or raw L4 TCP port-forwarding traffic.
- **One-Way Cloud Policy Tightening:** Policies configured in the ToolHook Console can add extra masked columns, narrow allowed tables, or lower rate limits, but can never disable a local `READ ONLY` database lock or weaken local PII rules.
- **Secret-Safe Markdown Playbooks (`--skills`):** Local `SKILL.md` folders are symlink-jailed to their directory and scrubbed of secrets and private RFC 1918 IP addresses locally before being served to agents.

See [Security & Data Privacy](https://toolhook.dev/docs/security-and-privacy/), [Policies & Guardrails](https://toolhook.dev/docs/policies-and-guardrails/), and [SECURITY.md](./SECURITY.md) for full details.

## License & Trademarks

- Source code is licensed under the [Apache License, Version 2.0](./LICENSE) — approved for commercial and internal production use.
- See [NOTICE](./NOTICE) and [TRADEMARK.md](./TRADEMARK.md) for trademark terms.
- Contributions are welcome under DCO 1.1; see [CONTRIBUTING.md](./CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md).
