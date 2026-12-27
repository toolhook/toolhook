# ToolHook (Local Edge — Apache-2.0)

**Zero-Port Private Tunnel, Zero-Config OAuth 2.1, `SEP-2640` Skills over MCP, and Open-Source Local Guardrails for AI Agent Tools.**

Connect **Claude Web / iOS, ChatGPT, Cursor Cloud, Vapi, Retell AI, and n8n Cloud** to private databases (`PostgreSQL`, `MySQL`, `SQLite`), local `stdio` MCP servers, internal OpenAPI services, and local **`SKILL.md` workflow directories** in seconds — with dual-layer `READ ONLY` SQL locks, linear-time `O(n)` PII redaction, signed cloud tightening overlays, and 1-tap Telegram/Slack write approvals.

- Website: [https://toolhook.dev](https://toolhook.dev)
- Free Remote MCP OAuth 2.1 & Skills Tester: [https://tunnelmcp.dev](https://tunnelmcp.dev)

## Quick Start

Zero dependencies required via Node 18+ (automatically delegates to the native Rust binary when installed):

```bash
# Diagnose any remote MCP endpoint (OAuth 2.1, CORS, RFC 9728, DCR, SEP-2640 Skills)
npx toolhook check https://example.com/mcp

# Expose a read-only, PII-masked Postgres DB + zero-code local SOP skills
npx toolhook connect postgres://readonly@127.0.0.1:5432/prod \
  --read-only \
  --mask-columns=ssn,phone,email \
  --skills ./skills
```

## Workspace Crates (`v0.1.0-rc.1`, Pure Rust + `rustls`, Zero OpenSSL)

| Crate | Purpose |
|---|---|
| `toolhook-i18n` | Typed BCP-47 multi-language catalog (`en` default, extensible to future locales) |
| `toolhook-wire` | 16-byte Zero-RCE binary frame protocol (incl. `0x05`/`0x15` allowlisted MCP extension frames), `IdentityEnvelope`, `Ed25519` envelopes, `(∨, ∪, ∩, min)` `EdgeGuardrailOverlay`, and fail-closed `HitlCondition` |
| `toolhook-guardrails` | Dual-layer SQL AST read-only verifier (PG/MySQL/SQLite), `O(n)` PII scrubber (Luhn/SSN/Email/Phone/JWT/Secrets), and loop circuit breaker |
| `toolhook-check` | Remote MCP OAuth 2.1, CORS `Access-Control-Expose-Headers`, RFC 9728, RFC 8414, PKCE `S256`, and DCR checker |
| `toolhook-mcp-bridge` | Cleanroom `.env_clear()` `stdio` MCP supervisor, OpenAPI Origin-pinned anti-SSRF guard, Postgres/SQLite read-only adapters, and **`SEP-2640` `LocalSkillsVault`** (symlink-jailed, scrub-then-hash `SHA-256`, auto `skill://toolhook-guardrails/SKILL.md`) |
| `toolhook-inspector` | Loopback-only `127.0.0.1:4040` live inspector with 200-call RAM ring buffer and 1-click Replay |
| `toolhook-cli` | `toolhook` binary with `--skills`, `--auto-guardrail-skill`, `--enroll`, `--lang`, `--json` NDJSON readiness, and `--detach` daemon mode |

## Build & Test

```bash
cargo test --workspace
cargo run -p toolhook-cli -- doctor --json
```

## Security Model

- Cloud → Local Edge strictly accepts only 5 typed frame types (`TOOL_INVOKE`, `PING`, `CONTROL_FREEZE`, `SNAPSHOT_ACK`, and allowlisted `MCP_EXTENSION_RPC`).
- `MCP_EXTENSION_RPC` permits only read/discovery methods (`skills/list`, `skills/get`, `resources/list`, `resources/templates/list`, `resources/read`, `resources/directory/read`, `prompts/list`, `prompts/get`).
- Generic L4 TCP stream kinds (`0x20..=0x2F`) are hard-rejected.
- Database credentials, `READ ONLY` enforcement, PII redaction, and `LocalSkillsVault` canonical path-jail checks execute 100% locally before data enters the encrypted tunnel.
- Skills files are **scrubbed before `SHA-256` hashing**, so client integrity checks pass while zero secrets or RFC 1918 IPs leave localhost.
- Cloud guardrail overlays can only tighten — never weaken — local protections.

## License & Trademarks

- Source code is licensed under the [Apache License, Version 2.0](./LICENSE) — 100% approved for internal commercial production use.
- See [NOTICE](./NOTICE) and [TRADEMARK.md](./TRADEMARK.md) for trademark restrictions (third parties may not use ToolHook marks to offer hosted SaaS or commercial support services).
- Contributions are welcome under DCO 1.1; see [CONTRIBUTING.md](./CONTRIBUTING.md).
