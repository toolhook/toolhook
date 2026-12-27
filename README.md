# ToolHook (Local Edge — Apache-2.0)

**Zero-Port Private Tunnel, Zero-Config OAuth 2.1, and Open-Source Local Guardrails for AI Agent Tools.**

Connect **Claude Web / iOS, ChatGPT, Cursor Cloud, Vapi, Retell AI, and n8n Cloud** to private databases (`PostgreSQL`, `MySQL`, `SQLite`), local `stdio` MCP servers, and internal OpenAPI services in seconds — with dual-layer `READ ONLY` SQL locks, linear-time `O(n)` PII redaction, signed cloud tightening overlays, and 1-tap Telegram/Slack write approvals.

- Website: [https://toolhook.dev](https://toolhook.dev)
- Free Remote MCP OAuth 2.1 Tester: [https://tunnelmcp.dev](https://tunnelmcp.dev)

## Quick Diagnostic Check

Zero dependencies required via Node 18+ (automatically delegates to the native Rust binary when installed):

```bash
npx toolhook check https://example.com/mcp
```

## Workspace Crates (`v0.1.0-alpha.1`, Pure Rust + `rustls`, Zero OpenSSL)

| Crate | Purpose |
|---|---|
| `toolhook-i18n` | Typed BCP-47 multi-language catalog (`en` default, extensible to future locales) |
| `toolhook-wire` | 16-byte Zero-RCE binary frame protocol, `IdentityEnvelope`, `Ed25519` envelopes, `(∨, ∪, ∩, min)` `EdgeGuardrailOverlay`, and fail-closed `HitlCondition` |
| `toolhook-guardrails` | Dual-layer SQL AST read-only verifier (PG/MySQL/SQLite), `O(n)` PII scrubber (Luhn/SSN/Email/Phone/JWT/Secrets), and loop circuit breaker |
| `toolhook-check` | Remote MCP OAuth 2.1, CORS `Access-Control-Expose-Headers`, RFC 9728, RFC 8414, PKCE `S256`, and DCR checker |
| `toolhook-mcp-bridge` | Cleanroom `.env_clear()` `stdio` MCP supervisor, OpenAPI Origin-pinned anti-SSRF guard, and read-only SQL adapter |
| `toolhook-inspector` | Loopback-only `127.0.0.1:4040` live inspector with 200-call RAM ring buffer and 1-click Replay |
| `toolhook-cli` | `toolhook` binary with `--lang`, `--json` NDJSON readiness, and `--detach` daemon mode |

## Build & Test

```bash
cargo test --workspace
cargo run -p toolhook-cli -- doctor --json
```

## Security Model

- Cloud → Local Edge strictly accepts only 4 typed frame types (`TOOL_INVOKE`, `PING`, `CONTROL_FREEZE`, `SNAPSHOT_ACK`).
- Generic L4 TCP stream kinds (`0x20..=0x2F`) are hard-rejected.
- Database credentials, `READ ONLY` enforcement, and PII redaction execute 100% locally before data enters the encrypted tunnel.
- Cloud guardrail overlays can only tighten — never weaken — local protections.

## License

[Apache-2.0](./LICENSE)
