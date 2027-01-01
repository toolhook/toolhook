# Contributing to ToolHook Local Edge

Thank you for helping audit, harden, and improve ToolHook Local Edge!

## Contribution License (DCO 1.1)

By submitting a pull request, you certify the [Developer Certificate of Origin (DCO) 1.1](https://developercertificate.org/)
by adding a `Signed-off-by` trailer to every commit (`git commit -s`):

```text
Signed-off-by: Your Name <you@example.com>
```

All accepted contributions are licensed inbound and outbound under the
[Apache License, Version 2.0](./LICENSE), including its patent license grant.

## Local Development & Verification

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Repository Hygiene & Security Invariants

1. **English only**: All code, comments, commit messages, docs, and tests in this public repository must be in English.
2. **Pure-Rust TLS / zero OpenSSL**: Do not introduce `openssl-sys`, `native-tls`, or copyleft (`GPL`/`AGPL`/`SSPL`) dependencies.
3. **Zero-RCE wire boundary**: Cloud-to-Edge frame types must remain strictly allowlisted (`0x01..=0x06`). Never introduce shell execution, arbitrary file read, or raw TCP proxy commands.
4. **Local guardrail floor**: Edge overlays pushed from the cloud may only *tighten* local guardrails — never relax `read_only`, `mask_columns`, `allowed_tables`, `require_approval_tools`, `max_rows`, or `timeout_ms`.
5. **Security tests required**: Changes to SQL validation (`toolhook-guardrails`), PII scrubbing, `LocalSkillsVault` path sandboxing (`toolhook-mcp-bridge`), or wire decoding (`toolhook-wire`) must include negative unit tests.

## Code of Conduct & Security Policy

- All participants are expected to uphold our [Code of Conduct](./CODE_OF_CONDUCT.md).
- Please do **not** open public GitHub issues for security vulnerabilities. Follow [SECURITY.md](./SECURITY.md) and email `security@toolhook.dev` with reproduction details.
