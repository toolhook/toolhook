# Security Policy

ToolHook builds security-critical infrastructure connecting private databases, local `stdio` Model Context Protocol (`MCP`) tools, and internal APIs to cloud AI agents. We take vulnerability reports seriously and appreciate coordinated disclosure from the security research community.

## Supported Versions

| Component | Version | Supported |
| --- | --- | --- |
| `toolhook` Local Edge CLI & Rust Crates | `1.2.x` | Yes |
| `toolhook` Local Edge CLI & Rust Crates | `< 1.2.0` | Security fixes roll forward to `1.2.x` |
| `n8n-nodes-toolhook` | `1.2.x` | Yes |
| ToolHook Cloud (`toolhook.dev`, `app.toolhook.dev`, `api.toolhook.dev`, `*.run.toolhook.dev`) | Rolling production | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussion threads.**

Instead, report suspected vulnerabilities privately through either channel:

1. **Email:** Send details to **[security@toolhook.dev](mailto:security@toolhook.dev)** (or **[team@toolhook.dev](mailto:team@toolhook.dev)**).
2. **GitHub Security Advisories:** Open a private report via [GitHub Private Vulnerability Reporting](https://github.com/toolhook/toolhook/security/advisories/new) on this repository.

To help us triage quickly, please include:

- Component and version affected (for example, `toolhook-guardrails 1.2.0`, `toolhook-mcp-bridge`, or `api.toolhook.dev`)
- Step-by-step reproduction instructions or a minimal proof-of-concept
- Expected vs. observed security boundary behavior and potential impact

## Response Targets

- **Initial acknowledgment:** Within **24 hours**
- **Triage & severity assessment:** Within **72 hours**
- **Remediation & coordinated release:** Critical local guardrail bypasses, wire-protocol flaws, or cloud tenant-isolation issues are prioritized for immediate hotfix and advisory publication (`SHA-256` + Sigstore provenance).

## In-Scope Security Boundaries

We are particularly interested in reports affecting:

- **Read-only SQL enforcement (`toolhook-guardrails`):** Any bypass allowing mutating DDL/DML, side-effecting functions, or unauthorized file/network access when `read_only = true`
- **Local PII redaction & exfiltration circuit breakers:** Bypasses of column masking, pattern scrubbing, or row caps before responses leave Local Edge memory
- **Zero-RCE wire boundary (`toolhook-wire`):** Any cloud-to-edge frame handling flaw outside the allowlisted typed invocation frames (`0x01..=0x06`)
- **`stdio` MCP cleanroom isolation & `SKILL.md` path sandboxing (`toolhook-mcp-bridge`):** Directory traversal, symlink escape, or ambient secret leakage
- **OAuth 2.1, RFC 8628 device authorization, and Ed25519 human-approval receipts**

## Safe Harbor

ToolHook supports good-faith security research. If you test strictly against your own accounts, local databases, and tunnels—without accessing or disrupting other users' data or availability, and give us reasonable time to remediate before public disclosure—we consider your research authorized and will not pursue legal action against you.
