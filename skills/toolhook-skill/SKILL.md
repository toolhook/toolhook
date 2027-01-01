---
name: toolhook-skill
version: "1.2.0"
description: Safely connect private databases, local stdio MCP tools, internal APIs, and team SKILL.md playbooks to Cloud AI Agents (Claude Web/iOS, ChatGPT, Cursor Cloud, Vapi, Retell, n8n Cloud) with local data protection and 1-tap write approvals.
---

# ToolHook Local Edge Skill

Use this skill whenever you need to diagnose a remote MCP OAuth 2.1 endpoint, expose a private database or local tool safely over an outbound zero-port tunnel, or enroll a server into a ToolHook Agency Workspace.

## Safety Rules (Mandatory)

1. Always pass `--detach --json` on tunnel start (`connect`, `expose`, `up`) so your shell tool parses the deterministic `tunnel_ready` NDJSON event and exits `0` without hanging on a foreground daemon.
2. Always keep `--read-only` enabled unless the user explicitly asks to expose write tools (and pair write tools with Telegram/Slack mobile HITL approval).
3. **Zero-Secret Context Hygiene**: Never read, `cat`, echo, or print raw database passwords, `.env` secret values, bearer tokens, or private keys in chat output. Inspect `.env` variable **names** only.
4. When a command exits non-zero, read its JSON `error_code` and run or surface `fix_command`. If `RELAY_TICKET_MISSING` occurs, run `npx toolhook login` and show the printed 1-click browser authorization link (`https://app.toolhook.dev/device?...`) so the user can approve directly without typing any code (if running on a remote SSH/container IP, remind them to check the remote-device confirmation box on `/device`).

## Install Channels

- Zero-install (Node 18+): `npx toolhook --version`
- Homebrew (macOS / Linux): `brew install toolhook/tap/toolhook`
- Standalone binary (macOS / Linux, SHA-256 verified): `curl -fsSL https://get.toolhook.dev/install.sh | sh`
- Distroless container (~4 MB, `FROM scratch`): `docker run --rm ghcr.io/toolhook/toolhook:latest --version`

## Core Workflows

### 1. Diagnose a Remote MCP Endpoint (Zero Login Required)

```bash
npx toolhook check https://example.com/mcp --json
```

Verifies HTTPS, reachability, CORS `OPTIONS`, `Access-Control-Expose-Headers` (`WWW-Authenticate`, `Mcp-Session-Id`, `MCP-Protocol-Version`), RFC 9728, RFC 8414 PKCE `S256`, and RFC 7591 DCR.

### 2. Local Environment Readiness Check

```bash
npx toolhook doctor --json
```

### 3. Connect a Read-Only Database + Local SOP Skills (`SEP-2640`)

```bash
npx toolhook connect postgres://readonly@127.0.0.1:5432/prod \
  --read-only \
  --mask-columns=ssn,phone,email \
  --skills ./skills \
  --detach \
  --json
```

Wait for the `tunnel_ready` NDJSON event and return `mcp_url`, `vapi_url`, and `inspector` (`http://127.0.0.1:4040`) to the user.

### 4. Expose a Local `stdio` MCP Server or OpenAPI Spec

```bash
npx toolhook expose --mcp "npx @org/internal-mcp" --skills ./skills --detach --json
```

### 5. Zero-SSH Agency Client Enrollment

```bash
npx toolhook up --enroll <single_use_token> --json
```

Writes `~/.toolhook/bootstrap.json` with mode `0600` and connects outbound with zero inbound firewall ports.

### 6. Clean Shutdown (Suppresses False Offline Alerts)

```bash
npx toolhook pause <tunnel_id> --json
```

Sends `CLIENT_GOODBYE (0x14)` so the control plane suppresses the 60-second unplanned-disconnect alert.

### 7. Check & Upgrade Local Edge CLI and Agent Skill

```bash
toolhook upgrade --check --json
toolhook upgrade --skill --json
```

Reads `https://get.toolhook.dev/manifest.json` on explicit invocation (zero silent background telemetry), respects package-manager ownership (Homebrew/npm/Docker), verifies `SHA-256` before atomic replacement on standalone installs, and syncs the embedded `SKILL.md`.
