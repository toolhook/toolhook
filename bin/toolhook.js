#!/usr/bin/env node

const VERSION = "0.0.1";
const args = process.argv.slice(2);
const cmd = args[0];

function printHelp() {
  console.log(`
ToolHook CLI (v${VERSION}) — https://toolhook.dev
Zero-port private tunnel, zero-config OAuth 2.1, and open-source local guardrails for AI Agent tools.

Usage:
  npx toolhook check <remote-mcp-url>   Diagnose HTTPS, CORS, RFC 9728, RFC 8414 & DCR readiness
  npx toolhook --version                Print CLI version
  npx toolhook --help                   Show this help message

Docs & online tester:
  https://toolhook.dev
  https://tunnelmcp.dev
`);
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function runCheck(rawUrl) {
  let target;
  try {
    target = new URL(rawUrl);
  } catch {
    console.error(`[FAIL] Invalid URL: ${rawUrl}`);
    process.exit(1);
  }

  let hasWarnings = false;
  console.log(`\nChecking Remote MCP endpoint: ${target.href}\n`);

  // 1. Protocol check
  if (target.protocol === "https:") {
    console.log("  [OK]   HTTPS enabled");
  } else {
    console.log(`  [WARN] Protocol is ${target.protocol} — Claude Web / ChatGPT require HTTPS`);
    hasWarnings = true;
  }

  // 2. Endpoint reachability
  try {
    const res = await fetchWithTimeout(target.href, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "toolhook-check", version: VERSION } } }),
    });
    const wwwAuth = res.headers.get("www-authenticate");
    if (res.status === 401) {
      console.log(`  [OK]   Endpoint reachable (HTTP 401 auth challenge)${wwwAuth ? ` — WWW-Authenticate present` : ""}`);
    } else if (res.ok) {
      console.log(`  [WARN] Endpoint responded HTTP ${res.status} without authentication (ensure this is intentional)`);
      hasWarnings = true;
    } else {
      console.log(`  [INFO] Endpoint responded HTTP ${res.status}`);
    }
  } catch (err) {
    console.log(`  [FAIL] Could not reach endpoint: ${err.message}`);
    process.exit(1);
  }

  // 3. CORS preflight (OPTIONS)
  try {
    const optRes = await fetchWithTimeout(target.href, {
      method: "OPTIONS",
      headers: {
        origin: "https://claude.ai",
        "access-control-request-method": "POST",
        "access-control-request-headers": "authorization, content-type",
      },
    });
    const allowOrigin = optRes.headers.get("access-control-allow-origin");
    if (allowOrigin) {
      console.log(`  [OK]   CORS preflight allowed (Access-Control-Allow-Origin: ${allowOrigin})`);
    } else {
      console.log(`  [WARN] CORS preflight missing Access-Control-Allow-Origin (HTTP ${optRes.status})`);
      hasWarnings = true;
    }
  } catch (err) {
    console.log(`  [WARN] CORS preflight check failed: ${err.message}`);
    hasWarnings = true;
  }

  // 4. RFC 9728 Protected Resource Metadata
  let authServerOrigin = target.origin;
  const rfc9728Url = new URL("/.well-known/oauth-protected-resource", target.origin);
  try {
    const res = await fetchWithTimeout(rfc9728Url.href);
    if (res.ok) {
      const data = await res.json().catch(() => null);
      const servers = data && Array.isArray(data.authorization_servers) ? data.authorization_servers : [];
      if (servers.length > 0) {
        authServerOrigin = servers[0];
        console.log(`  [OK]   RFC 9728 metadata found -> authorization_servers: ${servers.join(", ")}`);
      } else {
        console.log(`  [WARN] RFC 9728 reachable (HTTP 200) but missing authorization_servers field`);
        hasWarnings = true;
      }
    } else {
      console.log(`  [WARN] RFC 9728 missing at ${rfc9728Url.href} (HTTP ${res.status})`);
      hasWarnings = true;
    }
  } catch (err) {
    console.log(`  [WARN] RFC 9728 check failed: ${err.message}`);
    hasWarnings = true;
  }

  // 5. RFC 8414 Authorization Server Metadata & RFC 7591 DCR
  let rfc8414Url;
  try {
    const parsedAuth = new URL(authServerOrigin);
    rfc8414Url = new URL("/.well-known/oauth-authorization-server", parsedAuth.origin);
    const res = await fetchWithTimeout(rfc8414Url.href);
    if (res.ok) {
      const data = await res.json().catch(() => null);
      const hasPkceS256 =
        data && Array.isArray(data.code_challenge_methods_supported) && data.code_challenge_methods_supported.includes("S256");
      const hasDcr = Boolean(data && data.registration_endpoint);
      console.log(`  [OK]   RFC 8414 metadata found at ${rfc8414Url.href}`);
      console.log(`  [${hasPkceS256 ? "OK" : "WARN"}] PKCE S256 supported: ${hasPkceS256 ? "yes" : "missing"}`);
      console.log(
        `  [${hasDcr ? "OK" : "WARN"}] RFC 7591 Dynamic Client Registration (DCR): ${hasDcr ? data.registration_endpoint : "missing"}`
      );
      if (!hasPkceS256 || !hasDcr) hasWarnings = true;
    } else {
      console.log(`  [WARN] RFC 8414 missing at ${rfc8414Url.href} (HTTP ${res.status})`);
      hasWarnings = true;
    }
  } catch (err) {
    console.log(`  [WARN] RFC 8414 check failed: ${err.message}`);
    hasWarnings = true;
  }

  console.log("");
  if (hasWarnings) {
    console.log("Result: One or more remote MCP OAuth 2.1 requirements are missing or incomplete.");
    console.log("Skip manual OAuth 2.1 setup: https://toolhook.dev  |  Online tester: https://tunnelmcp.dev\n");
  } else {
    console.log("Result: Endpoint passed core HTTPS, CORS, RFC 9728, RFC 8414 & DCR checks.\n");
  }
}

if (!cmd || cmd === "--help" || cmd === "-h") {
  printHelp();
  process.exit(0);
}

if (cmd === "--version" || cmd === "-v") {
  console.log(VERSION);
  process.exit(0);
}

if (cmd === "check") {
  if (!args[1]) {
    console.error("Usage: npx toolhook check <remote-mcp-url>");
    process.exit(1);
  }
  await runCheck(args[1]);
  process.exit(0);
}

console.error(`Unknown command: ${cmd}. Run 'npx toolhook --help' for usage.`);
process.exit(1);
