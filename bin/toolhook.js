#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const VERSION = "1.2.0";
const USER_AGENT = `toolhook-cli/${VERSION} (+https://toolhook.dev)`;
const RELEASE_ORIGIN = process.env.TOOLHOOK_RELEASE_ORIGIN || "https://get.toolhook.dev";
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const require = createRequire(import.meta.url);

const PLATFORM_MAP = {
  "darwin-arm64": { pkg: "@toolhook/cli-darwin-arm64", artifact: "toolhook-darwin-arm64", ext: "" },
  "darwin-x64": { pkg: "@toolhook/cli-darwin-x64", artifact: "toolhook-darwin-x64", ext: "" },
  "linux-x64": { pkg: "@toolhook/cli-linux-x64-musl", artifact: "toolhook-linux-x64-musl", ext: "" },
  "linux-arm64": { pkg: "@toolhook/cli-linux-arm64-musl", artifact: "toolhook-linux-arm64-musl", ext: "" },
  "win32-x64": { pkg: "@toolhook/cli-win32-x64", artifact: "toolhook-win32-x64.exe", ext: ".exe" },
};

function getCachedBinaryPath() {
  const entry = PLATFORM_MAP[`${process.platform}-${process.arch}`];
  if (!entry) return null;
  const home = os.homedir() || os.tmpdir();
  return path.join(home, ".toolhook", "bin", `toolhook-v${VERSION}${entry.ext}`);
}

function findNativeBinary() {
  if (process.env.TOOLHOOK_BIN && fs.existsSync(process.env.TOOLHOOK_BIN)) {
    return process.env.TOOLHOOK_BIN;
  }

  const entry = PLATFORM_MAP[`${process.platform}-${process.arch}`];
  if (entry) {
    try {
      const resolved = require.resolve(`${entry.pkg}/bin/toolhook${entry.ext}`);
      if (fs.existsSync(resolved)) return resolved;
    } catch {
      // Optional native package not installed; fall through to verified release cache
    }
  }

  const cached = getCachedBinaryPath();
  if (cached && fs.existsSync(cached)) {
    return cached;
  }

  const ext = process.platform === "win32" ? ".exe" : "";
  const localCandidates = [
    path.join(repoRoot, "target", "release", `toolhook${ext}`),
    path.join(repoRoot, "target", "debug", `toolhook${ext}`),
  ];
  for (const candidate of localCandidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

async function ensureCachedReleaseBinary() {
  const entry = PLATFORM_MAP[`${process.platform}-${process.arch}`];
  const destPath = getCachedBinaryPath();
  if (!entry || !destPath) return null;
  if (fs.existsSync(destPath)) return destPath;

  const baseUrl = `${RELEASE_ORIGIN.replace(/\/$/, "")}/releases/v${VERSION}`;
  const sumsRes = await fetch(`${baseUrl}/SHA256SUMS`, {
    headers: { "user-agent": USER_AGENT },
  });
  if (!sumsRes.ok) {
    throw new Error(`Failed to fetch SHA256SUMS from ${baseUrl} (HTTP ${sumsRes.status})`);
  }
  const sumsText = await sumsRes.text();
  let expectedSha = null;
  for (const line of sumsText.split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length >= 2 && parts[1].replace(/^\*/, "") === entry.artifact) {
      expectedSha = parts[0].toLowerCase();
      break;
    }
  }
  if (!expectedSha || !/^[0-9a-f]{64}$/.test(expectedSha)) {
    throw new Error(`Missing valid SHA-256 entry for ${entry.artifact}`);
  }

  if (!process.argv.includes("--json")) {
    process.stderr.write(`Downloading ToolHook CLI v${VERSION} (${entry.artifact})...\n`);
  }
  const binRes = await fetch(`${baseUrl}/${entry.artifact}`, {
    headers: { "user-agent": USER_AGENT },
  });
  if (!binRes.ok) {
    throw new Error(`Failed to download ${entry.artifact} (HTTP ${binRes.status})`);
  }
  const buf = Buffer.from(await binRes.arrayBuffer());
  const actualSha = crypto.createHash("sha256").update(buf).digest("hex").toLowerCase();
  if (actualSha !== expectedSha) {
    throw new Error(`SHA-256 verification failed for ${entry.artifact} (expected ${expectedSha}, got ${actualSha})`);
  }

  const binDir = path.dirname(destPath);
  const rootDir = path.dirname(binDir);
  if (!fs.existsSync(rootDir)) {
    fs.mkdirSync(rootDir, { recursive: true, mode: 0o700 });
  }
  fs.mkdirSync(binDir, { recursive: true, mode: 0o755 });
  const tmpPath = `${destPath}.tmp.${process.pid}`;
  fs.writeFileSync(tmpPath, buf, { mode: 0o755 });
  if (process.platform !== "win32") {
    fs.chmodSync(tmpPath, 0o755);
  }
  fs.renameSync(tmpPath, destPath);
  return destPath;
}

const args = process.argv.slice(2);
let nativeBin = findNativeBinary();

const NATIVE_COMMANDS = new Set([
  "login",
  "connect",
  "expose",
  "up",
  "check",
  "upgrade",
  "doctor",
  "demo",
  "pause",
  "status",
  "stop",
  "logs",
  "feedback",
]);
const FALLBACK_CAPABLE_COMMANDS = new Set(["check", "upgrade"]);
const primaryCmd = args.find((a) => !a.startsWith("-")) || "";

if (!nativeBin && NATIVE_COMMANDS.has(primaryCmd)) {
  try {
    nativeBin = await ensureCachedReleaseBinary();
  } catch (err) {
    if (!FALLBACK_CAPABLE_COMMANDS.has(primaryCmd)) {
      console.error(`[FAIL] Unable to bootstrap native ToolHook CLI v${VERSION}: ${err.message}`);
      console.error("Install directly via: curl -fsSL https://get.toolhook.dev/install.sh | sh");
      process.exit(1);
    }
  }
}

if (nativeBin) {
  const result = spawnSync(nativeBin, args, {
    stdio: "inherit",
    env: process.env,
  });
  process.exit(result.status ?? 1);
}

// Fallback zero-dependency JS diagnostic runner (preserves v0.0.1 compatibility)
const cmd = args[0];

function printHelp() {
  console.log(`
ToolHook CLI v${VERSION} — https://toolhook.dev
Zero-port private tunnel, zero-config OAuth 2.1, and open-source local guardrails for AI agents.

Usage:
  npx toolhook login                    Authorize CLI in 1 click via browser approval
  npx toolhook connect <dsn>            Connect PostgreSQL, MySQL, or SQLite with local READ ONLY & PII masking
  npx toolhook expose --mcp "<cmd>"     Expose a local stdio MCP server or --openapi <spec>
  npx toolhook up [--config <path>]     Run declarative guardrails from toolhook.yaml
  npx toolhook check <remote-mcp-url>   Diagnose HTTPS, CORS, RFC 9728, RFC 8414 & DCR readiness
  npx toolhook doctor                   Verify local clock, loopback inspector port :4040 & environment
  npx toolhook upgrade                  Check for updates or sync agent SKILL.md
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
  const headers = { "user-agent": USER_AGENT, ...(options.headers || {}) };
  try {
    return await fetch(url, { ...options, headers, signal: controller.signal });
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

  if (target.protocol === "https:") {
    console.log("  [OK]   HTTPS enabled");
  } else {
    console.log(`  [WARN] Protocol is ${target.protocol} — Claude Web / ChatGPT require HTTPS`);
    hasWarnings = true;
  }

  try {
    const res = await fetchWithTimeout(target.href, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "toolhook-check", version: VERSION },
        },
      }),
    });
    const wwwAuth = res.headers.get("www-authenticate");
    if (res.status === 401) {
      console.log(`  [OK]   Endpoint reachable (HTTP 401 auth challenge)${wwwAuth ? " — WWW-Authenticate present" : ""}`);
    } else if (res.ok) {
      console.log(`  [WARN] Endpoint responded HTTP ${res.status} without authentication`);
      hasWarnings = true;
    } else {
      console.log(`  [INFO] Endpoint responded HTTP ${res.status}`);
    }
  } catch (err) {
    console.log(`  [FAIL] Could not reach endpoint: ${err.message}`);
    process.exit(1);
  }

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
    const exposeHeaders = optRes.headers.get("access-control-expose-headers") || "";
    if (allowOrigin) {
      console.log(`  [OK]   CORS preflight allowed (Access-Control-Allow-Origin: ${allowOrigin})`);
    } else {
      console.log(`  [WARN] CORS preflight missing Access-Control-Allow-Origin (HTTP ${optRes.status})`);
      hasWarnings = true;
    }
    if (exposeHeaders.toLowerCase().includes("www-authenticate")) {
      console.log("  [OK]   CORS exposes WWW-Authenticate header");
    } else {
      console.log("  [WARN] CORS missing Access-Control-Expose-Headers: WWW-Authenticate, Mcp-Session-Id");
      hasWarnings = true;
    }
  } catch (err) {
    console.log(`  [WARN] CORS preflight check failed: ${err.message}`);
    hasWarnings = true;
  }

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
        console.log("  [WARN] RFC 9728 reachable but missing authorization_servers field");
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

  try {
    const parsedAuth = new URL(authServerOrigin);
    const rfc8414Url = new URL("/.well-known/oauth-authorization-server", parsedAuth.origin);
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
if (cmd === "upgrade") {
  console.log("Update via npm/npx without overwriting package-manager ownership:");
  console.log("  npx toolhook@latest");
  console.log("  npm install -g toolhook@latest");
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
