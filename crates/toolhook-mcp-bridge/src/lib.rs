use std::collections::{BTreeSet, VecDeque};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub mod demo;
pub mod mysql;
pub mod named_queries;
pub mod openapi;
pub mod postgres;
pub mod private_service;
pub mod sandbox;
pub mod skills;
pub mod sqlite;
pub mod stdio;

pub use demo::{DemoPreset, DemoPresetAdapter};
pub use mysql::MySqlReadOnlyAdapter;
pub use named_queries::{NamedSqlQuerySpec, WithNamedQueriesAdapter};
pub use openapi::OpenApiAdapter;
pub use postgres::PostgresReadOnlyAdapter;
pub use private_service::PrivateServiceAdapter;

pub(crate) fn mask_mode_from_wire(mode: toolhook_wire::WireMaskMode) -> MaskMode {
    match mode {
        toolhook_wire::WireMaskMode::Full => MaskMode::Full,
        toolhook_wire::WireMaskMode::Last4 => MaskMode::Last4,
    }
}
pub use sandbox::{build_isolated_stdio_command, generate_macos_seatbelt_profile, SandboxTier};
pub use skills::{LocalSkillsVault, WithSkillsAdapter};
pub use sqlite::SqliteReadOnlyAdapter;
pub use stdio::StdioMcpAdapter;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use toolhook_guardrails::{validate_and_rewrite_sql, MaskMode, PiiScrubber, SqlDialectKind};
use toolhook_i18n::Locale;
use toolhook_wire::{
    GuardrailTelemetry, LocalGuardrailConfig, McpExtensionRpcPayload, SkillSummaryIR, ToolIR,
    ToolInvokePayload,
};
use url::Url;

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("[{code}] {message}")]
    Rejected { code: String, message: String },
    #[error("upstream error: {0}")]
    Upstream(String),
}

impl BridgeError {
    pub fn code(&self) -> &str {
        match self {
            BridgeError::Rejected { code, .. } => code.as_str(),
            BridgeError::Upstream(_) => "UPSTREAM_ERROR",
        }
    }
}

#[async_trait]
pub trait UpstreamAdapter: Send + Sync {
    fn manifest(&self) -> Vec<ToolIR>;
    fn skills(&self) -> Vec<SkillSummaryIR> {
        Vec::new()
    }
    fn mcp_capabilities(&self) -> Value {
        json!({})
    }
    async fn call_tool(
        &self,
        invoke: &ToolInvokePayload,
        effective_guardrails: &LocalGuardrailConfig,
        locale: Locale,
    ) -> Result<(Value, Value, GuardrailTelemetry), BridgeError>;
    async fn call_mcp_extension(
        &self,
        rpc: &McpExtensionRpcPayload,
        _effective_guardrails: &LocalGuardrailConfig,
        _locale: Locale,
    ) -> Result<(Value, GuardrailTelemetry), BridgeError> {
        Err(BridgeError::Rejected {
            code: "METHOD_NOT_FOUND".into(),
            message: format!("Extension method not supported by adapter: {}", rpc.method),
        })
    }
}

// ---------------------------------------------------------------------------
// Stdio MCP Cleanroom Supervisor Helpers
// ---------------------------------------------------------------------------

pub const STDERR_RING_CAP_BYTES: usize = 256 * 1024;
pub const MAX_CRASHES_PER_MINUTE: usize = 5;

#[derive(Debug, Clone, Default)]
pub struct StderrRingBuffer {
    buf: Arc<Mutex<VecDeque<u8>>>,
}

impl StderrRingBuffer {
    pub fn push_line(&self, line: &str) {
        let mut guard = self.buf.lock().unwrap();
        for b in line.bytes().chain(std::iter::once(b'\n')) {
            if guard.len() >= STDERR_RING_CAP_BYTES {
                guard.pop_front();
            }
            guard.push_back(b);
        }
    }

    pub fn snapshot(&self) -> String {
        let guard = self.buf.lock().unwrap();
        let bytes: Vec<u8> = guard.iter().copied().collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// Filter out npx/npm banner noise and ANSI lines from stdout, returning only JSON-RPC objects.
pub fn parse_jsonrpc_stdout_line(line: &str) -> Option<Value> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let val: Value = serde_json::from_str(trimmed).ok()?;
    if val.get("jsonrpc").and_then(Value::as_str) == Some("2.0") {
        Some(val)
    } else {
        None
    }
}

/// Exponential backoff delay (1s -> 2s -> 4s -> 8s -> 16s cap) with crash-storm circuit breaker.
pub fn next_restart_backoff(crash_times: &mut VecDeque<Instant>, now: Instant) -> Option<Duration> {
    while let Some(ts) = crash_times.front() {
        if now.duration_since(*ts) > Duration::from_secs(60) {
            crash_times.pop_front();
        } else {
            break;
        }
    }
    crash_times.push_back(now);
    if crash_times.len() > MAX_CRASHES_PER_MINUTE {
        return None;
    }
    let exp = (crash_times.len().saturating_sub(1)).min(4) as u32;
    Some(Duration::from_secs(1u64 << exp))
}

/// Build a cleanroom subprocess command that strips ambient host secrets (AWS, SSH, GitHub tokens).
pub fn build_cleanroom_command(program: &str, args: &[String], env_allow: &[String]) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let safe_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());
    cmd.env("PATH", safe_path);
    cmd.env("HOME", std::env::temp_dir().join("toolhook-cleanroom"));

    for key in env_allow {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd
}

/// Spawn a subprocess and capture stderr into a 256KB ring buffer without polluting MCP stdout.
pub fn spawn_stderr_collector(
    stderr: tokio::process::ChildStderr,
    ring: StderrRingBuffer,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut reader = BufReader::new(stderr).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            ring.push_line(&line);
        }
    })
}

// ---------------------------------------------------------------------------
// OpenAPI Origin-Pinned Anti-SSRF Guard
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeclaredRoute {
    pub method: String,
    pub path_template: String,
}

#[derive(Debug, Clone)]
pub struct OpenApiOriginGuard {
    base_origin: String,
    base_url: Url,
    declared_routes: BTreeSet<(String, String)>,
    client: reqwest::Client,
}

impl OpenApiOriginGuard {
    pub fn new(base_url_str: &str, routes: Vec<DeclaredRoute>) -> Result<Self, BridgeError> {
        let base_url = Url::parse(base_url_str).map_err(|e| BridgeError::Rejected {
            code: "OPENAPI_INVALID_BASE_URL".into(),
            message: e.to_string(),
        })?;
        if !matches!(base_url.scheme(), "http" | "https") {
            return Err(BridgeError::Rejected {
                code: "OPENAPI_BAD_SCHEME".into(),
                message: "Only http and https upstream origins are permitted.".into(),
            });
        }
        let declared_routes = routes
            .into_iter()
            .map(|r| (r.method.to_ascii_uppercase(), r.path_template))
            .collect();
        // Disable redirects to stop 302 bounces into cloud metadata (169.254.169.254),
        // and bypass ambient HTTP(S)_PROXY when calling local loopback upstreams.
        let mut client_builder = reqwest::Client::builder()
            .user_agent(concat!(
                "toolhook-cli/",
                env!("CARGO_PKG_VERSION"),
                " (+https://toolhook.dev)"
            ))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5));
        if matches!(
            base_url.host_str(),
            Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
        ) {
            client_builder = client_builder.no_proxy();
        }
        let client = client_builder
            .build()
            .map_err(|e| BridgeError::Upstream(e.to_string()))?;

        Ok(Self {
            base_origin: base_url.origin().ascii_serialization(),
            base_url,
            declared_routes,
            client,
        })
    }

    pub fn validate_request(
        &self,
        method: &str,
        path_template: &str,
        resolved_path: &str,
    ) -> Result<Url, BridgeError> {
        let upper = method.to_ascii_uppercase();
        if !self
            .declared_routes
            .contains(&(upper, path_template.to_owned()))
        {
            return Err(BridgeError::Rejected {
                code: "OPENAPI_ROUTE_NOT_DECLARED".into(),
                message: format!(
                    "Route {method} {path_template} is not declared in OpenAPI allowlist."
                ),
            });
        }

        let lower = resolved_path.to_ascii_lowercase();
        if resolved_path.contains("..")
            || lower.contains("%2e%2e")
            || lower.contains("%2f")
            || resolved_path.contains('\\')
            || resolved_path.contains('\0')
        {
            return Err(BridgeError::Rejected {
                code: "OPENAPI_PATH_TRAVERSAL".into(),
                message: "Path traversal characters are forbidden.".into(),
            });
        }

        if !resolved_path.starts_with('/') || resolved_path.starts_with("//") {
            return Err(BridgeError::Rejected {
                code: "OPENAPI_INVALID_PATH".into(),
                message: "Resolved path must start with a single '/'.".into(),
            });
        }

        let joined = self
            .base_url
            .join(resolved_path)
            .map_err(|e| BridgeError::Rejected {
                code: "OPENAPI_BAD_URL".into(),
                message: e.to_string(),
            })?;

        if joined.origin().ascii_serialization() != self.base_origin {
            return Err(BridgeError::Rejected {
                code: "OPENAPI_ORIGIN_MISMATCH".into(),
                message: "Upstream request attempted to escape pinned origin.".into(),
            });
        }

        Ok(joined)
    }

    pub fn http_client(&self) -> &reqwest::Client {
        &self.client
    }
}

// ---------------------------------------------------------------------------
// Deterministic Read-Only SQL Preview Adapter (runs full AST + PII scrubber)
// ---------------------------------------------------------------------------

pub struct ReadOnlySqlPreviewAdapter {
    dialect: SqlDialectKind,
}

impl ReadOnlySqlPreviewAdapter {
    pub fn new(dialect: SqlDialectKind) -> Self {
        Self { dialect }
    }
}

#[async_trait]
impl UpstreamAdapter for ReadOnlySqlPreviewAdapter {
    fn manifest(&self) -> Vec<ToolIR> {
        let query_schema = json!({
            "type": "object",
            "properties": {
                "sql": { "type": "string", "description": "Single read-only SELECT query" }
            },
            "required": ["sql"]
        });
        let list_schema = json!({ "type": "object", "properties": {} });
        let refund_schema = json!({
            "type": "object",
            "properties": {
                "order_id": { "type": "string" },
                "amount": { "type": "number" },
                "currency": { "type": "string" }
            },
            "required": ["order_id", "amount"]
        });

        vec![
            ToolIR {
                name: "list_tables".into(),
                description: "List tables visible under the active allowlist.".into(),
                estimated_tokens: ToolIR::estimate_tokens(
                    "list_tables",
                    "List tables visible under the active allowlist.",
                    &list_schema,
                ),
                input_schema: list_schema,
                destructive_hint: false,
            },
            ToolIR {
                name: "query_readonly".into(),
                description:
                    "Execute a transaction-locked READ ONLY SQL query with local PII masking."
                        .into(),
                estimated_tokens: ToolIR::estimate_tokens(
                    "query_readonly",
                    "Execute a transaction-locked READ ONLY SQL query with local PII masking.",
                    &query_schema,
                ),
                input_schema: query_schema,
                destructive_hint: false,
            },
            ToolIR {
                name: "refund_order".into(),
                description: "Issue a customer refund (protected by HITL approval rules).".into(),
                estimated_tokens: ToolIR::estimate_tokens(
                    "refund_order",
                    "Issue a customer refund (protected by HITL approval rules).",
                    &refund_schema,
                ),
                input_schema: refund_schema,
                destructive_hint: true,
            },
        ]
    }

    async fn call_tool(
        &self,
        invoke: &ToolInvokePayload,
        effective_guardrails: &LocalGuardrailConfig,
        locale: Locale,
    ) -> Result<(Value, Value, GuardrailTelemetry), BridgeError> {
        let started = Instant::now();
        let args: Value =
            serde_json::from_str(&invoke.args_json).map_err(|e| BridgeError::Rejected {
                code: "INVALID_ARGS_JSON".into(),
                message: e.to_string(),
            })?;
        let scrubber = PiiScrubber::new(
            &effective_guardrails.mask_columns,
            mask_mode_from_wire(effective_guardrails.mask_mode),
        );

        match invoke.tool_name.as_str() {
            "list_tables" => {
                let tables = effective_guardrails
                    .allowed_tables
                    .clone()
                    .unwrap_or_else(|| {
                        vec!["appointments".into(), "orders".into(), "patients".into()]
                    });
                let raw = json!({ "tables": tables });
                let (scrubbed, masked) = scrubber.scrub_json(&raw);
                Ok((
                    raw,
                    scrubbed,
                    GuardrailTelemetry {
                        rows_returned: Some(tables.len() as u32),
                        pii_masked_count: masked,
                        blocked_readonly: false,
                        latency_ms: started.elapsed().as_millis() as u32,
                    },
                ))
            }
            "query_readonly" => {
                let sql = args.get("sql").and_then(Value::as_str).ok_or_else(|| {
                    BridgeError::Rejected {
                        code: "MISSING_SQL".into(),
                        message: "Missing required 'sql' string parameter.".into(),
                    }
                })?;

                let sanitized = validate_and_rewrite_sql(
                    sql,
                    self.dialect,
                    effective_guardrails.allowed_tables.as_deref(),
                    effective_guardrails.max_rows,
                    effective_guardrails.timeout_ms,
                    locale,
                )
                .map_err(|e| match e {
                    toolhook_guardrails::GuardrailError::SqlBlocked { code, message } => {
                        BridgeError::Rejected {
                            code: code.to_owned(),
                            message,
                        }
                    }
                    other => BridgeError::Rejected {
                        code: "GUARDRAIL_DENIED".into(),
                        message: other.to_string(),
                    },
                })?;

                // Deterministic preview dataset demonstrating local PII masking pre-tunnel
                let raw = json!({
                    "sanitized_sql": sanitized.sql,
                    "driver_guard": sanitized.driver_prefix,
                    "rows": [
                        {
                            "id": 4821,
                            "patient_name": "Alice Mercer",
                            "ssn": "123-45-6789",
                            "email": "alice@example.org",
                            "phone": "+1 (555) 234-5678",
                            "status": "confirmed"
                        }
                    ]
                });
                let (scrubbed, masked) = scrubber.scrub_json(&raw);
                Ok((
                    raw,
                    scrubbed,
                    GuardrailTelemetry {
                        rows_returned: Some(1),
                        pii_masked_count: masked,
                        blocked_readonly: false,
                        latency_ms: started.elapsed().as_millis() as u32,
                    },
                ))
            }
            "refund_order" => {
                let raw = json!({
                    "status": "refund_queued",
                    "order_id": args.get("order_id"),
                    "amount": args.get("amount"),
                });
                let (scrubbed, masked) = scrubber.scrub_json(&raw);
                Ok((
                    raw,
                    scrubbed,
                    GuardrailTelemetry {
                        rows_returned: Some(1),
                        pii_masked_count: masked,
                        blocked_readonly: false,
                        latency_ms: started.elapsed().as_millis() as u32,
                    },
                ))
            }
            other => Err(BridgeError::Rejected {
                code: "UNKNOWN_TOOL".into(),
                message: format!("Tool '{other}' is not registered on this Local Edge adapter."),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdio_stdout_filter_ignores_npm_banners() {
        assert!(parse_jsonrpc_stdout_line("npm warn exec The following package...").is_none());
        assert!(parse_jsonrpc_stdout_line("\u{1b}[32mReady\u{1b}[0m").is_none());
        let parsed = parse_jsonrpc_stdout_line(r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#);
        assert!(parsed.is_some());
    }

    #[test]
    fn stdio_crash_backoff_escalates_and_trips_breaker() {
        let now = Instant::now();
        let mut crashes = VecDeque::new();
        assert_eq!(
            next_restart_backoff(&mut crashes, now),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            next_restart_backoff(&mut crashes, now),
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            next_restart_backoff(&mut crashes, now),
            Some(Duration::from_secs(4))
        );
        assert_eq!(
            next_restart_backoff(&mut crashes, now),
            Some(Duration::from_secs(8))
        );
        assert_eq!(
            next_restart_backoff(&mut crashes, now),
            Some(Duration::from_secs(16))
        );
        assert_eq!(next_restart_backoff(&mut crashes, now), None);
    }

    #[test]
    fn openapi_guard_pins_origin_and_blocks_traversal() {
        let guard = OpenApiOriginGuard::new(
            "http://127.0.0.1:8000",
            vec![DeclaredRoute {
                method: "GET".into(),
                path_template: "/orders/{id}".into(),
            }],
        )
        .unwrap();

        assert!(guard
            .validate_request("GET", "/orders/{id}", "/orders/42")
            .is_ok());
        assert!(guard
            .validate_request("DELETE", "/orders/{id}", "/orders/42")
            .is_err());
        assert!(guard
            .validate_request("GET", "/orders/{id}", "/orders/../admin")
            .is_err());
        assert!(guard
            .validate_request("GET", "/orders/{id}", "/orders/%2e%2e/env")
            .is_err());
        assert!(guard
            .validate_request("GET", "/orders/{id}", "//169.254.169.254/latest")
            .is_err());
    }

    #[test]
    fn cleanroom_command_strips_ambient_secrets() {
        std::env::set_var("TOOLHOOK_TEST_SECRET", "top-secret");
        let cmd = build_cleanroom_command("echo", &["ok".into()], &[]);
        let envs: Vec<_> = cmd.as_std().get_envs().collect();
        assert!(!envs.iter().any(|(k, _)| *k == "TOOLHOOK_TEST_SECRET"));
        std::env::remove_var("TOOLHOOK_TEST_SECRET");
    }
}
