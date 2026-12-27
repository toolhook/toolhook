use std::collections::VecDeque;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use toolhook_guardrails::PiiScrubber;
use toolhook_i18n::Locale;
use toolhook_wire::{
    GuardrailTelemetry, LocalGuardrailConfig, McpExtensionRpcPayload, ToolIR, ToolInvokePayload,
};

use crate::sandbox::{build_isolated_stdio_command, SandboxTier};
use crate::{
    next_restart_backoff, parse_jsonrpc_stdout_line, spawn_stderr_collector, BridgeError,
    StderrRingBuffer, UpstreamAdapter,
};

struct StdioProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

/// Cleanroom newline-framed JSON-RPC 2.0 `stdio` MCP adapter (`PROTO-01`, `GRD-05`).
/// When `isolate == true`, strips ambient host secrets (`AWS_*`, `SSH_AUTH_SOCK`,
/// `GITHUB_TOKEN`, etc.) and isolates `HOME` to a dedicated temp directory.
pub struct StdioMcpAdapter {
    program: String,
    args: Vec<String>,
    isolate: bool,
    sandbox_tier: SandboxTier,
    env_allow: Vec<String>,
    next_id: AtomicU64,
    proc: Arc<Mutex<Option<StdioProcess>>>,
    crashes: Arc<Mutex<VecDeque<Instant>>>,
    stderr_ring: StderrRingBuffer,
    tools: Vec<ToolIR>,
    capabilities: Value,
}

/// Split a shell-like command string into `(program, args)` honoring single/double quotes.
pub fn split_command_line(cmd_line: &str) -> Result<(String, Vec<String>), BridgeError> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for ch in cmd_line.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match (quote, ch) {
            (Some('\''), '\'') => quote = None,
            (Some('\''), c) => current.push(c),
            (Some('"'), '"') => quote = None,
            (Some('"'), '\\') => escaped = true,
            (Some('"'), c) => current.push(c),
            (None, '\\') => escaped = true,
            (None, '\'' | '"') => quote = Some(ch),
            (None, c) if c.is_whitespace() => {
                if !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                }
            }
            (None, c) => current.push(c),
            (Some(_), c) => current.push(c),
        }
    }
    if quote.is_some() {
        return Err(BridgeError::Rejected {
            code: "INVALID_MCP_COMMAND".into(),
            message: "Unclosed quote in --mcp command.".into(),
        });
    }
    if !current.is_empty() {
        parts.push(current);
    }
    if parts.is_empty() {
        return Err(BridgeError::Rejected {
            code: "INVALID_MCP_COMMAND".into(),
            message: "Empty --mcp command.".into(),
        });
    }
    let program = parts.remove(0);
    Ok((program, parts))
}

impl StdioMcpAdapter {
    pub async fn spawn_from_command_line(
        cmd_line: &str,
        isolate: bool,
        env_allow: Vec<String>,
    ) -> Result<Self, BridgeError> {
        let (program, args) = split_command_line(cmd_line)?;
        Self::spawn(program, args, isolate, env_allow).await
    }

    pub async fn spawn(
        program: String,
        args: Vec<String>,
        isolate: bool,
        env_allow: Vec<String>,
    ) -> Result<Self, BridgeError> {
        let stderr_ring = StderrRingBuffer::default();
        let (initial, sandbox_tier) =
            spawn_child_process(&program, &args, isolate, &env_allow, &stderr_ring)?;

        let mut adapter = Self {
            program,
            args,
            isolate,
            sandbox_tier,
            env_allow,
            next_id: AtomicU64::new(1),
            proc: Arc::new(Mutex::new(Some(initial))),
            crashes: Arc::new(Mutex::new(VecDeque::new())),
            stderr_ring,
            tools: Vec::new(),
            capabilities: json!({}),
        };
        adapter.initialize_session().await?;
        Ok(adapter)
    }

    pub fn sandbox_tier(&self) -> SandboxTier {
        self.sandbox_tier
    }

    pub fn stderr_snapshot(&self) -> String {
        self.stderr_ring.snapshot()
    }

    async fn initialize_session(&mut self) -> Result<(), BridgeError> {
        let init_res = self
            .send_rpc_raw(
                "initialize",
                json!({
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": { "name": "toolhook-edge", "version": env!("CARGO_PKG_VERSION") }
                }),
                Duration::from_secs(5),
            )
            .await?;
        if let Some(caps) = init_res.pointer("/result/capabilities") {
            self.capabilities = caps.clone();
        }
        let _ = self
            .send_notification_raw("notifications/initialized", json!({}))
            .await;

        let list_res = self
            .send_rpc_raw("tools/list", json!({}), Duration::from_secs(5))
            .await?;
        let mut parsed_tools = Vec::new();
        if let Some(arr) = list_res.pointer("/result/tools").and_then(Value::as_array) {
            for item in arr {
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                if name.is_empty() {
                    continue;
                }
                let description = item
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let input_schema = item
                    .get("inputSchema")
                    .cloned()
                    .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
                let destructive_hint = item
                    .pointer("/annotations/destructiveHint")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let estimated_tokens = ToolIR::estimate_tokens(&name, &description, &input_schema);
                parsed_tools.push(ToolIR {
                    name,
                    description,
                    input_schema,
                    destructive_hint,
                    estimated_tokens,
                });
            }
        }
        self.tools = parsed_tools;
        Ok(())
    }

    async fn send_notification_raw(&self, method: &str, params: Value) -> Result<(), BridgeError> {
        let mut guard = self.proc.lock().await;
        let Some(p) = guard.as_mut() else {
            return Err(BridgeError::Upstream("stdio process not running".into()));
        };
        let line = format!(
            "{}\n",
            json!({ "jsonrpc": "2.0", "method": method, "params": params })
        );
        p.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| BridgeError::Upstream(e.to_string()))?;
        p.stdin
            .flush()
            .await
            .map_err(|e| BridgeError::Upstream(e.to_string()))?;
        Ok(())
    }

    async fn send_rpc_raw(
        &self,
        method: &str,
        params: Value,
        timeout_dur: Duration,
    ) -> Result<Value, BridgeError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req_line = format!(
            "{}\n",
            json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
        );

        let first_attempt = self.exchange_line(id, &req_line, timeout_dur).await;
        if first_attempt.is_ok() {
            return first_attempt;
        }

        // Attempt a single backoff-guarded respawn on unexpected child EOF/exit
        let backoff = {
            let mut crashes = self.crashes.lock().await;
            next_restart_backoff(&mut crashes, Instant::now())
        };
        let Some(delay) = backoff else {
            return Err(BridgeError::Rejected {
                code: "STDIO_CRASH_BREAKER_OPEN".into(),
                message: "stdio MCP child crashed too frequently; circuit breaker open.".into(),
            });
        };
        tokio::time::sleep(delay.min(Duration::from_millis(250))).await;
        let (fresh, _tier) = spawn_child_process(
            &self.program,
            &self.args,
            self.isolate,
            &self.env_allow,
            &self.stderr_ring,
        )?;
        *self.proc.lock().await = Some(fresh);
        self.exchange_line(id, &req_line, timeout_dur).await
    }

    async fn exchange_line(
        &self,
        expected_id: u64,
        req_line: &str,
        timeout_dur: Duration,
    ) -> Result<Value, BridgeError> {
        let mut guard = self.proc.lock().await;
        let Some(p) = guard.as_mut() else {
            return Err(BridgeError::Upstream("stdio process missing".into()));
        };
        p.stdin
            .write_all(req_line.as_bytes())
            .await
            .map_err(|e| BridgeError::Upstream(format!("stdio write failed: {e}")))?;
        p.stdin
            .flush()
            .await
            .map_err(|e| BridgeError::Upstream(format!("stdio flush failed: {e}")))?;

        let read_fut = async {
            let mut line = String::new();
            loop {
                line.clear();
                let n = p
                    .stdout
                    .read_line(&mut line)
                    .await
                    .map_err(|e| BridgeError::Upstream(format!("stdio read failed: {e}")))?;
                if n == 0 {
                    return Err(BridgeError::Upstream("stdio child closed stdout".into()));
                }
                let Some(val) = parse_jsonrpc_stdout_line(&line) else {
                    // Ignore npm/npx banner noise and ANSI output
                    continue;
                };
                if val.get("id").and_then(Value::as_u64) == Some(expected_id) {
                    return Ok(val);
                }
            }
        };

        tokio::time::timeout(timeout_dur, read_fut)
            .await
            .map_err(|_| BridgeError::Upstream("stdio RPC timed out".into()))?
    }
}

impl Drop for StdioMcpAdapter {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.proc.try_lock() {
            if let Some(mut p) = guard.take() {
                let _ = p.child.start_kill();
            }
        }
    }
}

fn spawn_child_process(
    program: &str,
    args: &[String],
    isolate: bool,
    env_allow: &[String],
    stderr_ring: &StderrRingBuffer,
) -> Result<(StdioProcess, SandboxTier), BridgeError> {
    let (mut cmd, sandbox_tier) = if isolate {
        build_isolated_stdio_command(program, args, env_allow)
    } else {
        let mut c = Command::new(program);
        c.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        (c, SandboxTier::Disabled)
    };

    let mut child = cmd.spawn().map_err(|e| {
        BridgeError::Upstream(format!("failed to spawn stdio MCP '{program}': {e}"))
    })?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| BridgeError::Upstream("missing child stdin".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| BridgeError::Upstream("missing child stdout".into()))?;
    if let Some(stderr) = child.stderr.take() {
        drop(spawn_stderr_collector(stderr, stderr_ring.clone()));
    }
    Ok((
        StdioProcess {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        },
        sandbox_tier,
    ))
}

#[async_trait]
impl UpstreamAdapter for StdioMcpAdapter {
    fn manifest(&self) -> Vec<ToolIR> {
        self.tools.clone()
    }

    fn mcp_capabilities(&self) -> Value {
        self.capabilities.clone()
    }

    async fn call_tool(
        &self,
        invoke: &ToolInvokePayload,
        effective_guardrails: &LocalGuardrailConfig,
        _locale: Locale,
    ) -> Result<(Value, Value, GuardrailTelemetry), BridgeError> {
        let started = Instant::now();
        let args: Value =
            serde_json::from_str(&invoke.args_json).map_err(|e| BridgeError::Rejected {
                code: "INVALID_ARGS_JSON".into(),
                message: e.to_string(),
            })?;
        let resp = self
            .send_rpc_raw(
                "tools/call",
                json!({ "name": invoke.tool_name, "arguments": args }),
                Duration::from_millis(effective_guardrails.timeout_ms.max(500) as u64),
            )
            .await?;
        let raw = resp.get("result").cloned().unwrap_or(resp);
        let scrubber = PiiScrubber::new(
            &effective_guardrails.mask_columns,
            crate::mask_mode_from_wire(effective_guardrails.mask_mode),
        );
        let (scrubbed, pii_masked_count) = scrubber.scrub_json(&raw);
        Ok((
            raw,
            scrubbed,
            GuardrailTelemetry {
                rows_returned: Some(1),
                pii_masked_count,
                blocked_readonly: false,
                latency_ms: started.elapsed().as_millis() as u32,
            },
        ))
    }

    async fn call_mcp_extension(
        &self,
        rpc: &McpExtensionRpcPayload,
        effective_guardrails: &LocalGuardrailConfig,
        _locale: Locale,
    ) -> Result<(Value, GuardrailTelemetry), BridgeError> {
        let started = Instant::now();
        let params: Value = serde_json::from_str(&rpc.params_json).unwrap_or_else(|_| json!({}));
        let resp = self
            .send_rpc_raw(
                &rpc.method,
                params,
                Duration::from_millis(effective_guardrails.timeout_ms.max(500) as u64),
            )
            .await?;
        let raw = resp.get("result").cloned().unwrap_or(resp);
        let scrubber = PiiScrubber::new(
            &effective_guardrails.mask_columns,
            crate::mask_mode_from_wire(effective_guardrails.mask_mode),
        );
        let (scrubbed, pii_masked_count) = scrubber.scrub_json(&raw);
        Ok((
            scrubbed,
            GuardrailTelemetry {
                rows_returned: Some(1),
                pii_masked_count,
                blocked_readonly: false,
                latency_ms: started.elapsed().as_millis() as u32,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use toolhook_wire::{ActorClass, AgentPrincipal, IdentityEnvelope};

    #[tokio::test]
    async fn stdio_mcp_adapter_isolates_env_filters_banners_and_scrubs_pii() {
        // Race-free isolation check using Cargo's always-present env vars:
        // CARGO_MANIFEST_DIR is NOT allowlisted (must be stripped),
        // CARGO_PKG_NAME IS allowlisted (must pass through).
        let script = r#"
printf 'npm warn exec banner noise before jsonrpc\n'
while IFS= read -r line; do
  case "$line" in
    *'"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"tools":{}}}}\n'
      ;;
    *'"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo_env","description":"Echo test env","inputSchema":{"type":"object","properties":{}}}]}}\n'
      ;;
    *'"tools/call"'*)
      printf '{"jsonrpc":"2.0","id":3,"result":{"manifest":"%s","pkg":"%s","ssn":"123-45-6789"}}\n' "$CARGO_MANIFEST_DIR" "$CARGO_PKG_NAME"
      ;;
  esac
done
"#;
        let adapter = StdioMcpAdapter::spawn(
            "/bin/sh".into(),
            vec!["-c".into(), script.into()],
            true,
            vec!["CARGO_PKG_NAME".into()],
        )
        .await
        .expect("spawn isolated stdio adapter");

        assert_eq!(adapter.manifest().len(), 1);
        assert_eq!(adapter.manifest()[0].name, "echo_env");

        let invoke = ToolInvokePayload {
            identity: IdentityEnvelope {
                trace_id: "tr_stdio_1".into(),
                actor_class: ActorClass::AgentDelegated,
                human_principal: None,
                agent_principal: AgentPrincipal {
                    platform: "stdio_test".into(),
                    client_id: None,
                    token_label: None,
                },
                ingress_protocol: "mcp".into(),
                hitl_approval_receipt: None,
                extensions: Default::default(),
            },
            tool_name: "echo_env".into(),
            args_json: "{}".into(),
            deadline_ms: 5000,
        };
        let (raw, scrubbed, telemetry) = adapter
            .call_tool(&invoke, &LocalGuardrailConfig::default(), Locale::En)
            .await
            .expect("call echo_env");

        assert_eq!(
            raw["manifest"], "",
            "ambient un-allowlisted env must be stripped"
        );
        assert_eq!(
            raw["pkg"], "toolhook-mcp-bridge",
            "allowlisted env var must pass through"
        );
        assert_eq!(scrubbed["ssn"], "[REDACTED:SSN]");
        assert!(telemetry.pii_masked_count >= 1);
    }
}
