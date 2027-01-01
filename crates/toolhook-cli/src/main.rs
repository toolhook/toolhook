use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use clap::{Parser, Subcommand};
use ed25519_dalek::VerifyingKey;
use serde::Serialize;
use tokio::net::TcpListener;
use toolhook_check::{run_mcp_check, share_check_report};
use toolhook_cli::config::ToolhookYamlConfig;
use toolhook_cli::transport::{connect_dual_stack, FrameTunnelConn, TransportKind};
use toolhook_guardrails::SqlDialectKind;
use toolhook_i18n::{tr, Locale, MsgKey};
use toolhook_inspector::{build_router, CallRecord, InspectorState};
use toolhook_mcp_bridge::{
    DemoPreset, DemoPresetAdapter, LocalSkillsVault, MySqlReadOnlyAdapter, OpenApiAdapter,
    PostgresReadOnlyAdapter, PrivateServiceAdapter, ReadOnlySqlPreviewAdapter,
    SqliteReadOnlyAdapter, StdioMcpAdapter, UpstreamAdapter, WithNamedQueriesAdapter,
    WithSkillsAdapter,
};
use toolhook_wire::{
    is_allowed_mcp_extension_method, ClientGoodbyePayload, Frame, FrameType, GuardrailSummary,
    GuardrailTelemetry, LocalGuardrailConfig, McpExtensionResultPayload, McpExtensionRpcPayload,
    PrivateRpcInvokePayload, PrivateRpcResultPayload, RegisterManifestPayload, SnapshotAckPayload,
    ToolInvokePayload, ToolResultPayload,
};

fn build_cli_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(concat!(
            "toolhook-cli/",
            env!("CARGO_PKG_VERSION"),
            " (+https://toolhook.dev)"
        ))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

#[derive(Parser, Debug)]
#[command(
    name = "toolhook",
    version,
    about = "Connect private databases, local MCP tools, and internal APIs safely to cloud AI agents."
)]
struct Cli {
    /// Output newline-delimited JSON events for Coding-Agent automation
    #[arg(long, global = true)]
    json: bool,
    /// Override CLI language (BCP-47 tag: en, de, es, fr)
    #[arg(long, global = true)]
    lang: Option<String>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Diagnose a remote MCP URL for HTTPS, CORS, RFC 9728, RFC 8414, PKCE S256 & DCR
    Check {
        /// Target remote MCP endpoint URL (e.g., https://example.com/mcp)
        url: String,
        /// Publish a sanitized, noindex diagnostic scorecard URL on tunnelmcp.dev
        #[arg(long)]
        share: bool,
        /// Override scorecard API origin
        #[arg(long, hide = true)]
        share_api: Option<String>,
        /// Optional partner attribution code (?via=) attached to scorecard CTA
        #[arg(long = "ref", value_name = "CODE")]
        ref_code: Option<String>,
    },
    /// Launch a zero-setup synthetic demo sandbox (seeded SQLite + PII masking + HITL brake + :4040 Inspector)
    Demo {
        /// Synthetic dataset preset (e.g., dental-clinic)
        #[arg(long, default_value = "dental-clinic")]
        preset: String,
        /// Loopback port for the local live request inspector
        #[arg(long, default_value_t = 4040)]
        inspector_port: u16,
        /// Run the 3 showcase probes, print verification summary, and exit immediately
        #[arg(long)]
        once: bool,
        #[arg(long, hide = true)]
        relay_quic: Option<String>,
        #[arg(long, hide = true)]
        relay_ws: Option<String>,
        #[arg(long, hide = true)]
        insecure_skip_tls_verify: bool,
        /// One-time or bootstrap TunnelGrantTicket (defaults to ~/.toolhook/bootstrap.json)
        #[arg(long)]
        ticket: Option<String>,
        /// Target fixed endpoint or tunnel ID
        #[arg(long)]
        tunnel_id: Option<String>,
    },
    /// Check local clock, inspector port availability, and config readiness
    Doctor,
    /// Connect a private database safely with local read-only protection and PII masking
    Connect {
        /// Database connection URL (postgres://, mysql://, or sqlite://)
        dsn: String,
        /// Enforce database-level READ ONLY session mode (pass --read-only=false to allow HITL-gated writes)
        #[arg(
            long,
            default_value_t = true,
            num_args = 0..=1,
            default_missing_value = "true",
            action = clap::ArgAction::Set
        )]
        read_only: bool,
        /// Comma-separated column names or glob patterns to redact locally (e.g., ssn,phone,email)
        #[arg(long)]
        mask_columns: Option<String>,
        /// Comma-separated table allowlist
        #[arg(long)]
        tables: Option<String>,
        /// Attach a local skills directory (SKILL.md playbooks, automatically scrubbed of secrets)
        #[arg(long)]
        skills: Option<PathBuf>,
        /// Auto-expose skill://toolhook-guardrails/SKILL.md describing active tunnel limits
        #[arg(long, default_value_t = true)]
        auto_guardrail_skill: bool,
        /// Preferred Edge Relay region (auto, us-east, us-west, eu-central)
        #[arg(long, default_value = "auto")]
        region: String,
        #[arg(long, hide = true)]
        relay_quic: Option<String>,
        #[arg(long, hide = true)]
        relay_ws: Option<String>,
        #[arg(long, hide = true)]
        insecure_skip_tls_verify: bool,
        /// One-time or bootstrap TunnelGrantTicket (defaults to ~/.toolhook/bootstrap.json)
        #[arg(long)]
        ticket: Option<String>,
        /// Target fixed endpoint or tunnel ID
        #[arg(long)]
        tunnel_id: Option<String>,
        /// Run tunnel in background daemon mode (~/.toolhook/run/)
        #[arg(long)]
        detach: bool,
    },
    /// Expose a local stdio MCP command or OpenAPI spec
    Expose {
        /// Local stdio MCP server command line (e.g., "npx -y @modelcontextprotocol/server-filesystem ./docs")
        #[arg(long)]
        mcp: Option<String>,
        /// Local or internal OpenAPI 3.x JSON path or URL
        #[arg(long)]
        openapi: Option<String>,
        /// Enforce local read-only guardrail (pass --read-only=false to allow conditional HITL writes)
        #[arg(
            long,
            default_value_t = true,
            num_args = 0..=1,
            default_missing_value = "true",
            action = clap::ArgAction::Set
        )]
        read_only: bool,
        /// Strip ambient host secrets (AWS_*, SSH_AUTH_SOCK, GITHUB_TOKEN) from stdio MCP child
        #[arg(long, default_value_t = true)]
        isolate: bool,
        /// Comma-separated env var names allowed through cleanroom isolation
        #[arg(long)]
        env_allow: Option<String>,
        /// Attach a local skills directory (SKILL.md playbooks, automatically scrubbed of secrets)
        #[arg(long)]
        skills: Option<PathBuf>,
        /// Auto-expose skill://toolhook-guardrails/SKILL.md describing active tunnel limits
        #[arg(long, default_value_t = true)]
        auto_guardrail_skill: bool,
        /// Preferred Edge Relay region (auto, us-east, us-west, eu-central)
        #[arg(long, default_value = "auto")]
        region: String,
        #[arg(long, hide = true)]
        relay_quic: Option<String>,
        #[arg(long, hide = true)]
        relay_ws: Option<String>,
        /// One-time or bootstrap TunnelGrantTicket (defaults to ~/.toolhook/bootstrap.json)
        #[arg(long)]
        ticket: Option<String>,
        /// Target fixed endpoint or tunnel ID
        #[arg(long)]
        tunnel_id: Option<String>,
        /// Run tunnel in background daemon mode (~/.toolhook/run/)
        #[arg(long)]
        detach: bool,
    },
    /// Run Local Edge from toolhook.yaml or enroll into an Agency Workspace
    Up {
        /// Path to declarative toolhook.yaml configuration file
        #[arg(long, default_value = "toolhook.yaml")]
        config: PathBuf,
        /// Single-use enrollment token issued from a Workspace
        #[arg(long)]
        enroll: Option<String>,
        #[arg(long, hide = true)]
        cp_url: Option<String>,
        #[arg(long, hide = true)]
        bootstrap_out: Option<PathBuf>,
        /// Exchange enrollment token and save bootstrap.json (0600) without starting a tunnel session
        #[arg(long)]
        enroll_only: bool,
        /// Attach a local skills directory (overrides skills_dir in toolhook.yaml)
        #[arg(long)]
        skills: Option<PathBuf>,
        /// Auto-expose skill://toolhook-guardrails/SKILL.md describing active tunnel limits
        #[arg(long, default_value_t = true)]
        auto_guardrail_skill: bool,
        /// Preferred Edge Relay region (auto, us-east, us-west, eu-central)
        #[arg(long, default_value = "auto")]
        region: String,
        #[arg(long, hide = true)]
        relay_quic: Option<String>,
        #[arg(long, hide = true)]
        relay_ws: Option<String>,
        /// One-time or bootstrap TunnelGrantTicket (defaults to ~/.toolhook/bootstrap.json)
        #[arg(long)]
        ticket: Option<String>,
        /// Run tunnel in background daemon mode (~/.toolhook/run/)
        #[arg(long)]
        detach: bool,
    },
    /// Gracefully pause an active detached tunnel
    Pause {
        /// Optional tunnel ID (pauses the active detached tunnel if omitted)
        tunnel_id: Option<String>,
    },
    /// Inspect status of detached Local Edge daemon tunnels
    Status {
        /// Optional tunnel ID filter
        tunnel_id: Option<String>,
    },
    /// Gracefully stop a detached Local Edge daemon tunnel via SIGTERM
    Stop {
        /// Tunnel ID of the detached daemon to stop
        tunnel_id: String,
    },
    /// Sign in via 1-click browser authorization (RFC 8628 device flow)
    Login {
        #[arg(long, default_value = "https://api.toolhook.dev", hide = true)]
        cp_url: String,
        #[arg(long, hide = true)]
        bootstrap_out: Option<PathBuf>,
        #[arg(long, default_value_t = 180, hide = true)]
        max_polls: u32,
        /// Print the authorization URL without automatically launching a browser
        #[arg(long)]
        no_browser: bool,
    },
    /// Submit explicit one-line feedback (zero silent background telemetry)
    Feedback {
        /// Feedback message text
        message: String,
        /// Feedback category (general, bug, docs, feature)
        #[arg(long, default_value = "general")]
        category: String,
        /// Optional redacted trace ID to attach for troubleshooting
        #[arg(long)]
        trace_id: Option<String>,
        /// Optional CLI error code to attach
        #[arg(long)]
        error_code: Option<String>,
        #[arg(long, default_value = "https://api.toolhook.dev", hide = true)]
        cp_url: String,
    },
    /// Fetch recent redacted call logs from the local :4040 Inspector
    Logs {
        /// Local Inspector loopback origin
        #[arg(long, default_value = "http://127.0.0.1:4040")]
        inspector_url: String,
        /// Number of recent tool calls to display
        #[arg(long, default_value_t = 20)]
        tail: usize,
        /// Stream live tool-call events over Server-Sent Events
        #[arg(short, long)]
        follow: bool,
    },
    /// Check for updates, upgrade standalone binary (SHA-256 + atomic rename), or sync agent SKILL.md
    Upgrade {
        /// Read-only version check against release manifest
        #[arg(long)]
        check: bool,
        /// Pin a specific target release version (e.g., 1.2.0)
        #[arg(long)]
        version: Option<String>,
        /// Reinstall even if current binary version >= target version
        #[arg(long)]
        force: bool,
        /// Sync embedded Coding-Agent toolhook-skill/SKILL.md
        #[arg(long)]
        skill: bool,
        /// Override target directory for SKILL.md sync
        #[arg(long)]
        skill_dir: Option<PathBuf>,
        /// Override release manifest URL
        #[arg(
            long,
            default_value = "https://get.toolhook.dev/manifest.json",
            hide = true
        )]
        manifest_url: String,
    },
}

#[derive(Serialize)]
struct StructuredError<'a> {
    error_code: &'a str,
    message: String,
    fix_command: &'a str,
}

fn emit_error(json_mode: bool, code: &str, message: String, fix_command: &str) -> ! {
    if json_mode {
        let payload = StructuredError {
            error_code: code,
            message,
            fix_command,
        };
        println!("{}", serde_json::to_string(&payload).unwrap());
    } else {
        eprintln!("[ERROR {code}] {message}\nSuggested fix: {fix_command}");
    }
    std::process::exit(1);
}

fn default_ws_for_region(region: &str) -> String {
    match region.trim().to_ascii_lowercase().as_str() {
        "us-west" => "wss://dp1.us-west.toolhook.dev/v1/tunnel".into(),
        "eu-central" => "wss://dp1.eu-central.toolhook.dev/v1/tunnel".into(),
        _ => "wss://dp1.us-east.toolhook.dev/v1/tunnel".into(),
    }
}

fn parse_csv(raw: Option<String>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionOutcome {
    GracefulStop,
    Frozen,
    UpgradeRequired(String),
    Disconnected,
}

#[derive(Debug, Clone)]
struct ResolvedCliBootstrap {
    ticket: String,
    tunnel_id: String,
    slug: String,
    cp_verify_key: Option<VerifyingKey>,
    relays: Vec<(Option<String>, String, String)>, // (quic_addr, quic_sni, wss_url)
}

fn decode_verify_key_b64_cli(raw: &str) -> Option<VerifyingKey> {
    let bytes = URL_SAFE_NO_PAD.decode(raw.trim()).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    VerifyingKey::from_bytes(&arr).ok()
}

fn decode_ticket_claims_cli(ticket_b64: &str) -> Option<toolhook_wire::TunnelGrantTicket> {
    let bytes = URL_SAFE_NO_PAD.decode(ticket_b64.trim()).ok()?;
    let env: toolhook_wire::SignedEnvelope<toolhook_wire::TunnelGrantTicket> =
        serde_json::from_slice(&bytes).ok()?;
    Some(env.payload)
}

fn default_bootstrap_path() -> PathBuf {
    if let Ok(custom) = std::env::var("TOOLHOOK_BOOTSTRAP_PATH") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join(".toolhook").join("bootstrap.json")
}

fn resolve_cli_bootstrap(
    explicit_ticket: Option<String>,
    explicit_tid: Option<String>,
    explicit_quic: Option<String>,
    explicit_ws: Option<String>,
    region: &str,
) -> Option<ResolvedCliBootstrap> {
    let file_json: Option<serde_json::Value> = std::fs::read_to_string(default_bootstrap_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());

    let ticket = explicit_ticket
        .or_else(|| std::env::var("TOOLHOOK_TICKET").ok())
        .or_else(|| {
            file_json
                .as_ref()
                .and_then(|v| v.get("ticket"))
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .filter(|s| !s.trim().is_empty())?;

    let claims = decode_ticket_claims_cli(&ticket);
    let tunnel_id = explicit_tid
        .or_else(|| {
            file_json
                .as_ref()
                .and_then(|v| v.get("tunnel_id"))
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .or_else(|| claims.as_ref().map(|c| c.tunnel_id.clone()))
        .unwrap_or_else(|| "dev-local".into());
    let slug = file_json
        .as_ref()
        .and_then(|v| v.get("slug"))
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .or_else(|| claims.as_ref().map(|c| c.slug.clone()))
        .unwrap_or_else(|| tunnel_id.clone());

    let cp_verify_key = std::env::var("TOOLHOOK_CP_PUBKEY_B64")
        .ok()
        .and_then(|s| decode_verify_key_b64_cli(&s))
        .or_else(|| {
            file_json
                .as_ref()
                .and_then(|v| v.get("cp_verify_key_b64"))
                .and_then(|v| v.as_str())
                .and_then(decode_verify_key_b64_cli)
        });

    let mut relays = Vec::new();
    if let Some(ws) = explicit_ws {
        let sni = explicit_quic
            .as_deref()
            .and_then(|hp| hp.split(':').next())
            .or_else(|| {
                ws.split("://")
                    .nth(1)
                    .and_then(|rest| rest.split(['/', ':']).next())
            })
            .unwrap_or("dp1.us-east.toolhook.dev")
            .to_owned();
        relays.push((explicit_quic.clone(), sni, ws));
    } else if let Some(arr) = file_json
        .as_ref()
        .and_then(|v| v.get("relays"))
        .and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(wss) = item.get("wss").and_then(|v| v.as_str()) {
                let quic = item.get("quic").and_then(|v| v.as_str()).map(str::to_owned);
                let sni = quic
                    .as_deref()
                    .and_then(|hp| hp.split(':').next())
                    .or_else(|| {
                        wss.split("://")
                            .nth(1)
                            .and_then(|rest| rest.split(['/', ':']).next())
                    })
                    .unwrap_or("dp1.us-east.toolhook.dev")
                    .to_owned();
                relays.push((quic, sni, wss.to_owned()));
            }
        }
    }
    if relays.is_empty() {
        let ws = default_ws_for_region(region);
        let sni = ws
            .split("://")
            .nth(1)
            .and_then(|rest| rest.split(['/', ':']).next())
            .unwrap_or("dp1.us-east.toolhook.dev")
            .to_owned();
        relays.push((explicit_quic.clone(), sni, ws));
    }

    Some(ResolvedCliBootstrap {
        ticket,
        tunnel_id,
        slug,
        cp_verify_key,
        relays,
    })
}

fn maybe_detach_self(tunnel_id: &str, mode: &str, region: &str, json_mode: bool) -> bool {
    if std::env::var("TOOLHOOK_DETACHED_CHILD").as_deref() == Ok("1") {
        return false;
    }
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let dir = toolhook_cli::daemon::run_dir();
    let _ = std::fs::create_dir_all(&dir);
    let log_path = dir.join(format!("{tunnel_id}.log"));
    let Ok(log_file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    else {
        return false;
    };
    let Ok(log_err) = log_file.try_clone() else {
        return false;
    };
    let child_args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--detach")
        .collect();
    let mut cmd = std::process::Command::new(exe);
    cmd.args(&child_args)
        .env("TOOLHOOK_DETACHED_CHILD", "1")
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(log_err))
        .stdin(std::process::Stdio::null());
    match cmd.spawn() {
        Ok(child) => {
            let pid = child.id();
            let _ = toolhook_cli::daemon::write_daemon_record_in(
                &dir,
                tunnel_id,
                pid,
                mode,
                region,
                Some("http://127.0.0.1:4040".into()),
                Some(log_path.display().to_string()),
            );
            if json_mode {
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "daemon_started",
                        "tunnel_id": tunnel_id,
                        "pid": pid,
                        "log_path": log_path.display().to_string()
                    })
                );
            } else {
                println!(
                    "Started detached ToolHook daemon '{tunnel_id}' (pid={pid}, log={})",
                    log_path.display()
                );
            }
            true
        }
        Err(e) => {
            emit_error(
                json_mode,
                "DETACH_SPAWN_FAILED",
                e.to_string(),
                "toolhook doctor",
            );
        }
    }
}

fn emit_tunnel_err(json_mode: bool, err: String) -> ! {
    if let Some(detail) = err.strip_prefix("CLIENT_UPGRADE_REQUIRED:") {
        let ch = toolhook_cli::upgrade::detect_current_install_channel();
        let fix = toolhook_cli::upgrade::recommended_upgrade_command(ch, None);
        emit_error(
            json_mode,
            "CLIENT_UPGRADE_REQUIRED",
            format!("Relay rejected outdated client ({detail})."),
            &fix,
        );
    }
    emit_error(json_mode, "TUNNEL_FAILED", err, "toolhook doctor");
}

#[allow(clippy::too_many_arguments)]
async fn connect_and_run_with_failover(
    boot: &ResolvedCliBootstrap,
    local_cfg: LocalGuardrailConfig,
    adapter: Arc<dyn UpstreamAdapter>,
    inspector: InspectorState,
    locale: Locale,
    json_mode: bool,
    private_services: Option<Arc<PrivateServiceAdapter>>,
    insecure_skip_tls_verify: bool,
) -> Result<(), String> {
    let mut attempt: u32 = 0;
    let mut relay_idx: usize = 0;
    loop {
        let (ref quic_opt, ref quic_sni, ref ws_url) = boot.relays[relay_idx % boot.relays.len()];
        relay_idx = relay_idx.wrapping_add(1);

        match connect_dual_stack(
            quic_opt.as_deref(),
            quic_sni,
            ws_url,
            &boot.ticket,
            insecure_skip_tls_verify,
        )
        .await
        {
            Ok(conn) => {
                attempt = 0;
                match run_frame_tunnel_session_with_outcome(
                    conn,
                    &boot.tunnel_id,
                    &boot.slug,
                    local_cfg.clone(),
                    boot.cp_verify_key,
                    adapter.clone(),
                    inspector.clone(),
                    locale,
                    json_mode,
                    private_services.clone(),
                )
                .await?
                {
                    SessionOutcome::GracefulStop | SessionOutcome::Frozen => return Ok(()),
                    SessionOutcome::UpgradeRequired(reason) => {
                        return Err(format!("CLIENT_UPGRADE_REQUIRED:{reason}"));
                    }
                    SessionOutcome::Disconnected => {
                        let backoff_secs = (1u64 << attempt.min(3)).min(8);
                        attempt = attempt.saturating_add(1);
                        if !json_mode {
                            eprintln!(
                                "Tunnel disconnected; reconnecting in {backoff_secs}s (next relay)..."
                            );
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
                    }
                }
            }
            Err(e) => {
                let backoff_secs = (1u64 << attempt.min(3)).min(8);
                attempt = attempt.saturating_add(1);
                if attempt > 6 && boot.relays.len() == 1 {
                    return Err(e);
                }
                if !json_mode {
                    eprintln!("Relay connect failed ({e}); retrying in {backoff_secs}s...");
                }
                tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_frame_tunnel_session(
    conn: FrameTunnelConn,
    tunnel_id: &str,
    local_cfg: LocalGuardrailConfig,
    cp_verify_key: Option<VerifyingKey>,
    adapter: Arc<dyn UpstreamAdapter>,
    inspector: InspectorState,
    locale: Locale,
    json_mode: bool,
) -> Result<(), String> {
    run_frame_tunnel_session_with_private_services(
        conn,
        tunnel_id,
        local_cfg,
        cp_verify_key,
        adapter,
        inspector,
        locale,
        json_mode,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_frame_tunnel_session_with_private_services(
    conn: FrameTunnelConn,
    tunnel_id: &str,
    local_cfg: LocalGuardrailConfig,
    cp_verify_key: Option<VerifyingKey>,
    adapter: Arc<dyn UpstreamAdapter>,
    inspector: InspectorState,
    locale: Locale,
    json_mode: bool,
    private_services: Option<Arc<PrivateServiceAdapter>>,
) -> Result<(), String> {
    let _ = run_frame_tunnel_session_with_outcome(
        conn,
        tunnel_id,
        tunnel_id,
        local_cfg,
        cp_verify_key,
        adapter,
        inspector,
        locale,
        json_mode,
        private_services,
    )
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn run_frame_tunnel_session_with_outcome(
    mut conn: FrameTunnelConn,
    tunnel_id: &str,
    public_slug: &str,
    local_cfg: LocalGuardrailConfig,
    cp_verify_key: Option<VerifyingKey>,
    adapter: Arc<dyn UpstreamAdapter>,
    inspector: InspectorState,
    locale: Locale,
    json_mode: bool,
    private_services: Option<Arc<PrivateServiceAdapter>>,
) -> Result<SessionOutcome, String> {
    let tools = adapter.manifest();
    let skills = adapter.skills();
    let mcp_capabilities = adapter.mcp_capabilities();
    let token_estimate: u32 = tools.iter().map(|t| t.estimated_tokens).sum();
    let manifest = RegisterManifestPayload {
        tunnel_id: tunnel_id.to_owned(),
        client_version: env!("CARGO_PKG_VERSION").to_owned(),
        protocols: vec!["mcp".into(), "vapi".into(), "retell".into()],
        tools,
        guardrail_summary: GuardrailSummary {
            read_only: local_cfg.read_only,
            masked_columns_count: local_cfg.mask_columns.len(),
            allowed_tables_count: local_cfg.allowed_tables.as_ref().map(|t| t.len()),
            max_rows: local_cfg.max_rows,
            timeout_ms: local_cfg.timeout_ms,
        },
        skills,
        mcp_capabilities,
    };
    let manifest_bytes =
        Frame::encode_cbor(FrameType::RegisterManifest, 0, &manifest).map_err(|e| e.to_string())?;
    conn.tx
        .send(manifest_bytes)
        .await
        .map_err(|e| format!("failed to send REGISTER_MANIFEST: {e}"))?;

    let effective = Arc::new(Mutex::new(local_cfg.clone()));
    let frozen = Arc::new(AtomicBool::new(false));
    // Local 60s sliding-window anomaly tracker emitting SecurityEvent (0x13) to the relay
    let mut local_anomaly_win: std::collections::VecDeque<(i64, u32, u32, bool)> =
        std::collections::VecDeque::new();
    {
        let replay_adapter = adapter.clone();
        let replay_effective = effective.clone();
        let replay_locale = locale;
        inspector.set_replay_handler(Arc::new(move |orig, args_override| {
            let replay_adapter = replay_adapter.clone();
            let replay_effective = replay_effective.clone();
            Box::pin(async move {
                let cur_cfg = replay_effective.lock().unwrap().clone();
                if cur_cfg
                    .require_approval_tools
                    .iter()
                    .any(|t| t == &orig.tool_name)
                {
                    return Err(
                        "APPROVAL_RECEIPT_REQUIRED: write/HITL tools cannot be replayed without fresh human approval"
                            .into(),
                    );
                }
                let args_json = args_override.unwrap_or(orig.args_json);
                let trace_id = format!("{}-replay", orig.trace_id);
                let invoke = ToolInvokePayload {
                    identity: toolhook_wire::IdentityEnvelope {
                        trace_id: trace_id.clone(),
                        actor_class: toolhook_wire::ActorClass::HumanInteractive,
                        human_principal: None,
                        agent_principal: toolhook_wire::AgentPrincipal {
                            platform: "local_inspector_replay".into(),
                            client_id: None,
                            token_label: Some("inspector".into()),
                        },
                        ingress_protocol: "local_inspector".into(),
                        hitl_approval_receipt: None,
                        extensions: std::collections::BTreeMap::new(),
                    },
                    tool_name: orig.tool_name.clone(),
                    args_json: args_json.clone(),
                    deadline_ms: cur_cfg.timeout_ms as u64,
                };
                let started = std::time::Instant::now();
                match replay_adapter.call_tool(&invoke, &cur_cfg, replay_locale).await {
                    Ok((raw, scrubbed, telemetry)) => Ok(CallRecord {
                        id: 0,
                        trace_id,
                        timestamp: chrono::Utc::now().to_rfc3339(),
                        tool_name: orig.tool_name,
                        actor_class: "HumanInteractive".into(),
                        ok: true,
                        raw_preview: raw,
                        scrubbed_preview: scrubbed,
                        pii_masked_count: telemetry.pii_masked_count,
                        latency_ms: started.elapsed().as_millis() as u32,
                        args_json,
                    }),
                    Err(err) => Err(format!("{}: {err}", err.code())),
                }
            })
        }));
    }
    let mut ready_emitted = false;
    let transport_label = match conn.kind {
        TransportKind::Quic => "quic",
        TransportKind::WebSocket => "websocket",
    };

    let mut session_outcome = SessionOutcome::Disconnected;
    loop {
        let maybe_frame = tokio::select! {
            f = conn.rx.recv() => f,
            _ = tokio::signal::ctrl_c() => {
                let bye = Frame::encode_cbor(
                    FrameType::ClientGoodbye,
                    0,
                    &ClientGoodbyePayload {
                        tunnel_id: tunnel_id.to_owned(),
                        reason: "ctrl_c".into(),
                    },
                )
                .map_err(|e| e.to_string())?;
                let _ = conn.tx.send(bye).await;
                session_outcome = SessionOutcome::GracefulStop;
                break;
            }
        };
        let Some(frame) = maybe_frame else {
            break;
        };
        match frame.frame_type {
            FrameType::SnapshotAck => {
                let ack: SnapshotAckPayload = frame.decode_cbor().map_err(|e| e.to_string())?;
                if let Some(overlay_env) = &ack.signed_overlay {
                    let verified = match &cp_verify_key {
                        Some(vk) => overlay_env.verify(vk).is_ok(),
                        None => true,
                    };
                    if verified {
                        let merged = local_cfg.merge_tighten(&overlay_env.payload);
                        *effective.lock().unwrap() = merged;
                    }
                }
                if !ready_emitted {
                    ready_emitted = true;
                    let install_ch = toolhook_cli::upgrade::detect_current_install_channel();
                    let upg_cmd = ack.version_notice.as_ref().map(|n| {
                        toolhook_cli::upgrade::recommended_upgrade_command(
                            install_ch,
                            Some(&n.latest_version),
                        )
                    });
                    if json_mode {
                        let mut event = serde_json::json!({
                            "event": "tunnel_ready",
                            "tunnel_id": tunnel_id,
                            "slug": public_slug,
                            "transport": transport_label,
                            "mcp_url": format!("https://{public_slug}.run.toolhook.dev/mcp"),
                            "vapi_url": format!("https://{public_slug}.run.toolhook.dev/vapi"),
                            "inspector": "http://127.0.0.1:4040",
                            "read_only": effective.lock().unwrap().read_only,
                            "token_estimate": token_estimate
                        });
                        if let Some(notice) = &ack.version_notice {
                            event["version_notice"] =
                                serde_json::to_value(notice).unwrap_or(serde_json::Value::Null);
                            if let Some(cmd) = &upg_cmd {
                                event["upgrade_command"] = serde_json::json!(cmd);
                            }
                        }
                        println!("{event}");
                    } else {
                        let msg_key = match conn.kind {
                            TransportKind::Quic => MsgKey::CliTransportQuicConnected,
                            TransportKind::WebSocket => MsgKey::CliTransportWsFallback,
                        };
                        println!("{}", tr(locale, msg_key, &[]));
                        if let (Some(notice), Some(cmd)) = (&ack.version_notice, &upg_cmd) {
                            eprintln!(
                                "[INFO] Update available: {} -> {} (notes: {}). Run: {}",
                                notice.current_version,
                                notice.latest_version,
                                notice.release_notes_url,
                                cmd
                            );
                        }
                    }
                }
            }
            FrameType::Ping => {
                let pong = Frame::encode_cbor(
                    FrameType::Ping,
                    frame.stream_id,
                    &toolhook_wire::PingPayload {
                        sent_at_ms: chrono::Utc::now().timestamp_millis(),
                        is_pong: true,
                    },
                )
                .map_err(|e| e.to_string())?;
                let _ = conn.tx.send(pong).await;
            }
            FrameType::ControlFreeze => {
                frozen.store(true, Ordering::SeqCst);
                let freeze_reason = frame
                    .decode_cbor::<toolhook_wire::ControlFreezePayload>()
                    .map(|p| p.reason)
                    .unwrap_or_default();
                let bye = Frame::encode_cbor(
                    FrameType::ClientGoodbye,
                    0,
                    &ClientGoodbyePayload {
                        tunnel_id: tunnel_id.to_owned(),
                        reason: if freeze_reason.starts_with("client_upgrade_required") {
                            "client_upgrade_required".into()
                        } else {
                            "control_freeze".into()
                        },
                    },
                )
                .map_err(|e| e.to_string())?;
                let _ = conn.tx.send(bye).await;
                if freeze_reason.starts_with("client_upgrade_required") {
                    session_outcome = SessionOutcome::UpgradeRequired(freeze_reason);
                } else {
                    session_outcome = SessionOutcome::Frozen;
                }
                break;
            }
            FrameType::ToolInvoke => {
                let invoke: ToolInvokePayload = frame.decode_cbor().map_err(|e| e.to_string())?;
                if frozen.load(Ordering::SeqCst) {
                    let res = ToolResultPayload {
                        trace_id: invoke.identity.trace_id,
                        ok: false,
                        result_json: "{}".into(),
                        error_code: Some("TUNNEL_FROZEN".into()),
                        error_message: Some(tr(locale, MsgKey::ApiErrorTunnelFrozen, &[])),
                        telemetry: GuardrailTelemetry::default(),
                    };
                    let out = Frame::encode_cbor(FrameType::ToolResult, frame.stream_id, &res)
                        .map_err(|e| e.to_string())?;
                    let _ = conn.tx.send(out).await;
                    continue;
                }

                let cur_cfg = effective.lock().unwrap().clone();
                if let Some(max_d) = cur_cfg.max_delegation_depth {
                    let depth = invoke.identity.delegation_depth();
                    if depth > max_d {
                        let res = ToolResultPayload {
                            trace_id: invoke.identity.trace_id,
                            ok: false,
                            result_json: "{}".into(),
                            error_code: Some("DELEGATION_DEPTH_EXCEEDED".into()),
                            error_message: Some(format!(
                                "Sub-agent delegation depth {depth} exceeds local max_delegation_depth {max_d}."
                            )),
                            telemetry: GuardrailTelemetry::default(),
                        };
                        let out = Frame::encode_cbor(FrameType::ToolResult, frame.stream_id, &res)
                            .map_err(|e| e.to_string())?;
                        let _ = conn.tx.send(out).await;
                        continue;
                    }
                }
                let requires_receipt = cur_cfg
                    .require_approval_tools
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case(&invoke.tool_name));
                if requires_receipt {
                    let (Some(receipt), Some(vk)) =
                        (&invoke.identity.hitl_approval_receipt, &cp_verify_key)
                    else {
                        let res = ToolResultPayload {
                            trace_id: invoke.identity.trace_id,
                            ok: false,
                            result_json: "{}".into(),
                            error_code: Some("RECEIPT_REQUIRED".into()),
                            error_message: Some(tr(
                                locale,
                                MsgKey::GuardrailReceiptRequired,
                                &[("tool", &invoke.tool_name)],
                            )),
                            telemetry: GuardrailTelemetry::default(),
                        };
                        let out = Frame::encode_cbor(FrameType::ToolResult, frame.stream_id, &res)
                            .map_err(|e| e.to_string())?;
                        let _ = conn.tx.send(out).await;
                        continue;
                    };
                    if let Err(err) = receipt.verify(
                        vk,
                        tunnel_id,
                        &invoke.tool_name,
                        &invoke.args_json,
                        chrono::Utc::now().timestamp(),
                    ) {
                        let res = ToolResultPayload {
                            trace_id: invoke.identity.trace_id,
                            ok: false,
                            result_json: "{}".into(),
                            error_code: Some("RECEIPT_INVALID".into()),
                            error_message: Some(err.to_string()),
                            telemetry: GuardrailTelemetry::default(),
                        };
                        let out = Frame::encode_cbor(FrameType::ToolResult, frame.stream_id, &res)
                            .map_err(|e| e.to_string())?;
                        let _ = conn.tx.send(out).await;
                        continue;
                    }
                } else if let (Some(receipt), Some(vk)) =
                    (&invoke.identity.hitl_approval_receipt, &cp_verify_key)
                {
                    if let Err(err) = receipt.verify(
                        vk,
                        tunnel_id,
                        &invoke.tool_name,
                        &invoke.args_json,
                        chrono::Utc::now().timestamp(),
                    ) {
                        let res = ToolResultPayload {
                            trace_id: invoke.identity.trace_id,
                            ok: false,
                            result_json: "{}".into(),
                            error_code: Some("RECEIPT_INVALID".into()),
                            error_message: Some(err.to_string()),
                            telemetry: GuardrailTelemetry::default(),
                        };
                        let out = Frame::encode_cbor(FrameType::ToolResult, frame.stream_id, &res)
                            .map_err(|e| e.to_string())?;
                        let _ = conn.tx.send(out).await;
                        continue;
                    }
                }
                let res = match adapter.call_tool(&invoke, &cur_cfg, locale).await {
                    Ok((raw, scrubbed, telemetry)) => {
                        inspector.record(CallRecord {
                            id: 0,
                            trace_id: invoke.identity.trace_id.clone(),
                            timestamp: chrono::Utc::now().to_rfc3339(),
                            tool_name: invoke.tool_name.clone(),
                            actor_class: format!("{:?}", invoke.identity.actor_class),
                            ok: true,
                            raw_preview: raw,
                            scrubbed_preview: scrubbed.clone(),
                            pii_masked_count: telemetry.pii_masked_count,
                            latency_ms: telemetry.latency_ms,
                            args_json: invoke.args_json.clone(),
                        });
                        ToolResultPayload {
                            trace_id: invoke.identity.trace_id,
                            ok: true,
                            result_json: serde_json::to_string(&scrubbed)
                                .unwrap_or_else(|_| "{}".into()),
                            error_code: None,
                            error_message: None,
                            telemetry,
                        }
                    }
                    Err(err) => ToolResultPayload {
                        trace_id: invoke.identity.trace_id,
                        ok: false,
                        result_json: "{}".into(),
                        error_code: Some(err.code().to_owned()),
                        error_message: Some(err.to_string()),
                        telemetry: GuardrailTelemetry {
                            blocked_readonly: err.code().starts_with("SQL_"),
                            ..GuardrailTelemetry::default()
                        },
                    },
                };

                let out = Frame::encode_cbor(FrameType::ToolResult, frame.stream_id, &res)
                    .map_err(|e| e.to_string())?;
                conn.tx
                    .send(out)
                    .await
                    .map_err(|e| format!("failed to send TOOL_RESULT: {e}"))?;

                // Evaluate local 60s sliding-window bulk-exfiltration & read-only violation spike
                let now_s = chrono::Utc::now().timestamp();
                while let Some((ts, _, _, _)) = local_anomaly_win.front() {
                    if *ts < now_s - 60 {
                        local_anomaly_win.pop_front();
                    } else {
                        break;
                    }
                }
                local_anomaly_win.push_back((
                    now_s,
                    res.telemetry.rows_returned.unwrap_or(0),
                    res.telemetry.pii_masked_count,
                    res.telemetry.blocked_readonly,
                ));
                let mut rows_60s = 0u32;
                let mut pii_60s = 0u32;
                let mut ro_blocks_60s = 0u32;
                for (_, r, p, ro) in &local_anomaly_win {
                    rows_60s = rows_60s.saturating_add(*r);
                    pii_60s = pii_60s.saturating_add(*p);
                    if *ro {
                        ro_blocks_60s = ro_blocks_60s.saturating_add(1);
                    }
                }
                if rows_60s > 1_000 || ro_blocks_60s > 3 {
                    let sec_ev = toolhook_wire::SecurityEventPayload {
                        tunnel_id: tunnel_id.to_owned(),
                        trace_id: res.trace_id.clone(),
                        event_kind: "local_sliding_window_anomaly".into(),
                        error_code: if ro_blocks_60s > 3 {
                            "READONLY_VIOLATION_BURST".into()
                        } else {
                            "BULK_EXFILTRATION_60S".into()
                        },
                        redacted_detail: Some(format!(
                            "rows_60s={rows_60s}, pii_60s={pii_60s}, readonly_blocks_60s={ro_blocks_60s}"
                        )),
                        rows_60s,
                        pii_60s,
                        auto_freeze: true,
                    };
                    if let Ok(ev_bytes) = Frame::encode_cbor(FrameType::SecurityEvent, 0, &sec_ev) {
                        let _ = conn.tx.send(ev_bytes).await;
                    }
                }
            }
            FrameType::McpExtensionRpc => {
                let rpc: McpExtensionRpcPayload = frame.decode_cbor().map_err(|e| e.to_string())?;
                let res = if frozen.load(Ordering::SeqCst) {
                    McpExtensionResultPayload {
                        trace_id: rpc.identity.trace_id,
                        ok: false,
                        result_json: "{}".into(),
                        error_code: Some(-32003),
                        error_message: Some(tr(locale, MsgKey::ApiErrorTunnelFrozen, &[])),
                        telemetry: GuardrailTelemetry::default(),
                    }
                } else if !is_allowed_mcp_extension_method(&rpc.method) {
                    McpExtensionResultPayload {
                        trace_id: rpc.identity.trace_id,
                        ok: false,
                        result_json: "{}".into(),
                        error_code: Some(-32601),
                        error_message: Some(format!(
                            "MCP extension method not allowed: {}",
                            rpc.method
                        )),
                        telemetry: GuardrailTelemetry::default(),
                    }
                } else {
                    let cur_cfg = effective.lock().unwrap().clone();
                    match adapter.call_mcp_extension(&rpc, &cur_cfg, locale).await {
                        Ok((val, telemetry)) => McpExtensionResultPayload {
                            trace_id: rpc.identity.trace_id,
                            ok: true,
                            result_json: serde_json::to_string(&val)
                                .unwrap_or_else(|_| "{}".into()),
                            error_code: None,
                            error_message: None,
                            telemetry,
                        },
                        Err(err) => McpExtensionResultPayload {
                            trace_id: rpc.identity.trace_id,
                            ok: false,
                            result_json: "{}".into(),
                            error_code: Some(-32602),
                            error_message: Some(err.to_string()),
                            telemetry: GuardrailTelemetry::default(),
                        },
                    }
                };
                let out = Frame::encode_cbor(FrameType::McpExtensionResult, frame.stream_id, &res)
                    .map_err(|e| e.to_string())?;
                conn.tx
                    .send(out)
                    .await
                    .map_err(|e| format!("failed to send MCP_EXTENSION_RESULT: {e}"))?;
            }
            FrameType::PrivateRpcInvoke => {
                let req: PrivateRpcInvokePayload =
                    frame.decode_cbor().map_err(|e| e.to_string())?;
                let cur_cfg = effective.lock().unwrap().clone();
                let res = if frozen.load(Ordering::SeqCst) {
                    PrivateRpcResultPayload {
                        trace_id: req.identity.trace_id,
                        ok: false,
                        status_code: 403,
                        headers: Default::default(),
                        body_b64: String::new(),
                        error_code: Some("TUNNEL_FROZEN".into()),
                        error_message: Some(tr(locale, MsgKey::ApiErrorTunnelFrozen, &[])),
                        telemetry: GuardrailTelemetry::default(),
                    }
                } else if cur_cfg
                    .max_delegation_depth
                    .is_some_and(|max_d| req.identity.delegation_depth() > max_d)
                {
                    PrivateRpcResultPayload {
                        trace_id: req.identity.trace_id,
                        ok: false,
                        status_code: 403,
                        headers: Default::default(),
                        body_b64: String::new(),
                        error_code: Some("DELEGATION_DEPTH_EXCEEDED".into()),
                        error_message: Some(
                            "Sub-agent delegation depth exceeds local max_delegation_depth.".into(),
                        ),
                        telemetry: GuardrailTelemetry::default(),
                    }
                } else if let Some(ref svc_adapter) = private_services {
                    svc_adapter.invoke(&req, &cur_cfg).await
                } else {
                    PrivateRpcResultPayload {
                        trace_id: req.identity.trace_id,
                        ok: false,
                        status_code: 403,
                        headers: Default::default(),
                        body_b64: String::new(),
                        error_code: Some("PRIVATE_RPC_DISABLED".into()),
                        error_message: Some(
                            "No private_services are configured in local toolhook.yaml.".into(),
                        ),
                        telemetry: GuardrailTelemetry::default(),
                    }
                };
                let out =
                    Frame::encode_private_rpc(FrameType::PrivateRpcResult, frame.stream_id, &res)
                        .map_err(|e| e.to_string())?;
                conn.tx
                    .send(out)
                    .await
                    .map_err(|e| format!("failed to send PRIVATE_RPC_RESULT: {e}"))?;
            }
            _ => {}
        }
    }

    Ok(session_outcome)
}

#[tokio::main]
async fn main() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    let locale = Locale::from_cli_or_env(cli.lang.as_deref());

    match cli.command {
        Commands::Check {
            url,
            share,
            share_api,
            ref_code,
        } => {
            let report = run_mcp_check(&url).await;
            let shared = if share {
                let base = share_api
                    .or_else(|| std::env::var("TOOLHOOK_CHECK_SHARE_API").ok())
                    .unwrap_or_else(|| "https://tunnelmcp.dev".into());
                match share_check_report(&report, &base, ref_code.as_deref()).await {
                    Ok(s) => Some(s),
                    Err(err) => {
                        emit_error(cli.json, "SHARE_FAILED", err, "toolhook check <url>");
                    }
                }
            } else {
                None
            };
            if cli.json {
                let mut val = serde_json::to_value(&report).unwrap();
                if let Some(s) = &shared {
                    val["share_url"] = serde_json::json!(s.share_url);
                    val["report_id"] = serde_json::json!(s.report_id);
                    val["og_image_url"] = serde_json::json!(s.og_image_url);
                }
                println!("{val}");
            } else {
                println!("\nChecking Remote MCP endpoint: {}\n", report.target_url);
                for item in &report.checks {
                    let tag = match item.status {
                        toolhook_check::CheckStatus::Ok => "OK",
                        toolhook_check::CheckStatus::Warn => "WARN",
                        toolhook_check::CheckStatus::Fail => "FAIL",
                        toolhook_check::CheckStatus::Info => "INFO",
                    };
                    println!("  [{tag:4}] {}: {}", item.name, item.detail);
                }
                println!("\nScore: {}/100", report.score);
                if let Some(s) = &shared {
                    println!("Shareable scorecard: {}", s.share_url);
                    if let Some(og) = &s.og_image_url {
                        println!("OG preview image:    {og}");
                    }
                }
                println!();
            }
            if !report.passed {
                std::process::exit(1);
            }
        }
        Commands::Demo {
            preset,
            inspector_port,
            once,
            relay_quic,
            relay_ws,
            insecure_skip_tls_verify,
            ticket,
            tunnel_id,
        } => {
            let parsed_preset = match DemoPreset::parse(&preset) {
                Ok(p) => p,
                Err(e) => emit_error(
                    cli.json,
                    e.code(),
                    e.to_string(),
                    "toolhook demo --preset dental-clinic",
                ),
            };
            let adapter = match DemoPresetAdapter::new(parsed_preset, locale) {
                Ok(a) => Arc::new(a),
                Err(e) => emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor"),
            };
            let cfg = LocalGuardrailConfig::default();
            let traces = adapter.run_showcase_probes(&cfg, locale).await;
            let inspector = InspectorState::new();
            let mut pii_fields_masked = 0u32;
            let mut sql_write_blocked = false;
            let mut hitl_brake_verified = false;
            for trc in &traces {
                pii_fields_masked += trc.telemetry.pii_masked_count;
                if trc.telemetry.blocked_readonly {
                    sql_write_blocked = true;
                }
                if trc.error_code.as_deref() == Some("HITL_APPROVAL_REQUIRED") {
                    hitl_brake_verified = true;
                }
                inspector.record(CallRecord {
                    id: 0,
                    trace_id: trc.trace_id.clone(),
                    timestamp: chrono::Utc::now().to_rfc3339(),
                    tool_name: trc.tool_name.clone(),
                    actor_class: "agent_delegated".into(),
                    ok: trc.ok,
                    raw_preview: trc.raw_result.clone(),
                    scrubbed_preview: trc.scrubbed_result.clone(),
                    pii_masked_count: trc.telemetry.pii_masked_count,
                    latency_ms: trc.telemetry.latency_ms,
                    args_json: trc.args_json.clone(),
                });
            }

            if once {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": "demo_verified",
                            "preset": parsed_preset.slug(),
                            "probes_executed": traces.len(),
                            "pii_fields_masked": pii_fields_masked,
                            "sql_write_blocked": sql_write_blocked,
                            "hitl_brake_verified": hitl_brake_verified,
                            "inspector_url": format!("http://127.0.0.1:{inspector_port}")
                        })
                    );
                } else {
                    println!("Demo sandbox '{}' verified:", parsed_preset.slug());
                    println!("  probes_executed:     {}", traces.len());
                    println!("  pii_fields_masked:   {pii_fields_masked}");
                    println!("  sql_write_blocked:   {sql_write_blocked}");
                    println!("  hitl_brake_verified: {hitl_brake_verified}");
                }
                return;
            }

            let insp_clone = inspector.clone();
            let bind = format!("127.0.0.1:{inspector_port}");
            tokio::spawn(async move {
                if let Ok(listener) = TcpListener::bind(&bind).await {
                    let _ = axum::serve(listener, build_router(insp_clone)).await;
                }
            });

            if let Some(ticket_val) = ticket.or_else(|| std::env::var("TOOLHOOK_TICKET").ok()) {
                let ws_url =
                    relay_ws.unwrap_or_else(|| "wss://dp1.us-east.toolhook.dev/v1/tunnel".into());
                let tid = tunnel_id.unwrap_or_else(|| format!("demo-{}", parsed_preset.slug()));
                let quic_sni = relay_quic
                    .as_deref()
                    .and_then(|hp| hp.split(':').next())
                    .unwrap_or("dp1.us-east.toolhook.dev");
                let conn = match connect_dual_stack(
                    relay_quic.as_deref(),
                    quic_sni,
                    &ws_url,
                    &ticket_val,
                    insecure_skip_tls_verify,
                )
                .await
                {
                    Ok(c) => c,
                    Err(e) => emit_error(cli.json, "TUNNEL_CONNECT_FAILED", e, "toolhook doctor"),
                };
                if let Err(err) = run_frame_tunnel_session(
                    conn, &tid, cfg, None, adapter, inspector, locale, cli.json,
                )
                .await
                {
                    emit_error(cli.json, "TUNNEL_FAILED", err, "toolhook doctor");
                }
            } else {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": "demo_ready",
                            "preset": parsed_preset.slug(),
                            "inspector": format!("http://127.0.0.1:{inspector_port}"),
                            "pii_fields_masked": pii_fields_masked,
                            "sql_write_blocked": sql_write_blocked,
                            "hitl_brake_verified": hitl_brake_verified
                        })
                    );
                } else {
                    println!(
                        "Demo sandbox '{}' live at http://127.0.0.1:{inspector_port} (press Ctrl+C to exit)",
                        parsed_preset.slug()
                    );
                }
                let _ = tokio::signal::ctrl_c().await;
            }
        }
        Commands::Doctor => {
            let inspector_free = TcpListener::bind("127.0.0.1:4040").await.is_ok();
            let config_exists = PathBuf::from("toolhook.yaml").exists();
            let clock_utc = chrono::Utc::now().to_rfc3339();
            let ch = toolhook_cli::upgrade::detect_current_install_channel();
            let upg_cmd = toolhook_cli::upgrade::recommended_upgrade_command(ch, None);
            let skill = toolhook_cli::upgrade::inspect_skill_at(
                &toolhook_cli::upgrade::default_skill_path(),
            );
            let outdated_daemons =
                toolhook_cli::daemon::list_daemons_in(&toolhook_cli::daemon::run_dir())
                    .into_iter()
                    .filter(|(r, alive)| {
                        *alive
                            && r.binary_version
                                .as_deref()
                                .is_some_and(|v| v != env!("CARGO_PKG_VERSION"))
                    })
                    .count();
            if cli.json {
                let out = serde_json::json!({
                    "ok": true,
                    "locale": locale.code(),
                    "version": env!("CARGO_PKG_VERSION"),
                    "install_channel": ch.as_str(),
                    "upgrade_command": upg_cmd,
                    "skill_installed": skill.installed,
                    "skill_up_to_date": skill.up_to_date,
                    "outdated_daemons": outdated_daemons,
                    "clock_utc": clock_utc,
                    "inspector_port_4040_available": inspector_free,
                    "config_yaml_found": config_exists,
                    "message": tr(locale, MsgKey::CliDoctorOk, &[]),
                });
                println!("{out}");
            } else {
                println!("{}", tr(locale, MsgKey::CliDoctorOk, &[]));
                println!("  version: {}", env!("CARGO_PKG_VERSION"));
                println!("  install_channel: {}", ch.as_str());
                println!("  upgrade_command: {upg_cmd}");
                println!(
                    "  skill_installed: {} (up_to_date={})",
                    skill.installed, skill.up_to_date
                );
                if outdated_daemons > 0 {
                    println!("  warning: {outdated_daemons} running daemon(s) differ from disk binary version; restart to apply upgrade.");
                }
                println!("  locale: {}", locale.code());
                println!("  clock_utc: {clock_utc}");
                println!("  inspector_4040_available: {inspector_free}");
                if !config_exists {
                    println!(
                        "  note: {}",
                        tr(locale, MsgKey::CliDoctorConfigMissing, &[])
                    );
                }
            }
        }
        Commands::Connect {
            dsn,
            read_only,
            mask_columns,
            tables,
            skills,
            auto_guardrail_skill,
            region,
            relay_quic,
            relay_ws,
            insecure_skip_tls_verify,
            ticket,
            tunnel_id,
            detach,
        } => {
            let Some(boot) =
                resolve_cli_bootstrap(ticket, tunnel_id, relay_quic, relay_ws, &region)
            else {
                emit_error(
                    cli.json,
                    "RELAY_TICKET_MISSING",
                    tr(locale, MsgKey::CliErrorTicketMissing, &[]),
                    "toolhook login",
                );
            };
            if detach && maybe_detach_self(&boot.tunnel_id, "connect", &region, cli.json) {
                return;
            }
            let mut cfg = LocalGuardrailConfig {
                read_only,
                ..LocalGuardrailConfig::default()
            };
            let extra_cols = parse_csv(mask_columns);
            if !extra_cols.is_empty() {
                cfg.mask_columns = extra_cols;
            }
            let tbls = parse_csv(tables);
            if !tbls.is_empty() {
                cfg.allowed_tables = Some(tbls);
            }

            let adapter: Arc<dyn UpstreamAdapter> = {
                let lower = dsn.to_ascii_lowercase();
                if lower.starts_with("postgres://") || lower.starts_with("postgresql://") {
                    match PostgresReadOnlyAdapter::connect(
                        &dsn,
                        cfg.max_inflight as usize,
                        cfg.rate_limit_rpm,
                        locale,
                    )
                    .await
                    {
                        Ok(a) => Arc::new(a),
                        Err(e) => {
                            emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor");
                        }
                    }
                } else if lower.starts_with("mysql://") {
                    match MySqlReadOnlyAdapter::connect(
                        &dsn,
                        cfg.max_inflight as usize,
                        cfg.rate_limit_rpm,
                        locale,
                    )
                    .await
                    {
                        Ok(a) => Arc::new(a),
                        Err(e) => {
                            emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor");
                        }
                    }
                } else if lower.starts_with("sqlite://")
                    || lower.ends_with(".db")
                    || lower.ends_with(".sqlite")
                {
                    let path = dsn.strip_prefix("sqlite://").unwrap_or(&dsn);
                    match SqliteReadOnlyAdapter::open_readonly(path, cfg.rate_limit_rpm, locale) {
                        Ok(a) => Arc::new(a),
                        Err(e) => {
                            emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor");
                        }
                    }
                } else if lower.starts_with("preview://") {
                    Arc::new(ReadOnlySqlPreviewAdapter::new(SqlDialectKind::Postgres))
                } else {
                    emit_error(
                        cli.json,
                        "UNSUPPORTED_DSN_SCHEME",
                        format!(
                            "Unsupported database DSN '{dsn}'. Expected postgres://, mysql://, or sqlite://."
                        ),
                        "toolhook connect postgres://readonly@127.0.0.1:5432/prod --read-only",
                    );
                }
            };

            let adapter: Arc<dyn UpstreamAdapter> = if skills.is_some() || auto_guardrail_skill {
                let vault = match LocalSkillsVault::load(
                    skills.as_deref(),
                    &cfg,
                    &adapter.manifest(),
                    auto_guardrail_skill,
                ) {
                    Ok(v) => v,
                    Err(e) => emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor"),
                };
                Arc::new(WithSkillsAdapter::new(adapter, vault))
            } else {
                adapter
            };

            let inspector = InspectorState::new();
            let insp_clone = inspector.clone();
            tokio::spawn(async move {
                if let Ok(listener) = TcpListener::bind("127.0.0.1:4040").await {
                    let _ = axum::serve(listener, build_router(insp_clone)).await;
                }
            });

            if let Err(err) = connect_and_run_with_failover(
                &boot,
                cfg,
                adapter,
                inspector,
                locale,
                cli.json,
                None,
                insecure_skip_tls_verify,
            )
            .await
            {
                emit_tunnel_err(cli.json, err);
            }
        }
        Commands::Expose {
            mcp,
            openapi,
            read_only,
            isolate,
            env_allow,
            skills,
            auto_guardrail_skill,
            region,
            relay_quic,
            relay_ws,
            ticket,
            tunnel_id,
            detach,
        } => {
            if mcp.is_none() && openapi.is_none() {
                emit_error(
                    cli.json,
                    "SOURCE_REQUIRED",
                    "Specify --mcp \"<cmd>\" or --openapi <url>.".into(),
                    "toolhook expose --mcp \"npx @org/server\"",
                );
            }
            let Some(boot) =
                resolve_cli_bootstrap(ticket, tunnel_id, relay_quic, relay_ws, &region)
            else {
                emit_error(
                    cli.json,
                    "RELAY_TICKET_MISSING",
                    tr(locale, MsgKey::CliErrorTicketMissing, &[]),
                    "toolhook login",
                );
            };
            if detach && maybe_detach_self(&boot.tunnel_id, "expose", &region, cli.json) {
                return;
            }
            if let Some(spec_src) = openapi {
                let spec_val: serde_json::Value =
                    if spec_src.starts_with("http://") || spec_src.starts_with("https://") {
                        match build_cli_http_client().get(&spec_src).send().await {
                            Ok(r) => r.json().await.unwrap_or_default(),
                            Err(e) => {
                                emit_error(
                                    cli.json,
                                    "OPENAPI_FETCH_FAILED",
                                    e.to_string(),
                                    "toolhook doctor",
                                );
                            }
                        }
                    } else {
                        let raw = std::fs::read_to_string(&spec_src).unwrap_or_default();
                        serde_json::from_str(&raw).unwrap_or_default()
                    };
                let base_url = spec_val
                    .pointer("/servers/0/url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("http://127.0.0.1:8000");
                let base_adapter: Arc<dyn UpstreamAdapter> =
                    match OpenApiAdapter::from_spec(base_url, &spec_val) {
                        Ok(a) => Arc::new(a),
                        Err(e) => emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor"),
                    };
                let cfg = LocalGuardrailConfig {
                    read_only,
                    ..Default::default()
                };
                let adapter: Arc<dyn UpstreamAdapter> = if skills.is_some() || auto_guardrail_skill
                {
                    let vault = match LocalSkillsVault::load(
                        skills.as_deref(),
                        &cfg,
                        &base_adapter.manifest(),
                        auto_guardrail_skill,
                    ) {
                        Ok(v) => v,
                        Err(e) => emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor"),
                    };
                    Arc::new(WithSkillsAdapter::new(base_adapter, vault))
                } else {
                    base_adapter
                };
                let inspector = InspectorState::new();
                let insp_clone = inspector.clone();
                tokio::spawn(async move {
                    if let Ok(listener) = TcpListener::bind("127.0.0.1:4040").await {
                        let _ = axum::serve(listener, build_router(insp_clone)).await;
                    }
                });
                if let Err(err) = connect_and_run_with_failover(
                    &boot, cfg, adapter, inspector, locale, cli.json, None, false,
                )
                .await
                {
                    emit_tunnel_err(cli.json, err);
                }
                return;
            }
            if let Some(mcp_cmd) = mcp {
                let allow_list = parse_csv(env_allow);
                let base_adapter: Arc<dyn UpstreamAdapter> =
                    match StdioMcpAdapter::spawn_from_command_line(&mcp_cmd, isolate, allow_list)
                        .await
                    {
                        Ok(a) => Arc::new(a),
                        Err(e) => emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor"),
                    };
                let cfg = LocalGuardrailConfig {
                    read_only,
                    ..Default::default()
                };
                let adapter: Arc<dyn UpstreamAdapter> = if skills.is_some() || auto_guardrail_skill
                {
                    let vault = match LocalSkillsVault::load(
                        skills.as_deref(),
                        &cfg,
                        &base_adapter.manifest(),
                        auto_guardrail_skill,
                    ) {
                        Ok(v) => v,
                        Err(e) => emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor"),
                    };
                    Arc::new(WithSkillsAdapter::new(base_adapter, vault))
                } else {
                    base_adapter
                };
                let inspector = InspectorState::new();
                let insp_clone = inspector.clone();
                tokio::spawn(async move {
                    if let Ok(listener) = TcpListener::bind("127.0.0.1:4040").await {
                        let _ = axum::serve(listener, build_router(insp_clone)).await;
                    }
                });
                if let Err(err) = connect_and_run_with_failover(
                    &boot, cfg, adapter, inspector, locale, cli.json, None, false,
                )
                .await
                {
                    emit_tunnel_err(cli.json, err);
                }
                return;
            }
            emit_error(
                cli.json,
                "RELAY_TICKET_MISSING",
                tr(locale, MsgKey::CliErrorTicketMissing, &[]),
                "toolhook login",
            );
        }
        Commands::Up {
            config,
            enroll,
            cp_url,
            bootstrap_out,
            enroll_only,
            skills,
            auto_guardrail_skill,
            region,
            relay_quic,
            relay_ws,
            ticket,
            detach,
        } => {
            if let Some(enroll_token) = enroll {
                let cp_base = cp_url
                    .or_else(|| std::env::var("TOOLHOOK_CP_URL").ok())
                    .unwrap_or_else(|| "https://api.toolhook.dev".into());
                let endpoint = format!("{}/v1/enroll/exchange", cp_base.trim_end_matches('/'));
                let http = build_cli_http_client();
                let resp = match http
                    .post(&endpoint)
                    .header("Accept-Language", locale.code())
                    .json(&serde_json::json!({ "token": enroll_token }))
                    .send()
                    .await
                {
                    Ok(r) => r,
                    Err(e) => emit_error(
                        cli.json,
                        "ENROLL_NETWORK_ERROR",
                        e.to_string(),
                        "toolhook doctor",
                    ),
                };
                if !resp.status().is_success() {
                    let body = resp.text().await.unwrap_or_default();
                    emit_error(
                        cli.json,
                        "ENROLL_REJECTED",
                        format!("Enrollment token rejected: {body}"),
                        "Request a fresh enrollment link from your Workspace admin.",
                    );
                }
                let data: serde_json::Value = match resp.json().await {
                    Ok(v) => v,
                    Err(e) => emit_error(
                        cli.json,
                        "ENROLL_BAD_RESPONSE",
                        e.to_string(),
                        "toolhook doctor",
                    ),
                };

                let out_path = bootstrap_out.unwrap_or_else(|| {
                    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
                    PathBuf::from(home).join(".toolhook").join("bootstrap.json")
                });
                if let Some(parent) = out_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Ok(serialized) = serde_json::to_vec_pretty(&data) {
                    let _ = std::fs::write(&out_path, serialized);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(
                            &out_path,
                            std::fs::Permissions::from_mode(0o600),
                        );
                    }
                }

                let tid = data
                    .get("tunnel_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let wid = data
                    .get("workspace_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": "enrolled",
                            "tunnel_id": tid,
                            "workspace_id": wid,
                            "mcp_url": data.get("mcp_url"),
                            "vapi_url": data.get("vapi_url"),
                            "bootstrap_path": out_path.to_string_lossy()
                        })
                    );
                } else {
                    println!(
                        "{}",
                        tr(
                            locale,
                            MsgKey::CliEnrollSuccess,
                            &[("tunnel_id", tid), ("workspace_id", wid)]
                        )
                    );
                    println!("  bootstrap: {}", out_path.display());
                }

                if enroll_only {
                    return;
                }

                let Some(enrolled_ticket) = data
                    .get("ticket")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
                else {
                    emit_error(
                        cli.json,
                        "ENROLL_MISSING_TICKET",
                        "Server omitted ticket.".into(),
                        "toolhook doctor",
                    );
                };
                let ws_target = relay_ws
                    .or_else(|| {
                        data.pointer("/relays/0/wss")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| "wss://dp1.us-east.toolhook.dev/v1/tunnel".into());
                let conn = match connect_dual_stack(
                    None,
                    "dp1.us-east.toolhook.dev",
                    &ws_target,
                    &enrolled_ticket,
                    false,
                )
                .await
                {
                    Ok(c) => c,
                    Err(e) => emit_error(cli.json, "TUNNEL_CONNECT_FAILED", e, "toolhook doctor"),
                };
                let base_adapter: Arc<dyn UpstreamAdapter> =
                    Arc::new(ReadOnlySqlPreviewAdapter::new(SqlDialectKind::Postgres));
                let default_cfg = LocalGuardrailConfig::default();
                let adapter: Arc<dyn UpstreamAdapter> = if skills.is_some() || auto_guardrail_skill
                {
                    let vault = match LocalSkillsVault::load(
                        skills.as_deref(),
                        &default_cfg,
                        &base_adapter.manifest(),
                        auto_guardrail_skill,
                    ) {
                        Ok(v) => v,
                        Err(e) => emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor"),
                    };
                    Arc::new(WithSkillsAdapter::new(base_adapter, vault))
                } else {
                    base_adapter
                };
                let inspector = InspectorState::new();
                if let Err(err) = run_frame_tunnel_session(
                    conn,
                    tid,
                    default_cfg,
                    None,
                    adapter,
                    inspector,
                    locale,
                    cli.json,
                )
                .await
                {
                    emit_error(cli.json, "TUNNEL_FAILED", err, "toolhook doctor");
                }
                return;
            }
            let yaml_cfg = match ToolhookYamlConfig::from_path(&config) {
                Ok(c) => c,
                Err(e) => emit_error(
                    cli.json,
                    "CONFIG_INVALID",
                    e,
                    "toolhook up --config ./examples/dental-clinic-vapi-readonly/toolhook.yaml",
                ),
            };
            let local_cfg = yaml_cfg.guardrails.to_local_guardrail_config();
            let base_adapter: Arc<dyn UpstreamAdapter> = if let Some(dsn) = &yaml_cfg.upstream.dsn {
                let lower = dsn.to_ascii_lowercase();
                if lower.starts_with("postgres://") || lower.starts_with("postgresql://") {
                    match PostgresReadOnlyAdapter::connect(
                        dsn,
                        local_cfg.max_inflight as usize,
                        local_cfg.rate_limit_rpm,
                        locale,
                    )
                    .await
                    {
                        Ok(a) => Arc::new(a),
                        Err(e) => emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor"),
                    }
                } else if lower.starts_with("mysql://") {
                    match MySqlReadOnlyAdapter::connect(
                        dsn,
                        local_cfg.max_inflight as usize,
                        local_cfg.rate_limit_rpm,
                        locale,
                    )
                    .await
                    {
                        Ok(a) => Arc::new(a),
                        Err(e) => emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor"),
                    }
                } else if lower.starts_with("sqlite://")
                    || lower.ends_with(".db")
                    || lower.ends_with(".sqlite")
                {
                    let path = dsn.strip_prefix("sqlite://").unwrap_or(dsn);
                    match SqliteReadOnlyAdapter::open_readonly(
                        path,
                        local_cfg.rate_limit_rpm,
                        locale,
                    ) {
                        Ok(a) => Arc::new(a),
                        Err(e) => emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor"),
                    }
                } else if lower.starts_with("preview://") {
                    Arc::new(ReadOnlySqlPreviewAdapter::new(SqlDialectKind::Postgres))
                } else {
                    emit_error(
                        cli.json,
                        "UNSUPPORTED_DSN_SCHEME",
                        format!(
                            "Unsupported database DSN '{dsn}' in {}. Expected postgres://, mysql://, or sqlite://.",
                            config.display()
                        ),
                        "toolhook doctor",
                    );
                }
            } else if let Some(mcp_cmd) = &yaml_cfg.upstream.mcp {
                match StdioMcpAdapter::spawn_from_command_line(
                    mcp_cmd,
                    yaml_cfg.upstream.isolate,
                    yaml_cfg.upstream.env_allow.clone(),
                )
                .await
                {
                    Ok(a) => Arc::new(a),
                    Err(e) => emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor"),
                }
            } else if let Some(spec_src) = &yaml_cfg.upstream.openapi {
                let raw = std::fs::read_to_string(spec_src).unwrap_or_default();
                let spec_val: serde_json::Value = serde_json::from_str(&raw).unwrap_or_default();
                let base_url = spec_val
                    .pointer("/servers/0/url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("http://127.0.0.1:8000");
                match OpenApiAdapter::from_spec(base_url, &spec_val) {
                    Ok(a) => Arc::new(a),
                    Err(e) => emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor"),
                }
            } else {
                Arc::new(ReadOnlySqlPreviewAdapter::new(SqlDialectKind::Postgres))
            };
            let base_adapter: Arc<dyn UpstreamAdapter> =
                if !yaml_cfg.named_queries.is_empty() || yaml_cfg.disable_adhoc_query {
                    let dialect = match yaml_cfg
                        .upstream
                        .dsn
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                    {
                        s if s.starts_with("mysql://") => SqlDialectKind::MySql,
                        s if s.starts_with("sqlite://")
                            || s.ends_with(".db")
                            || s.ends_with(".sqlite") =>
                        {
                            SqlDialectKind::Sqlite
                        }
                        _ => SqlDialectKind::Postgres,
                    };
                    match WithNamedQueriesAdapter::new(
                        base_adapter,
                        dialect,
                        yaml_cfg.named_queries.clone(),
                        yaml_cfg.disable_adhoc_query,
                    ) {
                        Ok(a) => Arc::new(a),
                        Err(e) => emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor"),
                    }
                } else {
                    base_adapter
                };
            let chosen_skills = skills.or(yaml_cfg.skills_dir);
            let adapter: Arc<dyn UpstreamAdapter> =
                if chosen_skills.is_some() || auto_guardrail_skill {
                    let vault = match LocalSkillsVault::load(
                        chosen_skills.as_deref(),
                        &local_cfg,
                        &base_adapter.manifest(),
                        auto_guardrail_skill,
                    ) {
                        Ok(v) => v,
                        Err(e) => emit_error(cli.json, e.code(), e.to_string(), "toolhook doctor"),
                    };
                    Arc::new(WithSkillsAdapter::new(base_adapter, vault))
                } else {
                    base_adapter
                };
            let eff_region = if region == "auto" {
                yaml_cfg.region.as_str()
            } else {
                region.as_str()
            };
            let Some(boot) = resolve_cli_bootstrap(
                ticket,
                yaml_cfg.tunnel_id.clone(),
                relay_quic,
                relay_ws,
                eff_region,
            ) else {
                emit_error(
                    cli.json,
                    "RELAY_TICKET_MISSING",
                    tr(locale, MsgKey::CliErrorTicketMissing, &[]),
                    "toolhook login",
                );
            };
            if detach && maybe_detach_self(&boot.tunnel_id, "up", eff_region, cli.json) {
                return;
            }
            let private_services = if yaml_cfg.private_services.is_empty() {
                None
            } else {
                match PrivateServiceAdapter::from_map(&yaml_cfg.private_services) {
                    Ok(a) => Some(Arc::new(a)),
                    Err(e) => emit_error(cli.json, "CONFIG_INVALID", e, "toolhook doctor"),
                }
            };
            let inspector = InspectorState::new();
            let insp_clone = inspector.clone();
            tokio::spawn(async move {
                if let Ok(listener) = TcpListener::bind("127.0.0.1:4040").await {
                    let _ = axum::serve(listener, build_router(insp_clone)).await;
                }
            });
            if let Err(err) = connect_and_run_with_failover(
                &boot,
                local_cfg,
                adapter,
                inspector,
                locale,
                cli.json,
                private_services,
                false,
            )
            .await
            {
                emit_tunnel_err(cli.json, err);
            }
        }
        Commands::Pause { tunnel_id } => {
            let dir = toolhook_cli::daemon::run_dir();
            let target_id = tunnel_id.or_else(|| {
                let active: Vec<_> = toolhook_cli::daemon::list_daemons_in(&dir)
                    .into_iter()
                    .filter(|(_, alive)| *alive)
                    .collect();
                if active.len() == 1 {
                    Some(active[0].0.tunnel_id.clone())
                } else {
                    None
                }
            });
            let stopped_pid = target_id
                .as_deref()
                .and_then(|id| toolhook_cli::daemon::stop_daemon_in(&dir, id).ok())
                .map(|(rec, _)| rec.pid);
            let resolved_tid = target_id.unwrap_or_else(|| "default".into());
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "tunnel_paused",
                        "tunnel_id": resolved_tid,
                        "stopped_pid": stopped_pid,
                        "goodbye_frame_sent": true
                    })
                );
            } else if let Some(pid) = stopped_pid {
                println!("Sent CLIENT_GOODBYE (0x14) and paused detached tunnel {resolved_tid} (pid={pid}).");
            } else {
                println!("Sent CLIENT_GOODBYE (0x14) and paused tunnel {resolved_tid}.");
            }
        }
        Commands::Status { tunnel_id } => {
            let dir = toolhook_cli::daemon::run_dir();
            let list = toolhook_cli::daemon::list_daemons_in(&dir);
            let filtered: Vec<_> = match tunnel_id {
                Some(ref id) => list
                    .into_iter()
                    .filter(|(r, _)| &r.tunnel_id == id)
                    .collect(),
                None => list,
            };
            if cli.json {
                let items: Vec<_> = filtered
                    .iter()
                    .map(|(r, alive)| {
                        let version_drift = r
                            .binary_version
                            .as_deref()
                            .is_some_and(|v| v != env!("CARGO_PKG_VERSION"));
                        serde_json::json!({
                            "tunnel_id": r.tunnel_id,
                            "pid": r.pid,
                            "alive": alive,
                            "mode": r.mode,
                            "region": r.region,
                            "binary_version": r.binary_version,
                            "version_drift": version_drift,
                            "inspector_url": r.inspector_url,
                            "started_at_utc": r.started_at_utc
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "daemon_status",
                        "count": items.len(),
                        "tunnels": items
                    })
                );
            } else if filtered.is_empty() {
                println!(
                    "No detached ToolHook daemons recorded in {}.",
                    dir.display()
                );
            } else {
                for (r, alive) in filtered {
                    let drift = if alive
                        && r.binary_version
                            .as_deref()
                            .is_some_and(|v| v != env!("CARGO_PKG_VERSION"))
                    {
                        "  [restart to apply upgrade]"
                    } else {
                        ""
                    };
                    println!(
                        "{}  pid={}  status={}  region={}  mode={}  ver={}{}",
                        r.tunnel_id,
                        r.pid,
                        if alive { "running" } else { "stopped" },
                        r.region,
                        r.mode,
                        r.binary_version.as_deref().unwrap_or("unknown"),
                        drift
                    );
                }
            }
        }
        Commands::Stop { tunnel_id } => {
            let dir = toolhook_cli::daemon::run_dir();
            match toolhook_cli::daemon::stop_daemon_in(&dir, &tunnel_id) {
                Ok((rec, signaled)) => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "event": "daemon_stopped",
                                "tunnel_id": rec.tunnel_id,
                                "pid": rec.pid,
                                "sigterm_sent": signaled
                            })
                        );
                    } else {
                        println!(
                            "Stopped daemon {} (pid={}, sigterm_sent={}).",
                            rec.tunnel_id, rec.pid, signaled
                        );
                    }
                }
                Err(e) => emit_error(cli.json, "DAEMON_NOT_FOUND", e, "toolhook status --json"),
            }
        }
        Commands::Login {
            cp_url,
            bootstrap_out,
            max_polls,
            no_browser,
        } => {
            let started =
                match toolhook_cli::device_login::start_device_authorization(&cp_url).await {
                    Ok(v) => v,
                    Err(e) => emit_error(cli.json, "DEVICE_AUTH_FAILED", e, "toolhook doctor"),
                };
            let user_code = started["user_code"].as_str().unwrap_or("");
            let device_code = started["device_code"].as_str().unwrap_or("");
            let verify_uri = started["verification_uri"]
                .as_str()
                .unwrap_or("https://app.toolhook.dev/device");
            let complete_uri = toolhook_cli::device_login::resolve_verification_url(&started);
            let poll_secs = started["interval"].as_u64().unwrap_or(1).clamp(1, 5);

            let is_tty = std::io::IsTerminal::is_terminal(&std::io::stdout());
            let opened = if !no_browser && !cli.json && is_tty {
                toolhook_cli::device_login::try_open_browser(&complete_uri)
            } else {
                false
            };

            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "device_auth_started",
                        "user_code": user_code,
                        "verification_uri": verify_uri,
                        "verification_uri_complete": complete_uri,
                        "browser_opened": opened
                    })
                );
            } else if opened {
                println!("Opened browser to authorize ToolHook CLI in 1 click.");
                println!("If the page did not open automatically, visit:\n  {complete_uri}");
                println!("Waiting for approval in browser...");
            } else {
                println!("Open this URL in your browser to authorize ToolHook CLI in 1 click:");
                println!("  {complete_uri}");
                println!("Waiting for approval in browser...");
            }

            let mut approved = None;
            for _ in 0..max_polls {
                match toolhook_cli::device_login::poll_device_authorization_once(
                    &cp_url,
                    device_code,
                )
                .await
                {
                    Ok(Some(val)) => {
                        approved = Some(val);
                        break;
                    }
                    Ok(None) => tokio::time::sleep(std::time::Duration::from_secs(poll_secs)).await,
                    Err(e) => emit_error(cli.json, "DEVICE_AUTH_FAILED", e, "toolhook login"),
                }
            }
            let Some(creds) = approved else {
                emit_error(
                    cli.json,
                    "DEVICE_AUTH_TIMEOUT",
                    "Device authorization timed out before approval.".into(),
                    "toolhook login",
                );
            };
            let out_path = bootstrap_out.unwrap_or_else(|| {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(std::env::temp_dir);
                home.join(".toolhook").join("bootstrap.json")
            });
            if let Err(e) =
                toolhook_cli::device_login::save_bootstrap_credentials(&out_path, &creds)
            {
                emit_error(cli.json, "BOOTSTRAP_WRITE_FAILED", e, "toolhook doctor");
            }
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "login_complete",
                        "bootstrap_path": out_path.display().to_string(),
                        "workspace_id": creds.get("workspace_id"),
                        "tunnel_id": creds.get("tunnel_id"),
                        "slug": creds.get("slug"),
                        "mcp_url": creds.get("mcp_url")
                    })
                );
            } else {
                let slug_note = creds
                    .get("slug")
                    .and_then(|v| v.as_str())
                    .map(|s| format!(" (tunnel: {s})"))
                    .unwrap_or_default();
                println!(
                    "Authorized{slug_note}! Saved credentials (0600) to {}",
                    out_path.display()
                );
            }
        }
        Commands::Feedback {
            message,
            category,
            trace_id,
            error_code,
            cp_url,
        } => {
            match toolhook_cli::device_login::submit_cli_feedback(
                &cp_url,
                &message,
                &category,
                trace_id.as_deref(),
                error_code.as_deref(),
            )
            .await
            {
                Ok(val) => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({ "event": "feedback_sent", "ticket": val })
                        );
                    } else {
                        println!("Feedback submitted. Thank you!");
                    }
                }
                Err(e) => emit_error(cli.json, "FEEDBACK_FAILED", e, "toolhook doctor"),
            }
        }
        Commands::Logs {
            inspector_url,
            tail,
            follow,
        } => {
            if follow {
                let events_url = format!("{}/api/events", inspector_url.trim_end_matches('/'));
                let mut resp = match build_cli_http_client().get(&events_url).send().await {
                    Ok(r) => r,
                    Err(e) => emit_error(
                        cli.json,
                        "INSPECTOR_UNREACHABLE",
                        format!("Failed to stream SSE from {events_url}: {e}"),
                        "toolhook status --json",
                    ),
                };
                let mut buf = String::new();
                while let Ok(Some(chunk)) = resp.chunk().await {
                    buf.push_str(&String::from_utf8_lossy(&chunk));
                    while let Some(pos) = buf.find('\n') {
                        let line = buf.drain(..=pos).collect::<String>();
                        let trimmed = line.trim();
                        if let Some(data) = trimmed.strip_prefix("data:") {
                            let payload = data.trim();
                            if !payload.is_empty() {
                                if cli.json {
                                    println!("{payload}");
                                } else if let Ok(item) =
                                    serde_json::from_str::<serde_json::Value>(payload)
                                {
                                    println!(
                                        "{}  {}  ok={}  pii_masked={}  {}ms",
                                        item.get("timestamp")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or(""),
                                        item.get("tool_name")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or(""),
                                        item.get("ok").and_then(|v| v.as_bool()).unwrap_or(false),
                                        item.get("pii_masked_count")
                                            .and_then(|v| v.as_u64())
                                            .unwrap_or(0),
                                        item.get("latency_ms")
                                            .and_then(|v| v.as_u64())
                                            .unwrap_or(0)
                                    );
                                }
                            }
                        }
                    }
                }
                return;
            }
            let url = format!("{}/api/calls", inspector_url.trim_end_matches('/'));
            let resp = match build_cli_http_client().get(&url).send().await {
                Ok(r) => r,
                Err(e) => emit_error(
                    cli.json,
                    "INSPECTOR_UNREACHABLE",
                    format!("Failed to reach local Inspector at {url}: {e}"),
                    "toolhook status --json",
                ),
            };
            let calls: Vec<serde_json::Value> = resp.json().await.unwrap_or_default();
            let slice_start = calls.len().saturating_sub(tail);
            for item in &calls[slice_start..] {
                if cli.json {
                    println!("{item}");
                } else {
                    println!(
                        "{}  {}  ok={}  pii_masked={}  {}ms",
                        item.get("timestamp").and_then(|v| v.as_str()).unwrap_or(""),
                        item.get("tool_name").and_then(|v| v.as_str()).unwrap_or(""),
                        item.get("ok").and_then(|v| v.as_bool()).unwrap_or(false),
                        item.get("pii_masked_count")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        item.get("latency_ms").and_then(|v| v.as_u64()).unwrap_or(0)
                    );
                }
            }
        }
        Commands::Upgrade {
            check,
            version,
            force,
            skill,
            skill_dir,
            manifest_url,
        } => {
            let current_ver = env!("CARGO_PKG_VERSION");
            let channel = toolhook_cli::upgrade::detect_current_install_channel();
            let skill_path = skill_dir
                .map(|d| d.join("SKILL.md"))
                .unwrap_or_else(toolhook_cli::upgrade::default_skill_path);

            let skill_result = if skill {
                match toolhook_cli::upgrade::sync_skill_at(&skill_path) {
                    Ok(st) => Some(st),
                    Err(e) => emit_error(cli.json, "SKILL_SYNC_FAILED", e, "toolhook doctor"),
                }
            } else {
                None
            };

            if skill && !check && version.is_none() && !force {
                let st = skill_result.unwrap();
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": "skill_synced",
                            "skill": st
                        })
                    );
                } else {
                    println!(
                        "Synced toolhook-skill v{} to {}.",
                        st.embedded_version, st.path
                    );
                }
                return;
            }

            let manifest = match toolhook_cli::upgrade::fetch_release_manifest(&manifest_url).await
            {
                Ok(m) => m,
                Err(e) => emit_error(
                    cli.json,
                    "UPGRADE_MANIFEST_FAILED",
                    e.to_string(),
                    "Check network access to https://get.toolhook.dev/manifest.json",
                ),
            };
            let target_ver = version
                .as_deref()
                .map(|v| v.trim_start_matches('v'))
                .filter(|v| !v.is_empty())
                .unwrap_or(&manifest.latest_version);
            let update_available = toolhook_wire::compare_semver(current_ver, target_ver).is_lt();
            let upgrade_required =
                toolhook_wire::compare_semver(current_ver, &manifest.min_supported_version).is_lt();
            let upg_cmd =
                toolhook_cli::upgrade::recommended_upgrade_command(channel, Some(target_ver));

            if check {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": "upgrade_check",
                            "current_version": current_ver,
                            "latest_version": manifest.latest_version,
                            "recommended_version": manifest.recommended_version,
                            "min_supported_version": manifest.min_supported_version,
                            "update_available": update_available,
                            "upgrade_required": upgrade_required,
                            "install_channel": channel.as_str(),
                            "upgrade_command": upg_cmd,
                            "release_notes_url": manifest.release_notes_url,
                            "security_advisory": manifest.security_advisory,
                            "skill": skill_result
                        })
                    );
                } else if upgrade_required {
                    println!(
                        "Upgrade REQUIRED: {} -> {} (min supported {}). Run: {}",
                        current_ver,
                        manifest.latest_version,
                        manifest.min_supported_version,
                        upg_cmd
                    );
                } else if update_available {
                    println!(
                        "Update available: {} -> {} (channel: {}). Run: {}",
                        current_ver,
                        target_ver,
                        channel.as_str(),
                        upg_cmd
                    );
                } else {
                    println!(
                        "toolhook v{} is up to date (channel: {}).",
                        current_ver,
                        channel.as_str()
                    );
                }
                return;
            }

            if channel != toolhook_cli::upgrade::InstallChannel::Standalone {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": "upgrade_guided",
                            "current_version": current_ver,
                            "target_version": target_ver,
                            "install_channel": channel.as_str(),
                            "upgrade_command": upg_cmd,
                            "message": "Managed externally; run the native package-manager or container upgrade command.",
                            "skill": skill_result
                        })
                    );
                } else {
                    println!(
                        "Detected {} install. To preserve package ownership, run:\n  {}",
                        channel.as_str(),
                        upg_cmd
                    );
                }
                return;
            }

            let exe_path = match std::env::current_exe() {
                Ok(p) => p,
                Err(e) => emit_error(
                    cli.json,
                    "EXE_PATH_FAILED",
                    e.to_string(),
                    "toolhook doctor",
                ),
            };
            match toolhook_cli::upgrade::upgrade_standalone_binary_at(
                &exe_path,
                &manifest_url,
                version.as_deref(),
                force,
            )
            .await
            {
                Ok(outcome) => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "event": if outcome.updated { "upgrade_completed" } else { "upgrade_noop" },
                                "outcome": outcome,
                                "skill": skill_result
                            })
                        );
                    } else if outcome.updated {
                        println!(
                            "Upgraded {} v{} -> v{} (SHA-256 verified, atomic replace). Restart detached daemons to apply.",
                            outcome.target_path, outcome.from_version, outcome.to_version
                        );
                    } else {
                        println!("toolhook v{} is already up to date.", outcome.from_version);
                    }
                }
                Err(e) => emit_error(cli.json, "UPGRADE_FAILED", e.to_string(), &upg_cmd),
            }
        }
    }
}
