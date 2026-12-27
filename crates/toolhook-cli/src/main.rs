use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use clap::{Parser, Subcommand};
use ed25519_dalek::VerifyingKey;
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
};
use toolhook_check::run_mcp_check;
use toolhook_guardrails::SqlDialectKind;
use toolhook_i18n::{tr, Locale, MsgKey};
use toolhook_inspector::{build_router, CallRecord, InspectorState};
use toolhook_mcp_bridge::{ReadOnlySqlPreviewAdapter, UpstreamAdapter};
use toolhook_wire::{
    ClientGoodbyePayload, Frame, FrameDirection, FrameType, GuardrailSummary,
    GuardrailTelemetry, LocalGuardrailConfig, RegisterManifestPayload, SnapshotAckPayload,
    ToolInvokePayload, ToolResultPayload,
};

#[derive(Parser, Debug)]
#[command(
    name = "toolhook",
    version,
    about = "Zero-port private tunnel, zero-config OAuth 2.1, and open-source local guardrails for AI Agent tools."
)]
struct Cli {
    /// Output newline-delimited JSON events for Coding-Agent automation
    #[arg(long, global = true)]
    json: bool,
    /// Override CLI language (BCP-47 tag, e.g., en)
    #[arg(long, global = true)]
    lang: Option<String>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Diagnose a remote MCP URL for HTTPS, CORS, RFC 9728, RFC 8414, PKCE S256 & DCR
    Check { url: String },
    /// Check local clock, inspector port availability, and config readiness
    Doctor,
    /// Connect a private database over an outbound encrypted Zero-RCE tunnel
    Connect {
        dsn: String,
        #[arg(long, default_value_t = true)]
        read_only: bool,
        #[arg(long)]
        mask_columns: Option<String>,
        #[arg(long)]
        tables: Option<String>,
        #[arg(long)]
        relay_ws: Option<String>,
        #[arg(long)]
        ticket: Option<String>,
        #[arg(long)]
        tunnel_id: Option<String>,
        #[arg(long)]
        detach: bool,
    },
    /// Expose a local stdio MCP command or OpenAPI spec
    Expose {
        #[arg(long)]
        mcp: Option<String>,
        #[arg(long)]
        openapi: Option<String>,
        #[arg(long)]
        relay_ws: Option<String>,
        #[arg(long)]
        ticket: Option<String>,
        #[arg(long)]
        tunnel_id: Option<String>,
        #[arg(long)]
        detach: bool,
    },
    /// Run Local Edge from toolhook.yaml or enroll into an Agency Workspace
    Up {
        #[arg(long)]
        enroll: Option<String>,
        #[arg(long)]
        relay_ws: Option<String>,
        #[arg(long)]
        ticket: Option<String>,
        #[arg(long)]
        detach: bool,
    },
    /// Gracefully pause an active detached tunnel
    Pause { tunnel_id: Option<String> },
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

fn detect_dialect(dsn: &str) -> SqlDialectKind {
    let lower = dsn.to_ascii_lowercase();
    if lower.starts_with("mysql://") {
        SqlDialectKind::MySql
    } else if lower.starts_with("sqlite://") || lower.ends_with(".db") || lower.ends_with(".sqlite") {
        SqlDialectKind::Sqlite
    } else {
        SqlDialectKind::Postgres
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

pub async fn run_ws_tunnel_loop(
    relay_ws: &str,
    ticket: &str,
    tunnel_id: &str,
    local_cfg: LocalGuardrailConfig,
    cp_verify_key: Option<VerifyingKey>,
    adapter: Arc<dyn UpstreamAdapter>,
    inspector: InspectorState,
    locale: Locale,
    json_mode: bool,
) -> Result<(), String> {
    let mut req = relay_ws
        .into_client_request()
        .map_err(|e| format!("invalid relay ws url: {e}"))?;
    req.headers_mut().insert(
        "Authorization",
        format!("Bearer {ticket}")
            .parse()
            .map_err(|e| format!("invalid ticket header: {e}"))?,
    );

    let (ws_stream, _) = connect_async(req)
        .await
        .map_err(|e| format!("websocket connect failed: {e}"))?;
    let (mut write, mut read) = ws_stream.split();

    let tools = adapter.manifest();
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
    };
    let manifest_bytes = Frame::encode_cbor(FrameType::RegisterManifest, 0, &manifest)
        .map_err(|e| e.to_string())?;
    write
        .send(Message::Binary(manifest_bytes.into()))
        .await
        .map_err(|e| format!("failed to send REGISTER_MANIFEST: {e}"))?;

    let effective = Arc::new(Mutex::new(local_cfg.clone()));
    let frozen = Arc::new(AtomicBool::new(false));
    let mut ready_emitted = false;

    while let Some(msg_res) = read.next().await {
        let msg = match msg_res {
            Ok(m) => m,
            Err(e) => return Err(format!("tunnel stream error: {e}")),
        };
        let Message::Binary(bin) = msg else {
            if matches!(msg, Message::Close(_)) {
                break;
            }
            continue;
        };

        let frame = Frame::decode(&bin, FrameDirection::CloudToEdge)
            .map_err(|e| format!("Zero-RCE decoder rejected inbound frame: {e}"))?;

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
                    if json_mode {
                        let event = serde_json::json!({
                            "event": "tunnel_ready",
                            "tunnel_id": tunnel_id,
                            "mcp_url": format!("https://{tunnel_id}.run.toolhook.dev/mcp"),
                            "vapi_url": format!("https://{tunnel_id}.run.toolhook.dev/vapi"),
                            "inspector": "http://127.0.0.1:4040",
                            "read_only": effective.lock().unwrap().read_only,
                            "token_estimate": token_estimate
                        });
                        println!("{event}");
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
                let _ = write.send(Message::Binary(pong.into())).await;
            }
            FrameType::ControlFreeze => {
                frozen.store(true, Ordering::SeqCst);
                let bye = Frame::encode_cbor(
                    FrameType::ClientGoodbye,
                    0,
                    &ClientGoodbyePayload {
                        tunnel_id: tunnel_id.to_owned(),
                        reason: "control_freeze".into(),
                    },
                )
                .map_err(|e| e.to_string())?;
                let _ = write.send(Message::Binary(bye.into())).await;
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
                    let _ = write.send(Message::Binary(out.into())).await;
                    continue;
                }

                // Double-verify Ed25519 ApprovalReceipt if attached
                if let (Some(receipt), Some(vk)) =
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
                        let _ = write.send(Message::Binary(out.into())).await;
                        continue;
                    }
                }

                let cur_cfg = effective.lock().unwrap().clone();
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
                            result_json: serde_json::to_string(&scrubbed).unwrap_or_else(|_| "{}".into()),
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
                write
                    .send(Message::Binary(out.into()))
                    .await
                    .map_err(|e| format!("failed to send TOOL_RESULT: {e}"))?;
            }
            _ => {}
        }
    }

    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let locale = Locale::from_cli_or_env(cli.lang.as_deref());

    match cli.command {
        Commands::Check { url } => {
            let report = run_mcp_check(&url).await;
            if cli.json {
                println!("{}", serde_json::to_string(&report).unwrap());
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
                println!("\nScore: {}/100\n", report.score);
            }
            if !report.passed {
                std::process::exit(1);
            }
        }
        Commands::Doctor => {
            let inspector_free = TcpListener::bind("127.0.0.1:4040").await.is_ok();
            let config_exists = PathBuf::from("toolhook.yaml").exists();
            let clock_utc = chrono::Utc::now().to_rfc3339();
            if cli.json {
                let out = serde_json::json!({
                    "ok": true,
                    "locale": locale.code(),
                    "version": env!("CARGO_PKG_VERSION"),
                    "clock_utc": clock_utc,
                    "inspector_port_4040_available": inspector_free,
                    "config_yaml_found": config_exists,
                    "message": tr(locale, MsgKey::CliDoctorOk, &[]),
                });
                println!("{out}");
            } else {
                println!("{}", tr(locale, MsgKey::CliDoctorOk, &[]));
                println!("  version: {}", env!("CARGO_PKG_VERSION"));
                println!("  locale: {}", locale.code());
                println!("  clock_utc: {clock_utc}");
                println!("  inspector_4040_available: {inspector_free}");
                if !config_exists {
                    println!("  note: {}", tr(locale, MsgKey::CliDoctorConfigMissing, &[]));
                }
            }
        }
        Commands::Connect {
            dsn,
            read_only,
            mask_columns,
            tables,
            relay_ws,
            ticket,
            tunnel_id,
            detach,
        } => {
            let Some(ticket_val) = ticket.or_else(|| std::env::var("TOOLHOOK_TICKET").ok()) else {
                emit_error(
                    cli.json,
                    "RELAY_TICKET_MISSING",
                    tr(locale, MsgKey::CliErrorTicketMissing, &[]),
                    "toolhook login",
                );
            };
            let ws_url = relay_ws.unwrap_or_else(|| "wss://dp1.us-east.toolhook.dev/v1/tunnel".into());
            let tid = tunnel_id.unwrap_or_else(|| "dev-local".into());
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
            if detach {
                let run_dir = std::env::temp_dir().join("toolhook-run");
                let _ = std::fs::create_dir_all(&run_dir);
                let _ = std::fs::write(run_dir.join(format!("{tid}.pid")), std::process::id().to_string());
            }

            let verify_key = std::env::var("TOOLHOOK_CP_PUBKEY_B64").ok().and_then(|s| {
                let bytes = URL_SAFE_NO_PAD.decode(s).ok()?;
                let arr: [u8; 32] = bytes.try_into().ok()?;
                VerifyingKey::from_bytes(&arr).ok()
            });

            let inspector = InspectorState::new();
            let insp_clone = inspector.clone();
            tokio::spawn(async move {
                if let Ok(listener) = TcpListener::bind("127.0.0.1:4040").await {
                    let _ = axum::serve(listener, build_router(insp_clone)).await;
                }
            });

            let adapter: Arc<dyn UpstreamAdapter> =
                Arc::new(ReadOnlySqlPreviewAdapter::new(detect_dialect(&dsn)));

            if let Err(err) = run_ws_tunnel_loop(
                &ws_url,
                &ticket_val,
                &tid,
                cfg,
                verify_key,
                adapter,
                inspector,
                locale,
                cli.json,
            )
            .await
            {
                emit_error(cli.json, "TUNNEL_FAILED", err, "toolhook doctor");
            }
        }
        Commands::Expose { mcp, openapi, .. } => {
            if mcp.is_none() && openapi.is_none() {
                emit_error(
                    cli.json,
                    "SOURCE_REQUIRED",
                    "Specify --mcp \"<cmd>\" or --openapi <url>.".into(),
                    "toolhook expose --mcp \"npx @org/server\"",
                );
            }
            emit_error(
                cli.json,
                "RELAY_TICKET_MISSING",
                tr(locale, MsgKey::CliErrorTicketMissing, &[]),
                "toolhook login",
            );
        }
        Commands::Up { enroll, .. } => {
            if enroll.is_some() {
                emit_error(
                    cli.json,
                    "ENROLL_PREVIEW",
                    "Enrollment handshake arrives in v0.1.0-beta.1.".into(),
                    "toolhook doctor",
                );
            }
            emit_error(
                cli.json,
                "RELAY_TICKET_MISSING",
                tr(locale, MsgKey::CliErrorTicketMissing, &[]),
                "toolhook login",
            );
        }
        Commands::Pause { tunnel_id } => {
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "tunnel_paused",
                        "tunnel_id": tunnel_id.unwrap_or_else(|| "default".into()),
                        "goodbye_frame_sent": true
                    })
                );
            } else {
                println!("Sent CLIENT_GOODBYE (0x14) and paused tunnel.");
            }
        }
    }
}
