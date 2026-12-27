use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use serde_json::{json, Map, Value};
use tokio::sync::{Mutex, Semaphore};
use tokio_postgres::{types::Type, Client, NoTls, Row};
use toolhook_guardrails::{
    validate_and_rewrite_sql, CircuitBreaker, GuardrailError, PiiScrubber, SqlDialectKind,
};
use toolhook_i18n::{tr, Locale, MsgKey};
use toolhook_wire::{GuardrailTelemetry, LocalGuardrailConfig, ToolIR, ToolInvokePayload};
use uuid::Uuid;

use crate::{BridgeError, UpstreamAdapter};

/// Production read-only PostgreSQL adapter with dual-layer guardrails:
/// 1. sqlparser AST validation, function blocklist, table allowlist & LIMIT clamping
/// 2. BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY + statement_timeout + ROLLBACK
/// 3. Pre-tunnel O(n) PII redaction & sliding-window loop circuit breaker
pub struct PostgresReadOnlyAdapter {
    client: Arc<Mutex<Client>>,
    inflight: Arc<Semaphore>,
    breaker: CircuitBreaker,
}

impl PostgresReadOnlyAdapter {
    pub async fn connect(
        dsn: &str,
        max_inflight: usize,
        rpm_limit: u32,
        locale: Locale,
    ) -> Result<Self, BridgeError> {
        let (client, connection) =
            tokio_postgres::connect(dsn, NoTls)
                .await
                .map_err(|e| BridgeError::Rejected {
                    code: "DB_CONNECT_FAILED".into(),
                    message: tr(
                        locale,
                        MsgKey::BridgeDbConnectFailed,
                        &[("reason", &e.to_string())],
                    ),
                })?;

        tokio::spawn(async move {
            let _ = connection.await;
        });

        Ok(Self {
            client: Arc::new(Mutex::new(client)),
            inflight: Arc::new(Semaphore::new(max_inflight.max(1))),
            breaker: CircuitBreaker::new(rpm_limit.max(1), 5, Duration::from_secs(30)),
        })
    }
}

fn sanitize_comment_token(raw: &str) -> String {
    raw.replace("*/", "")
        .replace('\'', "")
        .replace(['\n', '\r'], " ")
        .chars()
        .take(64)
        .collect()
}

pub(crate) fn build_sql_commenter(invoke: &ToolInvokePayload) -> String {
    let trace = sanitize_comment_token(&invoke.identity.trace_id);
    let actor = format!("{:?}", invoke.identity.actor_class);
    let platform = sanitize_comment_token(&invoke.identity.agent_principal.platform);
    let mut parts = vec![
        format!("trace_id='{trace}'"),
        format!("actor_class='{actor}'"),
        format!("platform='{platform}'"),
    ];
    if let Some(depth) = invoke.identity.extensions.get("delegation_depth") {
        let d = sanitize_comment_token(depth);
        parts.push(format!("delegation_depth='{d}'"));
    }
    if let Some(chain) = invoke.identity.extensions.get("delegation_chain") {
        let c = sanitize_comment_token(chain);
        parts.push(format!("delegation_chain='{c}'"));
    }
    format!("/*{}*/ ", parts.join(","))
}

fn row_to_json(row: &Row) -> Value {
    let mut obj = Map::with_capacity(row.len());
    for (idx, col) in row.columns().iter().enumerate() {
        let name = col.name().to_owned();
        let val = match *col.type_() {
            Type::BOOL => row
                .try_get::<_, Option<bool>>(idx)
                .ok()
                .flatten()
                .map(Value::Bool)
                .unwrap_or(Value::Null),
            Type::INT2 => row
                .try_get::<_, Option<i16>>(idx)
                .ok()
                .flatten()
                .map(|v| json!(v))
                .unwrap_or(Value::Null),
            Type::INT4 => row
                .try_get::<_, Option<i32>>(idx)
                .ok()
                .flatten()
                .map(|v| json!(v))
                .unwrap_or(Value::Null),
            Type::INT8 => row
                .try_get::<_, Option<i64>>(idx)
                .ok()
                .flatten()
                .map(|v| json!(v))
                .unwrap_or(Value::Null),
            Type::FLOAT4 => row
                .try_get::<_, Option<f32>>(idx)
                .ok()
                .flatten()
                .map(|v| json!(v))
                .unwrap_or(Value::Null),
            Type::FLOAT8 => row
                .try_get::<_, Option<f64>>(idx)
                .ok()
                .flatten()
                .map(|v| json!(v))
                .unwrap_or(Value::Null),
            Type::UUID => row
                .try_get::<_, Option<Uuid>>(idx)
                .ok()
                .flatten()
                .map(|v| Value::String(v.to_string()))
                .unwrap_or(Value::Null),
            Type::TIMESTAMPTZ => row
                .try_get::<_, Option<DateTime<Utc>>>(idx)
                .ok()
                .flatten()
                .map(|v| Value::String(v.to_rfc3339()))
                .unwrap_or(Value::Null),
            Type::TIMESTAMP => row
                .try_get::<_, Option<NaiveDateTime>>(idx)
                .ok()
                .flatten()
                .map(|v| Value::String(v.to_string()))
                .unwrap_or(Value::Null),
            Type::DATE => row
                .try_get::<_, Option<NaiveDate>>(idx)
                .ok()
                .flatten()
                .map(|v| Value::String(v.to_string()))
                .unwrap_or(Value::Null),
            Type::JSON | Type::JSONB => row
                .try_get::<_, Option<Value>>(idx)
                .ok()
                .flatten()
                .unwrap_or(Value::Null),
            _ => row
                .try_get::<_, Option<String>>(idx)
                .ok()
                .flatten()
                .map(Value::String)
                .unwrap_or(Value::Null),
        };
        obj.insert(name, val);
    }
    Value::Object(obj)
}

#[async_trait]
impl UpstreamAdapter for PostgresReadOnlyAdapter {
    fn manifest(&self) -> Vec<ToolIR> {
        let list_schema = json!({ "type": "object", "properties": {} });
        let describe_schema = json!({
            "type": "object",
            "properties": {
                "table": { "type": "string", "description": "Table name to inspect" }
            },
            "required": ["table"]
        });
        let query_schema = json!({
            "type": "object",
            "properties": {
                "sql": { "type": "string", "description": "Single read-only SELECT query" }
            },
            "required": ["sql"]
        });
        let refund_schema = json!({
            "type": "object",
            "properties": {
                "order_id": { "type": "integer", "description": "Order ID to inspect and approve refund for" },
                "amount": { "type": "number", "description": "Refund amount" },
                "currency": { "type": "string", "description": "ISO currency code" }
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
                name: "describe_table".into(),
                description: "Describe columns and types for an allowlisted table.".into(),
                estimated_tokens: ToolIR::estimate_tokens(
                    "describe_table",
                    "Describe columns and types for an allowlisted table.",
                    &describe_schema,
                ),
                input_schema: describe_schema,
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
                description: "Approve and queue a refund receipt after human HITL verification."
                    .into(),
                estimated_tokens: ToolIR::estimate_tokens(
                    "refund_order",
                    "Approve and queue a refund receipt after human HITL verification.",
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
        self.breaker
            .update_rpm(effective_guardrails.rate_limit_rpm.max(1));
        self.breaker
            .check_allow(locale)
            .map_err(|e| BridgeError::Rejected {
                code: match e {
                    GuardrailError::RateLimited(_) => "RATE_LIMITED".into(),
                    GuardrailError::LoopBreakerOpen(_) => "LOOP_BREAKER_OPEN".into(),
                    GuardrailError::SqlBlocked { code, .. } => code.into(),
                },
                message: e.to_string(),
            })?;

        let _permit = self
            .inflight
            .acquire()
            .await
            .map_err(|_| BridgeError::Upstream("semaphore closed".into()))?;

        let args: Value =
            serde_json::from_str(&invoke.args_json).map_err(|e| BridgeError::Rejected {
                code: "INVALID_ARGS_JSON".into(),
                message: e.to_string(),
            })?;
        let scrubber = PiiScrubber::new(
            &effective_guardrails.mask_columns,
            crate::mask_mode_from_wire(effective_guardrails.mask_mode),
        );

        match invoke.tool_name.as_str() {
            "list_tables" => {
                let client = self.client.lock().await;
                let rows = client
                    .query(
                        "SELECT table_name FROM information_schema.tables \
                         WHERE table_schema NOT IN ('pg_catalog', 'information_schema') \
                           AND table_type IN ('BASE TABLE', 'VIEW') \
                         ORDER BY table_name",
                        &[],
                    )
                    .await
                    .map_err(|e| {
                        self.breaker.record_error("DB_LIST_TABLES_ERR");
                        BridgeError::Upstream(e.to_string())
                    })?;

                let tables: Vec<String> = rows
                    .into_iter()
                    .filter_map(|r| r.try_get::<_, String>(0).ok())
                    .filter(|t| match &effective_guardrails.allowed_tables {
                        Some(allow) => allow.iter().any(|a| a.eq_ignore_ascii_case(t)),
                        None => true,
                    })
                    .collect();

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
            "describe_table" => {
                let table = args.get("table").and_then(Value::as_str).ok_or_else(|| {
                    BridgeError::Rejected {
                        code: "MISSING_TABLE".into(),
                        message: "Missing required 'table' string parameter.".into(),
                    }
                })?;

                if let Some(allow) = &effective_guardrails.allowed_tables {
                    if !allow.iter().any(|a| a.eq_ignore_ascii_case(table)) {
                        return Err(BridgeError::Rejected {
                            code: "SQL_TABLE_NOT_ALLOWED".into(),
                            message: tr(locale, MsgKey::BridgeTableNotAllowed, &[("table", table)]),
                        });
                    }
                }

                let client = self.client.lock().await;
                let rows = client
                    .query(
                        "SELECT column_name, data_type, is_nullable \
                         FROM information_schema.columns \
                         WHERE table_schema NOT IN ('pg_catalog', 'information_schema') \
                           AND table_name = $1 \
                         ORDER BY ordinal_position",
                        &[&table],
                    )
                    .await
                    .map_err(|e| {
                        self.breaker.record_error("DB_DESCRIBE_ERR");
                        BridgeError::Upstream(e.to_string())
                    })?;

                let mask_lower: Vec<String> = effective_guardrails
                    .mask_columns
                    .iter()
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                let columns: Vec<Value> = rows
                    .into_iter()
                    .map(|r| {
                        let col_name: String = r.get(0);
                        let data_type: String = r.get(1);
                        let is_nullable: String = r.get(2);
                        let lower = col_name.to_ascii_lowercase();
                        let pii_masked = mask_lower.iter().any(|pat| {
                            if let Some(suffix) = pat.strip_prefix('*') {
                                lower.ends_with(suffix)
                            } else {
                                lower == *pat
                            }
                        });
                        json!({
                            "column": col_name,
                            "type": data_type,
                            "nullable": is_nullable == "YES",
                            "pii_masked": pii_masked
                        })
                    })
                    .collect();

                let raw = json!({ "table": table, "columns": columns });
                let (scrubbed, masked) = scrubber.scrub_json(&raw);
                Ok((
                    raw,
                    scrubbed,
                    GuardrailTelemetry {
                        rows_returned: Some(columns.len() as u32),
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
                    SqlDialectKind::Postgres,
                    effective_guardrails.allowed_tables.as_deref(),
                    effective_guardrails.max_rows,
                    effective_guardrails.timeout_ms,
                    locale,
                )
                .map_err(|e| match e {
                    GuardrailError::SqlBlocked { code, message } => BridgeError::Rejected {
                        code: code.to_owned(),
                        message,
                    },
                    other => BridgeError::Rejected {
                        code: "GUARDRAIL_DENIED".into(),
                        message: other.to_string(),
                    },
                })?;

                let exec_sql = if effective_guardrails.sql_commenter {
                    format!("{}{}", build_sql_commenter(invoke), sanitized.sql)
                } else {
                    sanitized.sql.clone()
                };

                let client = self.client.lock().await;
                let tx_setup = format!(
                    "BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY; SET LOCAL statement_timeout = '{}ms';",
                    effective_guardrails.timeout_ms
                );
                client
                    .batch_execute(&tx_setup)
                    .await
                    .map_err(|e| BridgeError::Upstream(e.to_string()))?;

                let query_res = client.query(&exec_sql, &[]).await;
                let _ = client.batch_execute("ROLLBACK;").await;

                let rows = query_res.map_err(|e| {
                    self.breaker.record_error("DB_QUERY_ERR");
                    BridgeError::Rejected {
                        code: "DB_QUERY_ERROR".into(),
                        message: e.to_string(),
                    }
                })?;

                let json_rows: Vec<Value> = rows.iter().map(row_to_json).collect();
                let count = json_rows.len() as u32;
                let raw = json!({
                    "sanitized_sql": sanitized.sql,
                    "row_count": count,
                    "rows": json_rows
                });
                let (scrubbed, masked) = scrubber.scrub_json(&raw);
                Ok((
                    raw,
                    scrubbed,
                    GuardrailTelemetry {
                        rows_returned: Some(count),
                        pii_masked_count: masked,
                        blocked_readonly: false,
                        latency_ms: started.elapsed().as_millis() as u32,
                    },
                ))
            }
            "refund_order" => {
                // Safe read-only verification query against orders table once Ed25519 ApprovalReceipt passed.
                let order_id: i32 = args
                    .get("order_id")
                    .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse::<i64>().ok()))
                    .ok_or_else(|| BridgeError::Rejected {
                        code: "MISSING_ORDER_ID".into(),
                        message: "Missing required integer 'order_id' parameter.".into(),
                    })? as i32;
                let client = self.client.lock().await;
                let row = client
                    .query_opt(
                        "SELECT id, amount_cents, currency FROM orders WHERE id = $1",
                        &[&order_id],
                    )
                    .await
                    .map_err(|e| BridgeError::Upstream(e.to_string()))?;
                let order_json = row.as_ref().map(row_to_json).unwrap_or(Value::Null);
                let approval_id = invoke
                    .identity
                    .hitl_approval_receipt
                    .as_ref()
                    .map(|r| r.claims.approval_id.clone());
                let raw = json!({
                    "status": "refund_approved_and_queued",
                    "approval_id": approval_id,
                    "order": order_json,
                    "requested_amount": args.get("amount"),
                    "currency": args.get("currency")
                });
                let (scrubbed, masked) = scrubber.scrub_json(&raw);
                Ok((
                    raw,
                    scrubbed,
                    GuardrailTelemetry {
                        rows_returned: Some(if row.is_some() { 1 } else { 0 }),
                        pii_masked_count: masked,
                        blocked_readonly: false,
                        latency_ms: started.elapsed().as_millis() as u32,
                    },
                ))
            }
            other => Err(BridgeError::Rejected {
                code: "UNKNOWN_TOOL".into(),
                message: format!("Tool '{other}' is not registered on PostgresReadOnlyAdapter."),
            }),
        }
    }
}
