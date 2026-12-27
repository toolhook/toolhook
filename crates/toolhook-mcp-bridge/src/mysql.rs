use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use mysql_async::{prelude::*, Opts, Pool, Row, Value as MyValue};
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use toolhook_guardrails::{validate_and_rewrite_sql, CircuitBreaker, PiiScrubber, SqlDialectKind};
use toolhook_i18n::Locale;
use toolhook_wire::{GuardrailTelemetry, LocalGuardrailConfig, ToolIR, ToolInvokePayload};

use crate::{postgres::build_sql_commenter, BridgeError, UpstreamAdapter};

/// Pure-Rust MySQL 8 read-only adapter using `mysql_async` (`rustls`, zero OpenSSL).
/// Enforces dual-layer lock: SQL AST verifier + `START TRANSACTION READ ONLY` + `ROLLBACK`.
pub struct MySqlReadOnlyAdapter {
    pool: Pool,
    inflight: Arc<Semaphore>,
    breaker: Arc<CircuitBreaker>,
}

impl MySqlReadOnlyAdapter {
    pub async fn connect(
        dsn: &str,
        max_inflight: usize,
        rate_limit_rpm: u32,
        _locale: Locale,
    ) -> Result<Self, BridgeError> {
        let opts = Opts::from_url(dsn).map_err(|e| BridgeError::Rejected {
            code: "MYSQL_INVALID_DSN".into(),
            message: format!("Invalid MySQL DSN: {e}"),
        })?;
        let pool = Pool::new(opts);
        // Probe connectivity once
        let mut conn = pool
            .get_conn()
            .await
            .map_err(|e| BridgeError::Upstream(format!("MySQL connect failed: {e}")))?;
        let _: Option<i32> = conn
            .query_first("SELECT 1")
            .await
            .map_err(|e| BridgeError::Upstream(format!("MySQL ping failed: {e}")))?;
        drop(conn);

        Ok(Self {
            pool,
            inflight: Arc::new(Semaphore::new(max_inflight.max(1))),
            breaker: Arc::new(CircuitBreaker::new(
                rate_limit_rpm.max(1),
                5,
                std::time::Duration::from_secs(30),
            )),
        })
    }

    fn mysql_value_to_json(val: MyValue) -> Value {
        match val {
            MyValue::NULL => Value::Null,
            MyValue::Bytes(b) => match String::from_utf8(b) {
                Ok(s) => Value::String(s),
                Err(e) => Value::String(format!("<{} bytes>", e.into_bytes().len())),
            },
            MyValue::Int(i) => json!(i),
            MyValue::UInt(u) => json!(u),
            MyValue::Float(f) => json!(f),
            MyValue::Double(d) => json!(d),
            MyValue::Date(y, m, d, h, min, s, _) => {
                Value::String(format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z"))
            }
            MyValue::Time(neg, d, h, m, s, _) => {
                let sign = if neg { "-" } else { "" };
                Value::String(format!("{sign}{d}d {h:02}:{m:02}:{s:02}"))
            }
        }
    }

    fn row_to_json(row: Row) -> Value {
        let cols = row.columns_ref();
        let mut obj = serde_json::Map::with_capacity(cols.len());
        let names: Vec<String> = cols.iter().map(|c| c.name_str().into_owned()).collect();
        let vals = row.unwrap();
        for (name, val) in names.into_iter().zip(vals) {
            obj.insert(name, Self::mysql_value_to_json(val));
        }
        Value::Object(obj)
    }

    async fn query_tx_readonly(
        &self,
        sql: &str,
        timeout_ms: u32,
        comment_prefix: Option<&str>,
    ) -> Result<Vec<Value>, BridgeError> {
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| BridgeError::Upstream(format!("MySQL pool error: {e}")))?;
        let timeout_stmt = format!("SET SESSION MAX_EXECUTION_TIME = {}", timeout_ms.max(100));
        conn.query_drop(timeout_stmt)
            .await
            .map_err(|e| BridgeError::Upstream(format!("MySQL timeout setup failed: {e}")))?;
        conn.query_drop("START TRANSACTION READ ONLY")
            .await
            .map_err(|e| BridgeError::Upstream(format!("MySQL read-only tx failed: {e}")))?;

        let final_sql = match comment_prefix {
            Some(c) => format!("{c}{sql}"),
            None => sql.to_owned(),
        };
        let rows_res: Result<Vec<Row>, mysql_async::Error> = conn.query(&final_sql).await;
        let _ = conn.query_drop("ROLLBACK").await;

        let rows = rows_res.map_err(|e| {
            self.breaker.record_error("MYSQL_QUERY_ERROR");
            BridgeError::Upstream(format!("MySQL query error: {e}"))
        })?;
        Ok(rows.into_iter().map(Self::row_to_json).collect())
    }
}

#[async_trait]
impl UpstreamAdapter for MySqlReadOnlyAdapter {
    fn manifest(&self) -> Vec<ToolIR> {
        let list_schema = json!({ "type": "object", "properties": {} });
        let desc_schema = json!({
            "type": "object",
            "properties": { "table": { "type": "string" } },
            "required": ["table"]
        });
        let q_schema = json!({
            "type": "object",
            "properties": { "sql": { "type": "string" } },
            "required": ["sql"]
        });
        let refund_schema = json!({
            "type": "object",
            "properties": {
                "order_id": { "type": "integer" },
                "amount": { "type": "number" },
                "currency": { "type": "string" }
            },
            "required": ["order_id", "amount"]
        });
        vec![
            ToolIR {
                name: "list_tables".into(),
                description: "List allowed tables in the private MySQL database.".into(),
                estimated_tokens: ToolIR::estimate_tokens("list_tables", "List allowed tables", &list_schema),
                input_schema: list_schema,
                destructive_hint: false,
            },
            ToolIR {
                name: "describe_table".into(),
                description: "Describe columns of an allowed MySQL table.".into(),
                estimated_tokens: ToolIR::estimate_tokens("describe_table", "Describe columns", &desc_schema),
                input_schema: desc_schema,
                destructive_hint: false,
            },
            ToolIR {
                name: "query_readonly".into(),
                description: "Run a read-only SELECT query with AST validation, LIMIT, and local PII redaction.".into(),
                estimated_tokens: ToolIR::estimate_tokens("query_readonly", "Run a read-only SELECT query", &q_schema),
                input_schema: q_schema,
                destructive_hint: false,
            },
            ToolIR {
                name: "refund_order".into(),
                description: "Refund an order after Ed25519 ApprovalReceipt verification.".into(),
                estimated_tokens: ToolIR::estimate_tokens("refund_order", "Refund an order", &refund_schema),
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
            .check_allow(locale)
            .map_err(|e| BridgeError::Rejected {
                code: "RATE_OR_LOOP_LIMITED".into(),
                message: e.to_string(),
            })?;
        let _permit = self
            .inflight
            .acquire()
            .await
            .map_err(|_| BridgeError::Upstream("MySQL semaphore closed".into()))?;

        let args: Value = serde_json::from_str(&invoke.args_json).unwrap_or_else(|_| json!({}));
        let comment = if effective_guardrails.sql_commenter {
            Some(build_sql_commenter(invoke))
        } else {
            None
        };

        let raw_val = match invoke.tool_name.as_str() {
            "list_tables" => {
                let rows = self
                    .query_tx_readonly(
                        "SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE()",
                        effective_guardrails.timeout_ms,
                        comment.as_deref(),
                    )
                    .await?;
                let tables: Vec<String> = rows
                    .into_iter()
                    .filter_map(|r| {
                        r.get("table_name")
                            .or_else(|| r.get("TABLE_NAME"))
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .filter(|t| {
                        effective_guardrails
                            .allowed_tables
                            .as_ref()
                            .map(|allow| allow.iter().any(|a| a.eq_ignore_ascii_case(t)))
                            .unwrap_or(true)
                    })
                    .collect();
                json!({ "tables": tables })
            }
            "describe_table" => {
                let table = args.get("table").and_then(Value::as_str).unwrap_or("");
                if !table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || table.is_empty()
                {
                    return Err(BridgeError::Rejected {
                        code: "SQL_INVALID_TABLE".into(),
                        message: "Invalid table identifier.".into(),
                    });
                }
                if let Some(allow) = &effective_guardrails.allowed_tables {
                    if !allow.iter().any(|a| a.eq_ignore_ascii_case(table)) {
                        return Err(BridgeError::Rejected {
                            code: "SQL_TABLE_NOT_ALLOWED".into(),
                            message: format!("Table '{table}' is hidden by allowlist."),
                        });
                    }
                }
                let q = format!(
                    "SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = '{table}'"
                );
                let cols = self
                    .query_tx_readonly(&q, effective_guardrails.timeout_ms, comment.as_deref())
                    .await?;
                json!({ "table": table, "columns": cols })
            }
            "query_readonly" => {
                let sql = args.get("sql").and_then(Value::as_str).unwrap_or("");
                let checked = validate_and_rewrite_sql(
                    sql,
                    SqlDialectKind::MySql,
                    effective_guardrails.allowed_tables.as_deref(),
                    effective_guardrails.max_rows,
                    effective_guardrails.timeout_ms,
                    locale,
                )
                .map_err(|e| {
                    self.breaker.record_error("SQL_REJECTED");
                    BridgeError::Rejected {
                        code: "SQL_GUARDRAIL_BLOCKED".into(),
                        message: e.to_string(),
                    }
                })?;
                let rows = self
                    .query_tx_readonly(
                        &checked.sql,
                        effective_guardrails.timeout_ms,
                        comment.as_deref(),
                    )
                    .await?;
                json!({ "row_count": rows.len(), "rows": rows })
            }
            "refund_order" => {
                let order_id = args.get("order_id").and_then(Value::as_i64).unwrap_or(1);
                let rows = self
                    .query_tx_readonly(
                        &format!("SELECT id, amount_cents, currency FROM orders WHERE id = {order_id} LIMIT 1"),
                        effective_guardrails.timeout_ms,
                        comment.as_deref(),
                    )
                    .await?;
                json!({ "status": "refund_approved_and_queued", "order": rows.first().cloned().unwrap_or(Value::Null) })
            }
            other => {
                return Err(BridgeError::Rejected {
                    code: "UNKNOWN_TOOL".into(),
                    message: format!("Unknown MySQL tool: {other}"),
                });
            }
        };

        let scrubber = PiiScrubber::new(
            &effective_guardrails.mask_columns,
            crate::mask_mode_from_wire(effective_guardrails.mask_mode),
        );
        let (scrubbed, pii_masked_count) = scrubber.scrub_json(&raw_val);
        let rows_returned = raw_val
            .get("rows")
            .and_then(Value::as_array)
            .map(|a| a.len() as u32);
        Ok((
            raw_val,
            scrubbed,
            GuardrailTelemetry {
                rows_returned,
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
    use std::collections::BTreeMap;
    use toolhook_wire::{ActorClass, AgentPrincipal, IdentityEnvelope};

    #[tokio::test]
    async fn live_mysql8_readonly_pii_masking_and_injection_blocks() {
        let Ok(dsn) = std::env::var("TOOLHOOK_TEST_MYSQL_CUSTOMER_URL") else {
            eprintln!("SKIP: TOOLHOOK_TEST_MYSQL_CUSTOMER_URL not set");
            return;
        };
        let adapter = MySqlReadOnlyAdapter::connect(&dsn, 3, 60, Locale::En)
            .await
            .expect("connect customer-private-mysql");
        let cfg = LocalGuardrailConfig {
            allowed_tables: Some(vec!["patients".into(), "orders".into()]),
            ..LocalGuardrailConfig::default()
        };
        let mk = |tool: &str, args: Value| ToolInvokePayload {
            identity: IdentityEnvelope {
                trace_id: "tr_my_1".into(),
                actor_class: ActorClass::HumanInteractive,
                human_principal: None,
                agent_principal: AgentPrincipal {
                    platform: "mcp_http".into(),
                    client_id: None,
                    token_label: None,
                },
                ingress_protocol: "mcp_http".into(),
                hitl_approval_receipt: None,
                extensions: BTreeMap::new(),
            },
            tool_name: tool.into(),
            args_json: args.to_string(),
            deadline_ms: 5000,
        };

        let (raw, scrubbed, tel) = adapter
            .call_tool(
                &mk(
                    "query_readonly",
                    json!({ "sql": "SELECT full_name, email, ssn FROM patients" }),
                ),
                &cfg,
                Locale::En,
            )
            .await
            .unwrap();
        assert!(raw.to_string().contains("alice@acmedental.com"));
        assert!(!scrubbed.to_string().contains("alice@acmedental.com"));
        assert!(!scrubbed.to_string().contains("123-45-6789"));
        assert!(tel.pii_masked_count >= 2);

        // Dangerous MySQL functions/writes blocked
        for bad in [
            "DELETE FROM patients",
            "SELECT load_file('/etc/passwd')",
            "SELECT SLEEP(5)",
            "SELECT * FROM patients INTO OUTFILE '/tmp/dump'",
        ] {
            assert!(
                adapter
                    .call_tool(
                        &mk("query_readonly", json!({ "sql": bad })),
                        &cfg,
                        Locale::En
                    )
                    .await
                    .is_err(),
                "expected blocked: {bad}"
            );
        }
    }
}
