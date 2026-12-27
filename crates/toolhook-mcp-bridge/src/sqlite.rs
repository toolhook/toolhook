use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rusqlite::{types::ValueRef, Connection, OpenFlags};
use serde_json::{json, Map, Value};
use toolhook_guardrails::{
    validate_and_rewrite_sql, CircuitBreaker, GuardrailError, PiiScrubber, SqlDialectKind,
};
use toolhook_i18n::{tr, Locale, MsgKey};
use toolhook_wire::{GuardrailTelemetry, LocalGuardrailConfig, ToolIR, ToolInvokePayload};

use crate::{BridgeError, UpstreamAdapter};

/// Read-only SQLite adapter enforcing SQLITE_OPEN_READ_ONLY + PRAGMA query_only = ON
/// paired with AST validation and O(n) PII redaction.
pub struct SqliteReadOnlyAdapter {
    conn: Arc<Mutex<Connection>>,
    breaker: CircuitBreaker,
}

impl SqliteReadOnlyAdapter {
    pub fn open_readonly(
        path: impl AsRef<Path>,
        rpm_limit: u32,
        locale: Locale,
    ) -> Result<Self, BridgeError> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| BridgeError::Rejected {
            code: "DB_CONNECT_FAILED".into(),
            message: tr(
                locale,
                MsgKey::BridgeDbConnectFailed,
                &[("reason", &e.to_string())],
            ),
        })?;
        conn.pragma_update(None, "query_only", "ON")
            .map_err(|e| BridgeError::Upstream(e.to_string()))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            breaker: CircuitBreaker::new(rpm_limit.max(1), 5, Duration::from_secs(30)),
        })
    }
}

fn value_ref_to_json(val: ValueRef<'_>) -> Value {
    match val {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(bytes) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
        ValueRef::Blob(bytes) => Value::String(format!("<blob {} bytes>", bytes.len())),
    }
}

#[async_trait]
impl UpstreamAdapter for SqliteReadOnlyAdapter {
    fn manifest(&self) -> Vec<ToolIR> {
        let list_schema = json!({ "type": "object", "properties": {} });
        let describe_schema = json!({
            "type": "object",
            "properties": { "table": { "type": "string" } },
            "required": ["table"]
        });
        let query_schema = json!({
            "type": "object",
            "properties": { "sql": { "type": "string" } },
            "required": ["sql"]
        });
        vec![
            ToolIR {
                name: "list_tables".into(),
                description: "List SQLite tables visible under the active allowlist.".into(),
                estimated_tokens: ToolIR::estimate_tokens(
                    "list_tables",
                    "List SQLite tables visible under the active allowlist.",
                    &list_schema,
                ),
                input_schema: list_schema,
                destructive_hint: false,
            },
            ToolIR {
                name: "describe_table".into(),
                description: "Describe columns of an allowlisted SQLite table.".into(),
                estimated_tokens: ToolIR::estimate_tokens(
                    "describe_table",
                    "Describe columns of an allowlisted SQLite table.",
                    &describe_schema,
                ),
                input_schema: describe_schema,
                destructive_hint: false,
            },
            ToolIR {
                name: "query_readonly".into(),
                description: "Execute a read-only SQLite SELECT query with local PII scrubbing."
                    .into(),
                estimated_tokens: ToolIR::estimate_tokens(
                    "query_readonly",
                    "Execute a read-only SQLite SELECT query with local PII scrubbing.",
                    &query_schema,
                ),
                input_schema: query_schema,
                destructive_hint: false,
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
                code: "RATE_LIMITED".into(),
                message: e.to_string(),
            })?;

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
                let conn = self.conn.lock().unwrap();
                let mut stmt = conn
                    .prepare(
                        "SELECT name FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name",
                    )
                    .map_err(|e| BridgeError::Upstream(e.to_string()))?;
                let tables: Vec<String> = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .map_err(|e| BridgeError::Upstream(e.to_string()))?
                    .filter_map(Result::ok)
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
                        message: "Missing required 'table' parameter.".into(),
                    }
                })?;
                if !table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    return Err(BridgeError::Rejected {
                        code: "INVALID_TABLE_NAME".into(),
                        message: "Invalid table identifier.".into(),
                    });
                }
                if let Some(allow) = &effective_guardrails.allowed_tables {
                    if !allow.iter().any(|a| a.eq_ignore_ascii_case(table)) {
                        return Err(BridgeError::Rejected {
                            code: "SQL_TABLE_NOT_ALLOWED".into(),
                            message: tr(locale, MsgKey::BridgeTableNotAllowed, &[("table", table)]),
                        });
                    }
                }
                let conn = self.conn.lock().unwrap();
                let sql = format!("PRAGMA table_info(\"{table}\")");
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(|e| BridgeError::Upstream(e.to_string()))?;
                let cols: Vec<Value> = stmt
                    .query_map([], |row| {
                        let name: String = row.get(1)?;
                        let ty: String = row.get(2)?;
                        let notnull: i64 = row.get(3)?;
                        Ok(json!({ "column": name, "type": ty, "nullable": notnull == 0 }))
                    })
                    .map_err(|e| BridgeError::Upstream(e.to_string()))?
                    .filter_map(Result::ok)
                    .collect();
                let raw = json!({ "table": table, "columns": cols });
                let (scrubbed, masked) = scrubber.scrub_json(&raw);
                Ok((
                    raw,
                    scrubbed,
                    GuardrailTelemetry {
                        rows_returned: Some(cols.len() as u32),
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
                        message: "Missing required 'sql' parameter.".into(),
                    }
                })?;

                let sanitized = validate_and_rewrite_sql(
                    sql,
                    SqlDialectKind::Sqlite,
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

                let conn = self.conn.lock().unwrap();
                let mut stmt = conn
                    .prepare(&sanitized.sql)
                    .map_err(|e| BridgeError::Rejected {
                        code: "DB_QUERY_ERROR".into(),
                        message: e.to_string(),
                    })?;
                let col_names: Vec<String> = stmt
                    .column_names()
                    .iter()
                    .map(|n| (*n).to_owned())
                    .collect();
                let mut rows = stmt.query([]).map_err(|e| BridgeError::Rejected {
                    code: "DB_QUERY_ERROR".into(),
                    message: e.to_string(),
                })?;

                let mut out_rows = Vec::new();
                while let Some(row) = rows
                    .next()
                    .map_err(|e| BridgeError::Upstream(e.to_string()))?
                {
                    let mut map = Map::with_capacity(col_names.len());
                    for (i, name) in col_names.iter().enumerate() {
                        let vref = row
                            .get_ref(i)
                            .map_err(|e| BridgeError::Upstream(e.to_string()))?;
                        map.insert(name.clone(), value_ref_to_json(vref));
                    }
                    out_rows.push(Value::Object(map));
                }

                let count = out_rows.len() as u32;
                let raw = json!({
                    "sanitized_sql": sanitized.sql,
                    "row_count": count,
                    "rows": out_rows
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
            other => Err(BridgeError::Rejected {
                code: "UNKNOWN_TOOL".into(),
                message: format!("Tool '{other}' is not registered on SqliteReadOnlyAdapter."),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use toolhook_wire::{ActorClass, AgentPrincipal, IdentityEnvelope};

    fn make_invoke(tool_name: &str, args: Value) -> ToolInvokePayload {
        ToolInvokePayload {
            identity: IdentityEnvelope {
                trace_id: "tr-sqlite".into(),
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
            tool_name: tool_name.into(),
            args_json: args.to_string(),
            deadline_ms: 5000,
        }
    }

    #[tokio::test]
    async fn sqlite_adapter_enforces_allowlist_readonly_and_pii_masking() {
        let db_path =
            std::env::temp_dir().join(format!("toolhook-sqlite-test-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&db_path);

        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE patients (id INTEGER PRIMARY KEY, name TEXT, ssn TEXT, email TEXT);
                 CREATE TABLE secrets (k TEXT, v TEXT);
                 INSERT INTO patients VALUES (1, 'Alice', '123-45-6789', 'alice@clinic.org');
                 INSERT INTO secrets VALUES ('stripe', 'sk_live_secret');",
            )
            .unwrap();
        }

        let adapter = SqliteReadOnlyAdapter::open_readonly(&db_path, 60, Locale::En).unwrap();
        let cfg = LocalGuardrailConfig {
            read_only: true,
            allowed_tables: Some(vec!["patients".into()]),
            mask_columns: vec!["ssn".into(), "email".into()],
            ..LocalGuardrailConfig::default()
        };

        // Hidden secrets table
        let (_, list_out, _) = adapter
            .call_tool(&make_invoke("list_tables", json!({})), &cfg, Locale::En)
            .await
            .unwrap();
        assert_eq!(list_out["tables"], json!(["patients"]));

        // describe_table on non-allowlisted table blocked
        assert!(adapter
            .call_tool(
                &make_invoke("describe_table", json!({"table": "secrets"})),
                &cfg,
                Locale::En
            )
            .await
            .is_err());

        // Safe SELECT redacts PII
        let (_, scrubbed, tel) = adapter
            .call_tool(
                &make_invoke(
                    "query_readonly",
                    json!({"sql": "SELECT id, name, ssn, email FROM patients"}),
                ),
                &cfg,
                Locale::En,
            )
            .await
            .unwrap();
        let text = scrubbed.to_string();
        assert!(!text.contains("123-45-6789"));
        assert!(!text.contains("alice@clinic.org"));
        assert!(tel.pii_masked_count >= 2);

        // Write & ATTACH blocked
        assert!(adapter
            .call_tool(
                &make_invoke("query_readonly", json!({"sql": "DELETE FROM patients"})),
                &cfg,
                Locale::En
            )
            .await
            .is_err());
        assert!(adapter
            .call_tool(
                &make_invoke(
                    "query_readonly",
                    json!({"sql": "ATTACH DATABASE '/tmp/x.db' AS x"})
                ),
                &cfg,
                Locale::En
            )
            .await
            .is_err());

        let _ = std::fs::remove_file(&db_path);
    }
}
