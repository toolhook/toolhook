use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use toolhook_guardrails::{validate_and_rewrite_sql, GuardrailError, SqlDialectKind};
use toolhook_i18n::Locale;
use toolhook_wire::{
    GuardrailTelemetry, LocalGuardrailConfig, McpExtensionRpcPayload, SkillSummaryIR, ToolIR,
    ToolInvokePayload,
};

use crate::{BridgeError, UpstreamAdapter};

/// Declarative parameterized read-only SQL query exposed as a typed MCP/Vapi tool (`PROTO-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedSqlQuerySpec {
    pub name: String,
    pub description: String,
    pub sql: String,
    #[serde(default)]
    pub params: BTreeMap<String, String>, // name -> string | integer | number | boolean
}

fn validate_tool_name(name: &str) -> Result<(), BridgeError> {
    let clean = name.trim();
    if clean.is_empty()
        || !clean.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        || matches!(clean, "list_tables" | "describe_table" | "query_readonly")
    {
        return Err(BridgeError::Rejected {
            code: "INVALID_NAMED_QUERY".into(),
            message: format!("Invalid or reserved named query tool name: '{name}'"),
        });
    }
    Ok(())
}

fn sql_literal_for_param(
    param_name: &str,
    declared_type: &str,
    val: &Value,
) -> Result<String, BridgeError> {
    match declared_type.trim().to_ascii_lowercase().as_str() {
        "integer" | "int" => {
            let n = val.as_i64().ok_or_else(|| BridgeError::Rejected {
                code: "INVALID_PARAM_TYPE".into(),
                message: format!("Parameter '{param_name}' must be an integer."),
            })?;
            Ok(n.to_string())
        }
        "number" | "float" => {
            let n =
                val.as_f64()
                    .filter(|f| f.is_finite())
                    .ok_or_else(|| BridgeError::Rejected {
                        code: "INVALID_PARAM_TYPE".into(),
                        message: format!("Parameter '{param_name}' must be a finite number."),
                    })?;
            Ok(n.to_string())
        }
        "boolean" | "bool" => {
            let b = val.as_bool().ok_or_else(|| BridgeError::Rejected {
                code: "INVALID_PARAM_TYPE".into(),
                message: format!("Parameter '{param_name}' must be a boolean."),
            })?;
            Ok(if b { "TRUE".into() } else { "FALSE".into() })
        }
        "string" => {
            let s = val.as_str().ok_or_else(|| BridgeError::Rejected {
                code: "INVALID_PARAM_TYPE".into(),
                message: format!("Parameter '{param_name}' must be a string."),
            })?;
            if s.contains('\0') {
                return Err(BridgeError::Rejected {
                    code: "INVALID_PARAM_VALUE".into(),
                    message: format!("Parameter '{param_name}' contains a forbidden NUL byte."),
                });
            }
            let escaped = s.replace('\'', "''");
            Ok(format!("'{escaped}'"))
        }
        other => Err(BridgeError::Rejected {
            code: "INVALID_PARAM_SCHEMA".into(),
            message: format!("Unsupported parameter type '{other}' on '{param_name}'."),
        }),
    }
}

fn json_schema_for_query(spec: &NamedSqlQuerySpec) -> Value {
    let mut props = Map::new();
    let mut required = Vec::new();
    for (k, t) in &spec.params {
        let jtype = match t.trim().to_ascii_lowercase().as_str() {
            "integer" | "int" => "integer",
            "number" | "float" => "number",
            "boolean" | "bool" => "boolean",
            _ => "string",
        };
        props.insert(k.clone(), json!({ "type": jtype }));
        required.push(json!(k));
    }
    json!({
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": false
    })
}

/// Decorator wrapping any SQL `UpstreamAdapter` with declarative parameterized named SQL tools
/// and optional disabling of free-form `query_readonly` access.
pub struct WithNamedQueriesAdapter {
    inner: Arc<dyn UpstreamAdapter>,
    dialect: SqlDialectKind,
    queries: BTreeMap<String, NamedSqlQuerySpec>,
    disable_adhoc_query: bool,
    param_re: Regex,
}

impl WithNamedQueriesAdapter {
    pub fn new(
        inner: Arc<dyn UpstreamAdapter>,
        dialect: SqlDialectKind,
        specs: Vec<NamedSqlQuerySpec>,
        disable_adhoc_query: bool,
    ) -> Result<Self, BridgeError> {
        let param_re = Regex::new(r"(?-u):([a-zA-Z_][a-zA-Z0-9_]*)").unwrap();
        let mut queries = BTreeMap::new();

        for spec in specs {
            validate_tool_name(&spec.name)?;
            // Startup dry-run AST check rejecting mutating/DDL/multi-statement templates immediately.
            let dry_sql = param_re
                .replace_all(&spec.sql, |caps: &regex::Captures<'_>| {
                    let pname = &caps[1];
                    match spec
                        .params
                        .get(pname)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .as_deref()
                    {
                        Some("integer" | "int" | "number" | "float") => "0".to_owned(),
                        Some("boolean" | "bool") => "TRUE".to_owned(),
                        _ => "'__th_check__'".to_owned(),
                    }
                })
                .into_owned();
            validate_and_rewrite_sql(&dry_sql, dialect, None, 100, 5_000, Locale::En).map_err(
                |e| match e {
                    GuardrailError::SqlBlocked { code, message } => BridgeError::Rejected {
                        code: code.to_owned(),
                        message: format!("Named query '{}' rejected: {message}", spec.name),
                    },
                    other => BridgeError::Rejected {
                        code: "NAMED_QUERY_INVALID".into(),
                        message: other.to_string(),
                    },
                },
            )?;
            queries.insert(spec.name.clone(), spec);
        }

        Ok(Self {
            inner,
            dialect,
            queries,
            disable_adhoc_query,
            param_re,
        })
    }

    fn bind_sql(&self, spec: &NamedSqlQuerySpec, args: &Value) -> Result<String, BridgeError> {
        let obj = args.as_object().ok_or_else(|| BridgeError::Rejected {
            code: "INVALID_ARGS_JSON".into(),
            message: "Named query arguments must be a JSON object.".into(),
        })?;
        for (pname, ptype) in &spec.params {
            if !obj.contains_key(pname) {
                return Err(BridgeError::Rejected {
                    code: "MISSING_PARAM".into(),
                    message: format!("Missing required parameter '{pname}' ({ptype})."),
                });
            }
        }
        let mut bind_err: Option<BridgeError> = None;
        let bound = self
            .param_re
            .replace_all(&spec.sql, |caps: &regex::Captures<'_>| {
                if bind_err.is_some() {
                    return String::new();
                }
                let pname = &caps[1];
                let Some(ptype) = spec.params.get(pname) else {
                    bind_err = Some(BridgeError::Rejected {
                        code: "UNDECLARED_PARAM".into(),
                        message: format!(
                            "SQL template references undeclared parameter ':{pname}'."
                        ),
                    });
                    return String::new();
                };
                match sql_literal_for_param(pname, ptype, &obj[pname]) {
                    Ok(lit) => lit,
                    Err(e) => {
                        bind_err = Some(e);
                        String::new()
                    }
                }
            })
            .into_owned();
        if let Some(e) = bind_err {
            return Err(e);
        }
        Ok(bound)
    }
}

#[async_trait]
impl UpstreamAdapter for WithNamedQueriesAdapter {
    fn manifest(&self) -> Vec<ToolIR> {
        let mut tools: Vec<ToolIR> = self
            .inner
            .manifest()
            .into_iter()
            .filter(|t| !(self.disable_adhoc_query && t.name == "query_readonly"))
            .collect();
        for spec in self.queries.values() {
            let schema = json_schema_for_query(spec);
            let estimated_tokens = ToolIR::estimate_tokens(&spec.name, &spec.description, &schema);
            tools.push(ToolIR {
                name: spec.name.clone(),
                description: spec.description.clone(),
                input_schema: schema,
                destructive_hint: false,
                estimated_tokens,
            });
        }
        tools
    }

    fn skills(&self) -> Vec<SkillSummaryIR> {
        self.inner.skills()
    }

    fn mcp_capabilities(&self) -> Value {
        self.inner.mcp_capabilities()
    }

    async fn call_tool(
        &self,
        invoke: &ToolInvokePayload,
        effective_guardrails: &LocalGuardrailConfig,
        locale: Locale,
    ) -> Result<(Value, Value, GuardrailTelemetry), BridgeError> {
        if self.disable_adhoc_query && invoke.tool_name == "query_readonly" {
            return Err(BridgeError::Rejected {
                code: "ADHOC_SQL_DISABLED".into(),
                message: "Free-form query_readonly is disabled; use named query tools.".into(),
            });
        }

        let Some(spec) = self.queries.get(&invoke.tool_name) else {
            return self
                .inner
                .call_tool(invoke, effective_guardrails, locale)
                .await;
        };

        let args: Value =
            serde_json::from_str(&invoke.args_json).map_err(|e| BridgeError::Rejected {
                code: "INVALID_ARGS_JSON".into(),
                message: e.to_string(),
            })?;
        let bound_sql = self.bind_sql(spec, &args)?;
        let sanitized = validate_and_rewrite_sql(
            &bound_sql,
            self.dialect,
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

        let rewritten = ToolInvokePayload {
            identity: invoke.identity.clone(),
            tool_name: "query_readonly".into(),
            args_json: json!({ "sql": sanitized.sql }).to_string(),
            deadline_ms: invoke.deadline_ms,
        };
        self.inner
            .call_tool(&rewritten, effective_guardrails, locale)
            .await
    }

    async fn call_mcp_extension(
        &self,
        rpc: &McpExtensionRpcPayload,
        effective_guardrails: &LocalGuardrailConfig,
        locale: Locale,
    ) -> Result<(Value, GuardrailTelemetry), BridgeError> {
        self.inner
            .call_mcp_extension(rpc, effective_guardrails, locale)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteReadOnlyAdapter;
    use toolhook_wire::{ActorClass, AgentPrincipal, IdentityEnvelope, WireMaskMode};

    fn mk_invoke(tool: &str, args: Value) -> ToolInvokePayload {
        ToolInvokePayload {
            identity: IdentityEnvelope {
                trace_id: "tr_nq_1".into(),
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
        }
    }

    #[tokio::test]
    async fn named_queries_block_mutations_prevent_injection_and_support_last4_mask() {
        let db_path = std::env::temp_dir().join(format!("th-named-q-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&db_path);
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE patients (id INTEGER PRIMARY KEY, full_name TEXT, ssn TEXT); \
                 INSERT INTO patients VALUES (1, 'Alice Smith', '123-45-6789');",
            )
            .unwrap();
        }
        let inner = Arc::new(
            SqliteReadOnlyAdapter::open_readonly(db_path.to_str().unwrap(), 60, Locale::En)
                .unwrap(),
        );

        // Mutating template rejected at startup
        let bad = WithNamedQueriesAdapter::new(
            inner.clone(),
            SqlDialectKind::Sqlite,
            vec![NamedSqlQuerySpec {
                name: "wipe_patients".into(),
                description: "bad".into(),
                sql: "DELETE FROM patients WHERE id = :id".into(),
                params: BTreeMap::from([("id".into(), "integer".into())]),
            }],
            false,
        );
        assert!(bad.is_err());

        let adapter = WithNamedQueriesAdapter::new(
            inner,
            SqlDialectKind::Sqlite,
            vec![NamedSqlQuerySpec {
                name: "find_patient".into(),
                description: "Find patient by exact name".into(),
                sql: "SELECT id, full_name, ssn FROM patients WHERE full_name = :name".into(),
                params: BTreeMap::from([("name".into(), "string".into())]),
            }],
            true,
        )
        .unwrap();

        let names: Vec<String> = adapter.manifest().into_iter().map(|t| t.name).collect();
        assert!(names.contains(&"find_patient".into()));
        assert!(!names.contains(&"query_readonly".into()));

        // Ad-hoc query_readonly denied
        let adhoc = adapter
            .call_tool(
                &mk_invoke("query_readonly", json!({ "sql": "SELECT 1" })),
                &LocalGuardrailConfig::default(),
                Locale::En,
            )
            .await;
        assert_eq!(adhoc.unwrap_err().code(), "ADHOC_SQL_DISABLED");

        // SQL injection attempt safely escaped as string literal -> 0 rows
        let (_, inj, _) = adapter
            .call_tool(
                &mk_invoke(
                    "find_patient",
                    json!({ "name": "' OR 1=1; DROP TABLE patients; --" }),
                ),
                &LocalGuardrailConfig::default(),
                Locale::En,
            )
            .await
            .unwrap();
        assert_eq!(inj["rows"].as_array().unwrap().len(), 0);

        // Valid query with WireMaskMode::Last4 returns ***-6789
        let last4_cfg = LocalGuardrailConfig {
            mask_mode: WireMaskMode::Last4,
            ..LocalGuardrailConfig::default()
        };
        let (_, ok, _) = adapter
            .call_tool(
                &mk_invoke("find_patient", json!({ "name": "Alice Smith" })),
                &last4_cfg,
                Locale::En,
            )
            .await
            .unwrap();
        assert_eq!(ok["rows"][0]["ssn"], "***-6789");

        let _ = std::fs::remove_file(&db_path);
    }
}
