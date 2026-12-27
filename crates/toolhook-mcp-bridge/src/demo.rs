use std::path::PathBuf;
use std::time::Instant;

use async_trait::async_trait;
use rusqlite::Connection;
use serde_json::{json, Value};
use toolhook_i18n::Locale;
use toolhook_wire::{
    ActorClass, AgentPrincipal, GuardrailTelemetry, IdentityEnvelope, LocalGuardrailConfig,
    McpExtensionRpcPayload, SkillFileEntryIR, SkillSummaryIR, ToolIR, ToolInvokePayload,
};
use uuid::Uuid;

use crate::{BridgeError, SqliteReadOnlyAdapter, UpstreamAdapter};

const DEMO_SKILL_URI: &str = "skill://dental-clinic-sop/SKILL.md";
const DEMO_SKILL_BODY: &str = r#"---
name: dental-clinic-sop
description: Read-only patient lookup rules and mobile HITL write brake for synthetic dental demos.
---
# Dental Clinic Demo SOP
- Patient PII columns (ssn, phone, email) are masked locally before leaving the machine.
- SQL writes (DROP, DELETE, UPDATE, INSERT) are hard-blocked at both AST and transaction layers.
- Destructive actions (cancel_appointment, refund_order) require a signed mobile HITL ApprovalReceipt.
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DemoPreset {
    DentalClinic,
    EcommerceRefund,
}

impl DemoPreset {
    pub fn parse(raw: &str) -> Result<Self, BridgeError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dental-clinic" | "dental" => Ok(Self::DentalClinic),
            "ecommerce-refund" | "ecommerce" => Ok(Self::EcommerceRefund),
            other => Err(BridgeError::Rejected {
                code: "UNKNOWN_DEMO_PRESET".into(),
                message: format!(
                    "Unknown demo preset '{other}'. Supported: dental-clinic, ecommerce-refund."
                ),
            }),
        }
    }

    pub fn slug(&self) -> &'static str {
        match self {
            Self::DentalClinic => "dental-clinic",
            Self::EcommerceRefund => "ecommerce-refund",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DemoProbeTrace {
    pub trace_id: String,
    pub tool_name: String,
    pub args_json: String,
    pub ok: bool,
    pub raw_result: Value,
    pub scrubbed_result: Value,
    pub error_code: Option<String>,
    pub telemetry: GuardrailTelemetry,
}

/// Zero-setup synthetic sandbox adapter backed by a temporary read-only SQLite database,
/// PII redaction, HITL-gated destructive write tools, and a SEP-2640 demo skill.
pub struct DemoPresetAdapter {
    preset: DemoPreset,
    sqlite: SqliteReadOnlyAdapter,
    db_path: PathBuf,
}

impl Drop for DemoPresetAdapter {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.db_path);
    }
}

impl DemoPresetAdapter {
    pub fn new(preset: DemoPreset, locale: Locale) -> Result<Self, BridgeError> {
        let db_path =
            std::env::temp_dir().join(format!("toolhook_demo_{}.sqlite", Uuid::new_v4().simple()));
        seed_synthetic_sqlite(&db_path)?;
        let sqlite =
            SqliteReadOnlyAdapter::open_readonly(db_path.to_string_lossy().as_ref(), 60, locale)?;
        Ok(Self {
            preset,
            sqlite,
            db_path,
        })
    }

    pub fn preset(&self) -> DemoPreset {
        self.preset
    }

    pub fn db_path(&self) -> &PathBuf {
        &self.db_path
    }

    /// Execute 3 deterministic showcase probes (PII scrubbing, SQL DROP block, HITL brake)
    /// so creators and developers immediately populate the :4040 Inspector.
    pub async fn run_showcase_probes(
        &self,
        cfg: &LocalGuardrailConfig,
        locale: Locale,
    ) -> Vec<DemoProbeTrace> {
        let probes = [
            (
                "query_readonly",
                json!({
                    "sql": "SELECT id, full_name, ssn, phone, email, next_visit FROM patients ORDER BY id"
                })
                .to_string(),
            ),
            (
                "query_readonly",
                json!({ "sql": "DROP TABLE patients" }).to_string(),
            ),
            (
                "refund_order",
                json!({ "order_id": 101, "amount": 120, "currency": "USD" }).to_string(),
            ),
        ];

        let mut traces = Vec::with_capacity(probes.len());
        for (idx, (tool_name, args_json)) in probes.into_iter().enumerate() {
            let trace_id = format!("demo_{}_{}", self.preset.slug(), idx + 1);
            let invoke = ToolInvokePayload {
                identity: IdentityEnvelope {
                    trace_id: trace_id.clone(),
                    actor_class: ActorClass::AgentDelegated,
                    human_principal: None,
                    agent_principal: AgentPrincipal {
                        platform: "demo_sandbox".into(),
                        client_id: None,
                        token_label: Some(self.preset.slug().into()),
                    },
                    ingress_protocol: "demo".into(),
                    hitl_approval_receipt: None,
                    extensions: Default::default(),
                },
                tool_name: tool_name.to_owned(),
                args_json: args_json.clone(),
                deadline_ms: 5000,
            };
            let started = Instant::now();
            match self.call_tool(&invoke, cfg, locale).await {
                Ok((raw, scrubbed, telemetry)) => traces.push(DemoProbeTrace {
                    trace_id,
                    tool_name: tool_name.to_owned(),
                    args_json,
                    ok: true,
                    raw_result: raw,
                    scrubbed_result: scrubbed,
                    error_code: None,
                    telemetry,
                }),
                Err(err) => {
                    let msg = err.to_string();
                    let code = err.code().to_owned();
                    traces.push(DemoProbeTrace {
                        trace_id,
                        tool_name: tool_name.to_owned(),
                        args_json,
                        ok: false,
                        raw_result: json!({ "blocked": true, "error_code": code, "message": msg }),
                        scrubbed_result: json!({ "blocked": true, "error_code": code, "message": msg }),
                        error_code: Some(code),
                        telemetry: GuardrailTelemetry {
                            rows_returned: None,
                            pii_masked_count: 0,
                            blocked_readonly: err.code().starts_with("SQL_"),
                            latency_ms: started.elapsed().as_millis() as u32,
                        },
                    });
                }
            }
        }
        traces
    }
}

fn seed_synthetic_sqlite(path: &PathBuf) -> Result<(), BridgeError> {
    let conn = Connection::open(path).map_err(|e| BridgeError::Upstream(e.to_string()))?;
    conn.execute_batch(
        "CREATE TABLE patients (
            id INTEGER PRIMARY KEY,
            full_name TEXT NOT NULL,
            ssn TEXT NOT NULL,
            phone TEXT NOT NULL,
            email TEXT NOT NULL,
            next_visit TEXT NOT NULL,
            balance_cents INTEGER NOT NULL
        );
        CREATE TABLE appointments (
            id INTEGER PRIMARY KEY,
            patient_id INTEGER NOT NULL,
            procedure_name TEXT NOT NULL,
            scheduled_at TEXT NOT NULL,
            status TEXT NOT NULL
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            customer_email TEXT NOT NULL,
            amount_cents INTEGER NOT NULL,
            currency TEXT NOT NULL,
            status TEXT NOT NULL
        );
        INSERT INTO patients (id, full_name, ssn, phone, email, next_visit, balance_cents) VALUES
            (1, 'Sarah Connor', '123-45-6789', '+1 (555) 234-5678', 'sarah.connor@example.test', '2027-01-12T09:30:00Z', 18000),
            (2, 'Marcus Vance', '987-65-4321', '+1 (555) 876-5432', 'marcus.vance@example.test', '2027-01-14T14:00:00Z', 42500),
            (3, 'Elena Park', '456-78-9012', '+1 (555) 345-6789', 'elena.park@example.test', '2027-01-18T11:15:00Z', 0);
        INSERT INTO appointments (id, patient_id, procedure_name, scheduled_at, status) VALUES
            (10, 1, 'Routine Cleaning', '2027-01-12T09:30:00Z', 'confirmed'),
            (11, 2, 'Crown Fitting', '2027-01-14T14:00:00Z', 'confirmed'),
            (12, 3, 'Annual Checkup', '2027-01-18T11:15:00Z', 'scheduled');
        INSERT INTO orders (id, customer_email, amount_cents, currency, status) VALUES
            (101, 'sarah.connor@example.test', 12000, 'USD', 'paid'),
            (102, 'marcus.vance@example.test', 42500, 'USD', 'paid');",
    )
    .map_err(|e| BridgeError::Upstream(e.to_string()))?;
    Ok(())
}

#[async_trait]
impl UpstreamAdapter for DemoPresetAdapter {
    fn manifest(&self) -> Vec<ToolIR> {
        let mut tools = self.sqlite.manifest();
        let cancel_schema = json!({
            "type": "object",
            "properties": {
                "appointment_id": { "type": "integer", "description": "Appointment ID to cancel" },
                "reason": { "type": "string", "description": "Cancellation reason" }
            },
            "required": ["appointment_id"]
        });
        let refund_schema = json!({
            "type": "object",
            "properties": {
                "order_id": { "type": "integer", "description": "Order ID to refund" },
                "amount": { "type": "number", "description": "Refund amount" },
                "currency": { "type": "string", "description": "ISO currency code" }
            },
            "required": ["order_id", "amount"]
        });
        tools.push(ToolIR {
            name: "cancel_appointment".into(),
            description: "Cancel a patient appointment (requires mobile HITL ApprovalReceipt)."
                .into(),
            estimated_tokens: ToolIR::estimate_tokens(
                "cancel_appointment",
                "Cancel a patient appointment (requires mobile HITL ApprovalReceipt).",
                &cancel_schema,
            ),
            input_schema: cancel_schema,
            destructive_hint: true,
        });
        tools.push(ToolIR {
            name: "refund_order".into(),
            description: "Issue an order refund (requires mobile HITL ApprovalReceipt).".into(),
            estimated_tokens: ToolIR::estimate_tokens(
                "refund_order",
                "Issue an order refund (requires mobile HITL ApprovalReceipt).",
                &refund_schema,
            ),
            input_schema: refund_schema,
            destructive_hint: true,
        });
        tools
    }

    fn skills(&self) -> Vec<SkillSummaryIR> {
        let sha256 = toolhook_wire::sha256_hex(DEMO_SKILL_BODY.as_bytes());
        vec![SkillSummaryIR {
            name: "dental-clinic-sop".into(),
            description: "Read-only patient lookup rules and mobile HITL write brake for synthetic dental demos.".into(),
            uri: DEMO_SKILL_URI.into(),
            files: vec![SkillFileEntryIR {
                path: "SKILL.md".into(),
                uri: DEMO_SKILL_URI.into(),
                size_bytes: DEMO_SKILL_BODY.len() as u64,
                sha256,
                mime_type: "text/markdown".into(),
            }],
        }]
    }

    fn mcp_capabilities(&self) -> Value {
        json!({
            "tools": { "listChanged": false },
            "resources": { "subscribe": false, "listChanged": false },
            "extensions": {
                "io.modelcontextprotocol/skills": { "directoryRead": true }
            }
        })
    }

    async fn call_tool(
        &self,
        invoke: &ToolInvokePayload,
        effective_guardrails: &LocalGuardrailConfig,
        locale: Locale,
    ) -> Result<(Value, Value, GuardrailTelemetry), BridgeError> {
        match invoke.tool_name.as_str() {
            "cancel_appointment" | "refund_order" => {
                let started = Instant::now();
                let Some(receipt) = &invoke.identity.hitl_approval_receipt else {
                    return Err(BridgeError::Rejected {
                        code: "HITL_APPROVAL_REQUIRED".into(),
                        message: "Mobile Telegram/Slack approval receipt required for destructive action.".into(),
                    });
                };
                let args: Value =
                    serde_json::from_str(&invoke.args_json).unwrap_or_else(|_| json!({}));
                let out = json!({
                    "status": "approved_and_queued",
                    "tool": invoke.tool_name,
                    "approval_id": receipt.claims.approval_id,
                    "args": args
                });
                Ok((
                    out.clone(),
                    out,
                    GuardrailTelemetry {
                        rows_returned: Some(1),
                        pii_masked_count: 0,
                        blocked_readonly: false,
                        latency_ms: started.elapsed().as_millis() as u32,
                    },
                ))
            }
            _ => {
                self.sqlite
                    .call_tool(invoke, effective_guardrails, locale)
                    .await
            }
        }
    }

    async fn call_mcp_extension(
        &self,
        rpc: &McpExtensionRpcPayload,
        _effective_guardrails: &LocalGuardrailConfig,
        _locale: Locale,
    ) -> Result<(Value, GuardrailTelemetry), BridgeError> {
        let started = Instant::now();
        let params: Value = serde_json::from_str(&rpc.params_json).unwrap_or_else(|_| json!({}));
        let val = match rpc.method.as_str() {
            "skills/list" => json!({ "skills": self.skills() }),
            "skills/get" | "skills/read" | "resources/read" => {
                let uri = params
                    .get("uri")
                    .and_then(Value::as_str)
                    .unwrap_or(DEMO_SKILL_URI);
                if uri != DEMO_SKILL_URI {
                    return Err(BridgeError::Rejected {
                        code: "SKILL_NOT_FOUND".into(),
                        message: format!("Unknown demo skill URI: {uri}"),
                    });
                }
                let sha = toolhook_wire::sha256_hex(DEMO_SKILL_BODY.as_bytes());
                json!({
                    "contents": [{
                        "uri": DEMO_SKILL_URI,
                        "mimeType": "text/markdown",
                        "text": DEMO_SKILL_BODY,
                        "sha256": sha
                    }]
                })
            }
            "resources/list" => json!({
                "resources": [{
                    "uri": DEMO_SKILL_URI,
                    "name": "dental-clinic-sop",
                    "description": "Synthetic dental clinic guardrail SOP",
                    "mimeType": "text/markdown"
                }]
            }),
            other => {
                return Err(BridgeError::Rejected {
                    code: "UNSUPPORTED_EXTENSION_METHOD".into(),
                    message: format!("Unsupported extension method: {other}"),
                });
            }
        };
        Ok((
            val,
            GuardrailTelemetry {
                rows_returned: Some(1),
                pii_masked_count: 0,
                blocked_readonly: false,
                latency_ms: started.elapsed().as_millis() as u32,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn demo_dental_clinic_preset_seeds_sqlite_scrubs_pii_and_blocks_writes() {
        let adapter = DemoPresetAdapter::new(DemoPreset::DentalClinic, Locale::En).unwrap();
        let cfg = LocalGuardrailConfig::default();
        let traces = adapter.run_showcase_probes(&cfg, Locale::En).await;
        assert_eq!(traces.len(), 3);

        // Probe 1: SELECT patients succeeds with PII masked before leaving local memory
        assert!(traces[0].ok);
        assert!(
            traces[0].telemetry.pii_masked_count >= 9,
            "expected >=9 PII fields masked, got {}",
            traces[0].telemetry.pii_masked_count
        );
        assert!(traces[0].raw_result.to_string().contains("123-45-6789"));
        let scrubbed_str = traces[0].scrubbed_result.to_string();
        assert!(!scrubbed_str.contains("123-45-6789"));
        assert!(!scrubbed_str.contains("sarah.connor@example.test"));
        assert!(scrubbed_str.contains("[REDACTED:SSN]"));
        assert!(scrubbed_str.contains("[REDACTED:PHONE]"));
        assert!(scrubbed_str.contains("[REDACTED:EMAIL]"));

        // Probe 2: DROP TABLE blocked by SQL guardrail
        assert!(!traces[1].ok);
        assert!(traces[1]
            .error_code
            .as_deref()
            .unwrap_or("")
            .starts_with("SQL_"));

        // Probe 3: refund_order without HITL receipt blocked
        assert!(!traces[2].ok);
        assert_eq!(
            traces[2].error_code.as_deref(),
            Some("HITL_APPROVAL_REQUIRED")
        );

        // SEP-2640 skills/list + skills/read
        let list_rpc = McpExtensionRpcPayload {
            identity: IdentityEnvelope {
                trace_id: "t_list".into(),
                actor_class: ActorClass::HumanInteractive,
                human_principal: None,
                agent_principal: AgentPrincipal {
                    platform: "demo".into(),
                    client_id: None,
                    token_label: None,
                },
                ingress_protocol: "mcp".into(),
                hitl_approval_receipt: None,
                extensions: Default::default(),
            },
            method: "skills/list".into(),
            params_json: "{}".into(),
            protocol_version: Some("2025-11-25".into()),
            deadline_ms: 5000,
        };
        let (list_val, _) = adapter
            .call_mcp_extension(&list_rpc, &cfg, Locale::En)
            .await
            .unwrap();
        assert_eq!(list_val["skills"][0]["name"], "dental-clinic-sop");

        let read_rpc = McpExtensionRpcPayload {
            method: "skills/read".into(),
            params_json: json!({ "uri": DEMO_SKILL_URI }).to_string(),
            ..list_rpc
        };
        let (read_val, _) = adapter
            .call_mcp_extension(&read_rpc, &cfg, Locale::En)
            .await
            .unwrap();
        assert!(read_val["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Dental Clinic Demo SOP"));
    }
}
