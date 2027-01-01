use std::collections::BTreeMap;
use std::time::Instant;

use async_trait::async_trait;
use serde_json::{json, Value};
use toolhook_guardrails::PiiScrubber;
use toolhook_i18n::Locale;
use toolhook_wire::{GuardrailTelemetry, LocalGuardrailConfig, ToolIR, ToolInvokePayload};

use crate::{BridgeError, DeclaredRoute, OpenApiOriginGuard, UpstreamAdapter};

#[derive(Debug, Clone)]
struct OpenApiOp {
    tool: ToolIR,
    method: String,
    path_template: String,
    is_write: bool,
}

/// Auto-imports OpenAPI 3.0/3.1 JSON specifications into ToolIR with origin pinning,
/// zero redirects, path-traversal defense, read-only/HITL write lock, and PII scrubbing.
#[derive(Debug, Clone)]
pub struct OpenApiAdapter {
    guard: OpenApiOriginGuard,
    ops: BTreeMap<String, OpenApiOp>,
}

fn sanitize_op_name(method: &str, path_template: &str) -> String {
    let slug: String = path_template
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let compact = slug
        .split('_')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("_");
    format!("{}_{}", method.to_ascii_lowercase(), compact)
}

impl OpenApiAdapter {
    pub fn from_spec(base_url_str: &str, spec: &Value) -> Result<Self, BridgeError> {
        let paths = spec
            .get("paths")
            .and_then(Value::as_object)
            .ok_or_else(|| BridgeError::Rejected {
                code: "OPENAPI_INVALID_SPEC".into(),
                message: "OpenAPI document is missing a top-level 'paths' object.".into(),
            })?;

        let mut declared = Vec::new();
        let mut ops = BTreeMap::new();

        for (path_template, item) in paths {
            let Some(item_obj) = item.as_object() else {
                continue;
            };
            for method in ["get", "post", "put", "patch", "delete"] {
                let Some(op) = item_obj.get(method).and_then(Value::as_object) else {
                    continue;
                };
                let upper = method.to_ascii_uppercase();
                let name = op
                    .get("operationId")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| sanitize_op_name(method, path_template));
                let description = op
                    .get("summary")
                    .or_else(|| op.get("description"))
                    .and_then(Value::as_str)
                    .unwrap_or("OpenAPI operation")
                    .to_owned();

                let mut props = serde_json::Map::new();
                let mut required = Vec::new();
                if let Some(params) = op.get("parameters").and_then(Value::as_array) {
                    for p in params {
                        if let Some(pname) = p.get("name").and_then(Value::as_str) {
                            let schema = p
                                .get("schema")
                                .cloned()
                                .unwrap_or_else(|| json!({ "type": "string" }));
                            props.insert(pname.to_owned(), schema);
                            if p.get("required").and_then(Value::as_bool) == Some(true) {
                                required.push(Value::String(pname.to_owned()));
                            }
                        }
                    }
                }
                if let Some(body_schema) = op
                    .get("requestBody")
                    .and_then(|rb| rb.pointer("/content/application~1json/schema"))
                {
                    props.insert("body".to_owned(), body_schema.clone());
                }
                let input_schema = json!({
                    "type": "object",
                    "properties": props,
                    "required": required
                });
                let is_write = method != "get";
                let estimated_tokens = ToolIR::estimate_tokens(&name, &description, &input_schema);
                declared.push(DeclaredRoute {
                    method: upper.clone(),
                    path_template: path_template.clone(),
                });
                ops.insert(
                    name.clone(),
                    OpenApiOp {
                        tool: ToolIR {
                            name,
                            description,
                            input_schema,
                            destructive_hint: is_write,
                            estimated_tokens,
                        },
                        method: upper,
                        path_template: path_template.clone(),
                        is_write,
                    },
                );
            }
        }

        let guard = OpenApiOriginGuard::new(base_url_str, declared)?;
        Ok(Self { guard, ops })
    }

    fn substitute_path(template: &str, args: &Value) -> Result<String, BridgeError> {
        let mut out = template.to_owned();
        if let Some(obj) = args.as_object() {
            for (k, v) in obj {
                let placeholder = format!("{{{k}}}");
                if out.contains(&placeholder) {
                    let s = match v {
                        Value::String(sv) => sv.clone(),
                        other => other.to_string(),
                    };
                    out = out.replace(&placeholder, &s);
                }
            }
        }
        if out.contains('{') || out.contains('}') {
            return Err(BridgeError::Rejected {
                code: "OPENAPI_MISSING_PATH_PARAM".into(),
                message: format!("Missing required path parameter in {template}"),
            });
        }
        Ok(out)
    }
}

#[async_trait]
impl UpstreamAdapter for OpenApiAdapter {
    fn manifest(&self) -> Vec<ToolIR> {
        self.ops.values().map(|o| o.tool.clone()).collect()
    }

    async fn call_tool(
        &self,
        invoke: &ToolInvokePayload,
        effective_guardrails: &LocalGuardrailConfig,
        _locale: Locale,
    ) -> Result<(Value, Value, GuardrailTelemetry), BridgeError> {
        let started = Instant::now();
        let op = self
            .ops
            .get(&invoke.tool_name)
            .ok_or_else(|| BridgeError::Rejected {
                code: "OPENAPI_UNKNOWN_TOOL".into(),
                message: format!("Unknown OpenAPI tool: {}", invoke.tool_name),
            })?;

        if op.is_write
            && effective_guardrails.read_only
            && invoke.identity.hitl_approval_receipt.is_none()
        {
            return Err(BridgeError::Rejected {
                code: "OPENAPI_WRITE_BLOCKED".into(),
                message: format!(
                    "{} {} is blocked in read-only mode without a verified ApprovalReceipt.",
                    op.method, op.path_template
                ),
            });
        }

        let args: Value = serde_json::from_str(&invoke.args_json).unwrap_or_else(|_| json!({}));
        let resolved_path = Self::substitute_path(&op.path_template, &args)?;
        let url = self
            .guard
            .validate_request(&op.method, &op.path_template, &resolved_path)?;

        let client = self.guard.http_client();
        let mut req = match op.method.as_str() {
            "GET" => client.get(url),
            "POST" => client.post(url),
            "PUT" => client.put(url),
            "PATCH" => client.patch(url),
            "DELETE" => client.delete(url),
            _ => {
                return Err(BridgeError::Rejected {
                    code: "OPENAPI_BAD_METHOD".into(),
                    message: format!("Unsupported method: {}", op.method),
                });
            }
        };
        if let Some(body) = args.get("body") {
            req = req.json(body);
        } else if matches!(op.method.as_str(), "POST" | "PUT" | "PATCH") {
            if let Some(obj) = args.as_object() {
                let mut rest = serde_json::Map::new();
                for (k, v) in obj {
                    if !op.path_template.contains(&format!("{{{k}}}")) {
                        rest.insert(k.clone(), v.clone());
                    }
                }
                if !rest.is_empty() {
                    req = req.json(&Value::Object(rest));
                }
            }
        }

        let resp = req
            .send()
            .await
            .map_err(|e| BridgeError::Upstream(format!("OpenAPI upstream request failed: {e}")))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| BridgeError::Upstream(e.to_string()))?;
        let raw: Value = serde_json::from_str(&text)
            .unwrap_or_else(|_| json!({ "status": status, "body": text }));

        let scrubber = PiiScrubber::new(
            &effective_guardrails.mask_columns,
            crate::mask_mode_from_wire(effective_guardrails.mask_mode),
        );
        let (scrubbed, pii_masked_count) = scrubber.scrub_json(&raw);

        Ok((
            raw,
            scrubbed,
            GuardrailTelemetry {
                rows_returned: None,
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
    use axum::{routing::get, Json, Router};
    use tokio::net::TcpListener;
    use toolhook_wire::{ActorClass, AgentPrincipal, IdentityEnvelope};

    #[tokio::test]
    async fn openapi_adapter_imports_pins_origin_blocks_writes_and_scrubs_pii() {
        let app = Router::new().route(
            "/orders/42",
            get(|| async {
                Json(json!({ "id": 42, "email": "alice@clinic.test", "ssn": "123-45-6789" }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let spec = json!({
            "openapi": "3.1.0",
            "paths": {
                "/orders/{id}": {
                    "get": {
                        "operationId": "get_order",
                        "summary": "Fetch order by ID",
                        "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }]
                    },
                    "delete": {
                        "operationId": "delete_order",
                        "summary": "Delete order"
                    }
                }
            }
        });
        let adapter = OpenApiAdapter::from_spec(&format!("http://{addr}"), &spec).unwrap();
        assert_eq!(adapter.manifest().len(), 2);

        let cfg = LocalGuardrailConfig::default();
        let identity = IdentityEnvelope {
            trace_id: "tr_oa_1".into(),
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
        };

        let (_, scrubbed, tel) = adapter
            .call_tool(
                &ToolInvokePayload {
                    identity: identity.clone(),
                    tool_name: "get_order".into(),
                    args_json: r#"{"id":"42"}"#.into(),
                    deadline_ms: 5000,
                },
                &cfg,
                Locale::En,
            )
            .await
            .unwrap();
        assert!(!scrubbed.to_string().contains("alice@clinic.test"));
        assert!(!scrubbed.to_string().contains("123-45-6789"));
        assert!(tel.pii_masked_count >= 2);

        // Traversal rejected
        let trav = adapter
            .call_tool(
                &ToolInvokePayload {
                    identity: identity.clone(),
                    tool_name: "get_order".into(),
                    args_json: r#"{"id":"../admin"}"#.into(),
                    deadline_ms: 5000,
                },
                &cfg,
                Locale::En,
            )
            .await;
        assert_eq!(trav.unwrap_err().code(), "OPENAPI_PATH_TRAVERSAL");

        // Write blocked in read_only mode without ApprovalReceipt
        let wr = adapter
            .call_tool(
                &ToolInvokePayload {
                    identity,
                    tool_name: "delete_order".into(),
                    args_json: r#"{"id":"42"}"#.into(),
                    deadline_ms: 5000,
                },
                &cfg,
                Locale::En,
            )
            .await;
        assert_eq!(wr.unwrap_err().code(), "OPENAPI_WRITE_BLOCKED");
    }
}
