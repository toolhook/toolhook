use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::redirect::Policy;
use serde_json::Value;
use toolhook_guardrails::PiiScrubber;
use toolhook_wire::{
    GuardrailTelemetry, LocalGuardrailConfig, PrivateRpcInvokePayload, PrivateRpcResultPayload,
};
use url::Url;

/// Controlled local target registry for `0x20` authenticated private service RPC streams.
/// Never dials arbitrary host:port values from cloud frames — every `service_name` must be declared
/// locally in `toolhook.yaml`.
#[derive(Clone)]
pub struct PrivateServiceAdapter {
    targets: BTreeMap<String, Url>,
    client: reqwest::Client,
}

impl PrivateServiceAdapter {
    pub fn from_map(raw: &BTreeMap<String, String>) -> Result<Self, String> {
        let mut targets = BTreeMap::new();
        for (name, origin_str) in raw {
            let trimmed = name.trim();
            if trimmed.is_empty()
                || !trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            {
                return Err(format!("Invalid private_services name: '{name}'"));
            }
            let parsed = Url::parse(origin_str.trim())
                .map_err(|e| format!("Invalid origin URL for service '{trimmed}': {e}"))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(format!(
                    "Service '{trimmed}' origin must use http:// or https://"
                ));
            }
            targets.insert(trimmed.to_owned(), parsed);
        }
        let client = reqwest::Client::builder()
            .user_agent(concat!(
                "toolhook-cli/",
                env!("CARGO_PKG_VERSION"),
                " (+https://toolhook.dev)"
            ))
            .redirect(Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("failed to build HTTP client: {e}"))?;
        Ok(Self { targets, client })
    }

    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    pub fn service_names(&self) -> Vec<String> {
        self.targets.keys().cloned().collect()
    }

    pub async fn invoke(
        &self,
        req: &PrivateRpcInvokePayload,
        guardrails: &LocalGuardrailConfig,
    ) -> PrivateRpcResultPayload {
        let started = Instant::now();
        let Some(base_url) = self.targets.get(&req.service_name) else {
            return PrivateRpcResultPayload {
                trace_id: req.identity.trace_id.clone(),
                ok: false,
                status_code: 404,
                headers: BTreeMap::new(),
                body_b64: String::new(),
                error_code: Some("PRIVATE_SERVICE_NOT_ALLOWED".into()),
                error_message: Some(format!(
                    "Service '{}' is not registered in local private_services.",
                    req.service_name
                )),
                telemetry: GuardrailTelemetry {
                    latency_ms: started.elapsed().as_millis() as u32,
                    ..Default::default()
                },
            };
        };

        let path = req.method_path.trim();
        if !path.starts_with('/')
            || path.contains("..")
            || path.contains('@')
            || path.contains('\\')
        {
            return PrivateRpcResultPayload {
                trace_id: req.identity.trace_id.clone(),
                ok: false,
                status_code: 400,
                headers: BTreeMap::new(),
                body_b64: String::new(),
                error_code: Some("INVALID_METHOD_PATH".into()),
                error_message: Some("method_path must start with '/' without traversal.".into()),
                telemetry: GuardrailTelemetry {
                    latency_ms: started.elapsed().as_millis() as u32,
                    ..Default::default()
                },
            };
        }

        let target_url = format!("{}{}", base_url.as_str().trim_end_matches('/'), path);
        let Ok(parsed_target) = Url::parse(&target_url) else {
            return PrivateRpcResultPayload {
                trace_id: req.identity.trace_id.clone(),
                ok: false,
                status_code: 400,
                headers: BTreeMap::new(),
                body_b64: String::new(),
                error_code: Some("INVALID_TARGET_URL".into()),
                error_message: Some("Malformed private RPC target URL.".into()),
                telemetry: GuardrailTelemetry {
                    latency_ms: started.elapsed().as_millis() as u32,
                    ..Default::default()
                },
            };
        };
        if parsed_target.origin() != base_url.origin() {
            return PrivateRpcResultPayload {
                trace_id: req.identity.trace_id.clone(),
                ok: false,
                status_code: 403,
                headers: BTreeMap::new(),
                body_b64: String::new(),
                error_code: Some("ORIGIN_PIN_VIOLATION".into()),
                error_message: Some("Private RPC cannot escape its configured origin.".into()),
                telemetry: GuardrailTelemetry {
                    latency_ms: started.elapsed().as_millis() as u32,
                    ..Default::default()
                },
            };
        }

        let body_bytes = match STANDARD.decode(req.body_b64.as_bytes()) {
            Ok(b) => b,
            Err(_) => {
                return PrivateRpcResultPayload {
                    trace_id: req.identity.trace_id.clone(),
                    ok: false,
                    status_code: 400,
                    headers: BTreeMap::new(),
                    body_b64: String::new(),
                    error_code: Some("INVALID_BODY_B64".into()),
                    error_message: Some("body_b64 must be standard base64.".into()),
                    telemetry: GuardrailTelemetry {
                        latency_ms: started.elapsed().as_millis() as u32,
                        ..Default::default()
                    },
                };
            }
        };

        let mut builder = self
            .client
            .post(parsed_target)
            .timeout(Duration::from_millis(
                req.deadline_ms.clamp(200, 10_000) as u64
            ))
            .header("x-toolhook-trace-id", &req.identity.trace_id)
            .body(body_bytes);

        for (k, v) in &req.headers {
            let lower = k.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "host" | "content-length" | "transfer-encoding"
            ) {
                continue;
            }
            builder = builder.header(k.as_str(), v.as_str());
        }

        let resp = match builder.send().await {
            Ok(r) => r,
            Err(e) => {
                return PrivateRpcResultPayload {
                    trace_id: req.identity.trace_id.clone(),
                    ok: false,
                    status_code: 502,
                    headers: BTreeMap::new(),
                    body_b64: String::new(),
                    error_code: Some("UPSTREAM_UNREACHABLE".into()),
                    error_message: Some(e.to_string()),
                    telemetry: GuardrailTelemetry {
                        latency_ms: started.elapsed().as_millis() as u32,
                        ..Default::default()
                    },
                };
            }
        };

        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let mut resp_headers = BTreeMap::new();
        if !content_type.is_empty() {
            resp_headers.insert("content-type".into(), content_type.clone());
        }

        let raw_bytes = resp.bytes().await.unwrap_or_default();
        let (final_bytes, pii_masked_count) = if content_type.to_ascii_lowercase().contains("json")
        {
            if let Ok(json_val) = serde_json::from_slice::<Value>(&raw_bytes) {
                let scrubber = PiiScrubber::new(
                    &guardrails.mask_columns,
                    crate::mask_mode_from_wire(guardrails.mask_mode),
                );
                let (scrubbed, masked) = scrubber.scrub_json(&json_val);
                (
                    serde_json::to_vec(&scrubbed).unwrap_or_else(|_| raw_bytes.to_vec()),
                    masked,
                )
            } else {
                (raw_bytes.to_vec(), 0)
            }
        } else {
            (raw_bytes.to_vec(), 0)
        };

        PrivateRpcResultPayload {
            trace_id: req.identity.trace_id.clone(),
            ok: (200..300).contains(&status),
            status_code: status,
            headers: resp_headers,
            body_b64: STANDARD.encode(final_bytes),
            error_code: None,
            error_message: None,
            telemetry: GuardrailTelemetry {
                rows_returned: Some(1),
                pii_masked_count,
                blocked_readonly: false,
                latency_ms: started.elapsed().as_millis() as u32,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::post, Json, Router};
    use serde_json::json;
    use tokio::net::TcpListener;
    use toolhook_wire::{ActorClass, AgentPrincipal, IdentityEnvelope};

    #[tokio::test]
    async fn private_service_adapter_pins_origin_and_scrubs_json_pii() {
        let app = Router::new().route(
            "/grpc.billing/GetAccount",
            post(|| async { Json(json!({ "account": "acme", "ssn": "123-45-6789" })) }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut map = BTreeMap::new();
        map.insert("billing-grpc".into(), format!("http://{addr}"));
        let adapter = PrivateServiceAdapter::from_map(&map).unwrap();

        let make_req = |svc: &str, path: &str| PrivateRpcInvokePayload {
            identity: IdentityEnvelope {
                trace_id: "tr_priv_1".into(),
                actor_class: ActorClass::MachineAutonomous,
                human_principal: None,
                agent_principal: AgentPrincipal {
                    platform: "cloud_worker".into(),
                    client_id: None,
                    token_label: None,
                },
                ingress_protocol: "private_rpc".into(),
                hitl_approval_receipt: None,
                extensions: BTreeMap::new(),
            },
            service_name: svc.into(),
            method_path: path.into(),
            headers: BTreeMap::new(),
            body_b64: STANDARD.encode(b"{}"),
            client_cert_sha256: Some("abc123".into()),
            deadline_ms: 3000,
        };

        // Undeclared service rejected
        let missing = adapter
            .invoke(
                &make_req("ssh-bastion", "/exec"),
                &LocalGuardrailConfig::default(),
            )
            .await;
        assert!(!missing.ok);
        assert_eq!(
            missing.error_code.as_deref(),
            Some("PRIVATE_SERVICE_NOT_ALLOWED")
        );

        // Path traversal rejected
        let trav = adapter
            .invoke(
                &make_req("billing-grpc", "/../etc/passwd"),
                &LocalGuardrailConfig::default(),
            )
            .await;
        assert!(!trav.ok);
        assert_eq!(trav.error_code.as_deref(), Some("INVALID_METHOD_PATH"));

        // Valid declared RPC succeeds and masks PII locally
        let ok = adapter
            .invoke(
                &make_req("billing-grpc", "/grpc.billing/GetAccount"),
                &LocalGuardrailConfig::default(),
            )
            .await;
        assert!(ok.ok);
        assert_eq!(ok.status_code, 200);
        let decoded = STANDARD.decode(ok.body_b64).unwrap();
        let val: Value = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(val["ssn"], "[REDACTED:SSN]");
        assert!(ok.telemetry.pii_masked_count >= 1);
    }
}
