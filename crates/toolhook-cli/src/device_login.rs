use std::path::Path;

use serde_json::{json, Value};

/// Start RFC 8628 device authorization flow (`POST /v1/auth/device/start`).
pub async fn start_device_authorization(cp_url: &str) -> Result<Value, String> {
    let url = format!("{}/v1/auth/device/start", cp_url.trim_end_matches('/'));
    let resp = reqwest::Client::new()
        .post(url)
        .send()
        .await
        .map_err(|e| format!("device auth start failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("device auth start HTTP {}", resp.status()));
    }
    resp.json::<Value>().await.map_err(|e| e.to_string())
}

/// Poll RFC 8628 device authorization once (`POST /v1/auth/device/poll`).
/// Returns `Ok(None)` when status is `202 authorization_pending`, `Ok(Some(json))` when approved.
pub async fn poll_device_authorization_once(
    cp_url: &str,
    device_code: &str,
) -> Result<Option<Value>, String> {
    let url = format!("{}/v1/auth/device/poll", cp_url.trim_end_matches('/'));
    let resp = reqwest::Client::new()
        .post(url)
        .json(&json!({ "device_code": device_code }))
        .send()
        .await
        .map_err(|e| format!("device auth poll failed: {e}"))?;
    if resp.status().as_u16() == 202 {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(format!("device auth poll HTTP {}", resp.status()));
    }
    let val = resp.json::<Value>().await.map_err(|e| e.to_string())?;
    if val.get("status").and_then(Value::as_str) == Some("approved") {
        Ok(Some(val))
    } else {
        Ok(None)
    }
}

/// Persist CLI bootstrap credentials with strict `0600` owner-only permissions on Unix.
pub fn save_bootstrap_credentials(path: &Path, payload: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let bytes = serde_json::to_vec_pretty(payload).map_err(|e| e.to_string())?;
    std::fs::write(path, bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        let _ = std::fs::set_permissions(path, perms);
    }
    Ok(())
}

/// Explicitly submit one-line CLI feedback (`source = "cli"`, zero silent telemetry).
pub async fn submit_cli_feedback(
    cp_url: &str,
    message: &str,
    category: &str,
    trace_id: Option<&str>,
    error_code: Option<&str>,
) -> Result<Value, String> {
    let url = format!("{}/v1/public/feedback", cp_url.trim_end_matches('/'));
    let resp = reqwest::Client::new()
        .post(url)
        .json(&json!({
            "source": "cli",
            "category": category,
            "message": message,
            "redacted_trace_id": trace_id,
            "redacted_error_code": error_code
        }))
        .send()
        .await
        .map_err(|e| format!("feedback submission failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("feedback HTTP {}", resp.status()));
    }
    resp.json::<Value>().await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{http::StatusCode, routing::post, Json, Router};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn device_login_poll_bootstrap_0600_and_cli_feedback() {
        let polls = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route(
                "/v1/auth/device/start",
                post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "device_code": "th_dev_123",
                            "user_code": "ABCD-EFGH",
                            "verification_uri": "https://app.toolhook.dev/device",
                            "expires_in": 600
                        })),
                    )
                }),
            )
            .route(
                "/v1/auth/device/poll",
                post({
                    let polls = polls.clone();
                    move || {
                        let polls = polls.clone();
                        async move {
                            if polls.fetch_add(1, Ordering::SeqCst) == 0 {
                                (
                                    StatusCode::ACCEPTED,
                                    Json(json!({ "status": "authorization_pending" })),
                                )
                            } else {
                                (
                                    StatusCode::OK,
                                    Json(json!({
                                        "status": "approved",
                                        "ticket": "signed.ticket.v3",
                                        "workspace_id": "ws_1"
                                    })),
                                )
                            }
                        }
                    }
                }),
            )
            .route(
                "/v1/public/feedback",
                post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(json!({ "ok": true, "ticket_id": "fb_1" })),
                    )
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let started = start_device_authorization(&base).await.unwrap();
        assert_eq!(started["user_code"], "ABCD-EFGH");

        assert!(poll_device_authorization_once(&base, "th_dev_123")
            .await
            .unwrap()
            .is_none());
        let approved = poll_device_authorization_once(&base, "th_dev_123")
            .await
            .unwrap()
            .expect("second poll approves");
        assert_eq!(approved["ticket"], "signed.ticket.v3");

        let out_path = std::env::temp_dir().join(format!("th-boot-{}.json", std::process::id()));
        save_bootstrap_credentials(&out_path, &approved).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_file(&out_path);

        let fb = submit_cli_feedback(&base, "Great CLI!", "general", Some("tr_1"), None)
            .await
            .unwrap();
        assert_eq!(fb["ok"], true);
    }
}
