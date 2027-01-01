use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{json, Value};

fn default_client_label() -> String {
    let os = match std::env::consts::OS {
        "macos" => "macOS",
        "linux" => "Linux",
        "windows" => "Windows",
        other => other,
    };
    format!("{os} ({})", std::env::consts::ARCH)
}

fn cli_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent(concat!(
            "toolhook-cli/",
            env!("CARGO_PKG_VERSION"),
            " (+https://toolhook.dev)"
        ))
        .build()
        .map_err(|e| e.to_string())
}

/// Start RFC 8628 device authorization flow (`POST /v1/auth/device/start`).
pub async fn start_device_authorization(cp_url: &str) -> Result<Value, String> {
    let url = format!("{}/v1/auth/device/start", cp_url.trim_end_matches('/'));
    let resp = cli_http_client()?
        .post(url)
        .json(&json!({
            "client_label": default_client_label()
        }))
        .send()
        .await
        .map_err(|e| format!("device auth start failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("device auth start HTTP {}", resp.status()));
    }
    resp.json::<Value>().await.map_err(|e| e.to_string())
}

/// Build the direct browser verification URL, preferring server-provided `verification_uri_complete`.
pub fn resolve_verification_url(started: &Value) -> String {
    if let Some(complete) = started
        .get("verification_uri_complete")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return complete.to_owned();
    }
    let base = started
        .get("verification_uri")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://app.toolhook.dev/device");
    let code = started
        .get("user_code")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if code.is_empty() {
        base.to_owned()
    } else {
        let sep = if base.contains('?') { '&' } else { '?' };
        format!("{base}{sep}code={code}")
    }
}

/// Strictly validate a browser verification URL before passing it to an OS launcher.
/// Prevents arbitrary URI scheme execution (`file:`, `javascript:`), credentials, and shell metacharacters.
pub fn validate_safe_browser_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err("invalid verification URL length".into());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '"' | '\'' | '`'))
    {
        return Err("verification URL contains unsafe characters".into());
    }
    let parsed =
        reqwest::Url::parse(trimmed).map_err(|e| format!("malformed verification URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("verification URL must not contain credentials".into());
    }
    let Some(host) = parsed.host_str() else {
        return Err("verification URL missing host".into());
    };
    match parsed.scheme() {
        "https" => {}
        "http" if host == "localhost" || host == "127.0.0.1" => {}
        _ => {
            return Err("verification URL must use https (or http on localhost)".into());
        }
    }
    Ok(parsed.to_string())
}

/// Attempt to open a validated HTTPS verification URL in the user's default system browser
/// without invoking a command shell (`sh -c` / `cmd.exe`), skipping headless SSH / CI sessions.
pub fn try_open_browser(raw_url: &str) -> bool {
    let Ok(safe_url) = validate_safe_browser_url(raw_url) else {
        return false;
    };
    for env_key in ["SSH_CONNECTION", "SSH_TTY"] {
        if std::env::var_os(env_key).is_some_and(|v| !v.is_empty()) {
            return false;
        }
    }
    if std::env::var("CI")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"))
    {
        return false;
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/open")
            .arg(&safe_url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    #[cfg(target_os = "windows")]
    {
        Command::new("rundll32.exe")
            .arg("url.dll,FileProtocolHandler")
            .arg(&safe_url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let has_gui = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
            || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        if !has_gui {
            return false;
        }
        Command::new("xdg-open")
            .arg(&safe_url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = safe_url;
        false
    }
}

/// Poll RFC 8628 device authorization once (`POST /v1/auth/device/poll`).
/// Returns `Ok(None)` when status is `202 authorization_pending`, `Ok(Some(json))` when approved.
pub async fn poll_device_authorization_once(
    cp_url: &str,
    device_code: &str,
) -> Result<Option<Value>, String> {
    let url = format!("{}/v1/auth/device/poll", cp_url.trim_end_matches('/'));
    let resp = cli_http_client()?
        .post(url)
        .json(&json!({ "device_code": device_code }))
        .send()
        .await
        .map_err(|e| format!("device auth poll failed: {e}"))?;
    let status_code = resp.status();
    if status_code.as_u16() == 202 {
        return Ok(None);
    }
    if !status_code.is_success() {
        if let Ok(err_json) = resp.json::<Value>().await {
            match err_json.get("status").and_then(Value::as_str) {
                Some("access_denied") => {
                    return Err("Device authorization was denied in the browser.".into());
                }
                Some("expired_token") => {
                    return Err(
                        "Browser authorization link expired. Run `toolhook login` again.".into(),
                    );
                }
                Some("already_consumed") => {
                    return Err(
                        "Browser authorization link was already used. Run `toolhook login` again."
                            .into(),
                    );
                }
                _ => {}
            }
        }
        return Err(format!("device auth poll HTTP {status_code}"));
    }
    let val = resp.json::<Value>().await.map_err(|e| e.to_string())?;
    if val.get("status").and_then(Value::as_str) == Some("approved") {
        Ok(Some(val))
    } else {
        Ok(None)
    }
}

/// Persist CLI bootstrap credentials atomically with strict `0600` owner-only permissions on Unix
/// (zero world-readable TOCTOU window).
pub fn save_bootstrap_credentials(path: &Path, payload: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        #[cfg(unix)]
        let existed = parent.exists();
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        if !existed {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let bytes = serde_json::to_vec_pretty(payload).map_err(|e| e.to_string())?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("bootstrap.json");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));

    let write_res: Result<(), String> = (|| {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| e.to_string())?;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
            f
        };
        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| e.to_string())?;

        file.write_all(&bytes).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        std::fs::rename(&tmp_path, path).map_err(|e| e.to_string())?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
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
    let resp = cli_http_client()?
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

    #[test]
    fn safe_browser_url_validation_blocks_dangerous_schemes_and_injections() {
        assert!(
            validate_safe_browser_url("https://app.toolhook.dev/device?code=ABCD-EFGH").is_ok()
        );
        assert!(validate_safe_browser_url("http://localhost:5173/device?code=ABCD-EFGH").is_ok());
        assert!(validate_safe_browser_url("http://127.0.0.1:5173/device?code=ABCD-EFGH").is_ok());

        // Block non-localhost plain HTTP, file://, javascript:, credentials, and quotes/control chars
        assert!(
            validate_safe_browser_url("http://app.toolhook.dev/device?code=ABCD-EFGH").is_err()
        );
        assert!(validate_safe_browser_url("file:///System/Applications/Calculator.app").is_err());
        assert!(validate_safe_browser_url("javascript:alert(1)").is_err());
        assert!(validate_safe_browser_url("https://user:pass@app.toolhook.dev/device").is_err());
        assert!(validate_safe_browser_url("https://app.toolhook.dev/device?a=\"evil\"").is_err());
        assert!(validate_safe_browser_url("https://app.toolhook.dev/device\nwhoami").is_err());
    }

    #[test]
    fn resolve_verification_url_prefers_complete_and_falls_back_cleanly() {
        let with_complete = json!({
            "user_code": "ABCD-EFGH",
            "verification_uri": "https://app.toolhook.dev/device",
            "verification_uri_complete": "https://app.toolhook.dev/device?code=ABCD-EFGH"
        });
        assert_eq!(
            resolve_verification_url(&with_complete),
            "https://app.toolhook.dev/device?code=ABCD-EFGH"
        );

        let without_complete = json!({
            "user_code": "WXYZ-2345",
            "verification_uri": "https://app.toolhook.dev/device"
        });
        assert_eq!(
            resolve_verification_url(&without_complete),
            "https://app.toolhook.dev/device?code=WXYZ-2345"
        );
    }

    #[tokio::test]
    async fn device_login_poll_bootstrap_0600_deny_and_cli_feedback() {
        let polls = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route(
                "/v1/auth/device/start",
                post(|Json(body): Json<Value>| async move {
                    assert!(body.get("client_label").and_then(Value::as_str).is_some());
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "device_code": "th_dev_123",
                            "user_code": "ABCD-EFGH",
                            "verification_uri": "https://app.toolhook.dev/device",
                            "verification_uri_complete": "https://app.toolhook.dev/device?code=ABCD-EFGH",
                            "expires_in": 600,
                            "interval": 1
                        })),
                    )
                }),
            )
            .route(
                "/v1/auth/device/poll",
                post({
                    let polls = polls.clone();
                    move |Json(req): Json<Value>| {
                        let polls = polls.clone();
                        async move {
                            if req.get("device_code").and_then(Value::as_str) == Some("th_denied") {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({ "status": "access_denied" })),
                                );
                            }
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
        assert_eq!(
            resolve_verification_url(&started),
            "https://app.toolhook.dev/device?code=ABCD-EFGH"
        );

        let denied_err = poll_device_authorization_once(&base, "th_denied")
            .await
            .expect_err("denied code returns clear error");
        assert!(denied_err.contains("denied"));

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
