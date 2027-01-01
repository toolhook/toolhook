use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckItem {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckReport {
    pub target_url: String,
    pub passed: bool,
    pub score: u8,
    pub checks: Vec<CheckItem>,
}

pub async fn run_mcp_check(raw_url: &str) -> CheckReport {
    let mut checks = Vec::new();
    let target = match Url::parse(raw_url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => u,
        _ => {
            return CheckReport {
                target_url: raw_url.to_owned(),
                passed: false,
                score: 0,
                checks: vec![CheckItem {
                    name: "url".into(),
                    status: CheckStatus::Fail,
                    detail: format!("Invalid URL: {raw_url}"),
                }],
            };
        }
    };

    let client = match reqwest::Client::builder()
        .user_agent(concat!(
            "toolhook-cli/",
            env!("CARGO_PKG_VERSION"),
            " (+https://toolhook.dev)"
        ))
        .timeout(Duration::from_secs(8))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return CheckReport {
                target_url: target.to_string(),
                passed: false,
                score: 0,
                checks: vec![CheckItem {
                    name: "client".into(),
                    status: CheckStatus::Fail,
                    detail: e.to_string(),
                }],
            };
        }
    };

    let https_ok = target.scheme() == "https";
    checks.push(CheckItem {
        name: "https".into(),
        status: if https_ok {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        detail: if https_ok {
            "HTTPS enabled".into()
        } else {
            format!(
                "Protocol is {} — Claude Web / ChatGPT require HTTPS",
                target.scheme()
            )
        },
    });

    let init_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {
                "extensions": {
                    "io.modelcontextprotocol/skills": { "directoryRead": true }
                }
            },
            "clientInfo": { "name": "toolhook-check", "version": env!("CARGO_PKG_VERSION") }
        }
    });

    match client
        .post(target.as_str())
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-11-25")
        .json(&init_body)
        .send()
        .await
    {
        Ok(res) => {
            let status = res.status().as_u16();
            let has_www_auth = res.headers().contains_key("www-authenticate");
            let echoed_ver = res
                .headers()
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            if status == 401 {
                checks.push(CheckItem {
                    name: "reachability".into(),
                    status: CheckStatus::Ok,
                    detail: format!(
                        "HTTP 401 auth challenge (WWW-Authenticate present: {has_www_auth})"
                    ),
                });
                checks.push(CheckItem {
                    name: "mcp_skills_extensions".into(),
                    status: CheckStatus::Ok,
                    detail: "Auth required before capability inspection (expected for protected endpoints)".into(),
                });
            } else if res.status().is_success() {
                checks.push(CheckItem {
                    name: "reachability".into(),
                    status: CheckStatus::Warn,
                    detail: format!(
                        "HTTP {status} without authentication{}",
                        if echoed_ver.is_empty() {
                            String::new()
                        } else {
                            format!(" (MCP-Protocol-Version: {echoed_ver})")
                        }
                    ),
                });
                let body_text = res.text().await.unwrap_or_default();
                let (skills_status, skills_detail) =
                    match serde_json::from_str::<serde_json::Value>(&body_text) {
                        Ok(val) => {
                            let has_skills = val
                            .pointer(
                                "/result/capabilities/extensions/io.modelcontextprotocol~1skills",
                            )
                            .is_some();
                            if has_skills {
                                (
                                    CheckStatus::Ok,
                                    "Advertises SEP-2640 io.modelcontextprotocol/skills extension"
                                        .into(),
                                )
                            } else {
                                (
                                CheckStatus::Info,
                                "Standard tools capability (no SEP-2640 skills extension declared)"
                                    .into(),
                            )
                            }
                        }
                        Err(_) => (CheckStatus::Info, "Non-JSON initialize body".into()),
                    };
                checks.push(CheckItem {
                    name: "mcp_skills_extensions".into(),
                    status: skills_status,
                    detail: skills_detail,
                });
            } else {
                checks.push(CheckItem {
                    name: "reachability".into(),
                    status: CheckStatus::Info,
                    detail: format!("HTTP {status}"),
                });
                checks.push(CheckItem {
                    name: "mcp_skills_extensions".into(),
                    status: CheckStatus::Info,
                    detail: "Could not inspect capabilities".into(),
                });
            }
        }
        Err(e) => {
            checks.push(CheckItem {
                name: "reachability".into(),
                status: CheckStatus::Fail,
                detail: e.to_string(),
            });
            return finalize(target.to_string(), checks);
        }
    }

    if let Ok(opt_res) = client
        .request(reqwest::Method::OPTIONS, target.as_str())
        .header("origin", "https://claude.ai")
        .header("access-control-request-method", "POST")
        .header(
            "access-control-request-headers",
            "authorization, content-type",
        )
        .send()
        .await
    {
        let allow_origin = opt_res
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok());
        let expose = opt_res
            .headers()
            .get("access-control-expose-headers")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        checks.push(CheckItem {
            name: "cors_preflight".into(),
            status: if allow_origin.is_some() {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            detail: allow_origin
                .map(|o| format!("Access-Control-Allow-Origin: {o}"))
                .unwrap_or_else(|| {
                    format!(
                        "Missing Access-Control-Allow-Origin (HTTP {})",
                        opt_res.status()
                    )
                }),
        });
        checks.push(CheckItem {
            name: "cors_expose_headers".into(),
            status: if expose.contains("www-authenticate") {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            detail: if expose.contains("www-authenticate") {
                format!("Exposes: {expose}")
            } else {
                "Missing Access-Control-Expose-Headers: WWW-Authenticate, Mcp-Session-Id".into()
            },
        });
    }

    let origin = target.origin().ascii_serialization();
    let mut auth_origin = origin.clone();
    let rfc9728 = format!("{origin}/.well-known/oauth-protected-resource");
    match client.get(&rfc9728).send().await {
        Ok(res) if res.status().is_success() => {
            if let Ok(json) = res.json::<serde_json::Value>().await {
                if let Some(first) = json
                    .get("authorization_servers")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                {
                    auth_origin = first.trim_end_matches('/').to_owned();
                    checks.push(CheckItem {
                        name: "rfc9728".into(),
                        status: CheckStatus::Ok,
                        detail: format!("authorization_servers: {auth_origin}"),
                    });
                } else {
                    checks.push(CheckItem {
                        name: "rfc9728".into(),
                        status: CheckStatus::Warn,
                        detail: "Missing authorization_servers field".into(),
                    });
                }
            }
        }
        Ok(res) => checks.push(CheckItem {
            name: "rfc9728".into(),
            status: CheckStatus::Warn,
            detail: format!("HTTP {} at {rfc9728}", res.status()),
        }),
        Err(e) => checks.push(CheckItem {
            name: "rfc9728".into(),
            status: CheckStatus::Warn,
            detail: e.to_string(),
        }),
    }

    let rfc8414 = format!("{auth_origin}/.well-known/oauth-authorization-server");
    match client.get(&rfc8414).send().await {
        Ok(res) if res.status().is_success() => {
            if let Ok(json) = res.json::<serde_json::Value>().await {
                let pkce_s256 = json
                    .get("code_challenge_methods_supported")
                    .and_then(|v| v.as_array())
                    .map(|arr| arr.iter().any(|x| x.as_str() == Some("S256")))
                    .unwrap_or(false);
                let dcr = json
                    .get("registration_endpoint")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                checks.push(CheckItem {
                    name: "rfc8414_pkce".into(),
                    status: if pkce_s256 {
                        CheckStatus::Ok
                    } else {
                        CheckStatus::Warn
                    },
                    detail: if pkce_s256 {
                        "PKCE S256 advertised".into()
                    } else {
                        "Missing PKCE S256 support".into()
                    },
                });
                checks.push(CheckItem {
                    name: "rfc7591_dcr".into(),
                    status: if !dcr.is_empty() {
                        CheckStatus::Ok
                    } else {
                        CheckStatus::Warn
                    },
                    detail: if !dcr.is_empty() {
                        format!("registration_endpoint: {dcr}")
                    } else {
                        "Missing registration_endpoint".into()
                    },
                });
            }
        }
        Ok(res) => checks.push(CheckItem {
            name: "rfc8414".into(),
            status: CheckStatus::Warn,
            detail: format!("HTTP {} at {rfc8414}", res.status()),
        }),
        Err(e) => checks.push(CheckItem {
            name: "rfc8414".into(),
            status: CheckStatus::Warn,
            detail: e.to_string(),
        }),
    }

    finalize(target.to_string(), checks)
}

fn finalize(target_url: String, checks: Vec<CheckItem>) -> CheckReport {
    let total = checks.len().max(1);
    let ok_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Ok)
        .count();
    let passed = !checks
        .iter()
        .any(|c| matches!(c.status, CheckStatus::Warn | CheckStatus::Fail));
    let score = ((ok_count * 100) / total) as u8;
    CheckReport {
        target_url,
        passed,
        score,
        checks,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedScorecardResponse {
    pub report_id: String,
    pub share_url: String,
    #[serde(default)]
    pub og_image_url: Option<String>,
}

/// Publish a sanitized diagnostic scorecard containing only the target origin
/// (never uploading URL paths, query strings, or embedded credentials).
pub async fn share_check_report(
    report: &CheckReport,
    share_base_url: &str,
    referred_by_code: Option<&str>,
) -> Result<SharedScorecardResponse, String> {
    let parsed = Url::parse(&report.target_url).map_err(|e| format!("invalid target URL: {e}"))?;
    let target_origin = parsed.origin().ascii_serialization();
    if target_origin == "null" {
        return Err("target URL must have an http/https origin".into());
    }

    let endpoint = format!("{}/api/reports", share_base_url.trim_end_matches('/'));
    let payload = serde_json::json!({
        "target_origin": target_origin,
        "passed": report.passed,
        "score": report.score,
        "checks": report.checks,
        "referred_by_code": referred_by_code,
    });
    let client = reqwest::Client::builder()
        .user_agent(concat!(
            "toolhook-cli/",
            env!("CARGO_PKG_VERSION"),
            " (+https://toolhook.dev)"
        ))
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| e.to_string())?;
    let res = client
        .post(&endpoint)
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("failed to publish scorecard: {e}"))?;
    if !res.status().is_success() {
        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        return Err(format!("scorecard API returned HTTP {status}: {body}"));
    }
    res.json::<SharedScorecardResponse>()
        .await
        .map_err(|e| format!("invalid scorecard response: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn invalid_url_returns_fail_report() {
        let report = run_mcp_check("not-a-url").await;
        assert!(!report.passed);
        assert_eq!(report.score, 0);
    }

    #[tokio::test]
    async fn share_check_report_strips_path_and_query_secrets_and_posts_scorecard() {
        let captured = Arc::new(Mutex::new(None::<serde_json::Value>));
        let cap_clone = captured.clone();
        let app = axum::Router::new().route(
            "/api/reports",
            axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let cap = cap_clone.clone();
                async move {
                    *cap.lock().unwrap() = Some(body);
                    (
                        axum::http::StatusCode::CREATED,
                        axum::Json(serde_json::json!({
                            "report_id": "abc123def456",
                            "share_url": "https://tunnelmcp.dev/r/abc123def456",
                            "og_image_url": "https://tunnelmcp.dev/r/abc123def456/og.svg"
                        })),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let report = CheckReport {
            target_url: "https://user:secret@mcp.example.com:8443/private/path?token=xyz".into(),
            passed: true,
            score: 100,
            checks: vec![CheckItem {
                name: "https".into(),
                status: CheckStatus::Ok,
                detail: "HTTPS enabled".into(),
            }],
        };

        let resp = share_check_report(&report, &format!("http://{addr}"), Some("creator42"))
            .await
            .unwrap();
        assert_eq!(resp.report_id, "abc123def456");
        assert_eq!(
            resp.og_image_url.as_deref(),
            Some("https://tunnelmcp.dev/r/abc123def456/og.svg")
        );

        let sent = captured.lock().unwrap().clone().unwrap();
        assert_eq!(sent["target_origin"], "https://mcp.example.com:8443");
        assert_eq!(sent["referred_by_code"], "creator42");
        let raw = sent.to_string();
        assert!(!raw.contains("secret"));
        assert!(!raw.contains("xyz"));
        assert!(!raw.contains("/private/path"));
    }
}
