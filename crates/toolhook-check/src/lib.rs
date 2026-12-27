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
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "toolhook-check", "version": env!("CARGO_PKG_VERSION") }
        }
    });

    match client
        .post(target.as_str())
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .json(&init_body)
        .send()
        .await
    {
        Ok(res) => {
            let status = res.status().as_u16();
            let has_www_auth = res.headers().contains_key("www-authenticate");
            if status == 401 {
                checks.push(CheckItem {
                    name: "reachability".into(),
                    status: CheckStatus::Ok,
                    detail: format!(
                        "HTTP 401 auth challenge (WWW-Authenticate present: {has_www_auth})"
                    ),
                });
            } else if res.status().is_success() {
                checks.push(CheckItem {
                    name: "reachability".into(),
                    status: CheckStatus::Warn,
                    detail: format!("HTTP {status} without authentication"),
                });
            } else {
                checks.push(CheckItem {
                    name: "reachability".into(),
                    status: CheckStatus::Info,
                    detail: format!("HTTP {status}"),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn invalid_url_returns_fail_report() {
        let report = run_mcp_check("not-a-url").await;
        assert!(!report.passed);
        assert_eq!(report.score, 0);
    }
}
