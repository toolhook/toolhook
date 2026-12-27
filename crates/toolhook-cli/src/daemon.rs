use std::path::PathBuf;

use chrono::Utc;
use serde::{Deserialize, Serialize};

/// Metadata written to `~/.toolhook/run/<tunnel_id>.json` for Coding-Agent `--detach` lifecycle
/// management (`§13.2.1`: `toolhook status --json`, `toolhook stop <id>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonRecord {
    pub tunnel_id: String,
    pub pid: u32,
    pub mode: String,
    pub region: String,
    pub started_at_utc: String,
    pub inspector_url: Option<String>,
    pub log_path: Option<String>,
    #[serde(default)]
    pub binary_version: Option<String>,
}

pub fn run_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("TOOLHOOK_RUN_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join(".toolhook").join("run")
}

fn sanitize_tunnel_id(id: &str) -> Result<String, String> {
    let clean = id.trim();
    if clean.is_empty()
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!("invalid tunnel_id: '{id}'"));
    }
    Ok(clean.to_owned())
}

pub fn record_path_in(dir: &std::path::Path, tunnel_id: &str) -> Result<PathBuf, String> {
    let safe = sanitize_tunnel_id(tunnel_id)?;
    Ok(dir.join(format!("{safe}.json")))
}

pub fn write_daemon_record_in(
    dir: &std::path::Path,
    tunnel_id: &str,
    pid: u32,
    mode: &str,
    region: &str,
    inspector_url: Option<String>,
    log_path: Option<String>,
) -> Result<DaemonRecord, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("failed to create run dir: {e}"))?;
    let rec = DaemonRecord {
        tunnel_id: sanitize_tunnel_id(tunnel_id)?,
        pid,
        mode: mode.to_owned(),
        region: region.to_owned(),
        started_at_utc: Utc::now().to_rfc3339(),
        inspector_url,
        log_path,
        binary_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
    };
    let path = record_path_in(dir, &rec.tunnel_id)?;
    let bytes = serde_json::to_vec_pretty(&rec).map_err(|e| e.to_string())?;
    std::fs::write(&path, bytes).map_err(|e| format!("failed to write daemon state: {e}"))?;
    Ok(rec)
}

pub fn list_daemons_in(dir: &std::path::Path) -> Vec<(DaemonRecord, bool)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&p) else {
            continue;
        };
        let Ok(rec) = serde_json::from_str::<DaemonRecord>(&raw) else {
            continue;
        };
        let alive = is_pid_alive(rec.pid);
        out.push((rec, alive));
    }
    out.sort_by(|a, b| a.0.tunnel_id.cmp(&b.0.tunnel_id));
    out
}

pub fn stop_daemon_in(
    dir: &std::path::Path,
    tunnel_id: &str,
) -> Result<(DaemonRecord, bool), String> {
    let path = record_path_in(dir, tunnel_id)?;
    let raw = std::fs::read_to_string(&path)
        .map_err(|_| format!("no active daemon record found for tunnel '{tunnel_id}'"))?;
    let rec: DaemonRecord = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let signaled = send_sigterm(rec.pid);
    let _ = std::fs::remove_file(&path);
    Ok((rec, signaled))
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_pid_alive(_pid: u32) -> bool {
    false
}

#[cfg(unix)]
fn send_sigterm(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn send_sigterm(_pid: u32) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_record_lifecycle_and_traversal_block() {
        let dir = std::env::temp_dir().join(format!("toolhook-daemon-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        assert!(record_path_in(&dir, "../evil").is_err());

        let my_pid = std::process::id();
        let rec = write_daemon_record_in(
            &dir,
            "clinic-prod",
            my_pid,
            "connect",
            "us-east",
            Some("http://127.0.0.1:4040".into()),
            None,
        )
        .unwrap();
        assert_eq!(rec.tunnel_id, "clinic-prod");

        let listed = list_daemons_in(&dir);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0.pid, my_pid);
        assert!(listed[0].1, "current test PID should be reported alive");

        // Remove safely without sending SIGTERM to ourselves
        let path = record_path_in(&dir, "clinic-prod").unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(list_daemons_in(&dir).is_empty());

        // Stopping a nonexistent daemon returns an error
        assert!(stop_daemon_in(&dir, "missing").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
