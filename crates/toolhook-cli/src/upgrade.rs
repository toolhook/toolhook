use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use toolhook_wire::compare_semver;

pub const EMBEDDED_SKILL_MD: &str = include_str!("../../../skills/toolhook-skill/SKILL.md");
pub const EMBEDDED_SKILL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallChannel {
    Standalone,
    Homebrew,
    NpmGlobal,
    NpxCache,
    Docker,
}

impl InstallChannel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::Homebrew => "homebrew",
            Self::NpmGlobal => "npm_global",
            Self::NpxCache => "npx_cache",
            Self::Docker => "docker",
        }
    }
}

pub fn detect_install_channel(
    exe_path: &Path,
    docker_marker_exists: bool,
    k8s_env: bool,
    npm_execpath: Option<&str>,
) -> InstallChannel {
    if docker_marker_exists || k8s_env {
        return InstallChannel::Docker;
    }
    let normalized = exe_path.to_string_lossy().replace('\\', "/");
    if normalized.contains("/Cellar/toolhook/")
        || normalized.contains("/opt/homebrew/")
        || normalized.contains("/linuxbrew/")
    {
        return InstallChannel::Homebrew;
    }
    if normalized.contains("/_npx/") || normalized.contains("/npm-cache/_npx/") {
        return InstallChannel::NpxCache;
    }
    if normalized.contains("/node_modules/")
        || npm_execpath.map(|s| !s.trim().is_empty()).unwrap_or(false)
    {
        return InstallChannel::NpmGlobal;
    }
    InstallChannel::Standalone
}

pub fn detect_current_install_channel() -> InstallChannel {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("toolhook"));
    let docker_marker =
        Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();
    let k8s = std::env::var_os("KUBERNETES_SERVICE_HOST").is_some();
    let npm_exec = std::env::var("npm_execpath").ok();
    detect_install_channel(&exe, docker_marker, k8s, npm_exec.as_deref())
}

pub fn recommended_upgrade_command(
    channel: InstallChannel,
    target_version: Option<&str>,
) -> String {
    match channel {
        InstallChannel::Standalone => match target_version {
            Some(v) if !v.trim().is_empty() => format!("toolhook upgrade --version {}", v.trim()),
            _ => "toolhook upgrade".to_owned(),
        },
        InstallChannel::Homebrew => "brew update && brew upgrade toolhook/tap/toolhook".to_owned(),
        InstallChannel::NpmGlobal => "npm install -g toolhook@latest".to_owned(),
        InstallChannel::NpxCache => "npx toolhook@latest".to_owned(),
        InstallChannel::Docker => {
            let tag = target_version
                .and_then(|v| {
                    let parts: Vec<&str> = v.trim_start_matches('v').split('.').collect();
                    if parts.len() >= 2 {
                        Some(format!("{}.{}", parts[0], parts[1]))
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| "1.2".to_owned());
            format!("docker pull ghcr.io/toolhook/toolhook:{tag}")
        }
    }
}

pub fn current_platform_artifact() -> Option<(&'static str, &'static str)> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some(("darwin-arm64", "toolhook-darwin-arm64")),
        ("macos", "x86_64") => Some(("darwin-x64", "toolhook-darwin-x64")),
        ("linux", "x86_64") => Some(("linux-x64-musl", "toolhook-linux-x64-musl")),
        ("linux", "aarch64") => Some(("linux-arm64-musl", "toolhook-linux-arm64-musl")),
        ("windows", "x86_64") => Some(("win32-x64", "toolhook-win32-x64.exe")),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseComponents {
    #[serde(default)]
    pub npm_package: Option<String>,
    #[serde(default)]
    pub homebrew_formula: Option<String>,
    #[serde(default)]
    pub docker_image: Option<String>,
    #[serde(default)]
    pub n8n_community_node: Option<String>,
    #[serde(default)]
    pub agent_skill_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub channel: String,
    pub latest_version: String,
    pub recommended_version: String,
    pub min_supported_version: String,
    pub release_notes_url: String,
    pub checksums_url: String,
    #[serde(default)]
    pub artifacts: BTreeMap<String, String>,
    #[serde(default)]
    pub components: Option<ReleaseComponents>,
    #[serde(default)]
    pub security_advisory: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeError {
    Network(String),
    ManifestInvalid(String),
    UnsupportedPlatform,
    ChecksumMissing(String),
    ChecksumMismatch { expected: String, actual: String },
    PermissionDenied(String),
    Io(String),
}

impl std::fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network(m) => write!(f, "network error: {m}"),
            Self::ManifestInvalid(m) => write!(f, "invalid release manifest: {m}"),
            Self::UnsupportedPlatform => write!(
                f,
                "no prebuilt binary for {}/{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
            Self::ChecksumMissing(art) => write!(f, "SHA-256 entry missing for {art}"),
            Self::ChecksumMismatch { expected, actual } => {
                write!(f, "SHA-256 mismatch: expected {expected}, got {actual}")
            }
            Self::PermissionDenied(m) => write!(f, "permission denied: {m}"),
            Self::Io(m) => write!(f, "filesystem error: {m}"),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StandaloneUpgradeOutcome {
    pub updated: bool,
    pub from_version: String,
    pub to_version: String,
    pub artifact: String,
    pub target_path: String,
    pub sha256_verified: bool,
}

pub async fn fetch_release_manifest(manifest_url: &str) -> Result<ReleaseManifest, UpgradeError> {
    let client = reqwest::Client::builder()
        .user_agent(concat!(
            "toolhook-cli/",
            env!("CARGO_PKG_VERSION"),
            " (+https://toolhook.dev)"
        ))
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| UpgradeError::Network(e.to_string()))?;
    let resp = client
        .get(manifest_url)
        .send()
        .await
        .map_err(|e| UpgradeError::Network(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(UpgradeError::Network(format!(
            "manifest returned HTTP {}",
            resp.status()
        )));
    }
    resp.json::<ReleaseManifest>()
        .await
        .map_err(|e| UpgradeError::ManifestInvalid(e.to_string()))
}

/// Parses GNU `sha256sum` (`<hash>  <file>` or `<hash> *<file>`) lines.
pub fn parse_sha256_for_artifact(sha256sums_txt: &str, artifact_filename: &str) -> Option<String> {
    for line in sha256sums_txt.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, |c: char| c.is_ascii_whitespace());
        let hash = parts.next()?.trim();
        let file = parts.next()?.trim().trim_start_matches('*');
        if (file == artifact_filename || file.ends_with(&format!("/{artifact_filename}")))
            && hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn replace_release_version_segment(url: &str, from_ver: &str, to_ver: &str) -> String {
    let from_seg = format!("/v{}/", from_ver.trim_start_matches('v'));
    let to_seg = format!("/v{}/", to_ver.trim_start_matches('v'));
    if url.contains(&from_seg) {
        url.replace(&from_seg, &to_seg)
    } else {
        url.to_owned()
    }
}

pub async fn upgrade_standalone_binary_at(
    exe_path: &Path,
    manifest_url: &str,
    target_version_override: Option<&str>,
    force: bool,
) -> Result<StandaloneUpgradeOutcome, UpgradeError> {
    let (manifest_key, artifact_filename) =
        current_platform_artifact().ok_or(UpgradeError::UnsupportedPlatform)?;
    upgrade_standalone_binary_for_artifact(
        exe_path,
        manifest_url,
        manifest_key,
        artifact_filename,
        target_version_override,
        force,
    )
    .await
}

pub async fn upgrade_standalone_binary_for_artifact(
    exe_path: &Path,
    manifest_url: &str,
    manifest_key: &str,
    artifact_filename: &str,
    target_version_override: Option<&str>,
    force: bool,
) -> Result<StandaloneUpgradeOutcome, UpgradeError> {
    let current = env!("CARGO_PKG_VERSION").to_owned();
    let manifest = fetch_release_manifest(manifest_url).await?;
    let target_ver = target_version_override
        .map(|v| v.trim_start_matches('v').to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| manifest.latest_version.clone());

    if !force && compare_semver(&current, &target_ver).is_ge() {
        return Ok(StandaloneUpgradeOutcome {
            updated: false,
            from_version: current,
            to_version: target_ver,
            artifact: artifact_filename.to_owned(),
            target_path: exe_path.display().to_string(),
            sha256_verified: false,
        });
    }

    let raw_artifact_url = manifest.artifacts.get(manifest_key).ok_or_else(|| {
        UpgradeError::ManifestInvalid(format!("missing artifact '{manifest_key}'"))
    })?;
    let artifact_url = if target_version_override.is_some() {
        replace_release_version_segment(raw_artifact_url, &manifest.latest_version, &target_ver)
    } else {
        raw_artifact_url.clone()
    };
    let checksums_url = if target_version_override.is_some() {
        replace_release_version_segment(
            &manifest.checksums_url,
            &manifest.latest_version,
            &target_ver,
        )
    } else {
        manifest.checksums_url.clone()
    };

    let client = reqwest::Client::builder()
        .user_agent(concat!(
            "toolhook-cli/",
            env!("CARGO_PKG_VERSION"),
            " (+https://toolhook.dev)"
        ))
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|e| UpgradeError::Network(e.to_string()))?;

    let sums_resp = client
        .get(&checksums_url)
        .send()
        .await
        .map_err(|e| UpgradeError::Network(e.to_string()))?;
    if !sums_resp.status().is_success() {
        return Err(UpgradeError::Network(format!(
            "SHA256SUMS returned HTTP {}",
            sums_resp.status()
        )));
    }
    let sums_txt = sums_resp
        .text()
        .await
        .map_err(|e| UpgradeError::Network(e.to_string()))?;
    let expected = parse_sha256_for_artifact(&sums_txt, artifact_filename)
        .ok_or_else(|| UpgradeError::ChecksumMissing(artifact_filename.to_owned()))?;

    let bin_resp = client
        .get(&artifact_url)
        .send()
        .await
        .map_err(|e| UpgradeError::Network(e.to_string()))?;
    if !bin_resp.status().is_success() {
        return Err(UpgradeError::Network(format!(
            "binary download returned HTTP {}",
            bin_resp.status()
        )));
    }
    let bin_bytes = bin_resp
        .bytes()
        .await
        .map_err(|e| UpgradeError::Network(e.to_string()))?;

    let actual = hex::encode(Sha256::digest(&bin_bytes));
    if !actual.eq_ignore_ascii_case(&expected) {
        return Err(UpgradeError::ChecksumMismatch { expected, actual });
    }

    let tmp_path = exe_path.with_file_name(format!(".toolhook.upgrade.{}.tmp", std::process::id()));
    let write_res = (|| -> Result<(), UpgradeError> {
        std::fs::write(&tmp_path, &bin_bytes).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                UpgradeError::PermissionDenied(format!(
                    "cannot write to {} (try running with appropriate permissions)",
                    exe_path.display()
                ))
            } else {
                UpgradeError::Io(e.to_string())
            }
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&tmp_path)
                .map_err(|e| UpgradeError::Io(e.to_string()))?
                .permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&tmp_path, perms)
                .map_err(|e| UpgradeError::Io(e.to_string()))?;
        }
        std::fs::rename(&tmp_path, exe_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                UpgradeError::PermissionDenied(e.to_string())
            } else {
                UpgradeError::Io(e.to_string())
            }
        })?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(StandaloneUpgradeOutcome {
        updated: true,
        from_version: current,
        to_version: target_ver,
        artifact: artifact_filename.to_owned(),
        target_path: exe_path.display().to_string(),
        sha256_verified: true,
    })
}

// ---------------------------------------------------------------------------
// Embedded Coding-Agent SKILL.md inspection & atomic sync
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct SkillStatus {
    pub path: String,
    pub installed: bool,
    pub installed_version: Option<String>,
    pub embedded_version: String,
    pub up_to_date: bool,
}

pub fn default_skill_path() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join(".claude")
        .join("skills")
        .join("toolhook-skill")
        .join("SKILL.md")
}

fn parse_skill_frontmatter_version(content: &str) -> Option<String> {
    let rest = content.strip_prefix("---\n")?;
    let front = rest.split("\n---").next()?;
    for line in front.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("version:") {
            return Some(val.trim().trim_matches('"').trim_matches('\'').to_owned());
        }
    }
    None
}

pub fn inspect_skill_at(path: &Path) -> SkillStatus {
    match std::fs::read_to_string(path) {
        Ok(content) => {
            let installed_ver = parse_skill_frontmatter_version(&content);
            let up_to_date = installed_ver
                .as_deref()
                .map(|v| compare_semver(v, EMBEDDED_SKILL_VERSION).is_ge())
                .unwrap_or(false)
                && content == EMBEDDED_SKILL_MD;
            SkillStatus {
                path: path.display().to_string(),
                installed: true,
                installed_version: installed_ver,
                embedded_version: EMBEDDED_SKILL_VERSION.to_owned(),
                up_to_date,
            }
        }
        Err(_) => SkillStatus {
            path: path.display().to_string(),
            installed: false,
            installed_version: None,
            embedded_version: EMBEDDED_SKILL_VERSION.to_owned(),
            up_to_date: false,
        },
    }
}

pub fn sync_skill_at(path: &Path) -> Result<SkillStatus, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create skill directory: {e}"))?;
    }
    let tmp_path = path.with_file_name(format!(".SKILL.md.{}.tmp", std::process::id()));
    std::fs::write(&tmp_path, EMBEDDED_SKILL_MD.as_bytes())
        .map_err(|e| format!("failed to stage skill file: {e}"))?;
    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("failed to atomically replace skill file: {e}")
    })?;
    Ok(inspect_skill_at(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::get, Json, Router};
    use tokio::net::TcpListener;

    #[test]
    fn detects_all_five_install_channels() {
        assert_eq!(
            detect_install_channel(Path::new("/usr/local/bin/toolhook"), true, false, None),
            InstallChannel::Docker
        );
        assert_eq!(
            detect_install_channel(Path::new("/usr/local/bin/toolhook"), false, true, None),
            InstallChannel::Docker
        );
        assert_eq!(
            detect_install_channel(
                Path::new("/opt/homebrew/Cellar/toolhook/1.2.0/bin/toolhook"),
                false,
                false,
                None
            ),
            InstallChannel::Homebrew
        );
        assert_eq!(
            detect_install_channel(
                Path::new("/Users/dev/.npm/_npx/abc123/node_modules/@toolhook/cli-darwin-arm64/bin/toolhook"),
                false,
                false,
                None
            ),
            InstallChannel::NpxCache
        );
        assert_eq!(
            detect_install_channel(
                Path::new("/usr/lib/node_modules/@toolhook/cli-linux-x64-musl/bin/toolhook"),
                false,
                false,
                None
            ),
            InstallChannel::NpmGlobal
        );
        assert_eq!(
            detect_install_channel(Path::new("/usr/local/bin/toolhook"), false, false, None),
            InstallChannel::Standalone
        );
    }

    #[test]
    fn parses_gnu_sha256sums_lines() {
        let sample = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other\n\
                      BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB *toolhook-darwin-arm64\n";
        assert_eq!(
            parse_sha256_for_artifact(sample, "toolhook-darwin-arm64").as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert!(parse_sha256_for_artifact(sample, "missing").is_none());
    }

    #[tokio::test]
    async fn standalone_upgrade_verifies_sha256_and_fails_closed_on_tamper() {
        let new_bytes = b"#!/bin/sh\necho toolhook-9.9.9\n".to_vec();
        let valid_hash = hex::encode(Sha256::digest(&new_bytes));
        let tampered_bytes = b"#!/bin/sh\necho EVIL\n".to_vec();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");

        let base_c = base.clone();
        let valid_hash_c = valid_hash.clone();
        let new_bytes_c = new_bytes.clone();
        let app = Router::new()
            .route(
                "/manifest.json",
                get(move || {
                    let b = base_c.clone();
                    async move {
                        Json(serde_json::json!({
                            "channel": "stable",
                            "latest_version": "9.9.9",
                            "recommended_version": "9.9.9",
                            "min_supported_version": "1.0.0",
                            "release_notes_url": "https://toolhook.dev",
                            "checksums_url": format!("{b}/releases/v9.9.9/SHA256SUMS"),
                            "artifacts": {
                                "test-bin": format!("{b}/releases/v9.9.9/toolhook-test")
                            }
                        }))
                    }
                }),
            )
            .route(
                "/bad-manifest.json",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            Json(serde_json::json!({
                                "channel": "stable",
                                "latest_version": "9.9.9",
                                "recommended_version": "9.9.9",
                                "min_supported_version": "1.0.0",
                                "release_notes_url": "https://toolhook.dev",
                                "checksums_url": format!("{b}/releases/v9.9.9/SHA256SUMS"),
                                "artifacts": {
                                    "test-bin": format!("{b}/releases/v9.9.9/toolhook-tampered")
                                }
                            }))
                        }
                    }
                }),
            )
            .route(
                "/releases/v9.9.9/SHA256SUMS",
                get(move || {
                    let h = valid_hash_c.clone();
                    async move { format!("{h}  toolhook-test\n") }
                }),
            )
            .route(
                "/releases/v9.9.9/toolhook-test",
                get(move || {
                    let d = new_bytes_c.clone();
                    async move { d }
                }),
            )
            .route(
                "/releases/v9.9.9/toolhook-tampered",
                get(move || {
                    let d = tampered_bytes.clone();
                    async move { d }
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tmp_dir =
            std::env::temp_dir().join(format!("th-upgrade-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let target = tmp_dir.join("toolhook");
        std::fs::write(&target, b"original-1.2.0").unwrap();

        // 1. Tampered artifact must fail closed without touching original binary
        let err = upgrade_standalone_binary_for_artifact(
            &target,
            &format!("{base}/bad-manifest.json"),
            "test-bin",
            "toolhook-test",
            None,
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, UpgradeError::ChecksumMismatch { .. }));
        assert_eq!(std::fs::read(&target).unwrap(), b"original-1.2.0");

        // 2. Valid artifact atomically replaces binary and sets executable permissions
        let out = upgrade_standalone_binary_for_artifact(
            &target,
            &format!("{base}/manifest.json"),
            "test-bin",
            "toolhook-test",
            None,
            true,
        )
        .await
        .unwrap();
        assert!(out.updated);
        assert!(out.sha256_verified);
        assert_eq!(std::fs::read(&target).unwrap(), new_bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn skill_sync_upgrades_outdated_file_atomically() {
        let tmp_dir = std::env::temp_dir().join(format!("th-skill-test-{}", uuid::Uuid::new_v4()));
        let skill_path = tmp_dir.join("toolhook-skill").join("SKILL.md");
        std::fs::create_dir_all(skill_path.parent().unwrap()).unwrap();
        std::fs::write(
            &skill_path,
            "---\nname: toolhook-skill\nversion: \"1.0.0\"\n---\nold\n",
        )
        .unwrap();

        let before = inspect_skill_at(&skill_path);
        assert!(before.installed);
        assert!(!before.up_to_date);
        assert_eq!(before.installed_version.as_deref(), Some("1.0.0"));

        let after = sync_skill_at(&skill_path).unwrap();
        assert!(after.installed);
        assert!(after.up_to_date);
        assert_eq!(
            after.installed_version.as_deref(),
            Some(EMBEDDED_SKILL_VERSION)
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
