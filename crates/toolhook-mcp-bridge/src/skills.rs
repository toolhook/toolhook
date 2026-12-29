use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};
use toolhook_guardrails::{MaskMode, PiiScrubber};
use toolhook_i18n::Locale;
use toolhook_wire::{
    sha256_hex, GuardrailTelemetry, LocalGuardrailConfig, McpExtensionRpcPayload, SkillFileEntryIR,
    SkillSummaryIR, ToolIR, ToolInvokePayload, MAX_PAYLOAD_BYTES,
};

use crate::{BridgeError, UpstreamAdapter};

pub const SKILLS_EXTENSION_ID: &str = "io.modelcontextprotocol/skills";
pub const GUARDRAIL_SKILL_NAME: &str = "toolhook-guardrails";

#[derive(Debug, Clone)]
struct IndexedSkillFile {
    entry: SkillFileEntryIR,
    scrubbed_text: String,
    pii_masked_count: u32,
}

#[derive(Debug, Clone)]
struct IndexedSkill {
    summary: SkillSummaryIR,
}

/// Canonical-root symlink-jailed SEP-2640 Skills vault with scrub-then-hash integrity.
#[derive(Debug, Clone)]
pub struct LocalSkillsVault {
    canonical_root: Option<PathBuf>,
    skills: BTreeMap<String, IndexedSkill>,
    by_uri: BTreeMap<String, IndexedSkillFile>,
}

fn private_ip_regex() -> Regex {
    Regex::new(
        r"(?-u)\b(?:10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|172\.(?:1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3})\b",
    )
    .expect("valid RFC1918 regex")
}

fn scrub_skill_text(raw: &str, extra_mask_columns: &[String]) -> (String, u32) {
    let mut cols: Vec<String> = vec![
        "ssn".into(),
        "password".into(),
        "token".into(),
        "*_key".into(),
        "secret".into(),
        "api_key".into(),
        "email".into(),
        "phone".into(),
    ];
    cols.extend(extra_mask_columns.iter().cloned());
    let scrubber = PiiScrubber::new(&cols, MaskMode::Full);
    let (val, count) = scrubber.scrub_json(&Value::String(raw.to_owned()));
    let mut text = val.as_str().unwrap_or(raw).to_owned();
    let re = private_ip_regex();
    let mut masked = count;
    if re.is_match(&text) {
        let hits = re.find_iter(&text).count() as u32;
        text = re.replace_all(&text, "[REDACTED:PRIVATE_IP]").into_owned();
        masked = masked.saturating_add(hits);
    }
    (text, masked)
}

fn has_hidden_or_traversal_component(rel: &Path) -> bool {
    for c in rel.components() {
        match c {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return true,
            Component::Normal(s) => {
                if s.to_string_lossy().starts_with('.') {
                    return true;
                }
            }
            Component::CurDir => {}
        }
    }
    false
}

fn guess_mime_type(path: &Path) -> String {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("md") | Some("markdown") => "text/markdown".into(),
        Some("json") => "application/json".into(),
        Some("yaml") | Some("yml") => "application/yaml".into(),
        Some("sql") => "application/sql".into(),
        Some("toml") => "application/toml".into(),
        Some("js") | Some("mjs") => "text/javascript".into(),
        Some("ts") => "text/typescript".into(),
        Some("py") => "text/x-python".into(),
        Some("sh") => "text/x-shellscript".into(),
        _ => "text/plain".into(),
    }
}

fn parse_frontmatter(text: &str, fallback_name: &str) -> (String, String) {
    let trimmed = text.trim_start();
    if let Some(rest) = trimmed.strip_prefix("---") {
        if let Some(end_idx) = rest.find("\n---") {
            let fm = &rest[..end_idx];
            let mut name = None;
            let mut desc = None;
            for line in fm.lines() {
                let l = line.trim();
                if let Some(v) = l.strip_prefix("name:") {
                    name = Some(v.trim().trim_matches('"').trim_matches('\'').to_owned());
                } else if let Some(v) = l.strip_prefix("description:") {
                    desc = Some(v.trim().trim_matches('"').trim_matches('\'').to_owned());
                }
            }
            return (
                name.filter(|s| !s.is_empty())
                    .unwrap_or_else(|| fallback_name.to_owned()),
                desc.unwrap_or_else(|| format!("Local skill instructions for {fallback_name}.")),
            );
        }
    }
    (
        fallback_name.to_owned(),
        format!("Local skill instructions for {fallback_name}."),
    )
}

fn collect_skill_files(
    canonical_root: &Path,
    skill_dir: &Path,
    current_dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), BridgeError> {
    let entries = fs::read_dir(current_dir).map_err(|e| BridgeError::Upstream(e.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|e| BridgeError::Upstream(e.to_string()))?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path();
        let canonical = match fs::canonicalize(&path) {
            Ok(p) => p,
            Err(_) => continue,
        };
        // Symlink jail: reject anything resolving outside canonical_root or skill_dir
        if !canonical.starts_with(canonical_root) || !canonical.starts_with(skill_dir) {
            continue;
        }
        let rel = match path.strip_prefix(skill_dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if has_hidden_or_traversal_component(rel) {
            continue;
        }
        let meta = match fs::metadata(&canonical) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_dir() {
            collect_skill_files(canonical_root, skill_dir, &path, out)?;
        } else if meta.is_file() && meta.len() <= MAX_PAYLOAD_BYTES as u64 {
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_posix, canonical));
        }
    }
    Ok(())
}

impl LocalSkillsVault {
    pub fn empty() -> Self {
        Self {
            canonical_root: None,
            skills: BTreeMap::new(),
            by_uri: BTreeMap::new(),
        }
    }

    pub fn load(
        skills_dir: Option<&Path>,
        guardrails: &LocalGuardrailConfig,
        tools: &[ToolIR],
        include_guardrail_skill: bool,
    ) -> Result<Self, BridgeError> {
        let mut vault = Self::empty();

        if let Some(dir) = skills_dir {
            let canonical_root = fs::canonicalize(dir).map_err(|e| BridgeError::Rejected {
                code: "SKILLS_DIR_INVALID".into(),
                message: format!("Cannot resolve skills directory {}: {e}", dir.display()),
            })?;
            if !canonical_root.is_dir() {
                return Err(BridgeError::Rejected {
                    code: "SKILLS_DIR_INVALID".into(),
                    message: format!("Skills path is not a directory: {}", dir.display()),
                });
            }
            vault.canonical_root = Some(canonical_root.clone());

            let entries =
                fs::read_dir(&canonical_root).map_err(|e| BridgeError::Upstream(e.to_string()))?;
            for entry in entries {
                let entry = entry.map_err(|e| BridgeError::Upstream(e.to_string()))?;
                let slug = entry.file_name().to_string_lossy().into_owned();
                if slug.starts_with('.') {
                    continue;
                }
                let raw_dir = entry.path();
                let canonical_skill_dir = match fs::canonicalize(&raw_dir) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                if !canonical_skill_dir.starts_with(&canonical_root)
                    || !canonical_skill_dir.is_dir()
                {
                    continue;
                }
                let skill_md_path = canonical_skill_dir.join("SKILL.md");
                if !skill_md_path.is_file() {
                    continue;
                }
                let canonical_skill_md = match fs::canonicalize(&skill_md_path) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                if !canonical_skill_md.starts_with(&canonical_skill_dir) {
                    continue;
                }

                let mut collected = Vec::new();
                collect_skill_files(
                    &canonical_root,
                    &canonical_skill_dir,
                    &canonical_skill_dir,
                    &mut collected,
                )?;
                collected.sort_by(|a, b| a.0.cmp(&b.0));

                let mut file_entries = Vec::new();
                let mut skill_name = slug.clone();
                let mut skill_desc = format!("Local skill instructions for {slug}.");

                for (rel_posix, canonical_file) in collected {
                    let Ok(raw_text) = fs::read_to_string(&canonical_file) else {
                        continue; // skip non-UTF-8 binaries
                    };
                    if rel_posix == "SKILL.md" {
                        let (n, d) = parse_frontmatter(&raw_text, &slug);
                        skill_name = n;
                        skill_desc = d;
                    }
                    // Scrub-then-hash invariant: SHA-256 strictly reflects redacted bytes!
                    let (scrubbed_text, pii_masked_count) =
                        scrub_skill_text(&raw_text, &guardrails.mask_columns);
                    let digest = sha256_hex(scrubbed_text.as_bytes());
                    let uri = format!("skill://{slug}/{rel_posix}");
                    let file_entry = SkillFileEntryIR {
                        path: rel_posix,
                        uri: uri.clone(),
                        size_bytes: scrubbed_text.len() as u64,
                        sha256: digest,
                        mime_type: guess_mime_type(&canonical_file),
                    };
                    let idx_file = IndexedSkillFile {
                        entry: file_entry.clone(),
                        scrubbed_text,
                        pii_masked_count,
                    };
                    file_entries.push(file_entry);
                    vault.by_uri.insert(uri, idx_file);
                }

                if !file_entries.is_empty() {
                    let skill_uri = format!("skill://{slug}");
                    let summary = SkillSummaryIR {
                        name: skill_name,
                        uri: skill_uri,
                        description: skill_desc,
                        files: file_entries,
                    };
                    vault.skills.insert(slug, IndexedSkill { summary });
                }
            }
        }

        if include_guardrail_skill {
            vault.insert_guardrail_skill(guardrails, tools);
        }

        Ok(vault)
    }

    fn insert_guardrail_skill(&mut self, cfg: &LocalGuardrailConfig, tools: &[ToolIR]) {
        let tables = match &cfg.allowed_tables {
            Some(list) if !list.is_empty() => list.join(", "),
            Some(_) => "(none)".into(),
            None => "all non-system tables".into(),
        };
        let masked = if cfg.mask_columns.is_empty() {
            "built-in PII patterns (SSN, cards, JWT, API keys, emails, phones)".into()
        } else {
            format!("{} + built-in PII patterns", cfg.mask_columns.join(", "))
        };
        let approvals = if cfg.require_approval_tools.is_empty() {
            "none".into()
        } else {
            cfg.require_approval_tools.join(", ")
        };
        let tool_lines = if tools.is_empty() {
            "- (no tools registered)".into()
        } else {
            tools
                .iter()
                .map(|t| format!("- `{}`: {}", t.name, t.description))
                .collect::<Vec<_>>()
                .join("\n")
        };

        let body = format!(
            "---\nname: {GUARDRAIL_SKILL_NAME}\ndescription: Active local read-only, PII masking, row limit, and approval rules for this ToolHook tunnel.\n---\n\n# ToolHook Active Guardrails\n\nFollow these enforced local policies so tool calls succeed on the first attempt:\n\n- **Read-only lock**: `{}`\n- **Allowed tables**: {tables}\n- **Max rows per query**: `{}`\n- **Statement timeout**: `{}ms`\n- **Redacted columns/patterns**: {masked}\n- **Tools requiring mobile HITL approval**: {approvals}\n\n## Available Tools\n\n{tool_lines}\n",
            cfg.read_only, cfg.max_rows, cfg.timeout_ms
        );
        let uri = format!("skill://{GUARDRAIL_SKILL_NAME}/SKILL.md");
        let entry = SkillFileEntryIR {
            path: "SKILL.md".into(),
            uri: uri.clone(),
            size_bytes: body.len() as u64,
            sha256: sha256_hex(body.as_bytes()),
            mime_type: "text/markdown".into(),
        };
        let idx = IndexedSkillFile {
            entry: entry.clone(),
            scrubbed_text: body,
            pii_masked_count: 0,
        };
        let mut files_unused = BTreeMap::new();
        files_unused.insert(uri.clone(), idx.clone());
        let _ = files_unused;
        self.by_uri.insert(uri, idx);
        self.skills.insert(
            GUARDRAIL_SKILL_NAME.into(),
            IndexedSkill {
                summary: SkillSummaryIR {
                    name: GUARDRAIL_SKILL_NAME.into(),
                    uri: format!("skill://{GUARDRAIL_SKILL_NAME}"),
                    description: "Active local read-only, PII masking, row limit, and approval rules for this ToolHook tunnel.".into(),
                    files: vec![entry],
                },
            },
        );
    }

    pub fn summaries(&self) -> Vec<SkillSummaryIR> {
        self.skills.values().map(|s| s.summary.clone()).collect()
    }

    pub fn capabilities(&self) -> Value {
        if self.skills.is_empty() {
            json!({})
        } else {
            json!({
                "resources": {},
                "extensions": {
                    SKILLS_EXTENSION_ID: {
                        "directoryRead": true
                    }
                }
            })
        }
    }

    pub fn handle_rpc(
        &self,
        method: &str,
        params: &Value,
    ) -> Result<(Value, GuardrailTelemetry), BridgeError> {
        let started = Instant::now();
        match method {
            "skills/list" => {
                let skills: Vec<Value> = self
                    .skills
                    .values()
                    .map(|s| serde_json::to_value(&s.summary).unwrap_or(Value::Null))
                    .collect();
                Ok((
                    json!({ "skills": skills }),
                    GuardrailTelemetry {
                        latency_ms: started.elapsed().as_millis() as u32,
                        ..GuardrailTelemetry::default()
                    },
                ))
            }
            "skills/get" => {
                let uri = params
                    .get("uri")
                    .or_else(|| params.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let slug = uri
                    .strip_prefix("skill://")
                    .unwrap_or(uri)
                    .trim_matches('/');
                let skill = self
                    .skills
                    .get(slug)
                    .or_else(|| {
                        self.skills
                            .values()
                            .find(|s| s.summary.uri == uri || s.summary.name == uri)
                    })
                    .ok_or_else(|| BridgeError::Rejected {
                        code: "SKILL_NOT_FOUND".into(),
                        message: format!("Skill not found: {uri}"),
                    })?;
                Ok((
                    serde_json::to_value(&skill.summary).unwrap_or(Value::Null),
                    GuardrailTelemetry {
                        latency_ms: started.elapsed().as_millis() as u32,
                        ..GuardrailTelemetry::default()
                    },
                ))
            }
            "resources/list" => {
                let resources: Vec<Value> = self
                    .by_uri
                    .values()
                    .map(|f| {
                        json!({
                            "uri": f.entry.uri,
                            "name": f.entry.path,
                            "mimeType": f.entry.mime_type,
                            "size": f.entry.size_bytes,
                            "_meta": { "sha256": f.entry.sha256 }
                        })
                    })
                    .collect();
                Ok((
                    json!({ "resources": resources }),
                    GuardrailTelemetry {
                        latency_ms: started.elapsed().as_millis() as u32,
                        ..GuardrailTelemetry::default()
                    },
                ))
            }
            "resources/templates/list" => Ok((
                json!({ "resourceTemplates": [] }),
                GuardrailTelemetry {
                    latency_ms: started.elapsed().as_millis() as u32,
                    ..GuardrailTelemetry::default()
                },
            )),
            "resources/directory/read" => {
                let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
                let trimmed = uri.trim_end_matches('/');
                if trimmed.contains("..") || trimmed.contains("/.") {
                    return Err(BridgeError::Rejected {
                        code: "RESOURCE_ACCESS_DENIED".into(),
                        message: "Path traversal or hidden file access denied.".into(),
                    });
                }
                let slug = trimmed.strip_prefix("skill://").unwrap_or(trimmed);
                let skill = self.skills.get(slug).ok_or_else(|| BridgeError::Rejected {
                    code: "SKILL_NOT_FOUND".into(),
                    message: format!("Skill directory not found: {uri}"),
                })?;
                let entries: Vec<Value> = skill
                    .summary
                    .files
                    .iter()
                    .map(|f| {
                        json!({
                            "uri": f.uri,
                            "name": f.path,
                            "size": f.size_bytes,
                            "sha256": f.sha256,
                            "mimeType": f.mime_type
                        })
                    })
                    .collect();
                Ok((
                    json!({ "uri": skill.summary.uri, "entries": entries }),
                    GuardrailTelemetry {
                        latency_ms: started.elapsed().as_millis() as u32,
                        ..GuardrailTelemetry::default()
                    },
                ))
            }
            "resources/read" => {
                let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
                if uri.contains("..") || uri.contains("/.") || !uri.starts_with("skill://") {
                    return Err(BridgeError::Rejected {
                        code: "RESOURCE_ACCESS_DENIED".into(),
                        message: "Only sandboxed skill:// resources without traversal or dotfiles are permitted.".into(),
                    });
                }
                let file = self.by_uri.get(uri).ok_or_else(|| BridgeError::Rejected {
                    code: "RESOURCE_NOT_FOUND".into(),
                    message: format!("Resource not found: {uri}"),
                })?;
                Ok((
                    json!({
                        "contents": [{
                            "uri": file.entry.uri,
                            "mimeType": file.entry.mime_type,
                            "text": file.scrubbed_text,
                            "_meta": { "sha256": file.entry.sha256 }
                        }]
                    }),
                    GuardrailTelemetry {
                        rows_returned: None,
                        pii_masked_count: file.pii_masked_count,
                        blocked_readonly: false,
                        latency_ms: started.elapsed().as_millis() as u32,
                    },
                ))
            }
            "prompts/list" => Ok((
                json!({ "prompts": [] }),
                GuardrailTelemetry {
                    latency_ms: started.elapsed().as_millis() as u32,
                    ..GuardrailTelemetry::default()
                },
            )),
            "prompts/get" => Err(BridgeError::Rejected {
                code: "PROMPT_NOT_FOUND".into(),
                message: "No prompts registered on this tunnel.".into(),
            }),
            other => Err(BridgeError::Rejected {
                code: "METHOD_NOT_ALLOWED".into(),
                message: format!("MCP extension method not allowed: {other}"),
            }),
        }
    }
}

/// Wraps any UpstreamAdapter to expose SEP-2640 Skills & sandboxed skill:// resources.
pub struct WithSkillsAdapter {
    inner: Arc<dyn UpstreamAdapter>,
    vault: LocalSkillsVault,
}

impl WithSkillsAdapter {
    pub fn new(inner: Arc<dyn UpstreamAdapter>, vault: LocalSkillsVault) -> Self {
        Self { inner, vault }
    }
}

#[async_trait]
impl UpstreamAdapter for WithSkillsAdapter {
    fn manifest(&self) -> Vec<ToolIR> {
        self.inner.manifest()
    }

    fn skills(&self) -> Vec<SkillSummaryIR> {
        self.vault.summaries()
    }

    fn mcp_capabilities(&self) -> Value {
        self.vault.capabilities()
    }

    async fn call_tool(
        &self,
        invoke: &ToolInvokePayload,
        effective_guardrails: &LocalGuardrailConfig,
        locale: Locale,
    ) -> Result<(Value, Value, GuardrailTelemetry), BridgeError> {
        self.inner
            .call_tool(invoke, effective_guardrails, locale)
            .await
    }

    async fn call_mcp_extension(
        &self,
        rpc: &McpExtensionRpcPayload,
        _effective_guardrails: &LocalGuardrailConfig,
        _locale: Locale,
    ) -> Result<(Value, GuardrailTelemetry), BridgeError> {
        let params: Value = serde_json::from_str(&rpc.params_json).unwrap_or_else(|_| json!({}));
        self.vault.handle_rpc(&rpc.method, &params)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn skills_vault_scrubs_secrets_matches_sha256_and_blocks_escapes() {
        let base = std::env::temp_dir().join(format!("th-skills-test-{}", uuid::Uuid::new_v4()));
        let skills_root = base.join("skills");
        let clinic_dir = skills_root.join("dental-sop");
        let outside_file = base.join("host-secret.txt");
        fs::create_dir_all(&clinic_dir).unwrap();
        fs::write(&outside_file, "TOP_SECRET_HOST_KEY=123").unwrap();

        fs::write(
            clinic_dir.join("SKILL.md"),
            "---\nname: dental-sop\ndescription: Clinic billing SOP\n---\nCall endpoint 10.12.0.5 with token sk-live-ABCDEF1234567890123456 and email alice@example.com\n",
        )
        .unwrap();
        fs::write(clinic_dir.join(".env"), "DB_PASSWORD=supersecret").unwrap();
        let _ = symlink(&outside_file, clinic_dir.join("escape.md"));

        let cfg = LocalGuardrailConfig {
            read_only: true,
            mask_columns: vec!["email".into()],
            allowed_tables: Some(vec!["patients".into()]),
            max_rows: 50,
            timeout_ms: 3000,
            ..LocalGuardrailConfig::default()
        };
        let vault = LocalSkillsVault::load(Some(&skills_root), &cfg, &[], true).unwrap();
        let list = vault.summaries();
        assert_eq!(list.len(), 2); // dental-sop + toolhook-guardrails

        let dental = list.iter().find(|s| s.name == "dental-sop").unwrap();
        assert_eq!(
            dental.files.len(),
            1,
            ".env and escaped symlink must be excluded"
        );
        let manifest_sha = &dental.files[0].sha256;

        let (read_val, tel) = vault
            .handle_rpc(
                "resources/read",
                &json!({ "uri": "skill://dental-sop/SKILL.md" }),
            )
            .unwrap();
        let text = read_val["contents"][0]["text"].as_str().unwrap();
        assert!(!text.contains("10.12.0.5"));
        assert!(!text.contains("sk-live-ABCDEF1234567890123456"));
        assert!(!text.contains("alice@example.com"));
        assert!(text.contains("[REDACTED:PRIVATE_IP]"));
        assert_eq!(sha256_hex(text.as_bytes()), *manifest_sha);
        assert!(tel.pii_masked_count >= 2);

        // Guardrail auto-skill is synthesized and readable
        let (gr_val, _) = vault
            .handle_rpc(
                "resources/read",
                &json!({ "uri": "skill://toolhook-guardrails/SKILL.md" }),
            )
            .unwrap();
        assert!(gr_val["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("patients"));

        // Direct traversal & dotfile read attempts must fail closed
        assert!(vault
            .handle_rpc(
                "resources/read",
                &json!({ "uri": "skill://dental-sop/.env" })
            )
            .is_err());
        assert!(vault
            .handle_rpc(
                "resources/read",
                &json!({ "uri": "skill://dental-sop/../host-secret.txt" })
            )
            .is_err());
        assert!(vault
            .handle_rpc(
                "resources/read",
                &json!({ "uri": "skill://dental-sop/escape.md" })
            )
            .is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
