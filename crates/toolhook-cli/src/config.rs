use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use toolhook_mcp_bridge::NamedSqlQuerySpec;
use toolhook_wire::{LocalGuardrailConfig, WireMaskMode};

fn default_version() -> u32 {
    1
}

fn default_region() -> String {
    "auto".into()
}

fn default_true() -> bool {
    true
}

fn default_max_rows() -> u32 {
    100
}

fn default_timeout_ms() -> u32 {
    5_000
}

fn default_rpm() -> u32 {
    30
}

fn default_max_inflight() -> u32 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolhookYamlConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default = "default_region")]
    pub region: String,
    pub tunnel_id: Option<String>,
    pub custom_domain: Option<String>,
    pub skills_dir: Option<PathBuf>,
    pub upstream: UpstreamYamlConfig,
    #[serde(default)]
    pub private_services: BTreeMap<String, String>,
    #[serde(default)]
    pub named_queries: Vec<NamedSqlQuerySpec>,
    #[serde(default)]
    pub disable_adhoc_query: bool,
    #[serde(default)]
    pub guardrails: GuardrailsYamlConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpstreamYamlConfig {
    pub dsn: Option<String>,
    pub mcp: Option<String>,
    pub openapi: Option<String>,
    #[serde(default = "default_true")]
    pub isolate: bool,
    #[serde(default)]
    pub env_allow: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardrailsYamlConfig {
    #[serde(default = "default_true")]
    pub read_only: bool,
    #[serde(default)]
    pub mask_columns: Vec<String>,
    #[serde(default)]
    pub allowed_tables: Option<Vec<String>>,
    #[serde(default = "default_max_rows")]
    pub max_rows: u32,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default = "default_rpm")]
    pub rate_limit_rpm: u32,
    #[serde(default = "default_max_inflight")]
    pub max_inflight: u32,
    #[serde(default)]
    pub sql_commenter: bool,
    #[serde(default)]
    pub require_approval_tools: Vec<String>,
    #[serde(default)]
    pub auto_freeze_on_anomaly: bool,
    #[serde(default)]
    pub max_delegation_depth: Option<u8>,
    #[serde(default)]
    pub mask_mode: WireMaskMode,
}

impl Default for GuardrailsYamlConfig {
    fn default() -> Self {
        Self {
            read_only: true,
            mask_columns: LocalGuardrailConfig::default().mask_columns,
            allowed_tables: None,
            max_rows: default_max_rows(),
            timeout_ms: default_timeout_ms(),
            rate_limit_rpm: default_rpm(),
            max_inflight: default_max_inflight(),
            sql_commenter: false,
            require_approval_tools: Vec::new(),
            auto_freeze_on_anomaly: false,
            max_delegation_depth: None,
            mask_mode: WireMaskMode::Full,
        }
    }
}

impl GuardrailsYamlConfig {
    pub fn to_local_guardrail_config(&self) -> LocalGuardrailConfig {
        let base = LocalGuardrailConfig::default();
        LocalGuardrailConfig {
            read_only: self.read_only,
            mask_columns: if self.mask_columns.is_empty() {
                base.mask_columns
            } else {
                self.mask_columns.clone()
            },
            allowed_tables: self.allowed_tables.clone(),
            max_rows: self.max_rows,
            timeout_ms: self.timeout_ms,
            rate_limit_rpm: self.rate_limit_rpm,
            max_inflight: self.max_inflight,
            sql_commenter: self.sql_commenter,
            require_approval_tools: self.require_approval_tools.clone(),
            max_delegation_depth: self.max_delegation_depth,
            mask_mode: self.mask_mode,
        }
    }
}

impl ToolhookYamlConfig {
    pub fn from_yaml_str(raw: &str) -> Result<Self, String> {
        let cfg: Self = serde_yaml::from_str(raw).map_err(|e| format!("invalid YAML: {e}"))?;
        if cfg.upstream.dsn.is_none()
            && cfg.upstream.mcp.is_none()
            && cfg.upstream.openapi.is_none()
        {
            return Err(
                "toolhook.yaml requires one of upstream.dsn, upstream.mcp, or upstream.openapi"
                    .into(),
            );
        }
        Ok(cfg)
    }

    pub fn from_path(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        Self::from_yaml_str(&raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_starter_yaml_configs() {
        let sample = r#"
version: 1
region: us-east
tunnel_id: dental-demo
custom_domain: mcp.acmedental.example
upstream:
  dsn: postgres://readonly@127.0.0.1:5432/clinic
  isolate: true
guardrails:
  read_only: true
  mask_columns: [ssn, phone, email]
  allowed_tables: [patients, appointments]
  max_rows: 50
  require_approval_tools: [cancel_appointment]
  auto_freeze_on_anomaly: true
"#;
        let cfg = ToolhookYamlConfig::from_yaml_str(sample).unwrap();
        assert_eq!(cfg.region, "us-east");
        assert_eq!(cfg.custom_domain.as_deref(), Some("mcp.acmedental.example"));
        assert!(cfg.guardrails.auto_freeze_on_anomaly);
        let local = cfg.guardrails.to_local_guardrail_config();
        assert!(local.read_only);
        assert_eq!(local.max_rows, 50);
        assert_eq!(local.require_approval_tools, vec!["cancel_appointment"]);
    }

    #[test]
    fn validates_all_five_official_starter_packs() {
        let examples_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples");
        let packs = [
            "dental-clinic-vapi-readonly",
            "ecommerce-refund-guard",
            "n8n-onprem-erp-bridge",
            "aws-private-rds-claude-ios",
            "home-assistant-mobile-approval",
        ];
        for pack in packs {
            let path = examples_dir.join(pack).join("toolhook.yaml");
            assert!(path.exists(), "missing starter pack: {}", path.display());
            let cfg = ToolhookYamlConfig::from_path(&path)
                .unwrap_or_else(|e| panic!("pack {pack} failed validation: {e}"));
            assert!(
                cfg.guardrails.read_only,
                "pack {pack} must default to read_only"
            );
        }
    }
}
