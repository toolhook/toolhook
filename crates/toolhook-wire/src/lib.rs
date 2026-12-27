use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use glob::Pattern;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const FRAME_MAGIC: u16 = 0x5448; // "TH"
pub const PROTOCOL_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 16;
pub const MAX_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;
pub const FREE_TIER_MAX_PAYLOAD_BYTES: usize = 256 * 1024;
pub const STREAM_KIND_DEFAULT: u8 = 0x00;
/// Controlled authenticated private service RPC stream (`ADR-03`, `Scale` plan only).
/// `0x21..=0x2F` remain permanently disabled to prevent arbitrary raw L4 TCP forwarding.
pub const STREAM_KIND_AUTH_PRIVATE_RPC: u8 = 0x20;
pub const QUIC_ALPN: &[u8] = b"toolhook-tunnel/1";
pub const MAX_TICKET_HEADER_BYTES: usize = 16 * 1024;

#[derive(Debug, Error)]
pub enum WireError {
    #[error("frame too short: expected at least {HEADER_LEN} bytes, got {0}")]
    FrameTooShort(usize),
    #[error("invalid frame magic: 0x{0:04x}")]
    InvalidMagic(u16),
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("unknown frame type: 0x{0:02x}")]
    UnknownFrameType(u8),
    #[error("frame type {0:?} is forbidden in direction {1:?}")]
    ForbiddenDirection(FrameType, FrameDirection),
    #[error("stream kind 0x{0:02x} (generic L4 TCP) is disabled in v0.1-v1.0")]
    DisabledL4StreamKind(u8),
    #[error("payload exceeds maximum size ({0} > {MAX_PAYLOAD_BYTES})")]
    PayloadTooLarge(usize),
    #[error("payload length mismatch: header declares {declared}, actual {actual}")]
    PayloadLengthMismatch { declared: usize, actual: usize },
    #[error("CBOR serialization error: {0}")]
    Cbor(String),
    #[error("JSON serialization error: {0}")]
    Json(String),
    #[error("signature error: {0}")]
    Signature(String),
    #[error("envelope expired at {0}")]
    Expired(i64),
    #[error("stream I/O error: {0}")]
    Io(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameDirection {
    /// Cloud -> Local Edge (strictly allows only 0x01..=0x05)
    CloudToEdge,
    /// Local Edge -> Cloud (allows 0x02 PING and 0x11..=0x15)
    EdgeToCloud,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum FrameType {
    ToolInvoke = 0x01,
    Ping = 0x02,
    ControlFreeze = 0x03,
    SnapshotAck = 0x04,
    McpExtensionRpc = 0x05,
    PrivateRpcInvoke = 0x06,
    RegisterManifest = 0x11,
    ToolResult = 0x12,
    SecurityEvent = 0x13,
    ClientGoodbye = 0x14,
    McpExtensionResult = 0x15,
    PrivateRpcResult = 0x16,
}

impl FrameType {
    pub fn from_u8(val: u8) -> Result<Self, WireError> {
        match val {
            0x01 => Ok(FrameType::ToolInvoke),
            0x02 => Ok(FrameType::Ping),
            0x03 => Ok(FrameType::ControlFreeze),
            0x04 => Ok(FrameType::SnapshotAck),
            0x05 => Ok(FrameType::McpExtensionRpc),
            0x06 => Ok(FrameType::PrivateRpcInvoke),
            0x11 => Ok(FrameType::RegisterManifest),
            0x12 => Ok(FrameType::ToolResult),
            0x13 => Ok(FrameType::SecurityEvent),
            0x14 => Ok(FrameType::ClientGoodbye),
            0x15 => Ok(FrameType::McpExtensionResult),
            0x16 => Ok(FrameType::PrivateRpcResult),
            other => Err(WireError::UnknownFrameType(other)),
        }
    }

    pub fn validate_for_direction(self, dir: FrameDirection) -> Result<(), WireError> {
        let allowed = match dir {
            FrameDirection::CloudToEdge => matches!(
                self,
                FrameType::ToolInvoke
                    | FrameType::Ping
                    | FrameType::ControlFreeze
                    | FrameType::SnapshotAck
                    | FrameType::McpExtensionRpc
                    | FrameType::PrivateRpcInvoke
            ),
            FrameDirection::EdgeToCloud => matches!(
                self,
                FrameType::Ping
                    | FrameType::RegisterManifest
                    | FrameType::ToolResult
                    | FrameType::SecurityEvent
                    | FrameType::ClientGoodbye
                    | FrameType::McpExtensionResult
                    | FrameType::PrivateRpcResult
            ),
        };
        if allowed {
            Ok(())
        } else {
            Err(WireError::ForbiddenDirection(self, dir))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub frame_type: FrameType,
    pub stream_kind: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

fn validate_stream_kind(
    stream_kind: u8,
    frame_type: FrameType,
    allow_private_rpc_0x20: bool,
) -> Result<(), WireError> {
    if (0x20..=0x2F).contains(&stream_kind) {
        if allow_private_rpc_0x20
            && stream_kind == STREAM_KIND_AUTH_PRIVATE_RPC
            && matches!(
                frame_type,
                FrameType::PrivateRpcInvoke | FrameType::PrivateRpcResult
            )
        {
            return Ok(());
        }
        return Err(WireError::DisabledL4StreamKind(stream_kind));
    }
    Ok(())
}

impl Frame {
    pub fn encode_cbor<T: Serialize>(
        frame_type: FrameType,
        stream_id: u32,
        value: &T,
    ) -> Result<Vec<u8>, WireError> {
        let mut payload = Vec::new();
        ciborium::into_writer(value, &mut payload).map_err(|e| WireError::Cbor(e.to_string()))?;
        let frame = Frame {
            frame_type,
            stream_kind: STREAM_KIND_DEFAULT,
            flags: 0,
            stream_id,
            payload,
        };
        frame.encode()
    }

    /// Encode a controlled `0x20` authenticated private service RPC frame (`Scale` plan).
    pub fn encode_private_rpc<T: Serialize>(
        frame_type: FrameType,
        stream_id: u32,
        value: &T,
    ) -> Result<Vec<u8>, WireError> {
        let mut payload = Vec::new();
        ciborium::into_writer(value, &mut payload).map_err(|e| WireError::Cbor(e.to_string()))?;
        let frame = Frame {
            frame_type,
            stream_kind: STREAM_KIND_AUTH_PRIVATE_RPC,
            flags: 0,
            stream_id,
            payload,
        };
        frame.encode_with_policy(true)
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.encode_with_policy(false)
    }

    pub fn encode_with_policy(&self, allow_private_rpc_0x20: bool) -> Result<Vec<u8>, WireError> {
        validate_stream_kind(self.stream_kind, self.frame_type, allow_private_rpc_0x20)?;
        if self.payload.len() > MAX_PAYLOAD_BYTES {
            return Err(WireError::PayloadTooLarge(self.payload.len()));
        }
        let mut buf = Vec::with_capacity(HEADER_LEN + self.payload.len());
        buf.extend_from_slice(&FRAME_MAGIC.to_be_bytes());
        buf.push(PROTOCOL_VERSION);
        buf.push(self.frame_type as u8);
        buf.push(self.stream_kind);
        buf.push(self.flags);
        buf.extend_from_slice(&0u16.to_be_bytes()); // reserved
        buf.extend_from_slice(&self.stream_id.to_be_bytes());
        buf.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(&self.payload);
        Ok(buf)
    }

    pub fn decode(bytes: &[u8], expected_direction: FrameDirection) -> Result<Self, WireError> {
        Self::decode_with_policy(bytes, expected_direction, false)
    }

    pub fn decode_with_policy(
        bytes: &[u8],
        expected_direction: FrameDirection,
        allow_private_rpc_0x20: bool,
    ) -> Result<Self, WireError> {
        if bytes.len() < HEADER_LEN {
            return Err(WireError::FrameTooShort(bytes.len()));
        }
        let magic = u16::from_be_bytes([bytes[0], bytes[1]]);
        if magic != FRAME_MAGIC {
            return Err(WireError::InvalidMagic(magic));
        }
        let version = bytes[2];
        if version != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }
        let frame_type = FrameType::from_u8(bytes[3])?;
        frame_type.validate_for_direction(expected_direction)?;

        let stream_kind = bytes[4];
        validate_stream_kind(stream_kind, frame_type, allow_private_rpc_0x20)?;
        let flags = bytes[5];
        let stream_id = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let payload_len = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        if payload_len > MAX_PAYLOAD_BYTES {
            return Err(WireError::PayloadTooLarge(payload_len));
        }
        let actual = bytes.len() - HEADER_LEN;
        if actual != payload_len {
            return Err(WireError::PayloadLengthMismatch {
                declared: payload_len,
                actual,
            });
        }
        Ok(Frame {
            frame_type,
            stream_kind,
            flags,
            stream_id,
            payload: bytes[HEADER_LEN..].to_vec(),
        })
    }

    pub fn decode_cbor<T: DeserializeOwned>(&self) -> Result<T, WireError> {
        ciborium::from_reader(self.payload.as_slice()).map_err(|e| WireError::Cbor(e.to_string()))
    }
}

/// Write a length-prefixed UTF-8 TunnelGrantTicket over a QUIC/TCP byte stream.
pub async fn write_stream_ticket<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    ticket: &str,
) -> Result<(), WireError> {
    use tokio::io::AsyncWriteExt;
    let bytes = ticket.as_bytes();
    if bytes.len() > MAX_TICKET_HEADER_BYTES {
        return Err(WireError::PayloadTooLarge(bytes.len()));
    }
    w.write_u32(bytes.len() as u32)
        .await
        .map_err(|e| WireError::Io(e.to_string()))?;
    w.write_all(bytes)
        .await
        .map_err(|e| WireError::Io(e.to_string()))?;
    w.flush().await.map_err(|e| WireError::Io(e.to_string()))?;
    Ok(())
}

/// Read a length-prefixed UTF-8 TunnelGrantTicket enforcing MAX_TICKET_HEADER_BYTES pre-alloc.
pub async fn read_stream_ticket<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> Result<String, WireError> {
    use tokio::io::AsyncReadExt;
    let len = r
        .read_u32()
        .await
        .map_err(|e| WireError::Io(e.to_string()))? as usize;
    if len == 0 || len > MAX_TICKET_HEADER_BYTES {
        return Err(WireError::PayloadTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .await
        .map_err(|e| WireError::Io(e.to_string()))?;
    String::from_utf8(buf).map_err(|e| WireError::Io(e.to_string()))
}

/// Write an already-encoded Zero-RCE frame buffer to an async byte stream.
pub async fn write_frame_to_stream<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    encoded_frame: &[u8],
) -> Result<(), WireError> {
    use tokio::io::AsyncWriteExt;
    w.write_all(encoded_frame)
        .await
        .map_err(|e| WireError::Io(e.to_string()))?;
    w.flush().await.map_err(|e| WireError::Io(e.to_string()))?;
    Ok(())
}

/// Read a single Zero-RCE frame from an async byte stream, validating header invariants
/// (magic, version, direction, stream_kind, payload_len <= MAX_PAYLOAD_BYTES) before allocating.
pub async fn read_frame_from_stream<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    expected_direction: FrameDirection,
) -> Result<Option<Frame>, WireError> {
    read_frame_from_stream_with_policy(r, expected_direction, false).await
}

pub async fn read_frame_from_stream_with_policy<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    expected_direction: FrameDirection,
    allow_private_rpc_0x20: bool,
) -> Result<Option<Frame>, WireError> {
    use tokio::io::AsyncReadExt;
    let mut hdr = [0u8; HEADER_LEN];
    match r.read_exact(&mut hdr[0..1]).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(WireError::Io(e.to_string())),
    }
    r.read_exact(&mut hdr[1..HEADER_LEN])
        .await
        .map_err(|e| WireError::Io(e.to_string()))?;

    let magic = u16::from_be_bytes([hdr[0], hdr[1]]);
    if magic != FRAME_MAGIC {
        return Err(WireError::InvalidMagic(magic));
    }
    let version = hdr[2];
    if version != PROTOCOL_VERSION {
        return Err(WireError::UnsupportedVersion(version));
    }
    let frame_type = FrameType::from_u8(hdr[3])?;
    frame_type.validate_for_direction(expected_direction)?;

    let stream_kind = hdr[4];
    validate_stream_kind(stream_kind, frame_type, allow_private_rpc_0x20)?;
    let flags = hdr[5];
    let stream_id = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let payload_len = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    if payload_len > MAX_PAYLOAD_BYTES {
        return Err(WireError::PayloadTooLarge(payload_len));
    }

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        r.read_exact(&mut payload)
            .await
            .map_err(|e| WireError::Io(e.to_string()))?;
    }
    Ok(Some(Frame {
        frame_type,
        stream_kind,
        flags,
        stream_id,
        payload,
    }))
}

// ---------------------------------------------------------------------------
// IdentityEnvelope & Dual-Subject Principal Model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorClass {
    HumanInteractive,
    AgentDelegated,
    MachineAutonomous,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanPrincipal {
    pub user_id: String,
    pub email_hint: Option<String>,
    pub provider: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPrincipal {
    pub platform: String,
    pub client_id: Option<String>,
    pub token_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityEnvelope {
    pub trace_id: String,
    pub actor_class: ActorClass,
    pub human_principal: Option<HumanPrincipal>,
    pub agent_principal: AgentPrincipal,
    pub ingress_protocol: String,
    pub hitl_approval_receipt: Option<ApprovalReceipt>,
    #[serde(default)]
    pub extensions: BTreeMap<String, String>,
}

impl IdentityEnvelope {
    /// Parse a sub-agent delegation chain header (e.g. `orchestrator -> researcher -> sql_worker`),
    /// sanitize ASCII tokens, cap at 16 hops, and store `delegation_chain` & `delegation_depth`.
    pub fn parse_and_attach_delegation_chain(&mut self, raw_header: Option<&str>) {
        let Some(raw) = raw_header else {
            self.extensions
                .entry("delegation_depth".into())
                .or_insert_with(|| "0".into());
            return;
        };
        let hops: Vec<String> = raw
            .split(['>', ','])
            .map(|seg| seg.trim().trim_end_matches('-').trim())
            .filter(|seg| !seg.is_empty())
            .map(|seg| {
                seg.chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                    .take(48)
                    .collect::<String>()
            })
            .filter(|s| !s.is_empty())
            .take(16)
            .collect();
        if hops.is_empty() {
            self.extensions
                .entry("delegation_depth".into())
                .or_insert_with(|| "0".into());
            return;
        }
        let depth = hops.len().saturating_sub(1) as u8;
        self.extensions
            .insert("delegation_chain".into(), hops.join(">"));
        self.extensions
            .insert("delegation_depth".into(), depth.to_string());
    }

    pub fn delegation_depth(&self) -> u8 {
        self.extensions
            .get("delegation_depth")
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(0)
    }

    pub fn set_verified_oidc_groups(&mut self, groups: &[String]) {
        if groups.is_empty() {
            self.extensions.remove("oidc_groups");
            return;
        }
        let clean: Vec<String> = groups
            .iter()
            .map(|g| g.trim().to_owned())
            .filter(|g| !g.is_empty())
            .collect();
        if !clean.is_empty() {
            self.extensions
                .insert("oidc_groups".into(), clean.join(","));
        }
    }

    pub fn oidc_groups(&self) -> Vec<&str> {
        self.extensions
            .get("oidc_groups")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|g| !g.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Deterministic Attribute-Based Access Control (ABAC) effect combined via Most-Restrictive-Wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbacEffect {
    Allow,
    RequireHitl,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbacPolicyRule {
    pub tool_glob: String,
    #[serde(default)]
    pub actor_classes: Vec<ActorClass>,
    #[serde(default)]
    pub agent_platforms: Vec<String>,
    #[serde(default)]
    pub required_oidc_groups: Vec<String>,
    #[serde(default)]
    pub max_delegation_depth: Option<u8>,
    pub effect: AbacEffect,
}

/// Evaluate enterprise ABAC rules & sub-agent delegation depth deterministically.
/// Always combines matching outcomes using Most-Restrictive-Wins (`Deny > RequireHitl > Allow`).
pub fn evaluate_abac_policies(
    rules: &[AbacPolicyRule],
    global_max_depth: Option<u8>,
    identity: &IdentityEnvelope,
    tool_name: &str,
) -> AbacEffect {
    let depth = identity.delegation_depth();
    if let Some(max_d) = global_max_depth {
        if depth > max_d {
            return AbacEffect::Deny;
        }
    }

    let groups = identity.oidc_groups();
    let mut final_effect = AbacEffect::Allow;

    for rule in rules {
        let Ok(pat) = Pattern::new(&rule.tool_glob) else {
            return AbacEffect::Deny;
        };
        if !pat.matches(tool_name) {
            continue;
        }
        if !rule.actor_classes.is_empty() && !rule.actor_classes.contains(&identity.actor_class) {
            continue;
        }
        if !rule.agent_platforms.is_empty()
            && !rule
                .agent_platforms
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&identity.agent_principal.platform))
        {
            continue;
        }
        if !rule.required_oidc_groups.is_empty()
            && !rule
                .required_oidc_groups
                .iter()
                .any(|req| groups.iter().any(|g| g.eq_ignore_ascii_case(req)))
        {
            return AbacEffect::Deny;
        }
        if let Some(max_d) = rule.max_delegation_depth {
            if depth > max_d {
                return AbacEffect::Deny;
            }
        }
        if rule.effect > final_effect {
            final_effect = rule.effect;
        }
    }

    final_effect
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalReceiptClaims {
    pub approval_id: String,
    pub tunnel_id: String,
    pub tool_name: String,
    pub args_sha256: String,
    pub approver_user_id: String,
    pub channel: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalReceipt {
    pub kid: String,
    pub claims: ApprovalReceiptClaims,
    pub signature_b64: String,
}

impl ApprovalReceipt {
    pub fn sign(
        kid: &str,
        key: &SigningKey,
        claims: ApprovalReceiptClaims,
    ) -> Result<Self, WireError> {
        let canonical = serde_json::to_vec(&claims).map_err(|e| WireError::Json(e.to_string()))?;
        let sig = key.sign(&canonical);
        Ok(Self {
            kid: kid.to_owned(),
            claims,
            signature_b64: URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        })
    }

    pub fn verify(
        &self,
        key: &VerifyingKey,
        expected_tunnel_id: &str,
        expected_tool: &str,
        args_json: &str,
        now_unix: i64,
    ) -> Result<(), WireError> {
        if now_unix > self.claims.expires_at {
            return Err(WireError::Expired(self.claims.expires_at));
        }
        if self.claims.tunnel_id != expected_tunnel_id {
            return Err(WireError::Signature(
                "tunnel_id mismatch in ApprovalReceipt".into(),
            ));
        }
        if self.claims.tool_name != expected_tool {
            return Err(WireError::Signature(
                "tool_name mismatch in ApprovalReceipt".into(),
            ));
        }
        let digest = sha256_hex(args_json.as_bytes());
        if self.claims.args_sha256 != digest {
            return Err(WireError::Signature(
                "args_sha256 mismatch in ApprovalReceipt".into(),
            ));
        }
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(&self.signature_b64)
            .map_err(|e| WireError::Signature(e.to_string()))?;
        let sig =
            Signature::from_slice(&sig_bytes).map_err(|e| WireError::Signature(e.to_string()))?;
        let canonical =
            serde_json::to_vec(&self.claims).map_err(|e| WireError::Json(e.to_string()))?;
        key.verify(&canonical, &sig)
            .map_err(|e| WireError::Signature(e.to_string()))
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

// ---------------------------------------------------------------------------
// ToolIR & Wire Frame Payloads
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolIR {
    pub name: String,
    pub description: String,
    pub input_schema: serde_json::Value,
    pub destructive_hint: bool,
    pub estimated_tokens: u32,
}

impl ToolIR {
    pub fn estimate_tokens(name: &str, description: &str, schema: &serde_json::Value) -> u32 {
        let schema_len = serde_json::to_string(schema).map(|s| s.len()).unwrap_or(0);
        let total_chars = name.len() + description.len() + schema_len;
        ((total_chars / 4) + 12) as u32
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardrailSummary {
    pub read_only: bool,
    pub masked_columns_count: usize,
    pub allowed_tables_count: Option<usize>,
    pub max_rows: u32,
    pub timeout_ms: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardrailTelemetry {
    pub rows_returned: Option<u32>,
    pub pii_masked_count: u32,
    pub blocked_readonly: bool,
    pub latency_ms: u32,
}

pub const ALLOWED_MCP_EXTENSION_METHODS: &[&str] = &[
    "skills/list",
    "skills/get",
    "resources/list",
    "resources/templates/list",
    "resources/read",
    "resources/directory/read",
    "prompts/list",
    "prompts/get",
];

pub fn is_allowed_mcp_extension_method(method: &str) -> bool {
    ALLOWED_MCP_EXTENSION_METHODS.contains(&method)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFileEntryIR {
    pub path: String,
    pub uri: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub mime_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillSummaryIR {
    pub name: String,
    pub uri: String,
    pub description: String,
    pub files: Vec<SkillFileEntryIR>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpExtensionRpcPayload {
    pub identity: IdentityEnvelope,
    pub method: String,
    pub params_json: String,
    #[serde(default)]
    pub protocol_version: Option<String>,
    pub deadline_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpExtensionResultPayload {
    pub trace_id: String,
    pub ok: bool,
    pub result_json: String,
    pub error_code: Option<i32>,
    pub error_message: Option<String>,
    pub telemetry: GuardrailTelemetry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterManifestPayload {
    pub tunnel_id: String,
    pub client_version: String,
    pub protocols: Vec<String>,
    pub tools: Vec<ToolIR>,
    pub guardrail_summary: GuardrailSummary,
    #[serde(default)]
    pub skills: Vec<SkillSummaryIR>,
    #[serde(default)]
    pub mcp_capabilities: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEndpoint {
    pub id: String,
    pub quic: Option<String>,
    pub wss: String,
    pub region: String,
    pub priority: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionNotice {
    /// `"update_available"` or `"upgrade_required"`.
    pub status: String,
    pub current_version: String,
    pub latest_version: String,
    pub recommended_version: String,
    pub min_supported_version: String,
    pub release_notes_url: String,
    #[serde(default)]
    pub security_advisory: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientVersionPolicy {
    pub latest_version: String,
    pub recommended_version: String,
    pub min_supported_version: String,
    pub release_notes_url: String,
    #[serde(default)]
    pub security_advisory: Option<String>,
}

impl Default for ClientVersionPolicy {
    fn default() -> Self {
        let ver = env!("CARGO_PKG_VERSION").to_owned();
        Self {
            latest_version: ver.clone(),
            recommended_version: ver,
            min_supported_version: "0.1.0-alpha.1".to_owned(),
            release_notes_url: "https://github.com/toolhook/toolhook/releases/latest".to_owned(),
            security_advisory: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionEval {
    Current,
    UpdateAvailable(VersionNotice),
    Blocked(VersionNotice),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVerLite {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Option<String>,
}

impl SemVerLite {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let no_prefix = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let no_build = no_prefix.split('+').next().unwrap_or(no_prefix);
        let (core, pre) = match no_build.split_once('-') {
            Some((c, p)) => (c, Some(p.to_owned()).filter(|s| !s.is_empty())),
            None => (no_build, None),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            prerelease: pre,
        })
    }
}

impl Ord for SemVerLite {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)) {
            Ordering::Equal => match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => {
                    let mut ai = a.split('.');
                    let mut bi = b.split('.');
                    loop {
                        match (ai.next(), bi.next()) {
                            (None, None) => return Ordering::Equal,
                            (None, Some(_)) => return Ordering::Less,
                            (Some(_), None) => return Ordering::Greater,
                            (Some(sa), Some(sb)) => {
                                let ord = match (
                                    sa.chars().all(|c| c.is_ascii_digit()),
                                    sb.chars().all(|c| c.is_ascii_digit()),
                                ) {
                                    (true, true) => sa
                                        .parse::<u64>()
                                        .unwrap_or(0)
                                        .cmp(&sb.parse::<u64>().unwrap_or(0)),
                                    (true, false) => Ordering::Less,
                                    (false, true) => Ordering::Greater,
                                    (false, false) => sa.cmp(sb),
                                };
                                if ord != Ordering::Equal {
                                    return ord;
                                }
                            }
                        }
                    }
                }
            },
            ord => ord,
        }
    }
}

impl PartialOrd for SemVerLite {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Zero-dependency SemVer 2.0 comparator handling optional `v` prefix, `+build`, and `-prerelease`.
pub fn compare_semver(a: &str, b: &str) -> std::cmp::Ordering {
    match (SemVerLite::parse(a), SemVerLite::parse(b)) {
        (Some(va), Some(vb)) => va.cmp(&vb),
        _ => a.trim().cmp(b.trim()),
    }
}

impl ClientVersionPolicy {
    pub fn evaluate(&self, client_version: &str) -> VersionEval {
        if compare_semver(client_version, &self.min_supported_version).is_lt() {
            VersionEval::Blocked(VersionNotice {
                status: "upgrade_required".to_owned(),
                current_version: client_version.to_owned(),
                latest_version: self.latest_version.clone(),
                recommended_version: self.recommended_version.clone(),
                min_supported_version: self.min_supported_version.clone(),
                release_notes_url: self.release_notes_url.clone(),
                security_advisory: self.security_advisory.clone(),
            })
        } else if compare_semver(client_version, &self.recommended_version).is_lt() {
            VersionEval::UpdateAvailable(VersionNotice {
                status: "update_available".to_owned(),
                current_version: client_version.to_owned(),
                latest_version: self.latest_version.clone(),
                recommended_version: self.recommended_version.clone(),
                min_supported_version: self.min_supported_version.clone(),
                release_notes_url: self.release_notes_url.clone(),
                security_advisory: self.security_advisory.clone(),
            })
        } else {
            VersionEval::Current
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotAckPayload {
    pub tunnel_id: String,
    pub snapshot_version: u64,
    pub relays: Vec<RelayEndpoint>,
    pub max_response_bytes: usize,
    pub rate_limit_rpm: u32,
    pub signed_overlay: Option<SignedEnvelope<EdgeGuardrailOverlay>>,
    #[serde(default)]
    pub version_notice: Option<VersionNotice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolInvokePayload {
    pub identity: IdentityEnvelope,
    pub tool_name: String,
    pub args_json: String,
    pub deadline_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResultPayload {
    pub trace_id: String,
    pub ok: bool,
    pub result_json: String,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub telemetry: GuardrailTelemetry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlFreezePayload {
    pub tunnel_id: String,
    pub reason: String,
    pub issued_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingPayload {
    pub sent_at_ms: i64,
    pub is_pong: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEventPayload {
    pub tunnel_id: String,
    pub trace_id: String,
    pub event_kind: String,
    pub error_code: String,
    pub redacted_detail: Option<String>,
    #[serde(default)]
    pub rows_60s: u32,
    #[serde(default)]
    pub pii_60s: u32,
    #[serde(default)]
    pub auto_freeze: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientGoodbyePayload {
    pub tunnel_id: String,
    pub reason: String,
}

/// Typed payload for controlled `0x20` authenticated private service RPC (`Scale` plan).
/// `service_name` MUST match a locally declared entry in `toolhook.yaml`'s `private_services`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateRpcInvokePayload {
    pub identity: IdentityEnvelope,
    pub service_name: String,
    pub method_path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_b64: String,
    #[serde(default)]
    pub client_cert_sha256: Option<String>,
    pub deadline_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateRpcResultPayload {
    pub trace_id: String,
    pub ok: bool,
    pub status_code: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_b64: String,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub telemetry: GuardrailTelemetry,
}

// ---------------------------------------------------------------------------
// Generic Ed25519 Signed Envelope (Snapshots, Tickets, EdgeGuardrailOverlay)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelope<T> {
    pub kid: String,
    pub payload: T,
    pub signature_b64: String,
}

/// Multi-key `Ed25519` verifying keyring for zero-downtime control-plane key rotation (`v1.1.0`).
#[derive(Clone, Default)]
pub struct VerifyingKeyRing {
    keys: BTreeMap<String, VerifyingKey>,
    fallback: Option<VerifyingKey>,
}

impl VerifyingKeyRing {
    pub fn from_single(kid: impl Into<String>, key: VerifyingKey) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(kid.into(), key);
        Self {
            keys,
            fallback: Some(key),
        }
    }

    pub fn insert(&mut self, kid: impl Into<String>, key: VerifyingKey) {
        self.keys.insert(kid.into(), key);
    }

    pub fn get(&self, kid: &str) -> Option<&VerifyingKey> {
        self.keys.get(kid).or(self.fallback.as_ref())
    }

    pub fn verify_envelope<T: Serialize + DeserializeOwned>(
        &self,
        env: &SignedEnvelope<T>,
    ) -> Result<(), WireError> {
        let Some(vk) = self.get(&env.kid) else {
            return Err(WireError::Signature(format!(
                "unknown signing kid '{}'",
                env.kid
            )));
        };
        env.verify(vk)
    }

    pub fn verify_receipt(
        &self,
        receipt: &ApprovalReceipt,
        expected_tunnel_id: &str,
        expected_tool: &str,
        args_json: &str,
        now_unix: i64,
    ) -> Result<(), WireError> {
        let Some(vk) = self.get(&receipt.kid) else {
            return Err(WireError::Signature(format!(
                "unknown receipt signing kid '{}'",
                receipt.kid
            )));
        };
        receipt.verify(vk, expected_tunnel_id, expected_tool, args_json, now_unix)
    }
}

impl<T: Serialize + DeserializeOwned> SignedEnvelope<T> {
    pub fn sign(kid: &str, key: &SigningKey, payload: T) -> Result<Self, WireError> {
        let canonical = serde_json::to_vec(&payload).map_err(|e| WireError::Json(e.to_string()))?;
        let sig = key.sign(&canonical);
        Ok(Self {
            kid: kid.to_owned(),
            payload,
            signature_b64: URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        })
    }

    pub fn verify(&self, key: &VerifyingKey) -> Result<(), WireError> {
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(&self.signature_b64)
            .map_err(|e| WireError::Signature(e.to_string()))?;
        let sig =
            Signature::from_slice(&sig_bytes).map_err(|e| WireError::Signature(e.to_string()))?;
        let canonical =
            serde_json::to_vec(&self.payload).map_err(|e| WireError::Json(e.to_string()))?;
        key.verify(&canonical, &sig)
            .map_err(|e| WireError::Signature(e.to_string()))
    }
}

// ---------------------------------------------------------------------------
// EdgeGuardrailOverlay & Most-Restrictive-Wins Algebra (∨, ∪, ∩, min)
// ---------------------------------------------------------------------------

/// PII masking mode (`GRD-03`). Cloud overlays can tighten `Last4 -> Full`, never weaken `Full -> Last4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireMaskMode {
    #[default]
    Full,
    Last4,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalGuardrailConfig {
    pub read_only: bool,
    pub mask_columns: Vec<String>,
    pub allowed_tables: Option<Vec<String>>,
    pub max_rows: u32,
    pub timeout_ms: u32,
    pub rate_limit_rpm: u32,
    pub max_inflight: u32,
    pub sql_commenter: bool,
    #[serde(default)]
    pub require_approval_tools: Vec<String>,
    #[serde(default)]
    pub max_delegation_depth: Option<u8>,
    #[serde(default)]
    pub mask_mode: WireMaskMode,
}

impl Default for LocalGuardrailConfig {
    fn default() -> Self {
        Self {
            read_only: true,
            mask_columns: vec![
                "ssn".into(),
                "password".into(),
                "phone".into(),
                "email".into(),
                "*_token".into(),
                "card_last4".into(),
            ],
            allowed_tables: None,
            max_rows: 100,
            timeout_ms: 5_000,
            rate_limit_rpm: 30,
            max_inflight: 3,
            sql_commenter: false,
            require_approval_tools: vec![],
            max_delegation_depth: None,
            mask_mode: WireMaskMode::Full,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeGuardrailOverlay {
    pub version: u64,
    pub force_read_only: bool,
    #[serde(default)]
    pub extra_mask_columns: Vec<String>,
    #[serde(default)]
    pub allowed_tables: Option<Vec<String>>,
    pub max_rows: Option<u32>,
    pub timeout_ms: Option<u32>,
    pub rate_limit_rpm: Option<u32>,
    pub max_inflight: Option<u32>,
    #[serde(default)]
    pub enable_sql_commenter: bool,
    #[serde(default)]
    pub require_approval_tools: Vec<String>,
    #[serde(default)]
    pub max_delegation_depth: Option<u8>,
    #[serde(default)]
    pub force_full_mask: bool,
}

impl LocalGuardrailConfig {
    /// One-way tightening merge implementing (∨, ∪, ∩, min).
    /// Cloud overlays can strictly tighten protections and never weaken local floors.
    pub fn merge_tighten(&self, overlay: &EdgeGuardrailOverlay) -> Self {
        let read_only = self.read_only || overlay.force_read_only;

        let mut col_set: BTreeSet<String> = self
            .mask_columns
            .iter()
            .map(|c| c.to_ascii_lowercase())
            .collect();
        for c in &overlay.extra_mask_columns {
            col_set.insert(c.to_ascii_lowercase());
        }

        let allowed_tables = match (&self.allowed_tables, &overlay.allowed_tables) {
            (Some(local), Some(cloud)) => {
                let cloud_set: BTreeSet<String> =
                    cloud.iter().map(|t| t.to_ascii_lowercase()).collect();
                let intersected: Vec<String> = local
                    .iter()
                    .map(|t| t.to_ascii_lowercase())
                    .filter(|t| cloud_set.contains(t))
                    .collect();
                Some(intersected)
            }
            (Some(local), None) => Some(local.iter().map(|t| t.to_ascii_lowercase()).collect()),
            (None, Some(cloud)) => Some(cloud.iter().map(|t| t.to_ascii_lowercase()).collect()),
            (None, None) => None,
        };

        let max_rows = overlay
            .max_rows
            .map(|c| self.max_rows.min(c))
            .unwrap_or(self.max_rows);
        let timeout_ms = overlay
            .timeout_ms
            .map(|c| self.timeout_ms.min(c))
            .unwrap_or(self.timeout_ms);
        let rate_limit_rpm = overlay
            .rate_limit_rpm
            .map(|c| self.rate_limit_rpm.min(c))
            .unwrap_or(self.rate_limit_rpm);
        let max_inflight = overlay
            .max_inflight
            .map(|c| self.max_inflight.min(c))
            .unwrap_or(self.max_inflight);

        let mut approval_set: BTreeSet<String> = self
            .require_approval_tools
            .iter()
            .map(|t| t.to_ascii_lowercase())
            .collect();
        for t in &overlay.require_approval_tools {
            approval_set.insert(t.to_ascii_lowercase());
        }

        let max_delegation_depth = match (self.max_delegation_depth, overlay.max_delegation_depth) {
            (Some(l), Some(c)) => Some(l.min(c)),
            (Some(l), None) => Some(l),
            (None, Some(c)) => Some(c),
            (None, None) => None,
        };

        let mask_mode = if self.mask_mode == WireMaskMode::Full || overlay.force_full_mask {
            WireMaskMode::Full
        } else {
            WireMaskMode::Last4
        };

        Self {
            read_only,
            mask_columns: col_set.into_iter().collect(),
            allowed_tables,
            max_rows,
            timeout_ms,
            rate_limit_rpm,
            max_inflight,
            sql_commenter: self.sql_commenter || overlay.enable_sql_commenter,
            require_approval_tools: approval_set.into_iter().collect(),
            max_delegation_depth,
            mask_mode,
        }
    }
}

// ---------------------------------------------------------------------------
// Deterministic HitlCondition (RFC 6901 JSON-Pointer, Zero eval(), Fail-Closed)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogicOp {
    All,
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CmpOp {
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
    In,
    Glob,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HitlRule {
    pub path: String,
    pub cmp: CmpOp,
    pub value: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HitlCondition {
    pub op: LogicOp,
    pub rules: Vec<HitlRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalOutcome {
    AllowWithoutApproval,
    RequireApproval,
}

impl HitlCondition {
    /// Evaluate arguments deterministically without eval().
    /// Any missing pointer or mismatched type fails closed (`RequireApproval`).
    pub fn evaluate(&self, args: &serde_json::Value) -> EvalOutcome {
        if self.rules.is_empty() {
            return EvalOutcome::AllowWithoutApproval;
        }
        let mut results = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            let Some(actual) = args.pointer(&rule.path) else {
                return EvalOutcome::RequireApproval;
            };
            let Some(matched) = eval_single_rule(actual, rule.cmp, &rule.value) else {
                // Type mismatch or invalid rule -> fail closed
                return EvalOutcome::RequireApproval;
            };
            results.push(matched);
        }
        let triggered = match self.op {
            LogicOp::All => results.into_iter().all(|b| b),
            LogicOp::Any => results.into_iter().any(|b| b),
        };
        if triggered {
            EvalOutcome::RequireApproval
        } else {
            EvalOutcome::AllowWithoutApproval
        }
    }
}

fn eval_single_rule(
    actual: &serde_json::Value,
    cmp: CmpOp,
    expected: &serde_json::Value,
) -> Option<bool> {
    match cmp {
        CmpOp::Eq => Some(actual == expected),
        CmpOp::Neq => Some(actual != expected),
        CmpOp::Gt | CmpOp::Gte | CmpOp::Lt | CmpOp::Lte => {
            let a = actual.as_f64()?;
            let b = expected.as_f64()?;
            Some(match cmp {
                CmpOp::Gt => a > b,
                CmpOp::Gte => a >= b,
                CmpOp::Lt => a < b,
                CmpOp::Lte => a <= b,
                _ => unreachable!(),
            })
        }
        CmpOp::In => {
            let arr = expected.as_array()?;
            Some(arr.iter().any(|item| item == actual))
        }
        CmpOp::Glob => {
            let text = actual.as_str()?;
            let pat_str = expected.as_str()?;
            let pat = Pattern::new(pat_str).ok()?;
            Some(pat.matches(text))
        }
    }
}

// ---------------------------------------------------------------------------
// Offline-Verifiable RoutingSnapshot & TunnelGrantTicket
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelGrantTicket {
    pub tunnel_id: String,
    pub org_id: String,
    pub workspace_id: String,
    pub slug: String,
    pub plan: String,
    pub max_response_bytes: usize,
    pub exp: i64,
}

/// Per-tunnel protocol exposure toggles (`POL-03`). Disabled protocols return `404` at DP edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolToggles {
    pub mcp: bool,
    pub vapi: bool,
    pub openapi: bool,
}

impl Default for ProtocolToggles {
    fn default() -> Self {
        Self {
            mcp: true,
            vapi: true,
            openapi: true,
        }
    }
}

/// Signed offline-verifiable OAuth 2.1 access token claims (`th_at_<base64url>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthAccessClaims {
    pub grant_id: String,
    pub client_id: String,
    pub tunnel_slug: String,
    pub scopes: Vec<String>,
    pub exp: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TunnelRouteEntry {
    pub tunnel_id: String,
    pub org_id: String,
    pub workspace_id: String,
    pub slug: String,
    pub plan: String,
    pub frozen: bool,
    pub max_response_bytes: usize,
    pub monthly_call_limit: u64,
    pub daily_egress_limit_bytes: u64,
    pub rate_limit_rpm: u32,
    pub token_diet_enabled: bool,
    pub async_voice_enabled: bool,
    #[serde(default)]
    pub require_auth: bool,
    #[serde(default)]
    pub require_approval_tools: Vec<String>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub write_window_utc_hours: Option<(u8, u8)>,
    #[serde(default)]
    pub auto_freeze_on_security_event: bool,
    #[serde(default)]
    pub custom_domains: Vec<String>,
    #[serde(default)]
    pub abac_rules: Vec<AbacPolicyRule>,
    #[serde(default)]
    pub max_delegation_depth: Option<u8>,
    #[serde(default)]
    pub private_rpc_enabled: bool,
    #[serde(default)]
    pub allowed_mtls_cert_sha256: Vec<String>,
    #[serde(default)]
    pub dedicated_relay_id: Option<String>,
    #[serde(default)]
    pub protocol_toggles: ProtocolToggles,
    #[serde(default)]
    pub workspace_monthly_call_subcap: Option<u64>,
    #[serde(default)]
    pub revoked_oauth_grant_ids: Vec<String>,
    pub scoped_token_hashes: Vec<String>,
    pub hitl_conditions: BTreeMap<String, HitlCondition>,
    pub signed_overlay: Option<SignedEnvelope<EdgeGuardrailOverlay>>,
}

impl Default for TunnelRouteEntry {
    fn default() -> Self {
        Self {
            tunnel_id: String::new(),
            org_id: String::new(),
            workspace_id: String::new(),
            slug: String::new(),
            plan: "free".into(),
            frozen: false,
            max_response_bytes: 262_144,
            monthly_call_limit: 5_000,
            daily_egress_limit_bytes: 100 * 1024 * 1024,
            rate_limit_rpm: 30,
            token_diet_enabled: false,
            async_voice_enabled: false,
            require_auth: false,
            require_approval_tools: Vec::new(),
            allowed_cidrs: Vec::new(),
            write_window_utc_hours: None,
            auto_freeze_on_security_event: false,
            custom_domains: Vec::new(),
            abac_rules: Vec::new(),
            max_delegation_depth: None,
            private_rpc_enabled: false,
            allowed_mtls_cert_sha256: Vec::new(),
            dedicated_relay_id: None,
            protocol_toggles: ProtocolToggles::default(),
            workspace_monthly_call_subcap: None,
            revoked_oauth_grant_ids: Vec::new(),
            scoped_token_hashes: Vec::new(),
            hitl_conditions: BTreeMap::new(),
            signed_overlay: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutingSnapshot {
    pub version: u64,
    pub issued_at: i64,
    pub routes: Vec<TunnelRouteEntry>,
    pub relays: Vec<RelayEndpoint>,
    #[serde(default)]
    pub client_version_policy: Option<ClientVersionPolicy>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn oauth_access_claims_envelope_roundtrip_and_keyring_verify() {
        let sk = SigningKey::generate(&mut OsRng);
        let ring = VerifyingKeyRing::from_single("k-oauth-1", sk.verifying_key());
        let claims = OAuthAccessClaims {
            grant_id: "01950000-0000-7000-8000-000000000001".into(),
            client_id: "dcr_claude_1".into(),
            tunnel_slug: "clinic-db".into(),
            scopes: vec!["tools:read".into(), "tools:invoke".into()],
            exp: 1_900_000_000,
        };
        let env = SignedEnvelope::sign("k-oauth-1", &sk, claims.clone()).unwrap();
        let raw = serde_json::to_vec(&env).unwrap();
        let decoded: SignedEnvelope<OAuthAccessClaims> = serde_json::from_slice(&raw).unwrap();
        ring.verify_envelope(&decoded).unwrap();
        assert_eq!(decoded.payload, claims);
    }

    #[test]
    fn semver_compare_and_client_version_policy_three_tiers() {
        use std::cmp::Ordering;
        assert_eq!(
            compare_semver("0.1.0-alpha.1", "0.1.0-rc.1"),
            Ordering::Less
        );
        assert_eq!(compare_semver("0.1.0-rc.1", "0.1.0"), Ordering::Less);
        assert_eq!(compare_semver("v1.1.0", "1.2.0"), Ordering::Less);
        assert_eq!(compare_semver("1.2.0+build.42", "1.2.0"), Ordering::Equal);
        assert_eq!(compare_semver("1.2.10", "1.2.2"), Ordering::Greater);
        assert_eq!(
            compare_semver("1.2.0-beta.2", "1.2.0-beta.10"),
            Ordering::Less
        );

        let policy = ClientVersionPolicy {
            latest_version: "1.2.0".into(),
            recommended_version: "1.2.0".into(),
            min_supported_version: "1.0.0".into(),
            release_notes_url: "https://github.com/toolhook/toolhook/releases/tag/v1.2.0".into(),
            security_advisory: Some("CVE-TEST-0001".into()),
        };

        assert_eq!(policy.evaluate("1.2.0"), VersionEval::Current);
        assert_eq!(policy.evaluate("1.3.0"), VersionEval::Current);
        match policy.evaluate("1.1.0") {
            VersionEval::UpdateAvailable(n) => {
                assert_eq!(n.status, "update_available");
                assert_eq!(n.latest_version, "1.2.0");
            }
            other => panic!("expected UpdateAvailable, got {other:?}"),
        }
        match policy.evaluate("0.9.9") {
            VersionEval::Blocked(n) => {
                assert_eq!(n.status, "upgrade_required");
                assert_eq!(n.security_advisory.as_deref(), Some("CVE-TEST-0001"));
            }
            other => panic!("expected Blocked, got {other:?}"),
        }

        // Backward compatibility when new optional fields are omitted
        let legacy_snap = r#"{"version":1,"issued_at":10,"routes":[],"relays":[]}"#;
        let decoded_snap: RoutingSnapshot = serde_json::from_str(legacy_snap).unwrap();
        assert!(decoded_snap.client_version_policy.is_none());

        let legacy_ack = r#"{"tunnel_id":"t1","snapshot_version":1,"relays":[],"max_response_bytes":1024,"rate_limit_rpm":30,"signed_overlay":null}"#;
        let decoded_ack: SnapshotAckPayload = serde_json::from_str(legacy_ack).unwrap();
        assert!(decoded_ack.version_notice.is_none());
    }

    #[test]
    fn frame_codec_roundtrip_and_zero_rce_direction() {
        let ping = PingPayload {
            sent_at_ms: 12345,
            is_pong: false,
        };
        let encoded = Frame::encode_cbor(FrameType::Ping, 7, &ping).unwrap();
        let decoded = Frame::decode(&encoded, FrameDirection::CloudToEdge).unwrap();
        assert_eq!(decoded.frame_type, FrameType::Ping);
        assert_eq!(decoded.stream_id, 7);
        let payload: PingPayload = decoded.decode_cbor().unwrap();
        assert_eq!(payload.sent_at_ms, 12345);

        // Edge-only frame rejected in Cloud -> Edge direction
        let reg = ClientGoodbyePayload {
            tunnel_id: "t1".into(),
            reason: "ctrl-c".into(),
        };
        let encoded_reg = Frame::encode_cbor(FrameType::ClientGoodbye, 0, &reg).unwrap();
        assert!(matches!(
            Frame::decode(&encoded_reg, FrameDirection::CloudToEdge),
            Err(WireError::ForbiddenDirection(
                FrameType::ClientGoodbye,
                FrameDirection::CloudToEdge
            ))
        ));
        assert!(Frame::decode(&encoded_reg, FrameDirection::EdgeToCloud).is_ok());

        // Generic L4 TCP stream_kind (0x20..=0x2F) hard-rejected
        let mut raw = encoded.clone();
        raw[4] = 0x20;
        assert!(matches!(
            Frame::decode(&raw, FrameDirection::CloudToEdge),
            Err(WireError::DisabledL4StreamKind(0x20))
        ));

        // SEP-2640 MCP extension frames strictly enforce directional boundary
        let ext_rpc = McpExtensionRpcPayload {
            identity: IdentityEnvelope {
                trace_id: "tr_ext_1".into(),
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
            },
            method: "skills/list".into(),
            params_json: "{}".into(),
            protocol_version: Some("2025-11-25".into()),
            deadline_ms: 5000,
        };
        let encoded_ext = Frame::encode_cbor(FrameType::McpExtensionRpc, 9, &ext_rpc).unwrap();
        assert!(Frame::decode(&encoded_ext, FrameDirection::CloudToEdge).is_ok());
        assert!(matches!(
            Frame::decode(&encoded_ext, FrameDirection::EdgeToCloud),
            Err(WireError::ForbiddenDirection(
                FrameType::McpExtensionRpc,
                FrameDirection::EdgeToCloud
            ))
        ));

        let ext_res = McpExtensionResultPayload {
            trace_id: "tr_ext_1".into(),
            ok: true,
            result_json: r#"{"skills":[]}"#.into(),
            error_code: None,
            error_message: None,
            telemetry: GuardrailTelemetry::default(),
        };
        let encoded_ext_res =
            Frame::encode_cbor(FrameType::McpExtensionResult, 9, &ext_res).unwrap();
        assert!(Frame::decode(&encoded_ext_res, FrameDirection::EdgeToCloud).is_ok());
        assert!(matches!(
            Frame::decode(&encoded_ext_res, FrameDirection::CloudToEdge),
            Err(WireError::ForbiddenDirection(
                FrameType::McpExtensionResult,
                FrameDirection::CloudToEdge
            ))
        ));

        assert!(is_allowed_mcp_extension_method("skills/list"));
        assert!(is_allowed_mcp_extension_method("resources/read"));
        assert!(!is_allowed_mcp_extension_method("exec/shell"));
        assert!(!is_allowed_mcp_extension_method("tools/call"));
    }

    #[test]
    fn edge_overlay_never_weakens_local_floor() {
        let local = LocalGuardrailConfig {
            read_only: true,
            mask_columns: vec!["ssn".into()],
            allowed_tables: Some(vec!["orders".into(), "appointments".into()]),
            max_rows: 100,
            timeout_ms: 5000,
            rate_limit_rpm: 30,
            max_inflight: 3,
            sql_commenter: false,
            require_approval_tools: vec!["delete_user".into()],
            max_delegation_depth: None,
            mask_mode: WireMaskMode::Full,
        };
        // Malicious/looser cloud overlay attempts to disable read_only and raise limits
        let cloud = EdgeGuardrailOverlay {
            version: 2,
            force_read_only: false,
            extra_mask_columns: vec!["phone".into()],
            allowed_tables: Some(vec!["orders".into(), "users".into()]),
            max_rows: Some(10_000),
            timeout_ms: Some(60_000),
            rate_limit_rpm: Some(10),
            max_inflight: Some(50),
            enable_sql_commenter: true,
            require_approval_tools: vec!["refund_order".into()],
            max_delegation_depth: None,
            force_full_mask: false,
        };
        let effective = local.merge_tighten(&cloud);
        assert!(
            effective.read_only,
            "cloud must never turn off local read_only"
        );
        assert_eq!(
            effective.mask_columns,
            vec!["phone".to_string(), "ssn".to_string()]
        );
        assert_eq!(effective.allowed_tables, Some(vec!["orders".to_string()]));
        assert_eq!(effective.max_rows, 100);
        assert_eq!(effective.timeout_ms, 5000);
        assert_eq!(effective.rate_limit_rpm, 10);
        assert_eq!(effective.max_inflight, 3);
        assert!(effective.sql_commenter);
        assert_eq!(
            effective.require_approval_tools,
            vec!["delete_user".to_string(), "refund_order".to_string()]
        );
    }

    #[test]
    fn approval_receipt_verifies_signature_args_and_expiry() {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        let args = r#"{"amount":120,"order_id":"4821"}"#;
        let claims = ApprovalReceiptClaims {
            approval_id: "apr_1".into(),
            tunnel_id: "tun_1".into(),
            tool_name: "refund_order".into(),
            args_sha256: sha256_hex(args.as_bytes()),
            approver_user_id: "usr_1".into(),
            channel: "telegram".into(),
            issued_at: 100,
            expires_at: 200,
        };
        let receipt = ApprovalReceipt::sign("k1", &sk, claims).unwrap();
        assert!(receipt
            .verify(&vk, "tun_1", "refund_order", args, 150)
            .is_ok());
        assert!(receipt
            .verify(&vk, "tun_1", "refund_order", r#"{"amount":999}"#, 150)
            .is_err());
        assert!(receipt
            .verify(&vk, "tun_1", "refund_order", args, 250)
            .is_err());
    }

    #[test]
    fn hitl_condition_fails_closed_on_type_mismatch() {
        let cond = HitlCondition {
            op: LogicOp::All,
            rules: vec![
                HitlRule {
                    path: "/amount".into(),
                    cmp: CmpOp::Gt,
                    value: serde_json::json!(50),
                },
                HitlRule {
                    path: "/currency".into(),
                    cmp: CmpOp::In,
                    value: serde_json::json!(["USD", "EUR"]),
                },
            ],
        };
        assert_eq!(
            cond.evaluate(&serde_json::json!({"amount": 120, "currency": "USD"})),
            EvalOutcome::RequireApproval
        );
        assert_eq!(
            cond.evaluate(&serde_json::json!({"amount": 20, "currency": "USD"})),
            EvalOutcome::AllowWithoutApproval
        );
        // String "500" must fail closed instead of bypassing numeric comparison
        assert_eq!(
            cond.evaluate(&serde_json::json!({"amount": "500", "currency": "USD"})),
            EvalOutcome::RequireApproval
        );
        // Missing pointer must fail closed
        assert_eq!(
            cond.evaluate(&serde_json::json!({"currency": "USD"})),
            EvalOutcome::RequireApproval
        );
    }

    #[tokio::test]
    async fn streaming_frame_io_roundtrip_eof_and_prealloc_checks() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        write_stream_ticket(&mut client, "signed.ticket.payload")
            .await
            .unwrap();
        let got_ticket = read_stream_ticket(&mut server).await.unwrap();
        assert_eq!(got_ticket, "signed.ticket.payload");

        let bye = Frame::encode_cbor(
            FrameType::ClientGoodbye,
            3,
            &ClientGoodbyePayload {
                tunnel_id: "t1".into(),
                reason: "done".into(),
            },
        )
        .unwrap();
        write_frame_to_stream(&mut client, &bye).await.unwrap();
        let decoded = read_frame_from_stream(&mut server, FrameDirection::EdgeToCloud)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(decoded.frame_type, FrameType::ClientGoodbye);
        assert_eq!(decoded.stream_id, 3);

        // Clean EOF returns Ok(None)
        drop(client);
        assert!(
            read_frame_from_stream(&mut server, FrameDirection::EdgeToCloud)
                .await
                .unwrap()
                .is_none()
        );

        // Oversized header rejected BEFORE payload allocation
        let (mut bad_w, mut bad_r) = tokio::io::duplex(64);
        let mut fake_hdr = [0u8; HEADER_LEN];
        fake_hdr[0..2].copy_from_slice(&FRAME_MAGIC.to_be_bytes());
        fake_hdr[2] = PROTOCOL_VERSION;
        fake_hdr[3] = FrameType::Ping as u8;
        fake_hdr[12..16].copy_from_slice(&((MAX_PAYLOAD_BYTES as u32) + 1).to_be_bytes());
        write_frame_to_stream(&mut bad_w, &fake_hdr).await.unwrap();
        assert!(matches!(
            read_frame_from_stream(&mut bad_r, FrameDirection::CloudToEdge).await,
            Err(WireError::PayloadTooLarge(_))
        ));
    }

    #[test]
    fn controlled_0x20_private_rpc_and_abac_delegation_chain() {
        let mut id = IdentityEnvelope {
            trace_id: "tr_abac_1".into(),
            actor_class: ActorClass::AgentDelegated,
            human_principal: None,
            agent_principal: AgentPrincipal {
                platform: "claude_code".into(),
                client_id: None,
                token_label: None,
            },
            ingress_protocol: "private_rpc".into(),
            hitl_approval_receipt: None,
            extensions: BTreeMap::new(),
        };
        id.parse_and_attach_delegation_chain(Some("orchestrator -> researcher -> sql_worker"));
        assert_eq!(id.delegation_depth(), 2);
        assert_eq!(
            id.extensions.get("delegation_chain").map(String::as_str),
            Some("orchestrator>researcher>sql_worker")
        );
        id.set_verified_oidc_groups(&["engineering".into(), "finance-approvers".into()]);

        let rpc = PrivateRpcInvokePayload {
            identity: id.clone(),
            service_name: "billing-grpc".into(),
            method_path: "/GetAccount".into(),
            headers: BTreeMap::new(),
            body_b64: String::new(),
            client_cert_sha256: None,
            deadline_ms: 2000,
        };
        let encoded = Frame::encode_private_rpc(FrameType::PrivateRpcInvoke, 9, &rpc).unwrap();
        assert_eq!(encoded[4], STREAM_KIND_AUTH_PRIVATE_RPC);
        // Default strict decoder STILL denies 0x20!
        assert!(matches!(
            Frame::decode(&encoded, FrameDirection::CloudToEdge),
            Err(WireError::DisabledL4StreamKind(0x20))
        ));
        // Policy-gated decoder allows 0x20 for PrivateRpcInvoke
        let ok = Frame::decode_with_policy(&encoded, FrameDirection::CloudToEdge, true).unwrap();
        assert_eq!(ok.frame_type, FrameType::PrivateRpcInvoke);
        // 0x21 raw L4 stream remains permanently denied even when policy enabled
        let mut raw_0x21 = encoded.clone();
        raw_0x21[4] = 0x21;
        assert!(matches!(
            Frame::decode_with_policy(&raw_0x21, FrameDirection::CloudToEdge, true),
            Err(WireError::DisabledL4StreamKind(0x21))
        ));

        let rules = vec![AbacPolicyRule {
            tool_glob: "refund_*".into(),
            actor_classes: vec![],
            agent_platforms: vec![],
            required_oidc_groups: vec!["finance-approvers".into()],
            max_delegation_depth: Some(2),
            effect: AbacEffect::RequireHitl,
        }];
        assert_eq!(
            evaluate_abac_policies(&rules, Some(2), &id, "refund_order"),
            AbacEffect::RequireHitl
        );
        // Exceeding global max delegation depth denies immediately
        assert_eq!(
            evaluate_abac_policies(&rules, Some(1), &id, "refund_order"),
            AbacEffect::Deny
        );
        // Missing required OIDC group denies
        let mut no_grp = id.clone();
        no_grp.set_verified_oidc_groups(&["marketing".into()]);
        assert_eq!(
            evaluate_abac_policies(&rules, Some(3), &no_grp, "refund_order"),
            AbacEffect::Deny
        );
    }

    #[test]
    fn verifying_keyring_supports_dual_key_rotation_and_mask_mode_tighten() {
        let old_sk = SigningKey::generate(&mut OsRng);
        let new_sk = SigningKey::generate(&mut OsRng);
        let old_env = SignedEnvelope::sign("cp-k1", &old_sk, json_ping()).unwrap();
        let new_env = SignedEnvelope::sign("cp-k2", &new_sk, json_ping()).unwrap();

        let mut ring = VerifyingKeyRing::from_single("cp-k1", old_sk.verifying_key());
        ring.insert("cp-k2", new_sk.verifying_key());
        assert!(ring.verify_envelope(&old_env).is_ok());
        assert!(ring.verify_envelope(&new_env).is_ok());

        let unknown =
            SignedEnvelope::sign("cp-k9", &SigningKey::generate(&mut OsRng), json_ping()).unwrap();
        assert!(ring.verify_envelope(&unknown).is_err());

        let last4_local = LocalGuardrailConfig {
            mask_mode: WireMaskMode::Last4,
            ..LocalGuardrailConfig::default()
        };
        let tighten = EdgeGuardrailOverlay {
            force_full_mask: true,
            ..EdgeGuardrailOverlay::default()
        };
        assert_eq!(
            last4_local.merge_tighten(&tighten).mask_mode,
            WireMaskMode::Full
        );
        let full_local = LocalGuardrailConfig::default();
        assert_eq!(
            full_local
                .merge_tighten(&EdgeGuardrailOverlay::default())
                .mask_mode,
            WireMaskMode::Full
        );
    }

    fn json_ping() -> PingPayload {
        PingPayload {
            sent_at_ms: 42,
            is_pong: false,
        }
    }
}
