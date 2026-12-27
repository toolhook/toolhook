use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

const EN_CATALOG_JSON: &str = include_str!("../locales/en.json");
const DE_CATALOG_JSON: &str = include_str!("../locales/de.json");
const ES_CATALOG_JSON: &str = include_str!("../locales/es.json");
const FR_CATALOG_JSON: &str = include_str!("../locales/fr.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Locale {
    #[default]
    En,
    De,
    Es,
    Fr,
}

impl Locale {
    pub const ALL: &'static [Locale] = &[Locale::En, Locale::De, Locale::Es, Locale::Fr];

    pub fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::De => "de",
            Locale::Es => "es",
            Locale::Fr => "fr",
        }
    }

    /// Parse a BCP-47 language tag (e.g., "en", "de-DE", "es-MX", "fr-CA") into a supported locale.
    pub fn from_bcp47(tag: &str) -> Option<Self> {
        let normalized = tag.trim().to_ascii_lowercase().replace('_', "-");
        let primary = normalized.split('-').next()?;
        match primary {
            "en" => Some(Locale::En),
            "de" => Some(Locale::De),
            "es" => Some(Locale::Es),
            "fr" => Some(Locale::Fr),
            _ => None,
        }
    }

    /// Negotiate best supported locale from an HTTP Accept-Language header with q-weights.
    pub fn negotiate_accept_language(header: Option<&str>) -> Self {
        let Some(raw) = header else {
            return Locale::default();
        };

        let mut candidates: Vec<(f32, Locale)> = Vec::new();
        for part in raw.split(',') {
            let mut segments = part.split(';');
            let Some(tag) = segments.next() else {
                continue;
            };
            let mut q: f32 = 1.0;
            for param in segments {
                let p = param.trim();
                if let Some(val) = p.strip_prefix("q=") {
                    if let Ok(parsed) = val.trim().parse::<f32>() {
                        q = parsed;
                    }
                }
            }
            if q <= 0.0 {
                continue;
            }
            if let Some(locale) = Locale::from_bcp47(tag) {
                candidates.push((q, locale));
            }
        }

        candidates.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        candidates.first().map(|(_, loc)| *loc).unwrap_or_default()
    }

    /// Resolve locale from explicit CLI flag, TOOLHOOK_LANG, or LANG env vars.
    pub fn from_cli_or_env(flag: Option<&str>) -> Self {
        if let Some(f) = flag {
            if let Some(loc) = Locale::from_bcp47(f) {
                return loc;
            }
        }
        for key in ["TOOLHOOK_LANG", "LC_ALL", "LANG"] {
            if let Ok(val) = std::env::var(key) {
                // Strip encoding suffix such as ".UTF-8"
                let base = val.split('.').next().unwrap_or(&val);
                if let Some(loc) = Locale::from_bcp47(base) {
                    return loc;
                }
            }
        }
        Locale::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MsgKey {
    CliTagline,
    CliDoctorOk,
    CliDoctorConfigMissing,
    CliErrorTicketMissing,
    CliErrorInvalidUrl,
    CliErrorRelayConnectFailed,
    CliErrorTunnelFrozen,
    CliErrorConfigInvalid,
    GuardrailSqlEmpty,
    GuardrailSqlMultiStatement,
    GuardrailSqlWriteBlocked,
    GuardrailSqlExplainAnalyzeBlocked,
    GuardrailSqlFunctionBlocked,
    GuardrailSqlTableNotAllowed,
    GuardrailSqlOutfileBlocked,
    GuardrailSqlSqliteCmdBlocked,
    GuardrailRateLimited,
    GuardrailLoopBreakerOpen,
    GuardrailReceiptInvalid,
    ApiErrorUnauthorized,
    ApiErrorForbidden,
    ApiErrorNotFound,
    ApiErrorQuotaExceeded,
    ApiErrorBandwidthCap,
    ApiErrorPayloadTooLarge,
    ApiErrorTunnelOffline,
    ApiErrorTunnelFrozen,
    ApiErrorBadRequest,
    ApiErrorRateLimited,
    ApiErrorHitlDenied,
    ApiVoicePendingApproval,
    OauthConsentTitle,
    OauthConsentSubtitle,
    OauthConsentReadonlyBadge,
    OauthConsentReadwriteBadge,
    OauthConsentAllowBtn,
    OauthConsentDenyBtn,
    OauthConsentFooter,
    InspectorTitle,
    InspectorSubtitle,
    InspectorReplay,
    InspectorEmpty,
    AuthOtpCooldown,
    AuthOtpInvalid,
    AuthMfaRequired,
    AuthMfaInvalid,
    AuthSybilFreeOrgLimit,
    CliTransportQuicConnected,
    CliTransportWsFallback,
    BridgeDbConnectFailed,
    BridgeTableNotAllowed,
    GuardrailReceiptRequired,
    HitlCardTitle,
    HitlQuotaExceeded,
    SharePasscodeRequired,
    SharePasscodeInvalid,
    CliEnrollSuccess,
}

impl MsgKey {
    pub const ALL: &'static [MsgKey] = &[
        MsgKey::CliTagline,
        MsgKey::CliDoctorOk,
        MsgKey::CliDoctorConfigMissing,
        MsgKey::CliErrorTicketMissing,
        MsgKey::CliErrorInvalidUrl,
        MsgKey::CliErrorRelayConnectFailed,
        MsgKey::CliErrorTunnelFrozen,
        MsgKey::CliErrorConfigInvalid,
        MsgKey::GuardrailSqlEmpty,
        MsgKey::GuardrailSqlMultiStatement,
        MsgKey::GuardrailSqlWriteBlocked,
        MsgKey::GuardrailSqlExplainAnalyzeBlocked,
        MsgKey::GuardrailSqlFunctionBlocked,
        MsgKey::GuardrailSqlTableNotAllowed,
        MsgKey::GuardrailSqlOutfileBlocked,
        MsgKey::GuardrailSqlSqliteCmdBlocked,
        MsgKey::GuardrailRateLimited,
        MsgKey::GuardrailLoopBreakerOpen,
        MsgKey::GuardrailReceiptInvalid,
        MsgKey::ApiErrorUnauthorized,
        MsgKey::ApiErrorForbidden,
        MsgKey::ApiErrorNotFound,
        MsgKey::ApiErrorQuotaExceeded,
        MsgKey::ApiErrorBandwidthCap,
        MsgKey::ApiErrorPayloadTooLarge,
        MsgKey::ApiErrorTunnelOffline,
        MsgKey::ApiErrorTunnelFrozen,
        MsgKey::ApiErrorBadRequest,
        MsgKey::ApiErrorRateLimited,
        MsgKey::ApiErrorHitlDenied,
        MsgKey::ApiVoicePendingApproval,
        MsgKey::OauthConsentTitle,
        MsgKey::OauthConsentSubtitle,
        MsgKey::OauthConsentReadonlyBadge,
        MsgKey::OauthConsentReadwriteBadge,
        MsgKey::OauthConsentAllowBtn,
        MsgKey::OauthConsentDenyBtn,
        MsgKey::OauthConsentFooter,
        MsgKey::InspectorTitle,
        MsgKey::InspectorSubtitle,
        MsgKey::InspectorReplay,
        MsgKey::InspectorEmpty,
        MsgKey::AuthOtpCooldown,
        MsgKey::AuthOtpInvalid,
        MsgKey::AuthMfaRequired,
        MsgKey::AuthMfaInvalid,
        MsgKey::AuthSybilFreeOrgLimit,
        MsgKey::CliTransportQuicConnected,
        MsgKey::CliTransportWsFallback,
        MsgKey::BridgeDbConnectFailed,
        MsgKey::BridgeTableNotAllowed,
        MsgKey::GuardrailReceiptRequired,
        MsgKey::HitlCardTitle,
        MsgKey::HitlQuotaExceeded,
        MsgKey::SharePasscodeRequired,
        MsgKey::SharePasscodeInvalid,
        MsgKey::CliEnrollSuccess,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            MsgKey::CliTagline => "cli.tagline",
            MsgKey::CliDoctorOk => "cli.doctor.ok",
            MsgKey::CliDoctorConfigMissing => "cli.doctor.config_missing",
            MsgKey::CliErrorTicketMissing => "cli.error.ticket_missing",
            MsgKey::CliErrorInvalidUrl => "cli.error.invalid_url",
            MsgKey::CliErrorRelayConnectFailed => "cli.error.relay_connect_failed",
            MsgKey::CliErrorTunnelFrozen => "cli.error.tunnel_frozen",
            MsgKey::CliErrorConfigInvalid => "cli.error.config_invalid",
            MsgKey::GuardrailSqlEmpty => "guardrail.sql.empty",
            MsgKey::GuardrailSqlMultiStatement => "guardrail.sql.multi_statement",
            MsgKey::GuardrailSqlWriteBlocked => "guardrail.sql.write_blocked",
            MsgKey::GuardrailSqlExplainAnalyzeBlocked => "guardrail.sql.explain_analyze_blocked",
            MsgKey::GuardrailSqlFunctionBlocked => "guardrail.sql.function_blocked",
            MsgKey::GuardrailSqlTableNotAllowed => "guardrail.sql.table_not_allowed",
            MsgKey::GuardrailSqlOutfileBlocked => "guardrail.sql.outfile_blocked",
            MsgKey::GuardrailSqlSqliteCmdBlocked => "guardrail.sql.sqlite_cmd_blocked",
            MsgKey::GuardrailRateLimited => "guardrail.rate_limited",
            MsgKey::GuardrailLoopBreakerOpen => "guardrail.loop_breaker_open",
            MsgKey::GuardrailReceiptInvalid => "guardrail.receipt_invalid",
            MsgKey::ApiErrorUnauthorized => "api.error.unauthorized",
            MsgKey::ApiErrorForbidden => "api.error.forbidden",
            MsgKey::ApiErrorNotFound => "api.error.not_found",
            MsgKey::ApiErrorQuotaExceeded => "api.error.quota_exceeded",
            MsgKey::ApiErrorBandwidthCap => "api.error.bandwidth_cap",
            MsgKey::ApiErrorPayloadTooLarge => "api.error.payload_too_large",
            MsgKey::ApiErrorTunnelOffline => "api.error.tunnel_offline",
            MsgKey::ApiErrorTunnelFrozen => "api.error.tunnel_frozen",
            MsgKey::ApiErrorBadRequest => "api.error.bad_request",
            MsgKey::ApiErrorRateLimited => "api.error.rate_limited",
            MsgKey::ApiErrorHitlDenied => "api.error.hitl_denied",
            MsgKey::ApiVoicePendingApproval => "api.voice.pending_approval",
            MsgKey::OauthConsentTitle => "oauth.consent.title",
            MsgKey::OauthConsentSubtitle => "oauth.consent.subtitle",
            MsgKey::OauthConsentReadonlyBadge => "oauth.consent.readonly_badge",
            MsgKey::OauthConsentReadwriteBadge => "oauth.consent.readwrite_badge",
            MsgKey::OauthConsentAllowBtn => "oauth.consent.allow_btn",
            MsgKey::OauthConsentDenyBtn => "oauth.consent.deny_btn",
            MsgKey::OauthConsentFooter => "oauth.consent.footer",
            MsgKey::InspectorTitle => "inspector.title",
            MsgKey::InspectorSubtitle => "inspector.subtitle",
            MsgKey::InspectorReplay => "inspector.replay",
            MsgKey::InspectorEmpty => "inspector.empty",
            MsgKey::AuthOtpCooldown => "auth.otp.cooldown",
            MsgKey::AuthOtpInvalid => "auth.otp.invalid",
            MsgKey::AuthMfaRequired => "auth.mfa.required",
            MsgKey::AuthMfaInvalid => "auth.mfa.invalid",
            MsgKey::AuthSybilFreeOrgLimit => "auth.sybil.free_org_limit",
            MsgKey::CliTransportQuicConnected => "cli.transport.quic_connected",
            MsgKey::CliTransportWsFallback => "cli.transport.ws_fallback",
            MsgKey::BridgeDbConnectFailed => "bridge.db.connect_failed",
            MsgKey::BridgeTableNotAllowed => "bridge.table.not_allowed",
            MsgKey::GuardrailReceiptRequired => "guardrail.receipt_required",
            MsgKey::HitlCardTitle => "hitl.card.title",
            MsgKey::HitlQuotaExceeded => "hitl.quota_exceeded",
            MsgKey::SharePasscodeRequired => "share.passcode_required",
            MsgKey::SharePasscodeInvalid => "share.passcode_invalid",
            MsgKey::CliEnrollSuccess => "cli.enroll.success",
        }
    }
}

fn en_catalog() -> &'static BTreeMap<String, String> {
    static MAP: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    MAP.get_or_init(|| {
        serde_json::from_str(EN_CATALOG_JSON).expect("embedded en.json catalog must be valid JSON")
    })
}

fn de_catalog() -> &'static BTreeMap<String, String> {
    static MAP: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    MAP.get_or_init(|| {
        serde_json::from_str(DE_CATALOG_JSON).expect("embedded de.json catalog must be valid JSON")
    })
}

fn es_catalog() -> &'static BTreeMap<String, String> {
    static MAP: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    MAP.get_or_init(|| {
        serde_json::from_str(ES_CATALOG_JSON).expect("embedded es.json catalog must be valid JSON")
    })
}

fn fr_catalog() -> &'static BTreeMap<String, String> {
    static MAP: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    MAP.get_or_init(|| {
        serde_json::from_str(FR_CATALOG_JSON).expect("embedded fr.json catalog must be valid JSON")
    })
}

pub fn catalog_for(locale: Locale) -> &'static BTreeMap<String, String> {
    match locale {
        Locale::En => en_catalog(),
        Locale::De => de_catalog(),
        Locale::Es => es_catalog(),
        Locale::Fr => fr_catalog(),
    }
}

/// Translate a typed message key with `{name}` placeholder substitution.
pub fn tr(locale: Locale, key: MsgKey, vars: &[(&str, &str)]) -> String {
    let template = catalog_for(locale)
        .get(key.as_str())
        .or_else(|| en_catalog().get(key.as_str()))
        .map(String::as_str)
        .unwrap_or_else(|| key.as_str());

    let mut out = template.to_owned();
    for (name, value) in vars {
        let placeholder = format!("{{{name}}}");
        out = out.replace(&placeholder, value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_placeholders(s: &str) -> std::collections::BTreeSet<String> {
        let mut out = std::collections::BTreeSet::new();
        let mut rest = s;
        while let Some(start) = rest.find('{') {
            if let Some(end) = rest[start + 1..].find('}') {
                out.insert(rest[start + 1..start + 1 + end].to_owned());
                rest = &rest[start + 1 + end + 1..];
            } else {
                break;
            }
        }
        out
    }

    #[test]
    fn every_msg_key_exists_in_all_locale_catalogs_with_matching_placeholders() {
        let en = en_catalog();
        for &locale in Locale::ALL {
            let map = catalog_for(locale);
            for key in MsgKey::ALL {
                assert!(
                    map.contains_key(key.as_str()),
                    "missing translation key in {}.json: {}",
                    locale.code(),
                    key.as_str()
                );
                assert!(
                    !map[key.as_str()].trim().is_empty(),
                    "empty translation value in {}.json for key: {}",
                    locale.code(),
                    key.as_str()
                );
                assert_eq!(
                    extract_placeholders(&map[key.as_str()]),
                    extract_placeholders(&en[key.as_str()]),
                    "placeholder mismatch in {}.json for key: {}",
                    locale.code(),
                    key.as_str()
                );
            }
        }
    }

    #[test]
    fn accept_language_negotiation_handles_weights_and_fallback() {
        assert_eq!(Locale::negotiate_accept_language(None), Locale::En);
        assert_eq!(
            Locale::negotiate_accept_language(Some("fr-CH, en-US;q=0.8, de;q=0.5")),
            Locale::Fr
        );
        assert_eq!(
            Locale::negotiate_accept_language(Some("es-MX;q=0.9, en;q=0.5")),
            Locale::Es
        );
        assert_eq!(Locale::from_bcp47("en-GB"), Some(Locale::En));
        assert_eq!(Locale::from_bcp47("de-AT"), Some(Locale::De));
        assert_eq!(Locale::from_bcp47("ja-JP"), None);
        assert_eq!(
            Locale::negotiate_accept_language(Some("ja-JP, de;q=0.9")),
            Locale::De
        );
    }

    #[test]
    fn placeholder_substitution_works() {
        let rendered = tr(
            Locale::En,
            MsgKey::OauthConsentSubtitle,
            &[("client_name", "Claude iOS"), ("tunnel_slug", "clinic-db")],
        );
        assert_eq!(
            rendered,
            "Claude iOS is requesting access to tunnel clinic-db."
        );
    }
}
