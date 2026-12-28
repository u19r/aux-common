//! Step-up authentication rule types and ACR vocabulary.
//!
//! These types intentionally mirror OIDC ACR / AMR semantics so tenants can
//! configure standards-aligned step-up behaviors without bespoke headers.

use serde::{Deserialize, Serialize};

/// Authentication Context Class Reference values.
///
/// Assurance increases along `None < SingleFactor < MultiFactor <
/// HardwareToken`. `RecentAuth` is not part of that ladder: it records that a
/// fresh re-authentication happened and carries no assurance strength on its
/// own, so it satisfies only itself (and the empty `None` requirement).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
#[cfg_attr(feature = "openapi", schema(example = "multi_factor"))]
pub enum AcrLevel {
    /// No authentication (anonymous access).
    #[default]
    None = 0,
    /// Single-factor authentication (e.g., password).
    SingleFactor = 1,
    /// Multi-factor authentication (e.g., password + TOTP).
    MultiFactor = 2,
    /// Hardware-backed authentication (e.g., FIDO2/WebAuthn).
    HardwareToken = 3,
    /// Recent re-authentication required within a configured max age.
    RecentAuth = 4,
}

impl AcrLevel {
    /// Convert to standard URN representation.
    pub fn to_urn(self) -> &'static str {
        match self {
            AcrLevel::None => "urn:acr:0",
            AcrLevel::SingleFactor => "urn:acr:1",
            AcrLevel::MultiFactor => "urn:acr:2",
            AcrLevel::HardwareToken => "urn:acr:3",
            AcrLevel::RecentAuth => "urn:acr:4",
        }
    }

    /// Parse an ACR URN into an [`AcrLevel`].
    pub fn from_urn(urn: &str) -> Option<Self> {
        match urn {
            "urn:acr:0" | "acr:0" | "urn:acr:none" | "none" => Some(AcrLevel::None),
            "urn:acr:1" | "acr:1" | "urn:acr:password" | "password" | "single_factor"
            | "urn:auxfn:acr:pwd" => Some(AcrLevel::SingleFactor),
            "urn:acr:2" | "acr:2" | "urn:acr:mfa" | "mfa" | "multi_factor"
            | "urn:auxfn:acr:mfa" => Some(AcrLevel::MultiFactor),
            "urn:acr:3"
            | "acr:3"
            | "urn:acr:phishing-resistant"
            | "urn:acr:hardware"
            | "urn:auxfn:acr:phishing-resistant"
            | "phishing-resistant"
            | "hardware_token" => Some(AcrLevel::HardwareToken),
            "urn:acr:4" | "acr:4" | "urn:acr:recent" | "recent_auth" => Some(AcrLevel::RecentAuth),
            _ => None,
        }
    }

    /// Check if the current level satisfies a required level.
    ///
    /// Assurance is compared only along the `None < SingleFactor <
    /// MultiFactor < HardwareToken` ladder. `RecentAuth` is a separate
    /// freshness marker with no assurance strength, so a held `RecentAuth`
    /// satisfies only a `RecentAuth` requirement (and the empty `None`
    /// requirement, which needs no authentication).
    pub fn satisfies(self, required: AcrLevel) -> bool {
        if required == AcrLevel::RecentAuth {
            return self == AcrLevel::RecentAuth;
        }
        self.assurance_value() >= required.assurance_value()
    }

    /// Assurance strength independent of the `RecentAuth` freshness marker.
    const fn assurance_value(self) -> i64 {
        match self {
            AcrLevel::None | AcrLevel::RecentAuth => 0,
            AcrLevel::SingleFactor => 1,
            AcrLevel::MultiFactor => 2,
            AcrLevel::HardwareToken => 3,
        }
    }
}

fn default_true() -> bool {
    true
}

/// A step-up rule describing additional authentication requirements.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(example = json!({
        "rule_id": "rule_mfa_sensitive",
        "name": "MFA for sensitive actions",
        "description": "Requires MFA for delete operations",
        "required_acr": "multi_factor",
        "max_auth_age_seconds": 3600,
        "max_mfa_age_seconds": 600,
        "required_amr": ["otp", "webauthn"],
        "applies_to_api_keys": false
    })))]
pub struct StepUpRule {
    /// Unique identifier for the rule.
    #[cfg_attr(
        feature = "openapi",
        schema(min_length = 1, max_length = 58, example = "rule_mfa_sensitive")
    )]
    pub rule_id: String,
    /// Human-friendly name.
    #[cfg_attr(
        feature = "openapi",
        schema(
            min_length = 1,
            max_length = 128,
            example = "MFA for sensitive actions"
        )
    )]
    pub name: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        schema(
            nullable = true,
            min_length = 1,
            max_length = 250,
            example = "Requires MFA for delete operations"
        )
    )]
    pub description: Option<String>,
    /// Minimum required ACR level.
    #[cfg_attr(feature = "openapi", schema(value_type = String, example = "multi_factor"))]
    pub required_acr: AcrLevel,
    /// Maximum seconds since last authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        schema(nullable = true, minimum = 1, example = 3600)
    )]
    pub max_auth_age_seconds: Option<u64>,
    /// Maximum seconds since last MFA completion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        schema(nullable = true, minimum = 1, example = 600)
    )]
    pub max_mfa_age_seconds: Option<u64>,
    /// Required AMR methods; at least one must be present to satisfy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(max_items = 10, example = json!(["otp", "webauthn"])))]
    pub required_amr: Vec<String>,
    /// Whether API keys must satisfy this rule.
    #[serde(default = "default_true")]
    #[cfg_attr(feature = "openapi", schema(default = true, example = true))]
    pub applies_to_api_keys: bool,
}

impl StepUpRule {
    /// Convenience helper to require a minimum ACR.
    pub fn require_acr(rule_id: &str, name: &str, acr: AcrLevel) -> Self {
        Self {
            rule_id: rule_id.to_string(),
            name: name.to_string(),
            description: None,
            required_acr: acr,
            max_auth_age_seconds: None,
            max_mfa_age_seconds: None,
            required_amr: Vec::new(),
            applies_to_api_keys: true,
        }
    }

    /// Require re-authentication within the supplied max age.
    pub fn require_recent_auth(rule_id: &str, name: &str, max_age_seconds: u64) -> Self {
        Self {
            rule_id: rule_id.to_string(),
            name: name.to_string(),
            description: Some(format!(
                "Re-authentication required within {max_age_seconds} seconds"
            )),
            required_acr: AcrLevel::SingleFactor,
            max_auth_age_seconds: Some(max_age_seconds),
            max_mfa_age_seconds: None,
            required_amr: Vec::new(),
            applies_to_api_keys: false,
        }
    }

    /// Require one of the provided AMR methods (implicitly MFA).
    pub fn require_amr(rule_id: &str, name: &str, amr: Vec<String>) -> Self {
        Self {
            rule_id: rule_id.to_string(),
            name: name.to_string(),
            description: None,
            required_acr: AcrLevel::MultiFactor,
            max_auth_age_seconds: None,
            max_mfa_age_seconds: None,
            required_amr: amr,
            applies_to_api_keys: true,
        }
    }
}

/// Step-up configuration at the resource/action level.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(example = json!({
        "default_rule": "rule_mfa_sensitive",
        "action_rules": { "delete": "rule_mfa_delete" }
    })))]
pub struct StepUpConfig {
    /// Default rule for the resource type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        schema(
            nullable = true,
            min_length = 1,
            max_length = 58,
            example = "rule_mfa_sensitive"
        )
    )]
    pub default_rule: Option<String>,
    /// Action-specific overrides.
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    #[cfg_attr(feature = "openapi", schema(
            value_type = std::collections::HashMap<String, String>,
            example = json!({ "delete": "rule_mfa_delete" })
        ))]
    pub action_rules: std::collections::HashMap<String, String>,
}
