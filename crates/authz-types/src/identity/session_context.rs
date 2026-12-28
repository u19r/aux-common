//! Session context carrying authentication state for step-up evaluation.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::AcrLevel;

/// Authentication state captured at evaluation time.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(example = json!({
        "acr": "multi_factor",
        "amr": ["pwd", "otp"],
        "auth_time": 1739611200,
        "mfa_time": 1739611300,
        "sso_session": false,
        "sso_provider": null,
        "saml_authenticated": false,
        "saml_expires_at": null
    })))]
pub struct SessionContext {
    /// Current Authentication Context Class Reference.
    #[cfg_attr(
        feature = "openapi",
        schema(default = "none", example = "multi_factor")
    )]
    pub acr: AcrLevel,
    /// Authentication Methods References used to establish the session.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(max_items = 10, example = json!(["pwd", "otp"])))]
    pub amr: Vec<String>,
    /// Initial authentication time (seconds since epoch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        schema(nullable = true, minimum = 0, example = 1739611200)
    )]
    pub auth_time: Option<i64>,
    /// Time of last MFA (seconds since epoch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        schema(nullable = true, minimum = 0, example = 1739611300)
    )]
    pub mfa_time: Option<i64>,
    /// Whether session came from SSO.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = false, example = false))]
    pub sso_session: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Upstream SSO provider name or identifier when `sso_session=true`.
    #[cfg_attr(
        feature = "openapi",
        schema(nullable = true, min_length = 1, max_length = 250, example = "okta")
    )]
    pub sso_provider: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = false, example = false))]
    pub saml_authenticated: bool,
    /// End of the SAML assertion's validity, as RFC 3339 UTC with millisecond
    /// precision (`2026-01-02T03:04:05.678Z`), the form of every AuxFn `_at`
    /// field.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_millis",
        deserialize_with = "deserialize_millis"
    )]
    #[cfg_attr(feature = "openapi", schema(
            value_type = Option<String>,
            format = DateTime,
            nullable = true,
            example = "2026-01-02T03:04:05.678Z"
        ))]
    pub saml_expires_at: Option<Timestamp>,
}

impl SessionContext {
    pub fn password_only(auth_time: i64) -> Self {
        Self {
            acr: AcrLevel::SingleFactor,
            amr: vec!["pwd".into()],
            auth_time: Some(auth_time),
            mfa_time: None,
            sso_session: false,
            sso_provider: None,
            saml_authenticated: false,
            saml_expires_at: None,
        }
    }

    pub fn with_mfa(auth_time: i64, mfa_time: i64, mfa_method: &str) -> Self {
        Self {
            acr: AcrLevel::MultiFactor,
            amr: vec!["pwd".into(), mfa_method.to_string()],
            auth_time: Some(auth_time),
            mfa_time: Some(mfa_time),
            sso_session: false,
            sso_provider: None,
            saml_authenticated: false,
            saml_expires_at: None,
        }
    }

    pub fn is_auth_recent(&self, max_age_seconds: u64) -> bool {
        self.is_auth_recent_at(Timestamp::now().as_second(), max_age_seconds)
    }

    pub fn is_auth_recent_at(&self, now_seconds: i64, max_age_seconds: u64) -> bool {
        self.auth_time
            .and_then(|auth_time| elapsed_seconds(now_seconds, auth_time))
            .is_some_and(|age| age <= max_age_seconds)
    }

    pub fn is_mfa_recent(&self, max_age_seconds: u64) -> bool {
        self.is_mfa_recent_at(Timestamp::now().as_second(), max_age_seconds)
    }

    pub fn is_mfa_recent_at(&self, now_seconds: i64, max_age_seconds: u64) -> bool {
        self.mfa_time
            .and_then(|mfa_time| elapsed_seconds(now_seconds, mfa_time))
            .is_some_and(|age| age <= max_age_seconds)
    }

    pub fn has_amr(&self, method: &str) -> bool {
        self.amr.iter().any(|m| m == method)
    }

    /// Build a session context from JWT/OIDC claims when present.
    pub fn from_claims(claims: &serde_json::Value) -> Option<Self> {
        let acr = claims
            .get("acr")
            .and_then(|v| v.as_str())
            .and_then(AcrLevel::from_urn)
            .or_else(|| {
                claims
                    .get("acr")
                    .and_then(|v| v.as_str())
                    .map(|_| AcrLevel::None)
            })?;

        let amr = claims
            .get("amr")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let auth_time = claims
            .get("auth_time")
            .and_then(|v| v.as_i64())
            .or_else(|| {
                claims
                    .get("auth_time")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as i64)
            });

        let mfa_time = claims.get("mfa_time").and_then(|v| v.as_i64()).or_else(|| {
            claims
                .get("mfa_time")
                .and_then(|v| v.as_u64())
                .map(|n| n as i64)
        });

        Some(SessionContext {
            acr,
            amr,
            auth_time,
            mfa_time,
            sso_session: false,
            sso_provider: None,
            saml_authenticated: false,
            saml_expires_at: None,
        })
    }
}

/// Prints the one wire spelling of an `_at` instant: exactly three fractional
/// digits and `Z`.
fn serialize_millis<S>(value: &Option<Timestamp>, serializer: S) -> Result<S::Ok, S::Error>
where S: serde::Serializer {
    match value {
        Some(value) => serializer.collect_str(&format_args!("{value:.3}")),
        None => serializer.serialize_none(),
    }
}

/// Accepts any RFC 3339 instant and keeps millisecond precision, as AuxFn
/// stores instants.
fn deserialize_millis<'de, D>(deserializer: D) -> Result<Option<Timestamp>, D::Error>
where D: serde::Deserializer<'de> {
    Option::<Timestamp>::deserialize(deserializer)?
        .map(|value| Timestamp::from_millisecond(value.as_millisecond()))
        .transpose()
        .map_err(serde::de::Error::custom)
}

fn elapsed_seconds(now_seconds: i64, event_seconds: i64) -> Option<u64> {
    now_seconds
        .checked_sub(event_seconds)
        .and_then(|age| u64::try_from(age).ok())
}
