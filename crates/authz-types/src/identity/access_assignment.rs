use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::constants::{
    MAX_ACCESS_ASSIGNMENT_DURATION_SECONDS, MAX_ACCESS_ASSIGNMENT_EXPLANATION_BYTES,
    MIN_ACCESS_ASSIGNMENT_DURATION_SECONDS,
};
use crate::ValidationError;

/// A bounded, whole-second assignment duration owned by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(value_type = u32, minimum = 900, maximum = 2_592_000, example = 3600))]
pub struct AccessAssignmentDurationSeconds(u32);

impl AccessAssignmentDurationSeconds {
    pub fn try_new(value: u32) -> Result<Self, ValidationError> {
        if !(MIN_ACCESS_ASSIGNMENT_DURATION_SECONDS..=MAX_ACCESS_ASSIGNMENT_DURATION_SECONDS)
            .contains(&value)
        {
            return Err(ValidationError::OutOfRange {
                field: "duration_seconds",
                message: format!(
                    "must be between {MIN_ACCESS_ASSIGNMENT_DURATION_SECONDS} and \
                     {MAX_ACCESS_ASSIGNMENT_DURATION_SECONDS} seconds"
                ),
            });
        }
        Ok(Self(value))
    }

    /// The term left from `now_millis` until `expires_at_millis`, in whole
    /// seconds rounded up, within the same bounds as a requested duration. A
    /// renewal that names its end is checked against the policy by this
    /// duration (D-132).
    pub fn until(now_millis: i64, expires_at_millis: i64) -> Result<Self, ValidationError> {
        let out_of_range = || ValidationError::OutOfRange {
            field: "expires_at",
            message: format!(
                "must be between {MIN_ACCESS_ASSIGNMENT_DURATION_SECONDS} and \
                 {MAX_ACCESS_ASSIGNMENT_DURATION_SECONDS} seconds from now"
            ),
        };
        let remaining_millis = expires_at_millis
            .checked_sub(now_millis)
            .and_then(|millis| u64::try_from(millis).ok())
            .ok_or_else(out_of_range)?;
        let seconds =
            u32::try_from(remaining_millis.div_ceil(1_000)).map_err(|_| out_of_range())?;
        Self::try_new(seconds).map_err(|_| out_of_range())
    }

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Compute the expiry from the trusted server timestamp in epoch
    /// milliseconds.
    pub fn checked_expires_at_millis(self, now_millis: i64) -> Result<i64, ValidationError> {
        let duration_millis = i64::from(self.0) * 1_000;
        now_millis
            .checked_add(duration_millis)
            .ok_or(ValidationError::OutOfRange {
                field: "duration_seconds",
                message: "expiry arithmetic overflowed".to_string(),
            })
    }
}

impl Serialize for AccessAssignmentDurationSeconds {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where S: Serializer {
        serializer.serialize_u32(self.0)
    }
}

impl<'de> Deserialize<'de> for AccessAssignmentDurationSeconds {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        let value = u32::deserialize(deserializer)?;
        Self::try_new(value).map_err(serde::de::Error::custom)
    }
}

/// A normalized human explanation: 1 to 500 bytes of UTF-8 after trimming,
/// with no control characters. `maxLength` counts characters, so multi-byte
/// text can be refused below it. Restricted data: it is stored with the
/// assignment and in the audit record.
#[derive(Debug, Clone, PartialEq, Eq, Hash, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(value_type = String, min_length = 1, max_length = 500, example = "INC-4832"))]
pub struct AccessAssignmentExplanation(String);

impl AccessAssignmentExplanation {
    pub fn try_new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let value = value.into();
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(ValidationError::RequiredFieldMissing("explanation"));
        }
        if trimmed.len() > MAX_ACCESS_ASSIGNMENT_EXPLANATION_BYTES {
            return Err(ValidationError::OutOfRange {
                field: "explanation",
                message: format!(
                    "maximum length is {MAX_ACCESS_ASSIGNMENT_EXPLANATION_BYTES} bytes"
                ),
            });
        }
        if trimmed.chars().any(char::is_control) {
            return Err(ValidationError::InvalidFormat {
                field: "explanation",
                message: "control characters are not permitted".to_string(),
            });
        }
        Ok(Self(trimmed.to_string()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for AccessAssignmentExplanation {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where S: Serializer {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for AccessAssignmentExplanation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        let value = String::deserialize(deserializer)?;
        Self::try_new(value).map_err(serde::de::Error::custom)
    }
}

/// Whether a target allows permanent assignments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccessAssignmentMode {
    PermanentOrTemporary,
    TemporaryRequired,
}

/// Customer-configured assignment policy for an assignable target.
///
/// Revision and update provenance are server-owned fields on the persisted
/// target policy and are intentionally absent from this desired specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct AccessAssignmentPolicySpec {
    pub assignment_mode: AccessAssignmentMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = true))]
    pub maximum_duration_seconds: Option<AccessAssignmentDurationSeconds>,
}

impl AccessAssignmentPolicySpec {
    pub fn try_new(
        assignment_mode: AccessAssignmentMode,
        maximum_duration_seconds: Option<AccessAssignmentDurationSeconds>,
    ) -> Result<Self, ValidationError> {
        let spec = Self {
            assignment_mode,
            maximum_duration_seconds,
        };
        spec.validate()?;
        Ok(spec)
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_mode_and_maximum(self.assignment_mode, self.maximum_duration_seconds)
    }
}

/// A `temporary_required` policy needs a maximum, and only it may have one:
/// a maximum caps only temporary grants, so under `permanent_or_temporary`
/// the policy would look capped and not be (D-137). The rule is the same
/// for every target.
fn validate_mode_and_maximum(
    assignment_mode: AccessAssignmentMode,
    maximum_duration_seconds: Option<AccessAssignmentDurationSeconds>,
) -> Result<(), ValidationError> {
    match (assignment_mode, maximum_duration_seconds) {
        (AccessAssignmentMode::TemporaryRequired, None) => Err(
            ValidationError::RequiredFieldMissing("maximum_duration_seconds"),
        ),
        (AccessAssignmentMode::PermanentOrTemporary, Some(_)) => {
            Err(ValidationError::InvalidFormat {
                field: "maximum_duration_seconds",
                message: "a maximum applies only with assignment_mode temporary_required; \
                          permanent_or_temporary grants may be permanent"
                    .to_string(),
            })
        }
        _ => Ok(()),
    }
}

impl<'de> Deserialize<'de> for AccessAssignmentPolicySpec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawPolicySpec {
            assignment_mode: AccessAssignmentMode,
            maximum_duration_seconds: Option<AccessAssignmentDurationSeconds>,
        }

        let raw = RawPolicySpec::deserialize(deserializer)?;
        Self::try_new(raw.assignment_mode, raw.maximum_duration_seconds)
            .map_err(serde::de::Error::custom)
    }
}

/// Policy embedded directly on an assignable target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AccessAssignmentPolicy {
    pub assignment_mode: AccessAssignmentMode,
    #[cfg_attr(feature = "openapi", schema(nullable = true))]
    pub maximum_duration_seconds: Option<AccessAssignmentDurationSeconds>,
    #[cfg_attr(feature = "openapi", schema(minimum = 1))]
    pub revision: u64,
    #[cfg_attr(feature = "openapi", schema(format = "int64"))]
    pub updated_at_ms: i64,
    #[cfg_attr(feature = "openapi", schema(nullable = true))]
    pub updated_by: Option<String>,
}

impl<'de> Deserialize<'de> for AccessAssignmentPolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        #[derive(Deserialize)]
        struct RawPolicy {
            assignment_mode: AccessAssignmentMode,
            maximum_duration_seconds: Option<AccessAssignmentDurationSeconds>,
            revision: u64,
            updated_at_ms: i64,
            updated_by: Option<String>,
        }

        let raw = RawPolicy::deserialize(deserializer)?;
        Self::try_new(
            raw.assignment_mode,
            raw.maximum_duration_seconds,
            raw.revision,
            raw.updated_at_ms,
            raw.updated_by,
        )
        .map_err(serde::de::Error::custom)
    }
}

impl AccessAssignmentPolicy {
    pub fn from_spec(
        spec: &AccessAssignmentPolicySpec,
        updated_at_ms: i64,
        updated_by: String,
    ) -> Result<Self, ValidationError> {
        Self::try_new(
            spec.assignment_mode,
            spec.maximum_duration_seconds,
            1,
            updated_at_ms,
            Some(updated_by),
        )
    }

    pub fn updated_for_spec(
        &self,
        spec: &AccessAssignmentPolicySpec,
        updated_at_ms: i64,
        updated_by: String,
    ) -> Result<Self, ValidationError> {
        // `try_new` holds the mode-and-maximum rule, so a valid policy never
        // matches an invalid spec.
        if self.matches_spec(spec) {
            return Ok(self.clone());
        }
        let revision = self
            .revision
            .checked_add(1)
            .ok_or(ValidationError::OutOfRange {
                field: "revision",
                message: "revision arithmetic overflowed".to_string(),
            })?;
        Self::try_new(
            spec.assignment_mode,
            spec.maximum_duration_seconds,
            revision,
            updated_at_ms,
            Some(updated_by),
        )
    }

    #[must_use]
    pub fn matches_spec(&self, spec: &AccessAssignmentPolicySpec) -> bool {
        self.assignment_mode == spec.assignment_mode
            && self.maximum_duration_seconds == spec.maximum_duration_seconds
    }

    pub fn try_new(
        assignment_mode: AccessAssignmentMode,
        maximum_duration_seconds: Option<AccessAssignmentDurationSeconds>,
        revision: u64,
        updated_at_ms: i64,
        updated_by: Option<String>,
    ) -> Result<Self, ValidationError> {
        let policy = Self {
            assignment_mode,
            maximum_duration_seconds,
            revision,
            updated_at_ms,
            updated_by,
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate_duration(
        &self,
        duration_seconds: Option<AccessAssignmentDurationSeconds>,
    ) -> Result<(), ValidationError> {
        if duration_seconds.is_none()
            && matches!(
                self.assignment_mode,
                AccessAssignmentMode::TemporaryRequired
            )
        {
            return Err(ValidationError::InvalidFormat {
                field: "duration_seconds",
                message: "temporary_required targets require a bounded duration".to_string(),
            });
        }
        if let (Some(requested), Some(maximum)) = (duration_seconds, self.maximum_duration_seconds)
            && requested > maximum
        {
            return Err(ValidationError::OutOfRange {
                field: "duration_seconds",
                message: format!("must not exceed {} seconds", maximum.get()),
            });
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_mode_and_maximum(self.assignment_mode, self.maximum_duration_seconds)?;
        if self.revision == 0 {
            return Err(ValidationError::OutOfRange {
                field: "revision",
                message: "must be greater than zero".to_string(),
            });
        }
        Ok(())
    }
}

/// Lifecycle state for a canonical assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccessAssignmentStatus {
    Active,
    Expired,
    Revoked,
}

/// Why a canonical assignment became terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccessAssignmentRemovalCause {
    Expired,
    Manual,
    TargetDeleted,
    PrincipalDeleted,
}

/// The boundary that performed a removal transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccessAssignmentRemovalSource {
    ExpiryWorker,
    Api,
    Cascade,
}

/// Stable resource identity used by assignment capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AccessAssignmentTarget {
    Role { id: String },
    OrgGroup { id: String },
    AccessProfile { id: String },
}

impl AccessAssignmentTarget {
    #[must_use]
    pub fn resource_id(&self) -> String {
        match self {
            Self::Role { id } => format!("role:{id}"),
            Self::OrgGroup { id } => format!("group:{id}"),
            Self::AccessProfile { id } => format!("access_profile:{id}"),
        }
    }
}
