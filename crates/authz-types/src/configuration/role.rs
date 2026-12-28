use serde::{Deserialize, Deserializer, Serialize};

use crate::{AccessAssignmentPolicySpec, PermissionId, Scope, ValidationError};

/// Validated role identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(
        value_type = String,
        example = "repo_admin"
    ))]
pub struct RoleId(String);

impl RoleId {
    pub const MAX_LENGTH: usize = 58;

    pub fn new(s: impl Into<String>) -> Result<Self, ValidationError> {
        let s = s.into();
        if s.is_empty() {
            return Err(ValidationError::InvalidFormat {
                field: "role_id",
                message: "cannot be empty".to_string(),
            });
        }
        if s.len() > Self::MAX_LENGTH {
            return Err(ValidationError::OutOfRange {
                field: "role_id",
                message: format!("max length is {}", Self::MAX_LENGTH),
            });
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for RoleId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// A permission entry with scope restrictions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RolePermission {
    /// Permission identifier attached to this role.
    #[cfg_attr(feature = "openapi", schema(value_type = String, example = "repo:read"))]
    pub permission_id: PermissionId,
    /// Where the permission's allowed and denied actions apply. At least one
    /// scope is required.
    #[cfg_attr(feature = "openapi", schema(min_items = 1, max_items = 100))]
    pub scopes: Vec<Scope>,
}

/// A direct action entry with scope restrictions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct RoleActionRef {
    /// Resource type referenced by this role action.
    #[cfg_attr(
        feature = "openapi",
        schema(example = "document", min_length = 1, max_length = 58)
    )]
    pub resource_type: String,
    /// Action name referenced by this role action.
    #[cfg_attr(
        feature = "openapi",
        schema(example = "read", min_length = 1, max_length = 58)
    )]
    pub action_name: String,
    /// Where the entry applies. At least one scope is required.
    #[cfg_attr(feature = "openapi", schema(min_items = 1, max_items = 100))]
    pub scopes: Vec<Scope>,
}

/// A role groups permissions with optional scope restrictions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Role {
    /// Role identifier that AuxFn assigns: `r_` and 23 uppercase Crockford
    /// base32 characters. A model that names any other form, lowercase
    /// included, is refused with 400.
    #[cfg_attr(
        feature = "openapi",
        schema(
            example = "r_1BCDEFGHJKMNPQRSTVWXYZ0",
            min_length = 25,
            max_length = 25,
            pattern = "^r_[0-9A-F][0-9A-HJKMNP-TV-Z]{22}$"
        )
    )]
    pub id: String,
    /// Customer-supplied stable role name.
    #[cfg_attr(
        feature = "openapi",
        schema(example = "repo_admin", min_length = 1, max_length = 58)
    )]
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional human-readable role description.
    #[cfg_attr(
        feature = "openapi",
        schema(
            min_length = 1,
            max_length = 250,
            nullable = true,
            example = "Full administrative access to repositories"
        )
    )]
    pub description: Option<String>,
    #[cfg_attr(feature = "openapi", schema(max_items = 1024))]
    // Keep in sync with MAX_PERMISSIONS.
    pub permissions: Vec<RolePermission>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(max_items = 500))]
    pub actions: Vec<RoleActionRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(max_items = 500))]
    pub not_actions: Vec<RoleActionRef>,
    /// Target assignment policy configured by the customer.
    pub assignment_policy: AccessAssignmentPolicySpec,
}
