//! Token scoping types for API key permission ceilings.
//!
//! Effective permissions are always the intersection of user claims and
//! token scopes. Tokens can only restrict, never expand, what the user can do.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

mod decode;
pub use decode::StoredTokenScope;

use super::constants::{
    MAX_SCOPE_KEY_BYTES, MAX_SCOPE_MAP_ENTRIES, MAX_SCOPE_STRINGS, MAX_SCOPE_TEXT_BYTES,
    MAX_SCOPE_VALUES, MAX_SELECTED_RESOURCES,
};

/// Defines how an API token restricts the user's permissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(example = json!({
        "scope_type": "scope_strings",
        "scope_strings": ["doc:read", "doc:write"],
        "fine_grained": null,
        "org_id": null
    })))]
pub struct TokenScopeConfig {
    /// Scoping model used by the token.
    #[serde(rename = "scope_type", default)]
    #[cfg_attr(feature = "openapi", schema(
            value_type = String,
            default = "full_access",
            example = "scope_strings"
        ))]
    scope_type: TokenScopeType,

    /// OAuth-style scope strings (coarse-grained scopes).
    #[serde(
        rename = "scope_strings",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(feature = "openapi", schema(max_items = 200, example = json!(["doc:read", "doc:write"])))]
    scope_strings: Vec<String>,

    /// Fine-grained per-resource permissions.
    #[serde(
        rename = "fine_grained",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "openapi", schema(nullable = true))]
    fine_grained: Option<FineGrainedScopes>,

    /// Optional organization binding for the token (org-scoped tokens).
    #[serde(rename = "org_id", default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        schema(nullable = true, min_length = 1, max_length = 58, example = "org_123")
    )]
    org_id: Option<String>,

    /// Permission ids resolved from `scope_strings` when an API key is
    /// created.  Keeping this derived ceiling on the persisted credential
    /// prevents a later scope-mapping edit from broadening an existing key;
    /// the authorization evaluator still intersects it with the owner's
    /// current authority.
    #[serde(
        rename = "resolved_permissions",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "openapi", schema(nullable = true, max_items = 500))]
    resolved_permissions: Option<Vec<String>>,
}

impl Default for TokenScopeConfig {
    fn default() -> Self {
        Self {
            scope_type: TokenScopeType::FullAccess,
            scope_strings: Vec::new(),
            fine_grained: None,
            org_id: None,
            resolved_permissions: None,
        }
    }
}

impl TokenScopeConfig {
    /// Order the lists used in canonical application fingerprints in place.
    pub fn sort_permissions(&mut self) {
        self.scope_strings.sort_unstable();
        if let Some(permissions) = &mut self.resolved_permissions {
            permissions.sort_unstable();
        }
        if let Some(fine) = &mut self.fine_grained {
            fine.selected_resources.sort_unstable();
            for permissions in fine
                .resource_permissions
                .values_mut()
                .chain(fine.org_permissions.values_mut())
            {
                permissions.sort_unstable();
            }
        }
    }

    /// Create an unrestricted token scope (default behavior).
    pub fn full_access() -> Self {
        Self::default()
    }

    /// Create and validate a coarse-grained scope configuration.
    pub fn with_scopes(scopes: Vec<String>) -> Result<Self, crate::ValidationError> {
        Self::try_from_parts(TokenScopeType::ScopeStrings, scopes, None, None, None)
    }

    /// Create and validate a fine-grained scope configuration.
    pub fn fine_grained(config: FineGrainedScopes) -> Result<Self, crate::ValidationError> {
        Self::try_from_parts(
            TokenScopeType::FineGrained,
            Vec::new(),
            Some(config),
            None,
            None,
        )
    }

    /// Attach and validate an org binding on the token.
    pub fn with_org(self, org_id: String) -> Result<Self, crate::ValidationError> {
        Self::try_from_parts(
            self.scope_type,
            self.scope_strings,
            self.fine_grained,
            Some(org_id),
            self.resolved_permissions,
        )
    }

    /// Attach and validate the immutable permission ceiling resolved from the
    /// requested scope strings at credential creation.
    pub fn with_resolved_permissions(
        self,
        permissions: Vec<String>,
    ) -> Result<Self, crate::ValidationError> {
        Self::try_from_parts(
            self.scope_type,
            self.scope_strings,
            self.fine_grained,
            self.org_id,
            Some(permissions),
        )
    }

    #[must_use]
    pub const fn scope_type(&self) -> TokenScopeType {
        self.scope_type
    }

    #[must_use]
    pub fn scope_strings(&self) -> &[String] {
        &self.scope_strings
    }

    #[must_use]
    pub fn fine_grained_scopes(&self) -> Option<&FineGrainedScopes> {
        self.fine_grained.as_ref()
    }

    #[must_use]
    pub fn org_id(&self) -> Option<&str> {
        self.org_id.as_deref()
    }

    #[must_use]
    pub fn resolved_permissions(&self) -> Option<&[String]> {
        self.resolved_permissions.as_deref()
    }

    /// Whether the token admits every permission in every organization: a
    /// `full_access` scope with no organization. Local evaluation is full
    /// trust, so only such a token may read a tenant's whole policy and its
    /// evaluation data (AZ-16, D-124).
    #[must_use]
    pub fn is_unrestricted(&self) -> bool {
        self.scope_type == TokenScopeType::FullAccess && self.org_id.is_none()
    }

    fn try_from_parts(
        scope_type: TokenScopeType,
        scope_strings: Vec<String>,
        fine_grained: Option<FineGrainedScopes>,
        org_id: Option<String>,
        resolved_permissions: Option<Vec<String>>,
    ) -> Result<Self, crate::ValidationError> {
        validate_parts(
            scope_type,
            &scope_strings,
            fine_grained.as_ref(),
            org_id.as_ref(),
            resolved_permissions.as_ref(),
        )?;
        Ok(Self {
            scope_type,
            scope_strings,
            fine_grained,
            org_id,
            resolved_permissions,
        })
    }
}

fn validate_parts(
    scope_type: TokenScopeType,
    scope_strings: &[String],
    fine_grained: Option<&FineGrainedScopes>,
    org_id: Option<&String>,
    resolved_permissions: Option<&Vec<String>>,
) -> Result<(), crate::ValidationError> {
    validate_scope_strings(scope_strings)?;
    validate_optional_identifier(org_id)?;
    if let Some(permissions) = resolved_permissions {
        if permissions.is_empty() {
            return Err(invalid_scope(
                "resolved_permissions must contain at least one permission",
            ));
        }
        validate_permission_values(permissions)?;
        if permissions.iter().collect::<HashSet<_>>().len() != permissions.len() {
            return Err(invalid_scope(
                "resolved_permissions must not contain duplicates",
            ));
        }
    }

    let has_scope_strings = !scope_strings.is_empty();
    let has_fine_grained = fine_grained.is_some();
    let has_resolved_permissions = resolved_permissions.is_some();
    match scope_type {
        TokenScopeType::FullAccess
            if has_scope_strings || has_fine_grained || has_resolved_permissions =>
        {
            return Err(invalid_scope(
                "full_access token scope cannot include restricted scope fields",
            ));
        }
        TokenScopeType::ScopeStrings if has_fine_grained => {
            return Err(invalid_scope(
                "scope_strings token scope cannot include fine_grained fields",
            ));
        }
        TokenScopeType::ScopeStrings if has_resolved_permissions && !has_scope_strings => {
            return Err(invalid_scope(
                "resolved_permissions requires non-empty scope_strings",
            ));
        }
        TokenScopeType::FineGrained if has_scope_strings => {
            return Err(invalid_scope(
                "fine_grained token scope cannot include scope_strings fields",
            ));
        }
        TokenScopeType::FineGrained if has_resolved_permissions => {
            return Err(invalid_scope(
                "fine_grained token scope cannot include resolved_permissions",
            ));
        }
        TokenScopeType::FineGrained if fine_grained.is_none() => {
            return Err(invalid_scope(
                "fine_grained token scope requires a fine_grained payload",
            ));
        }
        _ => {}
    }

    if let Some(fine_grained) = fine_grained {
        validate_fine_grained(fine_grained)?;
    }

    Ok(())
}

fn invalid_scope(message: &str) -> crate::ValidationError {
    crate::ValidationError::InvalidFormat {
        field: "token_scope",
        message: message.to_string(),
    }
}

fn validate_scope_strings(values: &[String]) -> Result<(), crate::ValidationError> {
    validate_string_vec(
        values,
        MAX_SCOPE_STRINGS,
        MAX_SCOPE_TEXT_BYTES,
        "scope_strings",
    )
}

fn validate_permission_values(values: &[String]) -> Result<(), crate::ValidationError> {
    validate_string_vec(
        values,
        MAX_SCOPE_VALUES,
        MAX_SCOPE_TEXT_BYTES,
        "resolved_permissions",
    )
}

fn validate_selected_resources(values: &[String]) -> Result<(), crate::ValidationError> {
    validate_string_vec(
        values,
        MAX_SELECTED_RESOURCES,
        MAX_SCOPE_KEY_BYTES,
        "selected_resources",
    )
}

fn validate_string_vec(
    values: &[String],
    max_items: usize,
    max_bytes: usize,
    field: &'static str,
) -> Result<(), crate::ValidationError> {
    if values.len() > max_items {
        return Err(crate::ValidationError::LimitExceeded {
            resource: field,
            limit: max_items,
            actual: values.len(),
        });
    }
    if values
        .iter()
        .any(|value| value.is_empty() || value.len() > max_bytes)
    {
        return Err(crate::ValidationError::InvalidFormat {
            field,
            message: format!("string entries must be 1..={max_bytes} bytes"),
        });
    }
    Ok(())
}

fn validate_optional_identifier(value: Option<&String>) -> Result<(), crate::ValidationError> {
    if value.is_some_and(|value| value.is_empty() || value.len() > MAX_SCOPE_KEY_BYTES) {
        return Err(crate::ValidationError::InvalidFormat {
            field: "org_id",
            message: format!("identifiers must be 1..={MAX_SCOPE_KEY_BYTES} bytes"),
        });
    }
    Ok(())
}

fn validate_fine_grained(fine_grained: &FineGrainedScopes) -> Result<(), crate::ValidationError> {
    match fine_grained.resource_selection {
        ResourceSelection::All if !fine_grained.selected_resources.is_empty() => {
            return Err(invalid_scope(
                "resource_selection=all cannot include selected_resources",
            ));
        }
        ResourceSelection::Selected if fine_grained.selected_resources.is_empty() => {
            return Err(invalid_scope(
                "resource_selection=selected requires selected_resources",
            ));
        }
        _ => {}
    }
    validate_selected_resources(&fine_grained.selected_resources)?;
    validate_permission_map(&fine_grained.resource_permissions)?;
    validate_permission_map(&fine_grained.org_permissions)?;
    Ok(())
}

fn validate_permission_map(
    values: &HashMap<String, Vec<String>>,
) -> Result<(), crate::ValidationError> {
    if values.len() > MAX_SCOPE_MAP_ENTRIES {
        return Err(crate::ValidationError::LimitExceeded {
            resource: "permission_map",
            limit: MAX_SCOPE_MAP_ENTRIES,
            actual: values.len(),
        });
    }
    for (key, permissions) in values {
        if key.is_empty() || key.len() > MAX_SCOPE_KEY_BYTES {
            return Err(crate::ValidationError::InvalidFormat {
                field: "permission_map.key",
                message: format!("map keys must be 1..={MAX_SCOPE_KEY_BYTES} bytes"),
            });
        }
        validate_permission_values(permissions)?;
    }
    Ok(())
}

/// Scoping model used by a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum TokenScopeType {
    /// No additional restriction; token inherits all user permissions.
    #[default]
    FullAccess,

    /// Coarse-grained OAuth-style scope strings.
    ScopeStrings,

    /// Fine-grained per-resource permission allow-lists.
    FineGrained,
}

/// Fine-grained permission allow-lists per resource type.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(example = json!({
        "resource_selection": "selected",
        "selected_resources": ["doc_1", "doc_2"],
        "resource_permissions": { "document": ["doc:read"] },
        "org_permissions": { "org_123": ["org:manage"] }
    })))]
pub struct FineGrainedScopes {
    /// Which resources the token can access.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = String, default = "all", example = "selected"))]
    pub resource_selection: ResourceSelection,

    /// Explicit resource identifiers when `resource_selection` is `Selected`.
    ///
    /// An entry `"{type}:{id}"` whose `type` is a `resource_permissions` key
    /// selects only resource `id` of that type. Any other entry is a bare
    /// resource id and selects only when `resource_permissions` has exactly one
    /// key. A resource whose id itself starts with `"{type}:"` is therefore
    /// selected as `"{type}:{type}:{id}"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(max_items = 1000, example = json!(["doc_1", "doc_2"])))]
    pub selected_resources: Vec<String>,

    /// Allowed permission ids per resource type identifier.
    ///
    /// A permission is admitted only when its id is present under every
    /// resource type referenced by that permission's allowed actions. This
    /// keeps composite permissions from inheriting a bucket from their id
    /// prefix or from an unrelated action resource.
    ///
    /// Example:
    /// `{"repo": ["repo:read", "repo:write"]}`
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    #[cfg_attr(feature = "openapi", schema(example = json!({ "document": ["doc:read", "doc:write"] })))]
    pub resource_permissions: HashMap<String, Vec<String>>,

    /// Optional org-level allowed permission ids keyed by target organization.
    ///
    /// This is an additional ceiling for permissions whose action targets the
    /// `organization` resource type. A missing target entry is restrictive;
    /// it must not be interpreted as an unrestricted token.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    #[cfg_attr(feature = "openapi", schema(example = json!({ "org_123": ["org:manage"] })))]
    pub org_permissions: HashMap<String, Vec<String>>,
}

impl FineGrainedScopes {
    /// Resource ids of `resource_type` that `selected_resources` selects.
    ///
    /// This is the single owner of the typed-or-bare entry rule documented on
    /// `selected_resources`, so the permission check and the Cedar resource
    /// filter cannot read one entry as two different resources.
    pub fn selected_ids_for<'a>(
        &'a self,
        resource_type: &'a str,
    ) -> impl Iterator<Item = &'a str> + 'a {
        let is_single_bucket = self.resource_permissions.len() == 1
            && self.resource_permissions.contains_key(resource_type);
        self.selected_resources.iter().filter_map(move |selected| {
            match self.parse_typed_selection(selected) {
                Some((bucket, id)) => (bucket == resource_type && !id.is_empty()).then_some(id),
                None => is_single_bucket.then_some(selected.as_str()),
            }
        })
    }

    /// Splits `"{bucket}:{id}"` for a `resource_permissions` bucket; the
    /// longest matching bucket wins so the split does not depend on map order.
    fn parse_typed_selection<'a>(&'a self, selected: &'a str) -> Option<(&'a str, &'a str)> {
        self.resource_permissions
            .keys()
            .filter_map(|bucket| {
                selected
                    .strip_prefix(bucket.as_str())?
                    .strip_prefix(':')
                    .map(|id| (bucket.as_str(), id))
            })
            .max_by_key(|(bucket, _)| bucket.len())
    }
}

/// Resource selection strategy for fine-grained tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ResourceSelection {
    /// All resources the user can access.
    #[default]
    All,

    /// Only explicitly selected resources.
    Selected,
}
