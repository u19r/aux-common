use serde::{Deserialize, Serialize};

use crate::Scope;

/// Known resource properties used by authorization scope evaluation.
///
/// The HTTP API still accepts this as an object under `resource.properties`,
/// but known fields are documented explicitly so SDKs and customers do not
/// need to infer the shape from arbitrary JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(default)]
#[cfg_attr(feature = "openapi", schema(example = json!({
        "owner_org_id": "org_123",
        "resource_org_id": "org_123"
    })))]
pub struct EvaluationProperties {
    /// Organization that owns the resource.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = true, example = "org_123"))]
    pub owner_org_id: Option<String>,

    /// Organization associated with the concrete resource instance.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = true, example = "org_123"))]
    pub resource_org_id: Option<String>,
}

impl EvaluationProperties {
    #[must_use]
    pub fn has_org_scope_property(&self) -> bool {
        self.owner_org_id.is_some() || self.resource_org_id.is_some()
    }

    #[must_use]
    pub fn satisfies_scope(&self, scope: &Scope) -> bool {
        match scope {
            Scope::Org => self.has_org_scope_property(),
            Scope::Tenant | Scope::Public | Scope::Resource { .. } => true,
        }
    }

    #[must_use]
    pub fn missing_scope_field_code(scope: &Scope) -> Option<&'static str> {
        match scope {
            Scope::Org => Some("authz_owner_org_id_missing"),
            Scope::Tenant | Scope::Public | Scope::Resource { .. } => None,
        }
    }
}
