use std::{fmt, str::FromStr};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, Visitor},
};
#[cfg(feature = "openapi")]
use utoipa::{
    PartialSchema, ToSchema,
    openapi::schema::{ObjectBuilder, Type},
};

use crate::ValidationError;
#[cfg(feature = "openapi")]
use crate::constants::SCOPE_DESCRIPTION;

/// Where a role entry or a role assignment applies.
///
/// Every scope is decided from facts that the server holds about the subject
/// and the resource. A condition that no server fact can decide, such as a
/// resource owner, is not a scope: a rule with it would do nothing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Every resource in the tenant.
    Tenant,
    /// Resources of the subject's organizations.
    Org,
    /// Resources registered as public.
    Public,
    /// The resource that the role is granted on. In an assignment, the
    /// resource ID is stored beside the scope.
    Resource { resource_type: Option<String> },
}

#[cfg(feature = "openapi")]
impl PartialSchema for Scope {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        ObjectBuilder::new()
            .schema_type(Type::String)
            .description(Some(SCOPE_DESCRIPTION))
            .into()
    }
}

#[cfg(feature = "openapi")]
impl ToSchema for Scope {}

impl Scope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Org => "org",
            Self::Public => "public",
            Self::Resource { .. } => "resource",
        }
    }

    pub fn storage_key(&self) -> String {
        match self {
            Self::Resource {
                resource_type: Some(resource_type),
            } => format!("resource:{resource_type}"),
            _ => self.as_str().to_string(),
        }
    }

    pub fn resource(resource_type: impl Into<String>) -> Self {
        Self::Resource {
            resource_type: Some(resource_type.into()),
        }
    }

    pub fn resource_type(&self) -> Option<&str> {
        match self {
            Self::Resource { resource_type } => resource_type.as_deref(),
            _ => None,
        }
    }
}

impl FromStr for Scope {
    type Err = ValidationError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let normalized = raw.trim().to_ascii_lowercase();
        if let Some(resource_type) = normalized.strip_prefix("resource:") {
            if resource_type.is_empty() {
                return Err(ValidationError::InvalidFormat {
                    field: "scope",
                    message: "resource scope requires resource type".to_string(),
                });
            }
            return Ok(Self::Resource {
                resource_type: Some(resource_type.to_string()),
            });
        }

        match normalized.as_str() {
            "tenant" => Ok(Self::Tenant),
            "org" => Ok(Self::Org),
            "public" => Ok(Self::Public),
            "resource" => Ok(Self::Resource {
                resource_type: None,
            }),
            _ => Err(ValidationError::InvalidFormat {
                field: "scope",
                message: "must be tenant, org, public, resource or resource:<type>".to_string(),
            }),
        }
    }
}

impl Serialize for Scope {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where S: Serializer {
        serializer.serialize_str(&self.storage_key())
    }
}

impl<'de> Deserialize<'de> for Scope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        struct ScopeVisitor;

        impl<'de> Visitor<'de> for ScopeVisitor {
            type Value = Scope;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a scope string")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where E: de::Error {
                Scope::from_str(v).map_err(E::custom)
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where E: de::Error {
                Scope::from_str(&v).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(ScopeVisitor)
    }
}
