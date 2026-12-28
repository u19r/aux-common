use serde::{Deserialize, Serialize, de::IgnoredAny};
#[allow(unused_imports)]
use serde_json::json;

/// JWT-provided entity context populated from claims or UserInfo.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(example = json!({
        "orgs": [{ "org_id": "org_123" }],
        "groups": [{ "group_id": "group_456", "org_id": "org_123", "role": "member" }],
        "roles": [{ "role_id": "role_reader", "scope": { "org": { "org_id": "org_123" } } }],
        "orgs_complete": true,
        "groups_complete": true,
        "roles_complete": true,
        "claims_complete": true
    })))]
pub struct JwtContext {
    /// Organizations the user belongs to.
    #[serde(default, deserialize_with = "deserialize_bounded_orgs")]
    #[cfg_attr(feature = "openapi", schema(max_items = 500))]
    pub orgs: Vec<OrgMembership>,
    /// Groups the user belongs to.
    #[serde(default, deserialize_with = "deserialize_bounded_groups")]
    #[cfg_attr(feature = "openapi", schema(max_items = 1000))]
    pub groups: Vec<GroupMembership>,
    /// Role assignments for the user.
    #[serde(default, deserialize_with = "deserialize_bounded_roles")]
    #[cfg_attr(feature = "openapi", schema(max_items = 500))]
    pub roles: Vec<RoleAssignment>,
    /// Whether organization memberships are complete (not omitted or
    /// truncated).
    ///
    /// Absence means absence of evidence: a projection that omits this flag
    /// is incomplete and grants no JWT roles.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = false, example = true))]
    pub orgs_complete: bool,
    /// Whether group memberships are complete (not omitted or truncated).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = false, example = true))]
    pub groups_complete: bool,
    /// Whether role assignments are complete (not omitted or truncated).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = false, example = true))]
    pub roles_complete: bool,
    /// Whether this context is complete (not truncated).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = false, example = true))]
    pub claims_complete: bool,
}

/// User's membership in an organization.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct OrgMembership {
    /// Organization identifier the user belongs to.
    #[cfg_attr(
        feature = "openapi",
        schema(min_length = 1, max_length = 58, example = "org_123")
    )]
    pub org_id: String,
}

/// User's membership in a group.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GroupMembership {
    /// Group identifier the user belongs to.
    #[cfg_attr(
        feature = "openapi",
        schema(min_length = 1, max_length = 58, example = "group_456")
    )]
    pub group_id: String,
    /// Organization that owns the group.
    #[cfg_attr(
        feature = "openapi",
        schema(min_length = 1, max_length = 58, example = "org_123")
    )]
    pub org_id: String,
    /// Group role is tenant-defined free-form string.
    #[cfg_attr(
        feature = "openapi",
        schema(min_length = 1, max_length = 58, example = "member")
    )]
    pub role: String,
}

/// Role assignment for a user.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RoleAssignment {
    /// Role identifier assigned to the subject.
    #[cfg_attr(
        feature = "openapi",
        schema(min_length = 1, max_length = 58, example = "role_reader")
    )]
    pub role_id: String,
    /// Scope attached to the role assignment.
    #[cfg_attr(feature = "openapi", schema(example = json!({ "org": { "org_id": "org_123" } })))]
    pub scope: RoleScope,
}

/// Scope of a role assignment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RoleScope {
    Global,
    Org {
        #[cfg_attr(
            feature = "openapi",
            schema(min_length = 1, max_length = 58, example = "org_123")
        )]
        org_id: String,
    },
    Group {
        #[cfg_attr(
            feature = "openapi",
            schema(min_length = 1, max_length = 58, example = "group_456")
        )]
        group_id: String,
    },
    Resource {
        #[cfg_attr(
            feature = "openapi",
            schema(min_length = 1, max_length = 58, example = "document")
        )]
        resource_type: String,
        #[cfg_attr(
            feature = "openapi",
            schema(min_length = 1, max_length = 58, example = "doc_789")
        )]
        resource_id: String,
    },
}

impl JwtContext {
    /// Construct a complete context from the full claim families.
    ///
    /// The trusted boundary calls this only after it has the entire org,
    /// group, and role sets; absence of a family must use `default()` (which
    /// is incomplete) rather than omitting a flag.
    pub fn complete(
        orgs: Vec<OrgMembership>,
        groups: Vec<GroupMembership>,
        roles: Vec<RoleAssignment>,
    ) -> Self {
        Self {
            orgs,
            groups,
            roles,
            orgs_complete: true,
            groups_complete: true,
            roles_complete: true,
            claims_complete: true,
        }
    }

    /// Returns true only when every JWT-derived claim family is complete.
    pub fn is_complete(&self) -> bool {
        self.claims_complete && self.orgs_complete && self.groups_complete && self.roles_complete
    }

    pub fn refresh_claims_complete(&mut self) {
        self.claims_complete = self.orgs_complete && self.groups_complete && self.roles_complete;
    }

    /// Check if user is a member of the specified org.
    pub fn is_org_member(&self, org_id: &str) -> bool {
        self.orgs.iter().any(|m| m.org_id == org_id)
    }

    /// Check if user is a member of the specified group.
    pub fn is_group_member(&self, group_id: &str) -> bool {
        self.groups.iter().any(|m| m.group_id == group_id)
    }

    /// Get all org ids the user belongs to.
    pub fn org_ids(&self) -> Vec<&str> {
        self.orgs.iter().map(|m| m.org_id.as_str()).collect()
    }

    /// Get all group ids the user belongs to.
    pub fn group_ids(&self) -> Vec<&str> {
        self.groups.iter().map(|m| m.group_id.as_str()).collect()
    }
}

fn deserialize_bounded_orgs<'de, D>(deserializer: D) -> Result<Vec<OrgMembership>, D::Error>
where D: serde::Deserializer<'de> {
    deserialize_bounded_vec(deserializer, 500, "orgs")
}

fn deserialize_bounded_groups<'de, D>(deserializer: D) -> Result<Vec<GroupMembership>, D::Error>
where D: serde::Deserializer<'de> {
    deserialize_bounded_vec(deserializer, 1_000, "groups")
}

fn deserialize_bounded_roles<'de, D>(deserializer: D) -> Result<Vec<RoleAssignment>, D::Error>
where D: serde::Deserializer<'de> {
    deserialize_bounded_vec(deserializer, 500, "roles")
}

fn deserialize_bounded_vec<'de, D, T>(
    deserializer: D,
    max: usize,
    field: &'static str,
) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    struct BoundedVecVisitor<T> {
        max: usize,
        field: &'static str,
        marker: std::marker::PhantomData<T>,
    }

    impl<'de, T> serde::de::Visitor<'de> for BoundedVecVisitor<T>
    where T: serde::Deserialize<'de>
    {
        type Value = Vec<T>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a bounded sequence")
        }

        fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
        where A: serde::de::SeqAccess<'de> {
            let mut values = Vec::new();
            while values.len() < self.max {
                let Some(value) = sequence.next_element()? else {
                    return Ok(values);
                };
                values.push(value);
            }

            if sequence.next_element::<IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::custom(format!(
                    "{} exceeds maximum of {} entries",
                    self.field, self.max
                )));
            }
            Ok(values)
        }
    }

    deserializer.deserialize_seq(BoundedVecVisitor {
        max,
        field,
        marker: std::marker::PhantomData,
    })
}
