use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use authz_types::{EvaluationRequest, Subject};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    AuthzRuntimeError, AuthzRuntimeResult, EffectiveRoleAssignment, ScopeKind,
    TrustedAuthorizationContext, classify_scope,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentRef {
    pub ref_type: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubjectAccessSnapshot {
    /// Tenant that owns every identity, assignment, relationship, and scope in
    /// this snapshot.
    pub tenant_id: String,
    /// Trusted subject identity and attributes loaded with the access snapshot.
    pub subject: Subject,
    pub assignments: Vec<EffectiveRoleAssignment>,
    pub subject_parents: Vec<ParentRef>,
    /// Ignored. Resource scopes derive only from the assignments that cover
    /// the requested resource; the field stays for existing callers that
    /// construct this snapshot.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub resource_scopes: HashMap<String, HashSet<String>>,
    pub fetched_at_ms: i64,
}

impl SubjectAccessSnapshot {
    pub fn active_assignments_at(&self, now: Timestamp) -> Vec<EffectiveRoleAssignment> {
        self.assignments
            .iter()
            .filter(|assignment| assignment.is_active_at(now))
            .cloned()
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceAccessSnapshot {
    /// Tenant that owns this resource and its relationship snapshot.
    pub tenant_id: String,
    pub resource_type: String,
    pub resource_id: String,
    /// Trusted resource attributes used for authorization and policy
    /// evaluation.
    ///
    /// Request-supplied resource properties are discarded during enrichment.
    /// Callers must put every resource attribute needed by a policy in this
    /// snapshot rather than relying on the lower-trust evaluation request.
    pub properties: Value,
    pub resource_parents: Vec<ParentRef>,
    pub fetched_at_ms: i64,
}

/// Bounds the age and clock skew accepted for authorization snapshots.
///
/// Snapshots contain identity, relationship, and resource attributes that are
/// security decisions. A caller must not be able to replay an old snapshot
/// indefinitely, nor make a future-dated snapshot look fresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotFreshnessPolicy {
    max_age: Duration,
    max_future_skew: Duration,
}

impl SnapshotFreshnessPolicy {
    #[must_use]
    pub const fn new(max_age: Duration, max_future_skew: Duration) -> Self {
        Self {
            max_age,
            max_future_skew,
        }
    }

    #[must_use]
    pub const fn max_age(self) -> Duration {
        self.max_age
    }

    #[must_use]
    pub const fn max_future_skew(self) -> Duration {
        self.max_future_skew
    }

    #[cfg(test)]
    pub(crate) const fn for_tests() -> Self {
        Self::new(Duration::from_secs(u64::MAX), Duration::from_secs(u64::MAX))
    }

    fn validate(
        self,
        snapshot: &'static str,
        fetched_at_ms: i64,
        now_ms: i64,
    ) -> AuthzRuntimeResult<()> {
        if fetched_at_ms <= 0 {
            return Err(AuthzRuntimeError::SnapshotTimestampInvalid { snapshot });
        }
        let now_ms = u128::try_from(now_ms).unwrap_or_default();
        let fetched_at_ms = u128::try_from(fetched_at_ms).unwrap_or_default();
        let future_skew_ms = self.max_future_skew.as_millis();
        if fetched_at_ms > now_ms.saturating_add(future_skew_ms) {
            return Err(AuthzRuntimeError::SnapshotTimestampInvalid { snapshot });
        }
        let age_ms = now_ms.saturating_sub(fetched_at_ms);
        if age_ms > self.max_age.as_millis() {
            return Err(AuthzRuntimeError::SnapshotStale { snapshot });
        }
        Ok(())
    }
}

impl Default for SnapshotFreshnessPolicy {
    fn default() -> Self {
        Self::new(Duration::from_secs(300), Duration::from_secs(30))
    }
}

#[derive(Debug, Clone)]
pub struct EnrichedCedarRequest {
    pub request: EvaluationRequest,
    pub subject_parents: Vec<ParentRef>,
    pub resource_parents: Vec<ParentRef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectParentTemplate {
    pub parents: Vec<ParentRef>,
}

pub fn build_subject_parent_template(
    assignments: &[EffectiveRoleAssignment],
    relationship_parents: &[ParentRef],
    tenant_id: &str,
) -> SubjectParentTemplate {
    let mut parents =
        Vec::with_capacity(assignments.len().saturating_add(relationship_parents.len()));

    // Role membership is not a parent fact: the evaluator derives Cedar role
    // parents from the assignments that cover each requested resource.
    for assignment in assignments {
        if let Some(scope_type) = assignment.scope_type.as_deref() {
            match classify_scope(scope_type) {
                ScopeKind::Org => {
                    if let Some(scope_id) = assignment.scope_id.as_deref() {
                        parents.push(ParentRef {
                            ref_type: "org".to_string(),
                            id: scope_id.to_string(),
                        });
                    }
                }
                ScopeKind::Tenant => {
                    parents.push(ParentRef {
                        ref_type: "tenant".to_string(),
                        id: tenant_id.to_string(),
                    });
                }
                ScopeKind::Resource { .. } | ScopeKind::Other => {}
            }
        }
    }

    parents.extend(relationship_parents.iter().cloned());
    dedupe_parents(&mut parents);
    SubjectParentTemplate { parents }
}

pub fn enrich_request_with_snapshots(
    tenant_id: &str,
    request: EvaluationRequest,
    trusted_context: &TrustedAuthorizationContext,
    subject_access: &SubjectAccessSnapshot,
    resource_access: &ResourceAccessSnapshot,
) -> AuthzRuntimeResult<EnrichedCedarRequest> {
    enrich_request_with_snapshots_at(
        tenant_id,
        request,
        trusted_context,
        subject_access,
        resource_access,
        Timestamp::now(),
        SnapshotFreshnessPolicy::default(),
    )
}

pub fn enrich_request_with_snapshots_at(
    tenant_id: &str,
    mut request: EvaluationRequest,
    trusted_context: &TrustedAuthorizationContext,
    subject_access: &SubjectAccessSnapshot,
    resource_access: &ResourceAccessSnapshot,
    now: Timestamp,
    freshness: SnapshotFreshnessPolicy,
) -> AuthzRuntimeResult<EnrichedCedarRequest> {
    if !trusted_context.matches_subject(&request.subject) {
        return Err(AuthzRuntimeError::TrustedContextSubjectMismatch);
    }
    // The wire-shaped request is not an authentication boundary. Replace all
    // credential-bearing fields before any role, session, or token-derived
    // enrichment so this helper is safe for direct callers as well as the
    // local evaluator.
    request.jwt_context = trusted_context.jwt_context().cloned();
    request.session_context = trusted_context.session_context().cloned();
    request.token_context = trusted_context.token_context().cloned();

    if subject_access.tenant_id != tenant_id || resource_access.tenant_id != tenant_id {
        return Err(AuthzRuntimeError::TenantSnapshotMismatch);
    }
    if request.subject.subject_type != subject_access.subject.subject_type
        || request.subject.id != subject_access.subject.id
    {
        return Err(AuthzRuntimeError::SubjectSnapshotMismatch);
    }
    if request.resource.resource_type != resource_access.resource_type
        || request.resource.id != resource_access.resource_id
    {
        return Err(AuthzRuntimeError::ResourceSnapshotMismatch);
    }
    let now_ms = now.as_millisecond() - i64::from(now.subsec_nanosecond() % 1_000_000 < 0);
    freshness.validate("subject", subject_access.fetched_at_ms, now_ms)?;
    freshness.validate("resource", resource_access.fetched_at_ms, now_ms)?;
    // The request carries the caller's presentation of the subject/resource.
    // Snapshot attributes are the authority for policy and scope decisions;
    // retaining request properties here would let a caller forge
    // organization or public-read state.
    let mut resource_props = resource_access.properties.clone();
    bind_resource_org(&resource_access.resource_parents, &mut resource_props)?;

    // Role parents are never taken from the snapshot. Cedar role membership
    // comes only from the evaluator's covering-role set, so a snapshot role
    // parent or a relationship whose target is a role cannot grant a role
    // that does not cover the requested resource.
    let mut subject_parents = subject_access
        .subject_parents
        .iter()
        .filter(|parent| !is_role_parent(parent))
        .cloned()
        .collect::<Vec<_>>();
    let mut resource_parents = resource_access.resource_parents.clone();

    dedupe_parents(&mut subject_parents);
    dedupe_parents(&mut resource_parents);

    request.context.get_or_insert_with(|| authz_types::Context {
        attributes: Value::Object(Map::new()),
    });
    let mut subject_props = subject_access
        .subject
        .properties
        .clone()
        .unwrap_or_else(|| Value::Object(Map::new()));
    set_subject_org_ids(&subject_parents, &resource_props, &mut subject_props);

    request.subject.properties = Some(subject_props);
    request.resource.properties = Some(resource_props);

    Ok(EnrichedCedarRequest {
        request,
        subject_parents,
        resource_parents,
    })
}

/// Parent types are canonicalized when they become Cedar entity types, so
/// compare in that form: `role`, `Role`, and `_role` all name `Authz::Role`.
fn is_role_parent(parent: &ParentRef) -> bool {
    authz_cedar::to_pascal_case(&parent.ref_type) == "Role"
}

fn is_org_parent(parent: &ParentRef) -> bool {
    parent.ref_type.eq_ignore_ascii_case("org")
}

/// Gives the resource the organization its relationships name. A resource has
/// one owning organization, so parents that disagree are refused.
fn bind_resource_org(parents: &[ParentRef], properties: &mut Value) -> AuthzRuntimeResult<()> {
    let mut org_ids = parents
        .iter()
        .filter(|parent| is_org_parent(parent))
        .map(|parent| parent.id.as_str());
    let Some(org_id) = org_ids.next() else {
        return Ok(());
    };
    if org_ids.any(|other| other != org_id) {
        return Err(AuthzRuntimeError::ConflictingResourceOrgParents);
    }
    if let Value::Object(map) = properties {
        map.insert("org_id".to_string(), Value::String(org_id.to_string()));
    }
    Ok(())
}

/// Gives the subject the organization of the requested resource, when the
/// subject belongs to it. A person can belong to any number of organizations;
/// the others cannot affect this decision, so they stay out of the policy
/// input.
fn set_subject_org_ids(parents: &[ParentRef], resource_properties: &Value, properties: &mut Value) {
    let Value::Object(map) = properties else {
        return;
    };
    let shared_org = resource_properties
        .get("org_id")
        .and_then(Value::as_str)
        .filter(|org_id| {
            parents
                .iter()
                .any(|parent| is_org_parent(parent) && parent.id == **org_id)
        });
    match shared_org {
        Some(org_id) => map.insert(
            "org_ids".to_string(),
            Value::Array(vec![Value::String(org_id.to_owned())]),
        ),
        None => map.remove("org_ids"),
    };
}

fn dedupe_parents(parents: &mut Vec<ParentRef>) {
    if parents.len() < 2 {
        return;
    }

    parents.sort_unstable_by(|left, right| {
        left.ref_type
            .cmp(&right.ref_type)
            .then(left.id.cmp(&right.id))
    });
    parents.dedup_by(|left, right| left.ref_type == right.ref_type && left.id == right.id);
}
