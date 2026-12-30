use authz_types::{EvaluationRequest, Subject, SubjectType};
use jiff::Timestamp;

use super::TrustedAuthorizationContext;
use crate::{
    EffectiveRoleAssignment, EvaluationRuntime, ParentRef, PermissionBits, RoleBits,
    ScopedPermissionBits, role_assignment_covers_resource,
};

/// Resolve the permission ceiling for a request using caller-validated context.
///
/// The request remains the source of resource and action identity, but its
/// credential-bearing fields are intentionally ignored. Callers must pass a
/// [`TrustedAuthorizationContext`] built after authenticating the JWT, session,
/// or token against their issuer or session store. The explicit subject must
/// also match the request subject identity; a mismatch fails closed.
/// Assignments that expired at `now` grant nothing, as in
/// [`crate::LocalAuthzEvaluator`].
pub fn permissions_for_request_bits(
    runtime: &EvaluationRuntime,
    assignments: &[EffectiveRoleAssignment],
    request: &EvaluationRequest,
    trusted_context: &TrustedAuthorizationContext,
    subject: &authz_types::Subject,
    subject_parents: &[ParentRef],
    now: Timestamp,
) -> ScopedPermissionBits {
    let covering = if subject.subject_type == request.subject.subject_type
        && subject.id == request.subject.id
        && trusted_context.matches_subject(subject)
    {
        covering_roles_for_request(runtime, assignments, request, subject_parents, now)
    } else {
        CoveringRoles::default()
    };
    ScopedPermissionBits {
        permissions: covering.permissions,
        candidate_roles: covering.roles,
    }
}

/// Both Cedar parents and permission bits come from these same active grants.
/// Token claims describe an earlier observation and cannot add membership.
#[derive(Default)]
pub(crate) struct CoveringRoles {
    pub(crate) permissions: PermissionBits,
    pub(crate) roles: RoleBits,
    pub(crate) resource_scoped_roles: RoleBits,
}

impl CoveringRoles {
    fn add(&mut self, runtime: &EvaluationRuntime, role_idx: usize, is_resource_scoped: bool) {
        self.roles.set(role_idx);
        if is_resource_scoped {
            self.resource_scoped_roles.set(role_idx);
        }
        if let Some(role_permissions) = runtime.role_permissions(role_idx) {
            self.permissions.union_with(role_permissions);
        }
    }
}

pub(crate) fn covering_roles_for_request(
    runtime: &EvaluationRuntime,
    assignments: &[EffectiveRoleAssignment],
    request: &EvaluationRequest,
    parents: &[ParentRef],
    now: Timestamp,
) -> CoveringRoles {
    let subject = &request.subject;
    let resource = &request.resource;
    let organization = resource_org(request);
    let mut covering = CoveringRoles::default();
    let mut has_own_assignment = false;
    for grant in assignments.iter().filter(|grant| grant.is_active_at(now)) {
        has_own_assignment |= grant.role_id == subject.id;
        if !assignment_belongs_to_subject(grant, subject, parents)
            || !role_assignment_covers_resource(
                grant,
                &resource.resource_type,
                &resource.id,
                organization,
            )
        {
            continue;
        }
        if let Some(index) = runtime.role_idx(&grant.role_id) {
            covering.add(runtime, index, assignment_is_resource_scoped(grant));
        }
    }

    // A role principal is reflexively a member of itself in Cedar. A scoped
    // role outside its grant must therefore lose all candidate permissions.
    if subject.subject_type == SubjectType::Role
        && let Some(index) = runtime.role_idx(&subject.id)
    {
        if !has_own_assignment {
            covering.add(runtime, index, false);
        } else if !covering.roles.contains(index) {
            return CoveringRoles::default();
        }
    }
    covering
}

/// Whether a covering assignment names one resource rather than a tenant or
/// organization. Callers check coverage first, so the named resource is the
/// requested one.
fn assignment_is_resource_scoped(assignment: &EffectiveRoleAssignment) -> bool {
    assignment.scope_type.as_deref().is_some_and(|scope_type| {
        matches!(
            crate::classify_scope(scope_type),
            crate::ScopeKind::Resource {
                resource_type: Some(_)
            }
        )
    })
}

fn assignment_belongs_to_subject(
    assignment: &EffectiveRoleAssignment,
    subject: &Subject,
    subject_parents: &[ParentRef],
) -> bool {
    let Some(principal_id) = assignment.principal_id.as_deref() else {
        return true;
    };
    if principal_id == subject.id {
        return true;
    }

    // A group assignment is effective for a user only when the trusted
    // subject snapshot proves that the user is a member of that exact group.
    // Other principal types, including role subjects, never inherit through
    // this compatibility path.
    matches!(subject.subject_type, SubjectType::User)
        && subject_parents
            .iter()
            .any(|parent| parent.ref_type == "group" && parent.id == principal_id)
}

pub(crate) fn resource_org(request: &EvaluationRequest) -> Option<&str> {
    request
        .resource
        .properties
        .as_ref()
        .and_then(|properties| properties.get("org_id"))
        .and_then(serde_json::Value::as_str)
}
