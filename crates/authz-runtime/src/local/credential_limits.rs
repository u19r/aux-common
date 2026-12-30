use authz_cedar::PUBLIC_READ_ACTION;
use authz_types::{EvaluationRequest, ResourceSelection, TokenContext, TokenScopeType};
use jiff::Timestamp;
use serde_json::Value;

use super::role_membership::resource_org;
use crate::{EffectiveRoleAssignment, EvaluationRuntime, PermissionBits, ResolvedPermissionBits};

/// Restrict the same subject by its own key first and the calling service
/// second. No credential may expand the permissions from the live assignments.
pub(crate) fn restrict_permissions(
    runtime: &EvaluationRuntime,
    request: &EvaluationRequest,
    assignments: &[EffectiveRoleAssignment],
    delegated: Option<&TokenContext>,
    mut permissions: PermissionBits,
    now: Timestamp,
) -> ResolvedPermissionBits {
    let credential = request.token_context.as_ref();
    if let Some(caller) = delegated
        && (token_is_subject_credential(caller)
            || !credential.is_some_and(token_is_subject_credential))
    {
        return ResolvedPermissionBits::invalid("token_owner_mismatch");
    }
    let org = token_target_org(request);
    for token in credential.into_iter().chain(delegated) {
        let resolved =
            runtime.resolve_token_permissions_for_resource_at(&permissions, token, org, now);
        if !resolved.is_valid {
            return resolved;
        }
        if token_is_subject_credential(token)
            && (token.owner_id != request.subject.id
                || request.subject.subject_type != authz_types::SubjectType::User)
        {
            return ResolvedPermissionBits::invalid("token_owner_mismatch");
        }
        if has_resource_mismatch(token, request) {
            return ResolvedPermissionBits::invalid("token_resource_scope");
        }
        if let Some(required) = token.scopes.org_id()
            && (org != Some(required)
                || (token_is_subject_credential(token)
                    && !token_owner_has_org(assignments, &token.owner_id, required, now)))
        {
            return ResolvedPermissionBits::invalid("token_org_mismatch");
        }
        permissions = resolved.permissions;
    }
    ResolvedPermissionBits::valid(permissions)
}

fn has_resource_mismatch(token_ctx: &TokenContext, request: &EvaluationRequest) -> bool {
    matches!(token_ctx.scopes.scope_type(), TokenScopeType::FineGrained)
        && token_ctx.scopes.fine_grained_scopes().is_some_and(|fine| {
            matches!(fine.resource_selection, ResourceSelection::Selected)
                && !fine
                    .selected_ids_for(&request.resource.resource_type)
                    .any(|id| id == request.resource.id)
        })
}

fn token_target_org(request: &EvaluationRequest) -> Option<&str> {
    if request.resource.resource_type == "organization" {
        Some(request.resource.id.as_str())
    } else {
        resource_org(request)
    }
}

/// What the trusted snapshot says about the resource's visibility, if anything.
pub(crate) fn resource_is_public(request: &EvaluationRequest) -> Option<bool> {
    request
        .resource
        .properties
        .as_ref()
        .and_then(|properties| properties.get("is_public"))
        .and_then(Value::as_bool)
}

/// Whether the public-read exemption admits `read` on this resource. The flag
/// comes only from the trusted resource snapshot. Under a key, the key's own
/// scopes must cover `read` on the resource type (a full-access key always
/// does); the key's organization and selected-resource filters were already
/// enforced, so the exemption never reaches past them.
pub(crate) fn is_public_read_allowed(
    runtime: &EvaluationRuntime,
    request: &EvaluationRequest,
    token_ctx: Option<&TokenContext>,
    now: Timestamp,
) -> bool {
    let resource_type = request.resource.resource_type.as_str();
    if !resource_is_public(request).unwrap_or(false) {
        return false;
    }
    let Some(descriptor) = runtime.action_descriptor(resource_type, PUBLIC_READ_ACTION) else {
        return false;
    };
    let Some(token_ctx) = token_ctx.filter(|token| !token.is_full_access()) else {
        return true;
    };
    let ceiling = runtime.token_permission_ceiling_at(token_ctx, token_target_org(request), now);
    ceiling.is_valid
        && ceiling
            .permissions
            .any_intersection(&descriptor.masks.permission_allow)
}

/// Step-up exemptions for API keys apply only to a credential bound to the
/// evaluated subject. A delegated service token authenticates the calling
/// PEP, not the subject, so the subject's own session must satisfy step-up.
pub(crate) fn token_is_subject_credential(token_ctx: &TokenContext) -> bool {
    matches!(
        token_ctx.subject_binding,
        authz_types::TokenSubjectBinding::Subject
    )
}

fn token_owner_has_org(
    assignments: &[EffectiveRoleAssignment],
    owner_id: &str,
    org_id: &str,
    now: Timestamp,
) -> bool {
    assignments.iter().any(|assignment| {
        assignment.is_active_at(now)
            && assignment.principal_id.as_deref() == Some(owner_id)
            && matches!(
                assignment.scope_type.as_deref().map(crate::classify_scope),
                Some(crate::ScopeKind::Org)
            )
            && assignment.scope_id.as_deref() == Some(org_id)
    })
}
