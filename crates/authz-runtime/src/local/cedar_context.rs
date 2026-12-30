use authz_cedar::{CedarEntityRef, CedarInternalContext, CedarResourceScope};
#[cfg(test)]
use authz_types::CONTEXT_INTERNAL_KEY;
use authz_types::{EvaluationRequest, ResourceSelection, SessionContext, TokenContext};
use jiff::Timestamp;
#[cfg(test)]
use serde_json::{Map, Value};

use super::{EvaluationPurpose, credential_limits::token_is_subject_credential};
use crate::{
    AuthzRuntimeError, AuthzRuntimeResult, EffectiveRoleAssignment, EvaluationRuntime,
    PermissionBits, RoleBits,
    evaluation::{epoch_seconds, token_is_expired_at},
};

#[cfg(test)]
pub(crate) fn build_internal_context_at(input: &InternalContextInput<'_>) -> Value {
    let values = internal_context_values_at(input);
    let mut authz_map = Map::new();
    authz_map.insert(
        "capacity_accounting".into(),
        Value::Bool(values.capacity_accounting),
    );
    authz_map.insert("token_present".into(), Value::Bool(values.token_present));
    authz_map.insert(
        "token_is_subject_credential".into(),
        Value::Bool(values.token_is_subject_credential),
    );
    authz_map.insert("token_valid".into(), Value::Bool(values.token_valid));
    authz_map.insert(
        "token_resource_filter_enabled".into(),
        Value::Bool(values.token_resource_filter_enabled),
    );
    authz_map.insert(
        "token_resource_filter".into(),
        Value::Array(
            values
                .token_resource_filter
                .into_iter()
                .map(internal_entity_ref_json)
                .collect(),
        ),
    );
    authz_map.insert(
        "resource_scopes".into(),
        Value::Array(
            values
                .resource_scopes
                .into_iter()
                .map(|scope| {
                    serde_json::json!({
                        "role": internal_entity_ref_json(scope.role),
                        "resource": internal_entity_ref_json(scope.resource),
                    })
                })
                .collect(),
        ),
    );
    authz_map.insert(
        "token_org_id_present".into(),
        Value::Bool(values.token_org_id.is_some()),
    );
    authz_map.insert(
        "token_org_id".into(),
        Value::String(values.token_org_id.unwrap_or_default()),
    );
    authz_map.insert(
        "token_owner_org_ids".into(),
        Value::Array(
            values
                .token_owner_org_ids
                .into_iter()
                .map(Value::String)
                .collect(),
        ),
    );
    authz_map.insert(
        "token_is_full_access".into(),
        Value::Bool(values.token_is_full_access),
    );
    authz_map.insert(
        "token_permission_ids".into(),
        Value::Array(
            values
                .token_permission_ids
                .into_iter()
                .map(Value::String)
                .collect(),
        ),
    );
    authz_map.insert(
        "token_allows_public_read".into(),
        Value::Bool(values.token_allows_public_read),
    );
    authz_map.insert(
        "session_present".into(),
        Value::Bool(values.session.present),
    );
    authz_map.insert(
        "session_acr".into(),
        Value::Number(serde_json::Number::from(values.session.acr)),
    );
    authz_map.insert(
        "session_amr".into(),
        Value::Array(values.session.amr.into_iter().map(Value::String).collect()),
    );
    authz_map.insert(
        "session_auth_age_present".into(),
        Value::Bool(values.session.auth_age_present),
    );
    authz_map.insert(
        "session_auth_age_seconds".into(),
        Value::Number(serde_json::Number::from(values.session.auth_age_seconds)),
    );
    authz_map.insert(
        "session_mfa_age_present".into(),
        Value::Bool(values.session.mfa_age_present),
    );
    authz_map.insert(
        "session_mfa_age_seconds".into(),
        Value::Number(serde_json::Number::from(values.session.mfa_age_seconds)),
    );

    Value::Object(authz_map)
}

pub(crate) fn build_cedar_internal_context_at(
    input: &InternalContextInput<'_>,
) -> AuthzRuntimeResult<CedarInternalContext> {
    let values = internal_context_values_at(input);
    let token_resource_filter = values
        .token_resource_filter
        .into_iter()
        .map(|entity| {
            CedarEntityRef::new(&entity.entity_type, &entity.id).map_err(AuthzRuntimeError::cedar)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let resource_scopes = values
        .resource_scopes
        .into_iter()
        .map(|scope| {
            Ok(CedarResourceScope {
                role: CedarEntityRef::new(&scope.role.entity_type, &scope.role.id)
                    .map_err(AuthzRuntimeError::cedar)?,
                resource: CedarEntityRef::new(&scope.resource.entity_type, &scope.resource.id)
                    .map_err(AuthzRuntimeError::cedar)?,
            })
        })
        .collect::<Result<Vec<_>, AuthzRuntimeError>>()?;

    Ok(CedarInternalContext {
        token_present: values.token_present,
        token_is_subject_credential: values.token_is_subject_credential,
        token_valid: values.token_valid,
        token_resource_filter_enabled: values.token_resource_filter_enabled,
        token_resource_filter,
        resource_scopes,
        token_org_id_present: values.token_org_id.is_some(),
        token_org_id: values.token_org_id.unwrap_or_default(),
        token_owner_org_ids: values.token_owner_org_ids,
        token_is_full_access: values.token_is_full_access,
        token_permission_ids: values.token_permission_ids,
        token_allows_public_read: values.token_allows_public_read,
        session_present: values.session.present,
        session_acr: values.session.acr,
        session_amr: values.session.amr,
        session_auth_age_present: values.session.auth_age_present,
        session_auth_age_seconds: values.session.auth_age_seconds,
        session_mfa_age_present: values.session.mfa_age_present,
        session_mfa_age_seconds: values.session.mfa_age_seconds,
        capacity_accounting: values.capacity_accounting,
    })
}

struct InternalContextValues {
    token_present: bool,
    token_is_subject_credential: bool,
    token_valid: bool,
    token_resource_filter_enabled: bool,
    token_resource_filter: Vec<InternalEntityRef>,
    resource_scopes: Vec<InternalResourceScope>,
    token_org_id: Option<String>,
    token_owner_org_ids: Vec<String>,
    token_is_full_access: bool,
    token_permission_ids: Vec<String>,
    token_allows_public_read: bool,
    session: SessionContextValues,
    capacity_accounting: bool,
}

struct InternalEntityRef {
    entity_type: String,
    id: String,
}

struct InternalResourceScope {
    role: InternalEntityRef,
    resource: InternalEntityRef,
}

/// Request-time inputs that Cedar's trusted internal context is derived from.
pub(crate) struct InternalContextInput<'a> {
    pub(crate) runtime: &'a EvaluationRuntime,
    pub(crate) request: &'a EvaluationRequest,
    /// Permissions of a narrowed key that allow an evaluated action.
    pub(crate) token_permissions: &'a PermissionBits,
    pub(crate) token_ctx: Option<&'a TokenContext>,
    pub(crate) includes_role_actions: bool,
    pub(crate) assignments: &'a [EffectiveRoleAssignment],
    pub(crate) resource_scoped_roles: &'a RoleBits,
    pub(crate) session_ctx: Option<&'a SessionContext>,
    /// The public-read exemption admits `read` here; see
    /// [`super::credential_limits::is_public_read_allowed`].
    pub(crate) is_public_read_allowed: bool,
    pub(crate) purpose: EvaluationPurpose,
    pub(crate) now: Timestamp,
}

fn internal_context_values_at(input: &InternalContextInput<'_>) -> InternalContextValues {
    let InternalContextInput {
        runtime,
        request,
        token_permissions,
        token_ctx,
        includes_role_actions,
        assignments,
        resource_scoped_roles,
        session_ctx,
        is_public_read_allowed,
        purpose,
        now,
    } = *input;
    let token_present = token_ctx.is_some();
    let token_valid = token_ctx.is_none_or(|token| !token_is_expired_at(token, now));
    let token_org_id = token_ctx.and_then(|ctx| ctx.scopes.org_id().map(ToOwned::to_owned));
    let token_owner_org_ids = token_ctx.map_or_else(Vec::new, |ctx| {
        if matches!(
            ctx.subject_binding,
            authz_types::TokenSubjectBinding::Delegated
        ) {
            ctx.scopes
                .org_id()
                .into_iter()
                .map(ToOwned::to_owned)
                .collect()
        } else {
            token_owner_org_ids_sorted(assignments, &ctx.owner_id, now)
        }
    });
    let mut token_permission_ids = Vec::new();
    token_permissions.for_each_set_bit(|index| {
        token_permission_ids.extend(runtime.permission_id(index).map(ToOwned::to_owned));
    });
    let (token_resource_filter_enabled, token_resource_filter) =
        internal_token_resource_filter(request, token_ctx);

    InternalContextValues {
        token_present,
        token_is_subject_credential: token_ctx.is_some_and(token_is_subject_credential),
        token_valid,
        token_resource_filter_enabled,
        token_resource_filter,
        resource_scopes: internal_resource_scopes(runtime, resource_scoped_roles, request),
        token_org_id,
        token_owner_org_ids,
        token_is_full_access: token_present && includes_role_actions,
        token_permission_ids,
        token_allows_public_read: token_present && is_public_read_allowed,
        session: session_context_values(session_ctx, now),
        capacity_accounting: purpose == EvaluationPurpose::CapacityAccounting,
    }
}

#[cfg(test)]
fn internal_entity_ref_json(entity: InternalEntityRef) -> Value {
    serde_json::json!({
        "__entity": {
            "type": entity.entity_type,
            "id": entity.id,
        }
    })
}

#[cfg(test)]
pub(crate) fn inject_internal_context(request: &mut EvaluationRequest, internal: Value) {
    let mut attributes = request
        .context
        .take()
        .map(|context| context.attributes)
        .unwrap_or_else(|| Value::Object(Map::new()));
    match attributes {
        Value::Object(ref mut map) => {
            map.insert(CONTEXT_INTERNAL_KEY.to_string(), internal);
        }
        _ => {
            let mut map = Map::new();
            map.insert(CONTEXT_INTERNAL_KEY.to_string(), internal);
            attributes = Value::Object(map);
        }
    }

    request.context = Some(authz_types::Context { attributes });
}

fn token_owner_org_ids_sorted(
    assignments: &[EffectiveRoleAssignment],
    owner_id: &str,
    now: Timestamp,
) -> Vec<String> {
    let mut org_ids = assignments
        .iter()
        .filter(|assignment| assignment.is_active_at(now))
        .filter(|assignment| assignment.principal_id.as_deref() == Some(owner_id))
        .filter_map(|assignment| {
            if matches!(
                assignment.scope_type.as_deref().map(crate::classify_scope),
                Some(crate::ScopeKind::Org)
            ) {
                return assignment.scope_id.clone();
            }
            None
        })
        .collect::<Vec<_>>();
    org_ids.sort();
    org_ids.dedup();
    org_ids
}

fn internal_token_resource_filter(
    request: &EvaluationRequest,
    token_ctx: Option<&TokenContext>,
) -> (bool, Vec<InternalEntityRef>) {
    let Some(token_ctx) = token_ctx else {
        return (false, Vec::new());
    };
    let Some(fine_grained) = token_ctx.scopes.fine_grained_scopes() else {
        return (false, Vec::new());
    };
    if !matches!(fine_grained.resource_selection, ResourceSelection::Selected) {
        return (false, Vec::new());
    }

    let entity_type = format!(
        "Authz::{}",
        authz_cedar::to_pascal_case(&request.resource.resource_type)
    );
    let filter = fine_grained
        .selected_ids_for(&request.resource.resource_type)
        .map(|id| InternalEntityRef {
            entity_type: entity_type.clone(),
            id: id.to_string(),
        })
        .collect();
    (true, filter)
}

/// Cedar resource-scope entries for the covering roles whose covering grant
/// names the requested resource. Entries for other resources could never
/// match `resource` in this request, so only the requested resource appears.
fn internal_resource_scopes(
    runtime: &EvaluationRuntime,
    resource_scoped_roles: &RoleBits,
    request: &EvaluationRequest,
) -> Vec<InternalResourceScope> {
    let role_ids = runtime.role_ids_sorted(resource_scoped_roles);
    if role_ids.is_empty() {
        return Vec::new();
    }
    let resource_entity_type = format!(
        "Authz::{}",
        authz_cedar::to_pascal_case(&request.resource.resource_type)
    );
    role_ids
        .into_iter()
        .map(|role_id| InternalResourceScope {
            role: InternalEntityRef {
                entity_type: "Authz::Role".to_string(),
                id: role_id,
            },
            resource: InternalEntityRef {
                entity_type: resource_entity_type.clone(),
                id: request.resource.id.clone(),
            },
        })
        .collect()
}

struct SessionContextValues {
    present: bool,
    acr: i64,
    amr: Vec<String>,
    auth_age_present: bool,
    auth_age_seconds: i64,
    mfa_age_present: bool,
    mfa_age_seconds: i64,
}

fn session_context_values(
    session_ctx: Option<&SessionContext>,
    now: Timestamp,
) -> SessionContextValues {
    let Some(session) = session_ctx else {
        return SessionContextValues {
            present: false,
            acr: 0,
            amr: Vec::new(),
            auth_age_present: false,
            auth_age_seconds: 0,
            mfa_age_present: false,
            mfa_age_seconds: 0,
        };
    };

    let now_seconds = epoch_seconds(now);
    let (auth_age_present, auth_age_seconds) = session
        .auth_time
        .and_then(|auth_time| now_seconds.checked_sub(auth_time))
        .filter(|age| *age >= 0)
        .map(|age| (true, age))
        .unwrap_or((false, 0));
    let (mfa_age_present, mfa_age_seconds) = session
        .mfa_time
        .and_then(|mfa_time| now_seconds.checked_sub(mfa_time))
        .filter(|age| *age >= 0)
        .map(|age| (true, age))
        .unwrap_or((false, 0));

    SessionContextValues {
        present: true,
        acr: session.acr as i64,
        amr: session.amr.clone(),
        auth_age_present,
        auth_age_seconds,
        mfa_age_present,
        mfa_age_seconds,
    }
}
