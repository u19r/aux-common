use std::{borrow::Borrow, sync::Arc};

use authz_cedar::{
    CedarEvaluationErrorCategory, EntityParentRef as CedarEntityParentRef,
    evaluate_batch_frame_action_with_policy_sets_error_diagnostics as evaluate_cedar_action,
    prepare_batch_frame_owned_with_registry_and_trusted_internal_context as prepare_cedar_frame,
};
use authz_types::{EvaluationResponse, MAX_BATCH_EVALUATIONS};
use jiff::Timestamp;

use super::{
    EvaluationPurpose, LocalBatchEvaluationInput, LocalEvaluationInput,
    action_policy::{ActionAttribution, BatchActionPreparation, DenyScopeFacts, complete_decision},
    cedar_context::{InternalContextInput, build_cedar_internal_context_at},
    credential_limits::{is_public_read_allowed, restrict_permissions},
    role_membership::covering_roles_for_request,
};
use crate::{
    AuthzRuntimeError, AuthzRuntimeResult, EvaluationRuntime, ParentRef, PermissionBits,
    SnapshotFreshnessPolicy, SubjectAccessSnapshot, enrich_request_with_snapshots_at,
};

#[derive(Debug, Clone)]
pub struct LocalAuthzEvaluator {
    runtime: Arc<EvaluationRuntime>,
    snapshot_freshness: SnapshotFreshnessPolicy,
}

impl LocalAuthzEvaluator {
    #[cfg(test)]
    pub(crate) fn new(runtime: EvaluationRuntime) -> Self {
        Self {
            runtime: Arc::new(runtime),
            snapshot_freshness: SnapshotFreshnessPolicy::for_tests(),
        }
    }

    pub fn from_arc(runtime: Arc<EvaluationRuntime>) -> Self {
        Self::from_arc_with_snapshot_freshness(runtime, SnapshotFreshnessPolicy::default())
    }

    pub fn from_arc_with_snapshot_freshness(
        runtime: Arc<EvaluationRuntime>,
        snapshot_freshness: SnapshotFreshnessPolicy,
    ) -> Self {
        Self {
            runtime,
            snapshot_freshness,
        }
    }

    pub fn runtime(&self) -> &EvaluationRuntime {
        &self.runtime
    }

    pub fn evaluate<Tenant, SubjectAccess, ResourceAccess>(
        &self,
        input: LocalEvaluationInput<Tenant, SubjectAccess, ResourceAccess>,
    ) -> AuthzRuntimeResult<EvaluationResponse>
    where
        Tenant: Borrow<str>,
        SubjectAccess: Borrow<SubjectAccessSnapshot>,
        ResourceAccess: Borrow<crate::ResourceAccessSnapshot>,
    {
        self.evaluate_at(input, Timestamp::now())
    }

    pub fn evaluate_at<Tenant, SubjectAccess, ResourceAccess>(
        &self,
        input: LocalEvaluationInput<Tenant, SubjectAccess, ResourceAccess>,
        now: Timestamp,
    ) -> AuthzRuntimeResult<EvaluationResponse>
    where
        Tenant: Borrow<str>,
        SubjectAccess: Borrow<SubjectAccessSnapshot>,
        ResourceAccess: Borrow<crate::ResourceAccessSnapshot>,
    {
        self.evaluate_for_purpose_at(input, EvaluationPurpose::Action, now)
    }

    /// Evaluates one request for a server-chosen purpose. The purpose is an
    /// argument rather than request data, so no wire caller can choose it.
    pub fn evaluate_for_purpose_at<Tenant, SubjectAccess, ResourceAccess>(
        &self,
        input: LocalEvaluationInput<Tenant, SubjectAccess, ResourceAccess>,
        purpose: EvaluationPurpose,
        now: Timestamp,
    ) -> AuthzRuntimeResult<EvaluationResponse>
    where
        Tenant: Borrow<str>,
        SubjectAccess: Borrow<SubjectAccessSnapshot>,
        ResourceAccess: Borrow<crate::ResourceAccessSnapshot>,
    {
        let action = input.request.action.clone();
        self.evaluate_batch_at(
            LocalBatchEvaluationInput {
                tenant_id: input.tenant_id,
                request: input.request,
                trusted_context: input.trusted_context,
                actions: std::slice::from_ref(&action),
                subject_access: input.subject_access,
                resource_access: input.resource_access,
            },
            purpose,
            now,
        )?
        .pop()
        .ok_or(AuthzRuntimeError::Cedar)
    }

    pub fn evaluate_batch_at<Tenant, SubjectAccess, ResourceAccess>(
        &self,
        input: LocalBatchEvaluationInput<'_, Tenant, SubjectAccess, ResourceAccess>,
        purpose: EvaluationPurpose,
        now: Timestamp,
    ) -> AuthzRuntimeResult<Vec<EvaluationResponse>>
    where
        Tenant: Borrow<str>,
        SubjectAccess: Borrow<SubjectAccessSnapshot>,
        ResourceAccess: Borrow<crate::ResourceAccessSnapshot>,
    {
        if input.actions.is_empty() {
            return Ok(Vec::new());
        }
        if input.actions.len() > MAX_BATCH_EVALUATIONS {
            return Err(AuthzRuntimeError::Cedar);
        }
        let tenant_id = input.tenant_id.borrow();
        let subject_access = input.subject_access.borrow();
        let resource_access = input.resource_access.borrow();
        let request = input.request;
        let mut enriched = enrich_request_with_snapshots_at(
            tenant_id,
            request,
            &input.trusted_context,
            subject_access,
            resource_access,
            now,
            self.snapshot_freshness,
        )?;
        let request = &enriched.request;
        let token_ctx = request.token_context.as_ref();
        let session_ctx = request.session_context.as_ref();
        // Every consumer filters at this evaluation's fixed time while the
        // snapshot retains ownership of the assignment strings.
        let assignments = &subject_access.assignments;
        let covering = covering_roles_for_request(
            &self.runtime,
            assignments,
            request,
            &enriched.subject_parents,
            now,
        );
        let candidate_roles = self.runtime.role_ids_sorted(&covering.roles);
        let delegated = input.trusted_context.delegated_ceiling();
        let resolved = restrict_permissions(
            &self.runtime,
            request,
            assignments,
            delegated,
            covering.permissions,
            now,
        );
        if !resolved.is_valid {
            let reason = resolved
                .invalid_reason
                .as_deref()
                .unwrap_or("Token invalid");
            let denial = complete_decision(
                EvaluationResponse::deny_with_reason(reason),
                &self.runtime,
                &candidate_roles,
            );
            return Ok(vec![denial; input.actions.len()]);
        }
        let effective_permissions = resolved.permissions;
        let includes_role_actions = token_ctx
            .into_iter()
            .chain(delegated)
            .all(|token| token.is_full_access());
        let resource_type = request.resource.resource_type.clone();
        let is_public_read_allowed = is_public_read_allowed(&self.runtime, request, token_ctx, now)
            && delegated.is_none_or(|caller| {
                is_public_read_allowed(&self.runtime, request, Some(caller), now)
            });
        let attribution = ActionAttribution {
            runtime: &self.runtime,
            resource_type: &resource_type,
            effective_permissions: &effective_permissions,
            candidate_role_bits: &covering.roles,
            candidate_roles: &candidate_roles,
            deny_scopes: DenyScopeFacts::new(request, &covering.resource_scoped_roles),
            includes_role_actions,
        };
        let action_preparation = BatchActionPreparation {
            attribution: &attribution,
            token_context: token_ctx,
            is_public_read_allowed,
            purpose,
            session_ctx,
            now,
        };
        let mut single_action = None;
        let mut multiple_actions = Vec::new();
        let prepared_actions = if input.actions.len() == 1 {
            std::slice::from_mut(
                single_action.insert(action_preparation.prepare(&input.actions[0])),
            )
        } else {
            multiple_actions.extend(
                input
                    .actions
                    .iter()
                    .map(|action| action_preparation.prepare(action)),
            );
            multiple_actions.as_mut_slice()
        };
        if prepared_actions
            .iter()
            .all(|action| action.preliminary_response.is_some())
        {
            return Ok(prepared_actions
                .iter_mut()
                .filter_map(|action| {
                    let response = action.preliminary_response.take()?;
                    Some(attribution.complete(action, response))
                })
                .collect());
        }
        let prepared_action = prepared_actions
            .iter()
            .find_map(|action| {
                (action.preliminary_response.is_none() && action.descriptor.is_some())
                    .then(|| action.action.clone())
            })
            .ok_or(AuthzRuntimeError::Cedar)?;

        // A narrowed key names only the permissions that can allow an evaluated
        // action. A full-access key and a plain session need none.
        let mut token_permissions = PermissionBits::default();
        if !includes_role_actions {
            for action in prepared_actions.iter() {
                if action.preliminary_response.is_none()
                    && let Some(descriptor) = action.descriptor
                {
                    token_permissions.union_with(&descriptor.masks.permission_allow);
                }
            }
            token_permissions.intersect_with(&effective_permissions);
        }
        let internal_ctx = build_cedar_internal_context_at(&InternalContextInput {
            runtime: &self.runtime,
            request,
            token_permissions: &token_permissions,
            token_ctx,
            includes_role_actions,
            assignments,
            resource_scoped_roles: &covering.resource_scoped_roles,
            session_ctx,
            is_public_read_allowed,
            purpose,
            now,
        })?;
        enriched.request.action = prepared_action;
        let subject_parents = cedar_subject_parent_refs(
            enriched.subject_parents,
            &candidate_roles,
            &enriched.request.subject,
        );
        let resource_parents: Vec<_> = enriched
            .resource_parents
            .into_iter()
            .map(cedar_parent)
            .collect();
        let prepared = prepare_cedar_frame(
            self.runtime.cedar_uids(),
            enriched.request,
            &subject_parents,
            &resource_parents,
            internal_ctx,
        )
        .map_err(AuthzRuntimeError::cedar)?;
        let mut responses = Vec::with_capacity(prepared_actions.len());
        for action in prepared_actions {
            if let Some(response) = action.preliminary_response.take() {
                responses.push(attribution.complete(action, response));
                continue;
            }
            let descriptor = action.descriptor.ok_or(AuthzRuntimeError::Cedar)?;
            let diagnostic_result = evaluate_cedar_action(
                &self.runtime.policy_sets,
                &prepared,
                &descriptor.cedar_action,
            )
            .map_err(AuthzRuntimeError::cedar)?;
            if !diagnostic_result.evaluation_errors.is_empty() {
                record_cedar_diagnostics(
                    &resource_type,
                    &action.action.name,
                    self.runtime.policy_version(),
                    diagnostic_result.determining_policy_count,
                    &diagnostic_result.evaluation_errors,
                );
            }
            responses.push(attribution.complete(action, diagnostic_result.response));
        }
        Ok(responses)
    }
}

pub(crate) fn record_cedar_diagnostics(
    resource_type: &str,
    action: &str,
    policy_version: u64,
    determining_policy_count: usize,
    errors: &[CedarEvaluationErrorCategory],
) {
    tracing::warn!(
        resource_type,
        action,
        policy_version,
        determining_policy_count,
        evaluation_error_count = errors.len(),
        evaluation_error_categories = ?errors,
        "Cedar policy evaluation completed with skipped policy errors"
    );
    for category in errors {
        metrics_facade::counter!(
            metrics_facade::CounterMetric::AuthzCedarEvaluationErrorsTotal,
            "category" => category.as_str(),
        )
        .increment(1);
    }
}

fn cedar_parent(parent: ParentRef) -> CedarEntityParentRef {
    CedarEntityParentRef {
        parent_type: parent.ref_type,
        parent_id: parent.id,
    }
}

/// Cedar principal parents: the enriched non-role parents plus exactly the
/// covering roles. Enrichment never contributes role parents, so a snapshot
/// role, relationship target, or token claim cannot
/// make the principal `in` that role. A role principal is already `in`
/// itself, so it is not its own parent.
fn cedar_subject_parent_refs(
    parents: Vec<ParentRef>,
    covering_role_ids: &[String],
    subject: &authz_types::Subject,
) -> Vec<CedarEntityParentRef> {
    let is_role_subject = matches!(subject.subject_type, authz_types::SubjectType::Role);
    let mut refs = Vec::with_capacity(parents.len() + covering_role_ids.len());
    refs.extend(parents.into_iter().map(cedar_parent));
    refs.extend(
        covering_role_ids
            .iter()
            .filter(|role_id| !(is_role_subject && **role_id == subject.id))
            .map(|role_id| CedarEntityParentRef {
                parent_type: "role".to_string(),
                parent_id: role_id.clone(),
            }),
    );
    refs
}
