use authz_cedar::PUBLIC_READ_ACTION;
use authz_types::{
    Action, DecisionContext, DenySource, EvaluationRequest, EvaluationResponse, Role, Scope,
    SessionContext, TokenContext,
};
use jiff::Timestamp;
use serde_json::Value;

use super::{
    EvaluationPurpose,
    credential_limits::{resource_is_public, token_is_subject_credential},
    role_membership::resource_org,
};
use crate::{
    EvaluationRuntime, PermissionBits, RoleBits, StepUpEvaluator, StepUpResult,
    evaluation::{CompiledActionDescriptor, epoch_seconds},
};

/// Fills the context every evaluator response carries, whatever decided it:
/// the published policy version and the candidate roles (D-141, D-342).
pub(crate) fn complete_decision(
    mut response: EvaluationResponse,
    runtime: &EvaluationRuntime,
    candidate_roles: &[String],
) -> EvaluationResponse {
    let context = response
        .context
        .get_or_insert_with(DecisionContext::default);
    context.policy_version = Some(runtime.policy_version());
    context.candidate_roles = Some(candidate_roles.to_vec());
    response
}

/// One frame's evaluated authority, which every action's response reports.
pub(crate) struct ActionAttribution<'a> {
    pub(crate) runtime: &'a EvaluationRuntime,
    pub(crate) resource_type: &'a str,
    pub(crate) effective_permissions: &'a PermissionBits,
    pub(crate) candidate_role_bits: &'a RoleBits,
    pub(crate) candidate_roles: &'a [String],
    pub(crate) deny_scopes: DenyScopeFacts<'a>,
    /// Role-level `actions` grant only when no key narrows the subject's own
    /// authority; a key's ceiling is expressed in permissions.
    pub(crate) includes_role_actions: bool,
}

/// The facts of one request that decide where a deny applies.
///
/// A fact that the resource does not carry counts for the deny: what cannot be
/// ruled out is refused. The guards of generated `forbid` policies apply the
/// same rule.
#[derive(Clone, Copy)]
pub(crate) struct DenyScopeFacts<'a> {
    may_share_org: bool,
    may_be_public: bool,
    /// Covering roles whose covering grant names this exact resource.
    resource_scoped_roles: &'a RoleBits,
}

impl<'a> DenyScopeFacts<'a> {
    pub(crate) fn new(request: &EvaluationRequest, resource_scoped_roles: &'a RoleBits) -> Self {
        let subject_orgs = request
            .subject
            .properties
            .as_ref()
            .and_then(|properties| properties.get("org_ids"))
            .and_then(Value::as_array);
        Self {
            may_share_org: resource_org(request).is_none_or(|resource_org| {
                subject_orgs.is_some_and(|org_ids| {
                    org_ids.iter().any(|id| id.as_str() == Some(resource_org))
                })
            }),
            may_be_public: resource_is_public(request).unwrap_or(true),
            resource_scoped_roles,
        }
    }

    /// Whether an entry of the role applies to the requested resource.
    fn covers(self, scopes: &[Scope], role_idx: usize) -> bool {
        let is_resource_scoped = self.resource_scoped_roles.contains(role_idx);
        scopes.iter().any(|scope| match scope {
            Scope::Tenant => true,
            Scope::Org => self.may_share_org || is_resource_scoped,
            Scope::Public => self.may_be_public,
            Scope::Resource { .. } => is_resource_scoped,
        })
    }
}

pub(crate) struct BatchActionPreparation<'runtime, 'request> {
    pub(crate) attribution: &'request ActionAttribution<'runtime>,
    pub(crate) token_context: Option<&'request TokenContext>,
    pub(crate) is_public_read_allowed: bool,
    pub(crate) purpose: EvaluationPurpose,
    pub(crate) session_ctx: Option<&'request SessionContext>,
    pub(crate) now: Timestamp,
}

impl<'runtime, 'request> BatchActionPreparation<'runtime, 'request> {
    pub(crate) fn prepare<'action>(
        &self,
        action: &'action Action,
    ) -> PreparedBatchAction<'action, 'runtime> {
        let attribution = self.attribution;
        let descriptor = attribution
            .runtime
            .action_descriptor(attribution.resource_type, &action.name);
        let denied_by =
            descriptor.and_then(|descriptor| attribution.deny_source(descriptor, &action.name));
        let is_granted = descriptor.is_some_and(|descriptor| {
            has_policy_allow(
                descriptor,
                attribution.effective_permissions,
                attribution.candidate_role_bits,
                attribution.includes_role_actions,
            )
        });
        let is_public_read = self.is_public_read_allowed && action.name == PUBLIC_READ_ACTION;
        let preliminary_response = if denied_by.is_some() {
            // A deny is final, so step-up could not change the answer.
            Some(EvaluationResponse::deny_with_reason("deny_matched"))
        } else if is_granted || is_public_read {
            self.step_up_response(&action.name)
        } else if self.token_context.is_some() {
            Some(EvaluationResponse::deny_with_reason(
                "token_permission_ceiling",
            ))
        } else {
            Some(EvaluationResponse::deny_with_reason("no_policy_allow"))
        };
        PreparedBatchAction {
            action,
            descriptor,
            is_granted,
            denied_by,
            preliminary_response,
        }
    }

    /// Holds an allowed action behind the tenant's step-up rule. Capacity
    /// accounting meters an action that is authorized, with step-up, where it
    /// runs, so the rule does not apply to it (LIMITS-STEPUP-1).
    fn step_up_response(&self, action: &str) -> Option<EvaluationResponse> {
        if self.purpose == EvaluationPurpose::CapacityAccounting {
            return None;
        }
        let config = &self.attribution.runtime.config;
        let step_up = StepUpEvaluator::new(
            &config.step_up_rules,
            &config.step_up_config,
            config.default_step_up_rule.as_deref(),
        );
        match step_up.evaluate_at(
            self.attribution.resource_type,
            action,
            self.session_ctx,
            self.token_context.is_some_and(token_is_subject_credential),
            epoch_seconds(self.now),
        ) {
            StepUpResult::Satisfied => None,
            StepUpResult::ChallengeRequired(challenge) => {
                let reason = format!("step_up:{}", challenge.challenge_type.as_str());
                Some(EvaluationResponse::deny_with_challenge(reason, challenge))
            }
        }
    }
}

impl ActionAttribution<'_> {
    /// Completes one action's response with its attribution: the granting
    /// roles on an allow the candidates' permissions decided, the explicit
    /// deny on a refusal one decided, and the context every response carries.
    pub(crate) fn complete(
        &self,
        prepared: &mut PreparedBatchAction<'_, '_>,
        mut response: EvaluationResponse,
    ) -> EvaluationResponse {
        if let Some(descriptor) = prepared.descriptor {
            if response.decision {
                let context = response
                    .context
                    .get_or_insert_with(DecisionContext::default);
                context.effective_permission = best_permission_for_descriptor(
                    self.runtime,
                    descriptor,
                    self.effective_permissions,
                );
                if prepared.is_granted {
                    context.granting_roles = self.granting_roles(descriptor);
                }
            } else if let Some(context) = response.context.as_mut() {
                context.denied_by = prepared.denied_by.take();
            }
        }
        complete_decision(response, self.runtime, self.candidate_roles)
    }

    /// Candidate roles whose own permissions, narrowed by any key, or whose
    /// direct role actions allow the action. A key narrows each permission
    /// independently, so a role's narrowed permissions are exactly its
    /// permissions within the effective set.
    fn granting_roles(&self, descriptor: &CompiledActionDescriptor) -> Option<Vec<String>> {
        let mut granting_permissions = descriptor.masks.permission_allow;
        granting_permissions.intersect_with(self.effective_permissions);
        let mut roles = Vec::new();
        self.candidate_role_bits.for_each_set_bit(|role_idx| {
            let grants_by_permission = self
                .runtime
                .role_permissions(role_idx)
                .is_some_and(|permissions| permissions.any_intersection(&granting_permissions));
            let grants_by_action =
                self.includes_role_actions && descriptor.masks.role_allow.contains(role_idx);
            if (grants_by_permission || grants_by_action)
                && let Some(role_id) = self.runtime.role_id(role_idx)
            {
                roles.push(role_id.to_owned());
            }
        });
        roles.sort_unstable();
        (!roles.is_empty()).then_some(roles)
    }

    /// The `not_actions` entry that refuses the action on this resource,
    /// whatever a key names: permission denies first, then role denies. Among
    /// several, the first by role ID, then permission ID.
    fn deny_source(
        &self,
        descriptor: &CompiledActionDescriptor,
        action: &str,
    ) -> Option<DenySource> {
        let masks = &descriptor.masks;
        if !self.candidate_role_bits.any_intersection(&masks.role_deny) {
            return None;
        }
        // `candidate_roles` is sorted by role ID.
        let denying_roles = || {
            self.candidate_roles.iter().filter_map(move |role_id| {
                let role_idx = self.runtime.role_idx(role_id)?;
                if !masks.role_deny.contains(role_idx) {
                    return None;
                }
                Some((role_idx, self.runtime.config.roles.get(role_idx)?))
            })
        };
        let source = |role: &Role, permission: Option<&str>, scopes: &[Scope]| DenySource {
            role: Some(role.id.clone()),
            permission: permission.map(str::to_owned),
            action: format!("{}:{action}", self.resource_type),
            scope: scope_text(scopes),
        };
        denying_roles()
            .find_map(|(role_idx, role)| {
                let entry = role
                    .permissions
                    .iter()
                    .filter(|entry| {
                        self.runtime
                            .permission_idx(entry.permission_id.as_str())
                            .is_some_and(|index| masks.permission_deny.contains(index))
                            && self.deny_scopes.covers(&entry.scopes, role_idx)
                    })
                    .min_by_key(|entry| entry.permission_id.as_str())?;
                Some(source(
                    role,
                    Some(entry.permission_id.as_str()),
                    &entry.scopes,
                ))
            })
            .or_else(|| {
                denying_roles().find_map(|(role_idx, role)| {
                    let entry = role.not_actions.iter().find(|entry| {
                        entry.resource_type == self.resource_type
                            && entry.action_name == action
                            && self.deny_scopes.covers(&entry.scopes, role_idx)
                    })?;
                    Some(source(role, None, &entry.scopes))
                })
            })
    }
}

/// A deny entry's scopes as written in configuration, or nothing for a
/// tenant-wide entry.
fn scope_text(scopes: &[Scope]) -> Option<String> {
    if scopes.iter().all(|scope| matches!(scope, Scope::Tenant)) {
        return None;
    }
    Some(
        scopes
            .iter()
            .map(Scope::storage_key)
            .collect::<Vec<_>>()
            .join(","),
    )
}

pub(crate) struct PreparedBatchAction<'action, 'runtime> {
    pub(crate) action: &'action Action,
    pub(crate) descriptor: Option<&'runtime CompiledActionDescriptor>,
    /// The candidates' permissions or direct role actions allow the action.
    is_granted: bool,
    /// The explicit deny that covers the resource.
    denied_by: Option<DenySource>,
    pub(crate) preliminary_response: Option<EvaluationResponse>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionPolicyDecision {
    DenyMatched,
    AllowMatched,
    NoPolicyAllow,
}

/// What the roles' permissions and actions say about an action, without the
/// facts of a resource. A deny therefore counts whatever its scope.
pub fn action_policy_decision_bits(
    runtime: &EvaluationRuntime,
    resource_type: &str,
    action: &str,
    permissions: &PermissionBits,
    candidate_roles: &RoleBits,
    include_role_actions: bool,
) -> ActionPolicyDecision {
    let Some(descriptor) = runtime.action_descriptor(resource_type, action) else {
        return ActionPolicyDecision::NoPolicyAllow;
    };
    action_policy_decision_for_descriptor(
        descriptor,
        permissions,
        candidate_roles,
        include_role_actions,
    )
}

fn action_policy_decision_for_descriptor(
    descriptor: &CompiledActionDescriptor,
    permissions: &PermissionBits,
    candidate_roles: &RoleBits,
    include_role_actions: bool,
) -> ActionPolicyDecision {
    // Denies come from the covering roles, never from `permissions`, which a
    // key may have narrowed.
    if candidate_roles.any_intersection(&descriptor.masks.role_deny) {
        return ActionPolicyDecision::DenyMatched;
    }
    if has_policy_allow(
        descriptor,
        permissions,
        candidate_roles,
        include_role_actions,
    ) {
        return ActionPolicyDecision::AllowMatched;
    }
    ActionPolicyDecision::NoPolicyAllow
}

fn has_policy_allow(
    descriptor: &CompiledActionDescriptor,
    permissions: &PermissionBits,
    candidate_roles: &RoleBits,
    include_role_actions: bool,
) -> bool {
    permissions.any_intersection(&descriptor.masks.permission_allow)
        || (include_role_actions && candidate_roles.any_intersection(&descriptor.masks.role_allow))
}

pub fn best_permission_for_action_with_bits(
    runtime: &EvaluationRuntime,
    resource_type: &str,
    action: &str,
    permissions: &PermissionBits,
) -> Option<String> {
    let descriptor = runtime.action_descriptor(resource_type, action)?;
    best_permission_for_descriptor(runtime, descriptor, permissions)
}

fn best_permission_for_descriptor(
    runtime: &EvaluationRuntime,
    descriptor: &CompiledActionDescriptor,
    permissions: &PermissionBits,
) -> Option<String> {
    descriptor
        .best_permission_candidates
        .iter()
        .find(|index| permissions.contains(**index))
        .and_then(|index| runtime.permission_id(*index))
        .map(ToString::to_string)
}

#[cfg(test)]
pub(crate) fn compiled_action_resolution_for_profile(
    runtime: &EvaluationRuntime,
    resource_type: &str,
    action: &str,
    permissions: &PermissionBits,
    candidate_roles: &RoleBits,
) -> (ActionPolicyDecision, Option<String>) {
    let Some(descriptor) = runtime.action_descriptor(resource_type, action) else {
        return (ActionPolicyDecision::NoPolicyAllow, None);
    };
    (
        action_policy_decision_for_descriptor(descriptor, permissions, candidate_roles, true),
        best_permission_for_descriptor(runtime, descriptor, permissions),
    )
}
