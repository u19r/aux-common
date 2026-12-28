use authz_types::{Action, EvaluationRequest};

use super::TrustedAuthorizationContext;
use crate::SubjectAccessSnapshot;

/// Why a request is evaluated. Server code chooses it per evaluator call;
/// it is never part of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvaluationPurpose {
    /// Authorizes the action itself. Step-up rules apply.
    Action,
    /// Meters capacity for an action that is authorized, with step-up, where it
    /// runs. Permission and token ceilings apply; step-up rules do not.
    CapacityAccounting,
}

#[derive(Debug, Clone)]
pub struct LocalEvaluationInput<
    Tenant = String,
    SubjectAccess = SubjectAccessSnapshot,
    ResourceAccess = crate::ResourceAccessSnapshot,
> {
    pub tenant_id: Tenant,
    pub request: EvaluationRequest,
    pub trusted_context: TrustedAuthorizationContext,
    pub subject_access: SubjectAccess,
    pub resource_access: ResourceAccess,
}

pub struct LocalBatchEvaluationInput<
    'a,
    Tenant = String,
    SubjectAccess = SubjectAccessSnapshot,
    ResourceAccess = crate::ResourceAccessSnapshot,
> {
    pub tenant_id: Tenant,
    /// Invariant request fields shared by every action. `request.action` is
    /// ignored; `actions` owns the evaluated action sequence.
    pub request: EvaluationRequest,
    pub trusted_context: TrustedAuthorizationContext,
    pub actions: &'a [Action],
    pub subject_access: SubjectAccess,
    pub resource_access: ResourceAccess,
}
