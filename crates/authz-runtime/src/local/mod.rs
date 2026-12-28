mod action_policy;
mod cedar_context;
mod credential_limits;
mod local_evaluator;
mod models;
mod role_membership;
mod trusted_context;

pub use action_policy::{
    ActionPolicyDecision, action_policy_decision_bits, best_permission_for_action_with_bits,
};
pub use local_evaluator::LocalAuthzEvaluator;
pub use models::{EvaluationPurpose, LocalBatchEvaluationInput, LocalEvaluationInput};
pub use role_membership::permissions_for_request_bits;
pub use trusted_context::TrustedAuthorizationContext;

#[cfg(test)]
pub(crate) use action_policy::compiled_action_resolution_for_profile;
#[cfg(test)]
pub(crate) use cedar_context::{
    InternalContextInput, build_cedar_internal_context_at, build_internal_context_at,
    inject_internal_context,
};
#[cfg(test)]
pub(crate) use local_evaluator::record_cedar_diagnostics;

#[cfg(test)]
mod local_evaluator_tests;
