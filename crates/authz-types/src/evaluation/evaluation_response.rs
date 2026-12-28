use serde::{Deserialize, Serialize};

use crate::AuthzChallenge;

/// Administrative context for one decision. Every response the local evaluator
/// returns carries one.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DecisionContext {
    /// Machine-readable reason for a refusal, such as `deny_matched`,
    /// `no_policy_allow` or `token_permission_ceiling`. Absent on an allow.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        schema(
            nullable = true,
            min_length = 1,
            max_length = 500,
            example = "deny_matched"
        )
    )]
    pub reason: Option<String>,
    /// Highest-ranked permission that allows the action, after any API-key or
    /// service-token narrowing. Absent on a refusal.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        schema(
            nullable = true,
            min_length = 1,
            max_length = 128,
            example = "doc:read"
        )
    )]
    pub effective_permission: Option<String>,

    /// Published policy version the decision was evaluated against. A process
    /// may answer from a version a few seconds older than the latest
    /// publication; compare this with the version a publish returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        schema(nullable = true, minimum = 1, example = 42)
    )]
    pub policy_version: Option<u64>,

    /// Role IDs, sorted, whose active assignments cover the resource and were
    /// considered for this decision. A candidate role did not necessarily
    /// grant anything: on an allow, `granting_roles` names the roles that
    /// did; on a refusal, every candidate was considered and none allowed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = true, max_items = 200, example = json!(["role_editor", "role_reader"])))]
    pub candidate_roles: Option<Vec<String>>,

    /// Candidate role IDs, sorted, whose own permissions or direct role
    /// actions, after any API-key or service-token narrowing, allow the
    /// action. Several roles appear when several allow it. Attribution is by
    /// permission and action; a scoped grant (`org`, `public`,
    /// `resource:<type>`) is named even if its scope condition did not hold
    /// for this resource while another candidate's grant did. Absent on a
    /// refusal, and on an allow that no candidate role's permissions grant:
    /// one from the public-read exemption or from a Cedar policy alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = true, max_items = 200, example = json!(["role_reader"])))]
    pub granting_roles: Option<Vec<String>>,

    /// The explicit deny (`not_actions`) that refused the action. Set exactly
    /// when the reason is `deny_matched`. Administrative information.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = true))]
    pub denied_by: Option<DenySource>,

    /// For step-up authentication scenarios
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        schema(
            nullable = true,
            min_length = 1,
            max_length = 128,
            example = "urn:acr:2"
        )
    )]
    pub acr_values: Option<String>,
}

/// The `not_actions` entry that refused an action. An entry refuses only
/// where its scope applies, or where the resource lacks the attribute that
/// would decide the scope.
///
/// When a permission's `not_actions` matched, `permission` names it and `role`
/// names the candidate role that carries it. When a role's own `not_actions`
/// matched, only `role` is set. Several matching denies resolve to the first
/// by sorted role ID, then by permission ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(example = json!({
        "role": "role_contractor",
        "permission": "doc:no_export",
        "action": "doc:export",
        "scope": "org"
    })))]
pub struct DenySource {
    /// Role ID whose `not_actions`, or whose permission's `not_actions`,
    /// matched.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        schema(
            nullable = true,
            min_length = 1,
            max_length = 58,
            example = "role_contractor"
        )
    )]
    pub role: Option<String>,
    /// Permission ID whose `not_actions` matched; absent for a role's own
    /// `not_actions`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        schema(
            nullable = true,
            min_length = 3,
            max_length = 128,
            example = "doc:no_export"
        )
    )]
    pub permission: Option<String>,
    /// Refused action as `{resource_type}:{action}`.
    #[cfg_attr(
        feature = "openapi",
        schema(min_length = 3, max_length = 117, example = "doc:export")
    )]
    pub action: String,
    /// Scope of the deny entry (the role's permission entry, or the role's
    /// `not_actions` entry), comma-separated when it lists several. Absent
    /// when the entry is tenant-wide.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        schema(nullable = true, min_length = 1, max_length = 6800, example = "org")
    )]
    pub scope: Option<String>,
}

/// Single authorization evaluation response.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(examples(
        json!({
            "decision": true,
            "context": {
                "effective_permission": "doc:read",
                "policy_version": 42,
                "candidate_roles": ["role_editor", "role_reader"],
                "granting_roles": ["role_reader"]
            }
        }),
        json!({
            "decision": false,
            "context": {
                "reason": "deny_matched",
                "policy_version": 42,
                "candidate_roles": ["role_contractor", "role_reader"],
                "denied_by": {
                    "role": "role_contractor",
                    "permission": "doc:no_export",
                    "action": "doc:export",
                    "scope": "org"
                }
            }
        })
    )))]
pub struct EvaluationResponse {
    /// true = allow, false = deny
    #[cfg_attr(feature = "openapi", schema(example = true))]
    pub decision: bool,

    /// Optional challenge indicating step-up is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = true))]
    pub challenge: Option<AuthzChallenge>,

    /// Additional decision context
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = true))]
    pub context: Option<DecisionContext>,
}

impl EvaluationResponse {
    pub fn allow() -> Self {
        Self {
            decision: true,
            challenge: None,
            context: None,
        }
    }

    pub fn deny() -> Self {
        Self {
            decision: false,
            challenge: None,
            context: None,
        }
    }

    pub fn deny_with_reason(reason: impl Into<String>) -> Self {
        Self {
            decision: false,
            challenge: None,
            context: Some(DecisionContext {
                reason: Some(reason.into()),
                ..DecisionContext::default()
            }),
        }
    }

    pub fn deny_with_challenge(reason: impl Into<String>, challenge: AuthzChallenge) -> Self {
        Self {
            decision: false,
            challenge: Some(challenge),
            context: Some(DecisionContext {
                reason: Some(reason.into()),
                ..DecisionContext::default()
            }),
        }
    }

    pub fn requires_step_up(&self) -> bool {
        !self.decision && self.challenge.is_some()
    }
}

/// Batch authorization evaluation response.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct BatchEvaluationResponse {
    #[cfg_attr(feature = "openapi", schema(max_items = 100))]
    pub evaluations: Vec<EvaluationResponse>,
}
