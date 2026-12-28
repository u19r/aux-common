use serde::{Deserialize, Serialize};

use crate::{
    Action, Context, JwtContext, MAX_BATCH_EVALUATIONS, Resource, SessionContext, Subject,
    TokenContext,
};

/// Single authorization evaluation request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(example = json!({
        "subject": { "type": "user", "id": "user_123" },
        "resource": { "type": "document", "id": "doc_456" },
        "action": { "name": "read" }
    })))]
pub struct EvaluationRequest {
    /// Principal requesting access. Use a stable identifier scoped to the
    /// subject type.
    #[cfg_attr(feature = "openapi", schema(example = json!({ "type": "user", "id": "user_123" })))]
    pub subject: Subject,
    /// Target resource for the decision. Include properties needed for scoping
    /// or policy checks.
    #[cfg_attr(feature = "openapi", schema(example = json!({ "type": "document", "id": "doc_456" })))]
    pub resource: Resource,
    /// Operation being evaluated. Must be defined for the resource type in the
    /// tenant config.
    #[cfg_attr(feature = "openapi", schema(example = json!({ "name": "read" })))]
    pub action: Action,
    /// Request-scoped context used during policy evaluation.
    ///
    /// This must be a JSON object and SHOULD match the resource type's
    /// `context_schema` (if configured). Keep it allow-listed and small; do
    /// not pass secrets or full resource payloads. Reserved keys
    /// `subject_parents`, `resource_parents`, and `_authz` are populated by
    /// Authz enrichment/internal enforcement; the API rejects requests that
    /// include them.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = true))]
    pub context: Option<Context>,
    /// JWT-derived identity context (orgs/groups/roles) used for stateless
    /// evaluation. Only supply when the caller is trusted or the JWT is
    /// validated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = true))]
    pub jwt_context: Option<JwtContext>,

    /// Authentication session context for step-up evaluation
    /// (acr/amr/timestamps).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = true))]
    pub session_context: Option<SessionContext>,

    /// API token context for API key requests; restricts permissions to token
    /// scopes. Never include the token secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = true))]
    pub token_context: Option<TokenContext>,
}

/// Batch authorization evaluation request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(example = json!({
        "evaluations": [{
            "subject": { "type": "user", "id": "user_123" },
            "resource": { "type": "document", "id": "doc_456" },
            "action": { "name": "read" }
        }]
    })))]
pub struct BatchEvaluationRequest {
    #[serde(deserialize_with = "deserialize_bounded_evaluations")]
    #[cfg_attr(feature = "openapi", schema(max_items = 100, example = json!([{
            "subject": { "type": "user", "id": "user_123" },
            "resource": { "type": "document", "id": "doc_456" },
            "action": { "name": "read" }
        }])))]
    pub evaluations: Vec<EvaluationRequest>,
    /// Optional shared subject applied to every evaluation in this batch.
    ///
    /// When present, this replaces per-item `subject` values at manager
    /// evaluation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = true))]
    pub subject_override: Option<Subject>,
    /// Optional shared token context applied to every evaluation in this batch.
    ///
    /// When present, this replaces per-item `token_context` values at manager
    /// evaluation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = true))]
    pub token_context_override: Option<TokenContext>,
}

fn deserialize_bounded_evaluations<'de, D>(
    deserializer: D,
) -> Result<Vec<EvaluationRequest>, D::Error>
where D: serde::Deserializer<'de> {
    struct Visitor;

    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Vec<EvaluationRequest>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a bounded evaluation sequence")
        }

        fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
        where A: serde::de::SeqAccess<'de> {
            let mut values = Vec::new();
            while values.len() < MAX_BATCH_EVALUATIONS {
                let Some(value) = sequence.next_element()? else {
                    return Ok(values);
                };
                values.push(value);
            }
            if sequence.next_element::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::custom(format!(
                    "evaluations exceeds maximum of {MAX_BATCH_EVALUATIONS} entries"
                )));
            }
            Ok(values)
        }
    }

    deserializer.deserialize_seq(Visitor)
}
