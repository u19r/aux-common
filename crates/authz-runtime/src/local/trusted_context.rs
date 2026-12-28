use authz_types::{JwtContext, SessionContext, Subject, SubjectType, TokenContext};

/// Authentication and authorization state that has already been validated by
/// the application boundary.
///
/// `EvaluationRequest` is a wire-shaped value and its JWT, session, and token
/// fields are caller-owned. They must never be used as proof of identity or
/// authentication by this storage-free runtime. The application that verifies
/// those credentials constructs this separate value and passes it alongside
/// the request. Keeping the fields private prevents accidental mutation after
/// the trusted boundary; the constructor name makes the provenance obligation
/// explicit for integrations.
#[derive(Debug, Clone, Default)]
pub struct TrustedAuthorizationContext {
    trusted_subject: Option<TrustedSubject>,
    jwt_context: Option<JwtContext>,
    session_context: Option<SessionContext>,
    token_context: Option<TokenContext>,
    delegated_ceiling: Option<Box<TokenContext>>,
}

#[derive(Debug, Clone)]
struct TrustedSubject {
    subject_type: SubjectType,
    id: String,
}

impl TrustedAuthorizationContext {
    /// Construct context for a subject whose credentials the caller has
    /// already authenticated and validated against its issuer/session store.
    /// The subject identity is retained and checked before any trusted
    /// credential is used, preventing a caller from pairing one principal's
    /// validated claims or token with another principal's request.
    ///
    /// This crate intentionally does not know issuer keys, session storage, or
    /// service-token policy, so it cannot perform that validation itself.
    #[must_use]
    pub fn from_validated_parts(
        subject: &Subject,
        jwt_context: Option<JwtContext>,
        session_context: Option<SessionContext>,
        token_context: Option<TokenContext>,
    ) -> Self {
        Self {
            trusted_subject: Some(TrustedSubject {
                subject_type: subject.subject_type.clone(),
                id: subject.id.clone(),
            }),
            jwt_context,
            session_context,
            token_context,
            delegated_ceiling: None,
        }
    }

    /// Also restrict this subject's credential by the calling service's
    /// verified authority. Both restrictions apply to the same decision.
    #[must_use]
    pub fn with_delegated_ceiling(mut self, caller: Option<&TokenContext>) -> Self {
        self.delegated_ceiling = caller.map(|token| Box::new(token.clone()));
        self
    }

    pub(crate) fn delegated_ceiling(&self) -> Option<&TokenContext> {
        self.delegated_ceiling.as_deref()
    }

    pub(crate) fn matches_subject(&self, subject: &Subject) -> bool {
        self.trusted_subject.as_ref().is_none_or(|trusted| {
            trusted.subject_type == subject.subject_type && trusted.id == subject.id
        })
    }

    pub(crate) fn jwt_context(&self) -> Option<&JwtContext> {
        self.jwt_context.as_ref()
    }

    pub(crate) fn session_context(&self) -> Option<&SessionContext> {
        self.session_context.as_ref()
    }

    pub(crate) fn token_context(&self) -> Option<&TokenContext> {
        self.token_context.as_ref()
    }
}
