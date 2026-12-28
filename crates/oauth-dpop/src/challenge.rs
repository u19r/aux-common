use crate::DpopAlgorithm;

/// Safe challenge classes shared by resource transports. No arbitrary customer
/// text is rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceChallenge {
    MissingCredentials,
    InvalidToken,
    /// `invalid_token` with a fixed `error_description` (RFC 6750 section 3).
    DescribedInvalidToken(InvalidTokenCause),
    InvalidDpopProof,
    InsufficientScope,
}

/// Causes of an `invalid_token` refusal that tell the caller nothing it does
/// not already hold, so they may be described. Unknown, revoked and otherwise
/// ended tokens stay undescribed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidTokenCause {
    /// The caller sent an ID token where an access token belongs.
    IdTokenPresented,
    /// The access token's lifetime has ended.
    Expired,
    /// The access token was issued for another resource.
    WrongAudience,
}

impl InvalidTokenCause {
    /// Text for `error_description`: no quote or backslash, so it needs no
    /// escaping inside the quoted-string.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::IdTokenPresented => {
                "This is an ID token. Send the access token from the token response."
            }
            Self::Expired => "The access token has expired.",
            Self::WrongAudience => "The access token was not issued for this resource.",
        }
    }
}

impl ResourceChallenge {
    pub fn render(self) -> String {
        let algorithms = DpopAlgorithm::supported()
            .iter()
            .map(|algorithm| algorithm.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        match self {
            Self::MissingCredentials => format!("DPoP algs=\"{algorithms}\", Bearer"),
            Self::InvalidToken => format!(
                "DPoP algs=\"{algorithms}\", error=\"invalid_token\", Bearer \
                 error=\"invalid_token\""
            ),
            Self::DescribedInvalidToken(cause) => {
                let description = cause.description();
                format!(
                    "DPoP algs=\"{algorithms}\", error=\"invalid_token\", \
                     error_description=\"{description}\", Bearer error=\"invalid_token\", \
                     error_description=\"{description}\""
                )
            }
            Self::InsufficientScope => format!(
                "DPoP algs=\"{algorithms}\", error=\"insufficient_scope\", Bearer \
                 error=\"insufficient_scope\""
            ),
            Self::InvalidDpopProof => {
                format!("DPoP algs=\"{algorithms}\", error=\"invalid_dpop_proof\", Bearer")
            }
        }
    }
}
