use crate::{InvalidTokenCause, ResourceChallenge};

#[test]
fn given_described_invalid_token_when_rendered_then_dpop_and_bearer_carry_the_description() {
    for (cause, description) in [
        (
            InvalidTokenCause::IdTokenPresented,
            "This is an ID token. Send the access token from the token response.",
        ),
        (InvalidTokenCause::Expired, "The access token has expired."),
        (
            InvalidTokenCause::WrongAudience,
            "The access token was not issued for this resource.",
        ),
    ] {
        let rendered = ResourceChallenge::DescribedInvalidToken(cause).render();
        let (dpop, bearer) = rendered.split_once(", Bearer").expect("both schemes");
        assert!(dpop.starts_with("DPoP algs=\""), "{rendered}");
        for part in [dpop, bearer] {
            assert!(part.contains("error=\"invalid_token\""), "{rendered}");
            assert!(
                part.contains(&format!("error_description=\"{description}\"")),
                "{rendered}"
            );
        }
    }
    assert!(
        !ResourceChallenge::InvalidToken
            .render()
            .contains("error_description")
    );
}
