use jiff::Timestamp;

use crate::SessionContext;

#[test]
fn future_auth_and_mfa_timestamps_are_not_recent() {
    let session = SessionContext::with_mfa(1_001, 1_001, "otp");

    assert!(!session.is_auth_recent_at(1_000, 300));
    assert!(!session.is_mfa_recent_at(1_000, 300));
}

#[test]
fn recency_at_exact_boundary_is_accepted() {
    let session = SessionContext::with_mfa(700, 700, "otp");

    assert!(session.is_auth_recent_at(1_000, 300));
    assert!(session.is_mfa_recent_at(1_000, 300));
}

#[test]
fn saml_expiry_is_sent_as_rfc3339_millis_and_read_back_at_millisecond_precision() {
    let session = SessionContext {
        saml_authenticated: true,
        saml_expires_at: Some(Timestamp::from_millisecond(1_767_323_045_678).expect("instant")),
        ..SessionContext::default()
    };

    let wire = serde_json::to_value(&session).expect("serialize");
    assert_eq!(wire["saml_expires_at"], "2026-01-02T03:04:05.678Z");

    let read: SessionContext = serde_json::from_value(serde_json::json!({
        "acr": "none",
        "saml_expires_at": "2026-01-02T04:04:05.678901+01:00"
    }))
    .expect("deserialize");
    assert_eq!(read.saml_expires_at, session.saml_expires_at);
}

#[test]
fn saml_expiry_as_epoch_seconds_is_refused() {
    let read = serde_json::from_value::<SessionContext>(serde_json::json!({
        "acr": "none",
        "saml_expires_at": 1_739_614_900
    }));
    assert!(read.is_err());
}
