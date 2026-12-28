use super::verify_none_attestation;
use crate::{
    AttestationInput, CrossOriginPolicy, RpPolicy, UserVerification, WebAuthnError,
    assertion::{
        CHALLENGE_B64, attestation_fixture, attestation_object, attestation_policy,
        nested_array_value, sign_ceremony, with_extension_data,
    },
};

#[test]
fn given_valid_none_attestation_when_verifying_then_return_credential_material() {
    let fixture = attestation_fixture();
    let policy = attestation_policy(&fixture);

    let result = verify_none_attestation(AttestationInput {
        client_data_json: &fixture.client_data,
        attestation_object: &fixture.attestation_object,
        policy: &policy,
    })
    .expect("valid none attestation");

    assert_eq!(result.credential_id, b"credential");
    assert_eq!(result.public_key.algorithm(), crate::CoseAlgorithm::Es256);
    assert_eq!(result.public_key_cose, fixture.cose);
}

#[test]
fn given_backup_flags_when_registering_then_the_result_reports_them() {
    let fixture = attestation_fixture();
    let policy = attestation_policy(&fixture);
    let register = |backup_flags: u8| {
        let mut authenticator_data = fixture.authenticator_data.clone();
        authenticator_data[32] |= backup_flags;
        verify_none_attestation(AttestationInput {
            client_data_json: &fixture.client_data,
            attestation_object: &attestation_object("none", Vec::new(), authenticator_data),
            policy: &policy,
        })
        .map(|result| (result.backup_eligible, result.backup_state))
    };

    assert_eq!(register(0), Ok((false, false)));
    assert_eq!(register(0x08), Ok((true, false)));
    assert_eq!(register(0x18), Ok((true, true)));
    assert_eq!(register(0x10), Err(WebAuthnError::Malformed));
}

#[test]
fn given_attestation_with_unknown_root_member_when_verifying_then_reject() {
    use ciborium::value::Value;

    let fixture = attestation_fixture();
    let mut value: Value =
        ciborium::de::from_reader(fixture.attestation_object.as_slice()).expect("decode fixture");
    let Value::Map(entries) = &mut value else {
        panic!("fixture root must be a map");
    };
    entries.insert(2, (Value::Text("unknown".into()), Value::Null));
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(&value, &mut encoded).expect("encode unknown-member fixture");
    let policy = attestation_policy(&fixture);

    assert!(matches!(
        verify_none_attestation(AttestationInput {
            client_data_json: &fixture.client_data,
            attestation_object: &encoded,
            policy: &policy,
        }),
        Err(WebAuthnError::Malformed)
    ));
}

#[test]
fn given_duplicate_attestation_root_member_when_verifying_then_reject() {
    use ciborium::value::Value;

    let fixture = attestation_fixture();
    let value: Value =
        ciborium::de::from_reader(fixture.attestation_object.as_slice()).expect("decode fixture");
    let Value::Map(mut entries) = value else {
        panic!("fixture root must be a map");
    };
    entries.push((Value::Text("fmt".into()), Value::Text("none".into())));
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut encoded)
        .expect("encode duplicate-member fixture");
    let policy = attestation_policy(&fixture);

    assert!(matches!(
        verify_none_attestation(AttestationInput {
            client_data_json: &fixture.client_data,
            attestation_object: &encoded,
            policy: &policy,
        }),
        Err(WebAuthnError::Malformed)
    ));
}

#[test]
fn given_attestation_with_trailing_cbor_when_verifying_then_reject() {
    let fixture = attestation_fixture();
    let mut encoded = fixture.attestation_object.clone();
    encoded.push(0);
    let policy = attestation_policy(&fixture);

    assert!(matches!(
        verify_none_attestation(AttestationInput {
            client_data_json: &fixture.client_data,
            attestation_object: &encoded,
            policy: &policy,
        }),
        Err(WebAuthnError::Malformed)
    ));
}

#[test]
fn given_deeply_nested_attestation_cbor_when_verifying_then_reject() {
    let fixture = attestation_fixture();
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(&nested_array_value(20), &mut encoded)
        .expect("encode nested attestation");
    let policy = attestation_policy(&fixture);

    assert!(matches!(
        verify_none_attestation(AttestationInput {
            client_data_json: &fixture.client_data,
            attestation_object: &encoded,
            policy: &policy,
        }),
        Err(WebAuthnError::Malformed)
    ));
}

#[test]
fn given_attestation_without_required_user_verification_when_verifying_then_reject() {
    let fixture = attestation_fixture();
    let policy = RpPolicy::try_new(
        CHALLENGE_B64,
        "https://example.test",
        fixture.rp_id_hash,
        UserVerification::Required,
        CrossOriginPolicy::Disallowed,
    )
    .expect("valid policy");

    assert!(matches!(
        verify_none_attestation(AttestationInput {
            client_data_json: &fixture.client_data,
            attestation_object: &fixture.attestation_object,
            policy: &policy,
        }),
        Err(WebAuthnError::UserVerificationRequired)
    ));
}

/// Registers with a `packed` statement over the fixture's authenticator data.
fn register_packed(
    statement: Vec<(&str, ciborium::value::Value)>,
    authenticator_data: Vec<u8>,
) -> Result<crate::RegistrationResult, WebAuthnError> {
    let fixture = attestation_fixture();
    verify_none_attestation(AttestationInput {
        client_data_json: &fixture.client_data,
        attestation_object: &attestation_object("packed", statement, authenticator_data),
        policy: &attestation_policy(&fixture),
    })
}

/// Chromium and Firefox pass a self attestation through although `none` was
/// asked for (WebAuthn L3 section 5.1.3).
#[test]
fn given_self_attestation_when_registering_then_the_signed_key_is_accepted() {
    use ciborium::value::Value;

    let fixture = attestation_fixture();
    let extended = with_extension_data(&fixture.authenticator_data, b"\xa1\x6bcredProtect\x02");
    for authenticator_data in [fixture.authenticator_data.clone(), extended] {
        let signature = sign_ceremony(&authenticator_data, &fixture.client_data);
        let result = register_packed(
            vec![
                ("alg", Value::Integer((-7).into())),
                ("sig", Value::Bytes(signature)),
            ],
            authenticator_data,
        )
        .expect("self attestation");

        assert_eq!(result.public_key_cose, fixture.cose);
    }
}

#[test]
fn given_self_attestation_that_does_not_verify_when_registering_then_reject() {
    use ciborium::value::Value;

    let fixture = attestation_fixture();
    let signature = sign_ceremony(&fixture.authenticator_data, &fixture.client_data);
    let other_client_data = sign_ceremony(&fixture.authenticator_data, b"{}");
    let register = |algorithm: i64, signature: Vec<u8>| {
        register_packed(
            vec![
                ("alg", Value::Integer(algorithm.into())),
                ("sig", Value::Bytes(signature)),
            ],
            fixture.authenticator_data.clone(),
        )
    };

    assert_eq!(
        register(-7, other_client_data),
        Err(WebAuthnError::InvalidSignature)
    );
    assert_eq!(
        register(-7, Vec::new()),
        Err(WebAuthnError::InvalidSignature)
    );
    assert_eq!(register(-7, vec![0; 513]), Err(WebAuthnError::Malformed));
    assert_eq!(
        register(-8, signature.clone()),
        Err(WebAuthnError::Malformed),
        "the statement names another algorithm than the key"
    );
    assert_eq!(
        register(-37, signature),
        Err(WebAuthnError::UnsupportedAttestation)
    );
}

#[test]
fn given_packed_statement_with_certificates_when_registering_then_reject() {
    use ciborium::value::Value;

    let fixture = attestation_fixture();
    let signature = sign_ceremony(&fixture.authenticator_data, &fixture.client_data);

    assert_eq!(
        register_packed(
            vec![
                ("alg", Value::Integer((-7).into())),
                ("sig", Value::Bytes(signature)),
                ("x5c", Value::Array(vec![Value::Bytes(vec![0x30])])),
            ],
            fixture.authenticator_data,
        ),
        Err(WebAuthnError::UnsupportedAttestation)
    );
}
