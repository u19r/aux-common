//! Extension data that browsers and keys add without a request: read within
//! limits, then ignored, at registration and at sign-in.

use ciborium::value::Value;

use super::{
    assertion_fixture, assertion_policy, attestation_fixture, attestation_object,
    attestation_policy, nested_array_value, sign_ceremony, verify_assertion, with_extension_data,
};
use crate::{
    AssertionInput, AssertionResult, AttestationInput, CoseAlgorithm, RegistrationResult,
    WebAuthnError, verify_none_attestation,
};

fn encode(value: &Value) -> Vec<u8> {
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(value, &mut encoded).expect("encode extension data");
    encoded
}

fn extension_map(entries: Vec<(&str, Value)>) -> Vec<u8> {
    encode(&Value::Map(
        entries
            .into_iter()
            .map(|(name, value)| (Value::Text(name.into()), value))
            .collect(),
    ))
}

fn cred_protect(level: i64) -> Vec<u8> {
    extension_map(vec![("credProtect", Value::Integer(level.into()))])
}

fn register(authenticator_data: Vec<u8>) -> Result<RegistrationResult, WebAuthnError> {
    let fixture = attestation_fixture();
    verify_none_attestation(AttestationInput {
        client_data_json: &fixture.client_data,
        attestation_object: &attestation_object("none", Vec::new(), authenticator_data),
        policy: &attestation_policy(&fixture),
    })
}

/// Signs `authenticator_data` as the key would, then verifies it.
fn sign_in(authenticator_data: &[u8]) -> Result<AssertionResult, WebAuthnError> {
    let fixture = assertion_fixture();
    verify_assertion(AssertionInput {
        client_data_json: &fixture.client_data,
        authenticator_data,
        signature: &sign_ceremony(authenticator_data, &fixture.client_data),
        credential_public_key_cose: &fixture.cose,
        credential_algorithm: CoseAlgorithm::Es256,
        credential_id: b"credential",
        previous_sign_count: 0,
        policy: &assertion_policy(&fixture),
        user_handle: None,
    })
}

#[test]
fn given_well_formed_extension_data_when_verifying_then_the_result_is_the_same_as_without_it() {
    let registration_data = attestation_fixture().authenticator_data;
    let sign_in_data = assertion_fixture().authenticator_data;
    let registered = register(registration_data.clone()).expect("registration without extensions");
    let signed_in = sign_in(&sign_in_data).expect("sign-in without extensions");
    assert_eq!(registered.public_key_cose, attestation_fixture().cose);
    let several = extension_map(vec![
        ("credBlob", Value::Bool(true)),
        ("credProtect", Value::Integer(3.into())),
        ("hmac-secret", Value::Bytes(vec![7; 80])),
        ("minPinLength", Value::Integer(4.into())),
    ]);
    let unknown = extension_map(vec![(
        "example.unknown",
        Value::Map(vec![(Value::Integer(1.into()), Value::Null)]),
    )]);
    // The bytes real keys send for `{"credProtect": 2}`.
    assert_eq!(cred_protect(2), b"\xa1\x6bcredProtect\x02");

    for extension_data in [
        cred_protect(1),
        cred_protect(2),
        cred_protect(3),
        // Not a CTAP level: the content is not interpreted.
        cred_protect(99),
        // A float in a longer form than its value needs is still canonical.
        b"\xa1\x61x\xfb\x3f\xf0\0\0\0\0\0\0".to_vec(),
        several,
        unknown,
        extension_map(Vec::new()),
    ] {
        assert_eq!(
            register(with_extension_data(&registration_data, &extension_data)),
            Ok(registered.clone()),
            "{extension_data:02x?}"
        );
        assert_eq!(
            sign_in(&with_extension_data(&sign_in_data, &extension_data)),
            Ok(signed_in.clone()),
            "{extension_data:02x?}"
        );
    }
}

#[test]
fn given_malformed_extension_data_when_verifying_then_reject() {
    let registration_data = attestation_fixture().authenticator_data;
    let sign_in_data = assertion_fixture().authenticator_data;
    let mut trailing = cred_protect(2);
    trailing.push(0);
    let mut second_map = cred_protect(2);
    second_map.extend_from_slice(&cred_protect(2));
    let complete = cred_protect(2);

    for (case, extension_data) in [
        ("flag without data", Vec::new()),
        ("truncated", complete[..complete.len() - 1].to_vec()),
        ("trailing byte", trailing),
        ("second map", second_map),
        ("not a map", encode(&Value::Array(Vec::new()))),
        (
            "key that is not text",
            encode(&Value::Map(vec![(Value::Integer(1.into()), Value::Null)])),
        ),
        (
            "duplicate extension",
            extension_map(vec![
                ("credProtect", Value::Integer(1.into())),
                ("credProtect", Value::Integer(3.into())),
            ]),
        ),
        (
            "not in canonical order",
            extension_map(vec![
                ("hmac-secret", Value::Bool(true)),
                ("credProtect", Value::Integer(2.into())),
            ]),
        ),
        (
            "duplicate key in a nested map",
            b"\xa1\x64test\xa2\x01\0\x01\0".to_vec(),
        ),
        ("tag", b"\xa1\x61x\xc1\0".to_vec()),
        ("wide integer", b"\xa1\x6bcredProtect\x18\x02".to_vec()),
        ("indefinite map", b"\xbf\x6bcredProtect\x02\xff".to_vec()),
        ("invalid UTF-8 name", vec![0xa1, 0x61, 0xff, 0x02]),
        (
            "oversized",
            extension_map(vec![("credBlob", Value::Bytes(vec![0; 1024]))]),
        ),
        (
            // The map itself is the first of four levels.
            "too deep",
            extension_map(vec![("nested", nested_array_value(4))]),
        ),
        (
            "too many values",
            extension_map(vec![("many", Value::Array(vec![Value::Null; 64]))]),
        ),
    ] {
        assert_eq!(
            register(with_extension_data(&registration_data, &extension_data)),
            Err(WebAuthnError::UnsupportedExtensions),
            "registration: {case}"
        );
        assert_eq!(
            sign_in(&with_extension_data(&sign_in_data, &extension_data)),
            Err(WebAuthnError::UnsupportedExtensions),
            "sign-in: {case}"
        );
    }
}

#[test]
fn given_extension_data_at_the_limits_when_verifying_then_accept() {
    let registration_data = attestation_fixture().authenticator_data;
    // Map header, name header and name, and a three-byte length header.
    let largest_blob = 1024 - (1 + 1 + "credBlob".len() + 3);
    let largest = extension_map(vec![("credBlob", Value::Bytes(vec![0; largest_blob]))]);
    assert_eq!(largest.len(), 1024);

    for extension_data in [
        largest,
        extension_map(vec![("nested", nested_array_value(3))]),
        // The map, its name and the array count too.
        extension_map(vec![("many", Value::Array(vec![Value::Null; 61]))]),
    ] {
        assert!(register(with_extension_data(&registration_data, &extension_data)).is_ok());
    }
}

#[test]
fn given_extension_data_without_the_flag_when_verifying_then_reject() {
    let mut registration_data = attestation_fixture().authenticator_data;
    registration_data.extend_from_slice(&cred_protect(2));
    let mut sign_in_data = assertion_fixture().authenticator_data;
    sign_in_data.extend_from_slice(&cred_protect(2));

    assert_eq!(register(registration_data), Err(WebAuthnError::Malformed));
    assert_eq!(sign_in(&sign_in_data), Err(WebAuthnError::Malformed));
}

#[test]
fn given_extension_data_changed_after_signing_when_signing_in_then_reject() {
    let fixture = assertion_fixture();
    let signed = with_extension_data(&fixture.authenticator_data, &cred_protect(2));
    let changed = with_extension_data(&fixture.authenticator_data, &cred_protect(3));

    assert_eq!(
        verify_assertion(AssertionInput {
            client_data_json: &fixture.client_data,
            authenticator_data: &changed,
            signature: &sign_ceremony(&signed, &fixture.client_data),
            credential_public_key_cose: &fixture.cose,
            credential_algorithm: CoseAlgorithm::Es256,
            credential_id: b"credential",
            previous_sign_count: 0,
            policy: &assertion_policy(&fixture),
            user_handle: None,
        }),
        Err(WebAuthnError::InvalidSignature)
    );
}

/// Random edits after the RP ID hash, where every one reaches the parsers.
fn mutate(authenticator_data: &[u8], random: &mut impl FnMut() -> usize) -> Vec<u8> {
    let mut mutated = authenticator_data.to_vec();
    for _ in 0..=random() % 3 {
        let position = 32 + random() % (mutated.len() - 32);
        match random() % 4 {
            0 => mutated[position] = random() as u8,
            1 => mutated[position] ^= 1 << (random() % 8),
            2 => mutated.insert(position, random() as u8),
            // Keeps one byte after the hash for the next edit.
            _ => mutated.truncate(position.max(33)),
        }
    }
    mutated
}

#[test]
fn given_random_edits_after_the_rp_id_hash_when_verifying_then_no_panic_and_no_smuggled_bytes() {
    let mut state = 0x5eed_u64;
    let mut random = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (state >> 33) as usize
    };
    let extension_data = extension_map(vec![
        ("credProtect", Value::Integer(2.into())),
        (
            "example.nested",
            Value::Map(vec![(Value::Integer(1.into()), Value::Null)]),
        ),
    ]);
    let registration = attestation_fixture();
    let registration_data = with_extension_data(&registration.authenticator_data, &extension_data);
    let sign_in_fixture = assertion_fixture();
    let sign_in_data = with_extension_data(&sign_in_fixture.authenticator_data, &extension_data);
    let registration_signature = sign_ceremony(&registration_data, &registration.client_data);
    let sign_in_signature = sign_ceremony(&sign_in_data, &sign_in_fixture.client_data);
    let mut accepted_registrations = 0;

    for _ in 0..128 {
        let mutated = mutate(&registration_data, &mut random);
        // Nothing signs a `none` attestation, so some edits are accepted. The
        // result then holds exactly the bytes at their place in the data.
        if let Ok(result) = register(mutated.clone()) {
            accepted_registrations += 1;
            let credential = [result.credential_id, result.public_key_cose].concat();
            let rest = mutated[55..]
                .strip_prefix(credential.as_slice())
                .expect("credential id and key as sent");
            assert_eq!(rest.is_empty(), mutated[32] & 0x80 == 0);
        }
        if mutated != registration_data {
            let statement = vec![
                ("alg", Value::Integer((-7).into())),
                ("sig", Value::Bytes(registration_signature.clone())),
            ];
            assert!(
                verify_none_attestation(AttestationInput {
                    client_data_json: &registration.client_data,
                    attestation_object: &attestation_object("packed", statement, mutated),
                    policy: &attestation_policy(&registration),
                })
                .is_err(),
                "self attestation over other data"
            );
        }

        let mutated = mutate(&sign_in_data, &mut random);
        // The key signs whatever it sent, so only the format can refuse it.
        if sign_in(&mutated).is_ok() {
            assert_eq!(mutated.len() == 37, mutated[32] & 0x80 == 0);
        }
        if mutated != sign_in_data {
            assert!(
                verify_assertion(AssertionInput {
                    client_data_json: &sign_in_fixture.client_data,
                    authenticator_data: &mutated,
                    signature: &sign_in_signature,
                    credential_public_key_cose: &sign_in_fixture.cose,
                    credential_algorithm: CoseAlgorithm::Es256,
                    credential_id: b"credential",
                    previous_sign_count: 0,
                    policy: &assertion_policy(&sign_in_fixture),
                    user_handle: None,
                })
                .is_err(),
                "assertion over other data"
            );
        }
    }
    assert!(
        accepted_registrations > 0,
        "the edits never got past the parsers"
    );
}
