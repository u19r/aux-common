use aws_lc_rs::{
    rand::SystemRandom,
    signature::{KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair, RsaPublicKeyComponents},
};
use ciborium::value::Value;
use ed25519_dalek::Signer as _;
use sha2::{Digest as _, Sha256};

use crate::{
    AssertionInput, AttestationInput, CoseAlgorithm, CosePublicKey, WebAuthnError,
    assertion::{
        assertion_fixture, assertion_policy, attestation_fixture, attestation_object,
        attestation_policy, sign_ceremony,
    },
    parse_cose_key, verify_assertion, verify_none_attestation,
};

const CLIENT_DATA: &[u8] = br#"{"origin":"https://example.test","crossOrigin":false,"challenge":"AAAAAAAAAAAAAAAAAAAAAA","type":"webauthn.get"}"#;

fn encode(entries: Vec<(i64, Value)>) -> Vec<u8> {
    let value = Value::Map(
        entries
            .into_iter()
            .map(|(label, value)| (Value::Integer(label.into()), value))
            .collect(),
    );
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&value, &mut bytes).expect("encode COSE key");
    bytes
}

fn ed25519_cose_key(public_key: &[u8; 32]) -> Vec<u8> {
    encode(vec![
        (1, Value::Integer(1.into())),
        (3, Value::Integer((-8).into())),
        (-1, Value::Integer(6.into())),
        (-2, Value::Bytes(public_key.to_vec())),
    ])
}

fn rsa_cose_key(n: &[u8], e: &[u8]) -> Vec<u8> {
    encode(vec![
        (1, Value::Integer(3.into())),
        (3, Value::Integer((-257).into())),
        (-1, Value::Bytes(n.to_vec())),
        (-2, Value::Bytes(e.to_vec())),
    ])
}

/// Authenticator data and the message an authenticator signs for it.
fn signed_payload() -> (Vec<u8>, Vec<u8>) {
    let mut authenticator_data = Sha256::digest(b"example.test").to_vec();
    authenticator_data.extend_from_slice(&[0x01, 0, 0, 0, 5]);
    let mut message = authenticator_data.clone();
    message.extend_from_slice(&Sha256::digest(CLIENT_DATA));
    (authenticator_data, message)
}

fn verify(
    cose: &[u8],
    algorithm: CoseAlgorithm,
    authenticator_data: &[u8],
    signature: &[u8],
) -> Result<crate::AssertionResult, WebAuthnError> {
    let policy = assertion_policy(&assertion_fixture());
    verify_assertion(AssertionInput {
        client_data_json: CLIENT_DATA,
        authenticator_data,
        signature,
        credential_public_key_cose: cose,
        credential_algorithm: algorithm,
        credential_id: b"credential",
        previous_sign_count: 0,
        policy: &policy,
        user_handle: None,
    })
}

fn rsa_key_pair() -> (RsaKeyPair, Vec<u8>) {
    let key_pair = RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).expect("RSA key");
    let components = RsaPublicKeyComponents::<Vec<u8>>::from(key_pair.public_key());
    let cose = rsa_cose_key(&components.n, &components.e);
    (key_pair, cose)
}

fn sign_rs256(key_pair: &RsaKeyPair, message: &[u8]) -> Vec<u8> {
    let mut signature = vec![0; key_pair.public_modulus_len()];
    key_pair
        .sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            message,
            &mut signature,
        )
        .expect("RSA signature");
    signature
}

#[test]
fn given_ed25519_credential_when_verifying_assertion_then_accept_strict_signature() {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let cose = ed25519_cose_key(signing_key.verifying_key().as_bytes());
    let (authenticator_data, message) = signed_payload();
    let signature = signing_key.sign(&message).to_bytes();

    assert!(matches!(
        parse_cose_key(&cose),
        Ok(CosePublicKey::EdDsa { .. })
    ));
    let result = verify(&cose, CoseAlgorithm::EdDsa, &authenticator_data, &signature)
        .expect("EdDSA assertion");
    assert_eq!(result.sign_count, 5);
    let mut tampered = signature;
    tampered[0] ^= 1;
    assert_eq!(
        verify(&cose, CoseAlgorithm::EdDsa, &authenticator_data, &tampered),
        Err(WebAuthnError::InvalidSignature)
    );
}

#[test]
fn given_rs256_credential_when_verifying_assertion_then_accept_pkcs1_signature() {
    let (key_pair, cose) = rsa_key_pair();
    let (authenticator_data, message) = signed_payload();
    let mut signature = sign_rs256(&key_pair, &message);

    assert!(matches!(
        parse_cose_key(&cose),
        Ok(CosePublicKey::Rs256 { .. })
    ));
    let result = verify(&cose, CoseAlgorithm::Rs256, &authenticator_data, &signature)
        .expect("RS256 assertion");
    assert_eq!(result.sign_count, 5);
    signature[10] ^= 1;
    assert_eq!(
        verify(&cose, CoseAlgorithm::Rs256, &authenticator_data, &signature),
        Err(WebAuthnError::InvalidSignature)
    );
}

#[test]
fn given_stored_algorithm_differs_from_key_when_verifying_then_reject() {
    let fixture = assertion_fixture();

    assert_eq!(
        verify(
            &fixture.cose,
            CoseAlgorithm::EdDsa,
            &fixture.authenticator_data,
            &fixture.signature
        ),
        Err(WebAuthnError::UnsupportedCoseKey)
    );
}

#[test]
fn given_unsupported_rsa_or_okp_parameters_when_parsing_then_reject() {
    let short_modulus = [0xC5_u8; 128];
    let (_, cose) = rsa_key_pair();
    let CosePublicKey::Rs256 { n, .. } = parse_cose_key(&cose).expect("RSA key") else {
        panic!("RSA key expected");
    };
    let mut padded = vec![0];
    padded.extend_from_slice(&n);
    let x25519 = encode(vec![
        (1, Value::Integer(1.into())),
        (3, Value::Integer((-8).into())),
        (-1, Value::Integer(4.into())),
        (-2, Value::Bytes(vec![9; 32])),
    ]);
    let unknown_algorithm = encode(vec![
        (1, Value::Integer(3.into())),
        (3, Value::Integer((-37).into())),
        (-1, Value::Bytes(n.clone())),
        (-2, Value::Bytes(vec![1, 0, 1])),
    ]);

    for (name, candidate) in [
        ("1024-bit modulus", rsa_cose_key(&short_modulus, &[1, 0, 1])),
        ("leading zero modulus", rsa_cose_key(&padded, &[1, 0, 1])),
        ("even exponent", rsa_cose_key(&n, &[1, 0, 0])),
        ("exponent one", rsa_cose_key(&n, &[1])),
        ("X25519 curve", x25519),
        ("PS256 algorithm", unknown_algorithm),
    ] {
        assert_eq!(
            parse_cose_key(&candidate),
            Err(WebAuthnError::UnsupportedCoseKey),
            "{name}"
        );
    }
}

#[test]
fn given_self_attestation_when_registering_then_only_the_algorithm_of_the_key_is_accepted() {
    let fixture = attestation_fixture();
    let ed25519 = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let (rsa, rsa_cose) = rsa_key_pair();
    let without_key =
        &fixture.authenticator_data[..fixture.authenticator_data.len() - fixture.cose.len()];
    let keys = [
        (CoseAlgorithm::Es256, fixture.cose.clone()),
        (
            CoseAlgorithm::EdDsa,
            ed25519_cose_key(ed25519.verifying_key().as_bytes()),
        ),
        (CoseAlgorithm::Rs256, rsa_cose),
    ];

    for (key_algorithm, cose) in &keys {
        let authenticator_data = [without_key, cose].concat();
        let mut message = authenticator_data.clone();
        message.extend_from_slice(&Sha256::digest(&fixture.client_data));
        let signature = match key_algorithm {
            CoseAlgorithm::Es256 => sign_ceremony(&authenticator_data, &fixture.client_data),
            CoseAlgorithm::EdDsa => ed25519.sign(&message).to_bytes().to_vec(),
            CoseAlgorithm::Rs256 => sign_rs256(&rsa, &message),
        };
        let register = |algorithm: CoseAlgorithm, signature: Vec<u8>| {
            let statement = vec![
                ("alg", Value::Integer(algorithm.identifier().into())),
                ("sig", Value::Bytes(signature)),
            ];
            verify_none_attestation(AttestationInput {
                client_data_json: &fixture.client_data,
                attestation_object: &attestation_object(
                    "packed",
                    statement,
                    authenticator_data.clone(),
                ),
                policy: &attestation_policy(&fixture),
            })
            .map(|result| result.public_key_cose)
        };

        for (named_algorithm, _) in &keys {
            let expected = if named_algorithm == key_algorithm {
                Ok(cose.clone())
            } else {
                Err(WebAuthnError::Malformed)
            };
            assert_eq!(
                register(*named_algorithm, signature.clone()),
                expected,
                "{key_algorithm:?} key, statement names {named_algorithm:?}"
            );
        }
        let mut tampered = signature;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            register(*key_algorithm, tampered),
            Err(WebAuthnError::InvalidSignature),
            "{key_algorithm:?}"
        );
    }
}
