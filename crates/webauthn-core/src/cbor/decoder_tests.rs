use super::{decode_bounded_cbor, parse_cose_key};
use crate::{WebAuthnError, assertion::cose_key, constants::EXTENSION_DATA_LIMITS};

#[test]
fn given_trailing_cbor_when_parsing_cose_then_reject() {
    let mut input = vec![0xa4, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    input.extend_from_slice(&[0; 32]);
    input.push(0);
    assert!(matches!(
        parse_cose_key(&input),
        Err(WebAuthnError::Malformed)
    ));
}

#[test]
fn given_arbitrary_short_bytes_when_parsing_cose_then_never_panic() {
    for length in 0..=64 {
        let input = (0..length).map(|value| value as u8).collect::<Vec<_>>();
        let result = std::panic::catch_unwind(|| parse_cose_key(&input));

        assert!(result.is_ok(), "parser panicked for length {length}");
    }
}

#[test]
fn given_indefinite_cbor_container_when_parsing_cose_then_reject() {
    assert!(matches!(
        parse_cose_key(&[0x9f, 0xff]),
        Err(WebAuthnError::Malformed)
    ));
}

#[test]
fn given_truncated_cbor_length_when_parsing_cose_then_reject() {
    assert!(matches!(
        parse_cose_key(&[0x58]),
        Err(WebAuthnError::Malformed)
    ));
}

#[test]
fn given_noncanonical_integer_encoding_when_parsing_cose_then_reject() {
    // The map itself is canonical; label 1 is deliberately encoded with an
    // unnecessarily wide integer argument.
    let mut encoded = vec![
        0xa5, 0x18, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20,
    ];
    encoded.extend_from_slice(&[1; 32]);
    encoded.push(0x22);
    encoded.push(0x58);
    encoded.push(0x20);
    encoded.extend_from_slice(&[2; 32]);

    assert!(matches!(
        parse_cose_key(&encoded),
        Err(WebAuthnError::Malformed)
    ));
}

#[test]
fn given_tagged_cose_value_when_parsing_then_reject() {
    let mut encoded = vec![
        0xd8, 0x18, 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20,
    ];
    encoded.extend_from_slice(&[1; 32]);
    encoded.extend_from_slice(&[0x22, 0x58, 0x20]);
    encoded.extend_from_slice(&[2; 32]);

    assert!(matches!(
        parse_cose_key(&encoded),
        Err(WebAuthnError::UnsupportedCoseKey | WebAuthnError::Malformed)
    ));
}

#[test]
fn given_oversized_cose_input_when_parsing_then_reject_before_decode() {
    let input = vec![0_u8; crate::constants::MAX_COSE_KEY_BYTES + 1];

    assert!(matches!(
        parse_cose_key(&input),
        Err(WebAuthnError::Malformed)
    ));
}

#[test]
fn given_non_integer_or_unknown_cose_label_when_parsing_then_reject() {
    use ciborium::value::Value;

    for key in [Value::Text("kty".into()), Value::Integer(4_i64.into())] {
        let value = Value::Map(vec![
            (key, Value::Integer(2_i64.into())),
            (
                Value::Integer(3_i64.into()),
                Value::Integer((-7_i64).into()),
            ),
            (
                Value::Integer((-1_i64).into()),
                Value::Integer(1_i64.into()),
            ),
            (Value::Integer((-2_i64).into()), Value::Bytes(vec![1; 32])),
            (Value::Integer((-3_i64).into()), Value::Bytes(vec![2; 32])),
        ]);
        let mut encoded = Vec::new();
        ciborium::ser::into_writer(&value, &mut encoded).expect("encode unsupported COSE label");

        assert!(matches!(
            parse_cose_key(&encoded),
            Err(WebAuthnError::UnsupportedCoseKey | WebAuthnError::Malformed)
        ));
    }
}

#[test]
fn given_invalid_es256_profile_when_parsing_then_reject() {
    use ciborium::value::Value;

    for (kty, alg, curve) in [(3_i64, -7_i64, 1_i64), (2, -8, 1), (2, -7, 2)] {
        let value = Value::Map(vec![
            (Value::Integer(1_i64.into()), Value::Integer(kty.into())),
            (Value::Integer(3_i64.into()), Value::Integer(alg.into())),
            (
                Value::Integer((-1_i64).into()),
                Value::Integer(curve.into()),
            ),
            (Value::Integer((-2_i64).into()), Value::Bytes(vec![1; 32])),
            (Value::Integer((-3_i64).into()), Value::Bytes(vec![2; 32])),
        ]);
        let mut encoded = Vec::new();
        ciborium::ser::into_writer(&value, &mut encoded).expect("encode unsupported COSE profile");

        assert!(matches!(
            parse_cose_key(&encoded),
            Err(WebAuthnError::UnsupportedCoseKey)
        ));
    }
}

#[test]
fn given_off_curve_coordinates_when_parsing_then_reject() {
    let input = cose_key(&[0; 32], &[0; 32]);

    assert!(matches!(
        parse_cose_key(&input),
        Err(WebAuthnError::UnsupportedCoseKey)
    ));
}

#[test]
fn given_deeply_nested_cbor_tags_when_parsing_cose_then_reject() {
    let mut encoded = vec![0xc1; 20];
    encoded.push(0);

    assert!(matches!(
        parse_cose_key(&encoded),
        Err(WebAuthnError::Malformed)
    ));
}

#[test]
fn given_wrong_curve_or_coordinate_size_when_parsing_cose_then_reject() {
    let value = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x02, 0x21, 0x58, 0x20];
    assert!(parse_cose_key(&value).is_err());
}

#[test]
fn given_duplicate_cose_member_when_parsing_then_reject() {
    use ciborium::value::Value;

    let value = Value::Map(vec![
        (Value::Integer(1_i64.into()), Value::Integer(2_i64.into())),
        (Value::Integer(1_i64.into()), Value::Integer(2_i64.into())),
        (
            Value::Integer(3_i64.into()),
            Value::Integer((-7_i64).into()),
        ),
        (
            Value::Integer((-1_i64).into()),
            Value::Integer(1_i64.into()),
        ),
        (Value::Integer((-2_i64).into()), Value::Bytes(vec![1; 32])),
        (Value::Integer((-3_i64).into()), Value::Bytes(vec![2; 32])),
    ]);
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(&value, &mut encoded).expect("encode duplicate COSE key");

    assert!(matches!(
        parse_cose_key(&encoded),
        Err(WebAuthnError::Malformed)
    ));
}

#[test]
fn given_noncanonical_cose_member_order_when_parsing_then_reject() {
    use ciborium::value::Value;

    let value = Value::Map(vec![
        (Value::Integer((-3_i64).into()), Value::Bytes(vec![2; 32])),
        (Value::Integer((-2_i64).into()), Value::Bytes(vec![1; 32])),
        (
            Value::Integer((-1_i64).into()),
            Value::Integer(1_i64.into()),
        ),
        (
            Value::Integer(3_i64.into()),
            Value::Integer((-7_i64).into()),
        ),
        (Value::Integer(1_i64.into()), Value::Integer(2_i64.into())),
    ]);
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(&value, &mut encoded).expect("encode noncanonical COSE key");

    assert!(matches!(
        parse_cose_key(&encoded),
        Err(WebAuthnError::Malformed)
    ));
}

#[test]
fn given_ctap_canonical_form_when_decoding_then_accept() {
    for (case, encoded) in [
        (
            "major type before key length",
            &b"\xa2\x18\x18\xf6\x60\xf6"[..],
        ),
        ("key length before key bytes", b"\xa2\x61b\0\x62aa\0"),
        ("byte string before text as a key", b"\xa2\x41b\0\x61a\0"),
        ("null, true and false", b"\x83\xf6\xf5\xf4"),
        ("maps in an array", b"\x82\xa1\0\0\xa1\0\0"),
        // CTAP 2.1 section 8 does not change the width of a float.
        ("64-bit float", b"\xfb\x3f\xf0\0\0\0\0\0\0"),
        ("32-bit float", b"\xfa\x3f\x80\0\0"),
        ("16-bit float", b"\xf9\x3c\0"),
        ("smallest one-byte argument", b"\x18\x18"),
        ("smallest two-byte argument", b"\x19\x01\0"),
        ("smallest four-byte argument", b"\x1a\0\x01\0\0"),
        ("smallest eight-byte argument", b"\x1b\0\0\0\x01\0\0\0\0"),
    ] {
        assert!(
            decode_bounded_cbor(encoded, EXTENSION_DATA_LIMITS).is_ok(),
            "{case}"
        );
    }
}

#[test]
fn given_non_canonical_form_at_any_level_when_decoding_then_reject() {
    for (case, encoded) in [
        ("major type out of order", &b"\xa2\x60\xf6\x18\x18\xf6"[..]),
        ("key length out of order", b"\xa2\x62aa\0\x61b\0"),
        ("key bytes out of order", b"\xa2\x61b\0\x61a\0"),
        ("duplicate in a map value", b"\xa1\0\xa2\x01\0\x01\0"),
        ("duplicate in an array", b"\x81\xa2\x01\0\x01\0"),
        ("tag", b"\xc1\0"),
        ("tag in a map value", b"\xa1\0\xc1\0"),
        ("wide one-byte argument", b"\x18\x17"),
        ("wide two-byte argument", b"\x19\0\xff"),
        ("wide four-byte argument", b"\x1a\0\0\xff\xff"),
        ("wide eight-byte argument", b"\x1b\0\0\0\0\xff\xff\xff\xff"),
        ("wide negative integer", b"\x38\0"),
        ("wide text length", b"\x78\x01a"),
        ("wide array length", b"\x98\x01\0"),
        ("indefinite array", b"\x9f\xff"),
        ("undefined", b"\xf7"),
        ("undefined in a map value", b"\xa1\0\xf7"),
        ("two-byte simple value below 32", b"\xf8\x15"),
    ] {
        assert_eq!(
            decode_bounded_cbor(encoded, EXTENSION_DATA_LIMITS),
            Err(WebAuthnError::Malformed),
            "{case}"
        );
    }
}

/// `ciborium` decodes the first two as maps with two equal keys.
#[test]
fn given_a_map_key_that_is_not_an_integer_or_string_when_decoding_then_reject() {
    for (case, encoded) in [
        ("null and undefined", &b"\xa1\x61\x78\xa2\xf6\0\xf7\0"[..]),
        (
            "one float in two widths",
            b"\xa1\x61\x78\xa2\xf9\x3c\0\0\xfb\x3f\xf0\0\0\0\0\0\0\0",
        ),
        ("float", b"\xa1\xf9\x3c\0\0"),
        ("null", b"\xa1\xf6\0"),
        ("boolean", b"\xa1\xf5\0"),
        ("array", b"\xa1\x80\0"),
        ("map", b"\xa1\xa0\0"),
        ("map in an array", b"\x81\xa1\xa0\0"),
    ] {
        assert_eq!(
            decode_bounded_cbor(encoded, EXTENSION_DATA_LIMITS),
            Err(WebAuthnError::Malformed),
            "{case}"
        );
    }
}

#[test]
fn given_oversized_unknown_cose_member_when_parsing_then_reject_before_decoding_it() {
    use ciborium::value::Value;

    let value = Value::Map(vec![
        (Value::Integer(1_i64.into()), Value::Integer(2_i64.into())),
        (
            Value::Integer(3_i64.into()),
            Value::Integer((-7_i64).into()),
        ),
        (
            Value::Integer((-1_i64).into()),
            Value::Integer(1_i64.into()),
        ),
        (Value::Integer((-2_i64).into()), Value::Bytes(vec![1; 32])),
        (Value::Integer((-3_i64).into()), Value::Bytes(vec![2; 32])),
        (Value::Integer(4_i64.into()), Value::Bytes(vec![0; 1024])),
    ]);
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(&value, &mut encoded).expect("encode COSE key");
    assert!(matches!(
        parse_cose_key(&encoded),
        Err(WebAuthnError::Malformed)
    ));
}

#[test]
fn given_mutated_cose_key_when_parsing_then_key_confusion_oracle_holds() {
    // Given a well-formed seed key. This is the deterministic twin of the
    // `cbor_key` fuzz oracle: only the byte-identical seed may parse to the
    // seed key, and any accepted key keeps the ES256 profile.
    use p256::ecdsa::SigningKey;
    let signing_key = SigningKey::from_bytes((&[42_u8; 32]).into()).expect("test key");
    let point = signing_key.verifying_key().to_sec1_point(false);
    let seed = cose_key(
        point.x().expect("x").as_slice(),
        point.y().expect("y").as_slice(),
    );
    let seed_key = parse_cose_key(&seed).expect("seed parses");
    let mut relabeled = seed.clone();
    if let Some(index) = relabeled.iter().position(|byte| *byte == 0x26) {
        relabeled[index] = 0x22;
        relabeled.insert(index, 0x38);
    }
    let mut swapped = seed.clone();
    if swapped.len() == 77 {
        let mut reordered = swapped[..7].to_vec();
        reordered.extend_from_slice(&swapped[42..77]);
        reordered.extend_from_slice(&swapped[7..42]);
        swapped = reordered;
    }
    let mut duplicated = seed.clone();
    duplicated.splice(1..1, seed[1..7].iter().copied());
    let mut flipped = seed.clone();
    flipped[10] ^= 0x01;
    let mutated = [
        relabeled,
        swapped,
        duplicated,
        flipped,
        seed[..seed.len() / 2].to_vec(),
        Vec::new(),
    ];

    // When each mutated encoding reaches the parser.
    for candidate in mutated {
        if candidate == seed {
            continue;
        }
        // Then parsing either fails or keeps the ES256 profile on a key
        // that differs from the seed, never relabeling attacker bytes.
        match parse_cose_key(&candidate) {
            Err(_) => {}
            Ok(key) => {
                assert_eq!(key.algorithm(), crate::CoseAlgorithm::Es256);
                assert_ne!(key, seed_key, "distinct bytes decoded to the seed key");
            }
        }
    }
}
