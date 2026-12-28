use crate::jwks::{build_verifier, policy, token, valid_claims};

#[tokio::test]
#[ignore = "isolated allocation report; run with --release --ignored --nocapture --test-threads=1"]
async fn given_uncached_tokens_when_verifying_then_reports_complete_allocations() {
    let token = token(valid_claims());
    let policy = policy();
    for cold_keys in [true, false] {
        let verifier = build_verifier();
        if !cold_keys {
            verifier
                .verify_json_claims_only(&token, &policy)
                .await
                .unwrap();
        }
        let label = if cold_keys {
            "jwt_cold_keys"
        } else {
            "jwt_parsed_keys"
        };
        let guard = alloc_counter::AllocationGuard::start(
            module_path!(),
            "jwt_verification",
            file!(),
            line!(),
            Some(label),
        );
        let claims = verifier
            .verify_json_claims_only(&token, &policy)
            .await
            .unwrap();
        let report = guard.finish();
        assert_eq!(claims["iss"], "https://issuer.example");
        println!(
            "{label}: {} allocations, {} bytes",
            report.allocation_count, report.allocated_bytes
        );
        alloc_counter::emit_report(&report).unwrap();
        let (max_allocations, max_bytes) = if cold_keys { (30, 2303) } else { (24, 1532) };
        assert!(
            report.allocation_count <= max_allocations,
            "allocation regression: {report:?}"
        );
        assert!(
            report.allocated_bytes <= max_bytes,
            "allocated-byte regression: {report:?}"
        );
    }
}

#[test]
fn given_cached_key_when_algorithm_or_symmetric_permission_changes_then_rechecks_policy() {
    use base64::Engine as _;

    use crate::{JwksDocument, JwtDecodeErrorKind, SignatureAlgorithm};
    let document = JwksDocument::from_json_str(&crate::jwks::jwks()).unwrap();
    let first = document
        .decoding_key_for("test-key", SignatureAlgorithm::RS256, false)
        .unwrap();
    let cached = document
        .decoding_key_for("test-key", SignatureAlgorithm::RS256, false)
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(&first, &cached));
    assert_eq!(
        document
            .decoding_key_for("test-key", SignatureAlgorithm::ES256, false)
            .unwrap_err()
            .kind(),
        &JwtDecodeErrorKind::InvalidKey
    );
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(crate::jwks::HMAC_SECRET);
    let document = JwksDocument::from_json_str(&format!(
        r#"{{"keys":[{{"kty":"oct","kid":"hmac","alg":"HS256","k":"{secret}"}}]}}"#
    ))
    .unwrap();
    document
        .decoding_key_for("hmac", SignatureAlgorithm::HS256, true)
        .unwrap();
    assert_eq!(
        document
            .decoding_key_for("hmac", SignatureAlgorithm::HS256, false)
            .unwrap_err()
            .kind(),
        &JwtDecodeErrorKind::InvalidKey
    );
}

#[tokio::test]
#[ignore = "isolated document construction and first verification allocation report"]
async fn given_parsed_jwks_when_constructing_verifier_then_avoids_json_round_trip() {
    use crate::{JwksSource, JwtVerifier};
    let token = token(valid_claims());
    let policy = policy();
    let value = serde_json::from_str::<serde_json::Value>(&crate::jwks::jwks()).unwrap();
    let mut counts = Vec::new();
    for borrowed in [false, true] {
        let label = if borrowed {
            "parsed_document"
        } else {
            "round_trip"
        };
        let guard = alloc_counter::AllocationGuard::start(
            module_path!(),
            "cold_verifier",
            file!(),
            line!(),
            Some(label),
        );
        let source = if borrowed {
            JwksSource::json_value(&value)
        } else {
            JwksSource::json_string(serde_json::to_string(&value).unwrap())
        }
        .unwrap();
        let verifier = JwtVerifier::builder()
            .jwks_source(source)
            .clock(std::sync::Arc::new(crate::jwks::FixedClock))
            .build()
            .unwrap();
        let claims = verifier
            .verify_json_claims_only(&token, &policy)
            .await
            .unwrap();
        let report = guard.finish();
        assert_eq!(claims["sub"], "subject");
        println!(
            "{label}: {} allocations, {} bytes",
            report.allocation_count, report.allocated_bytes
        );
        alloc_counter::emit_report(&report).unwrap();
        counts.push((report.allocation_count, report.allocated_bytes));
    }
    assert!(counts[1].0 <= 45);
    assert!(counts[1].1 <= 4239);
    assert!(counts[1].0 < counts[0].0);
    assert!(counts[1].1 < counts[0].1);
}

#[test]
fn given_one_cold_key_when_workers_start_together_then_share_decoding_key() {
    use crate::{JwksDocument, SignatureAlgorithm};
    let document = JwksDocument::from_json_str(&crate::jwks::jwks()).unwrap();
    let barrier = std::sync::Barrier::new(16);
    std::thread::scope(|scope| {
        let workers = (0..16)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    document
                        .decoding_key_for("test-key", SignatureAlgorithm::RS256, false)
                        .unwrap()
                })
            })
            .collect::<Vec<_>>();
        let keys = workers
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>();
        assert!(keys.iter().all(|key| std::sync::Arc::ptr_eq(key, &keys[0])));
    });
}

#[tokio::test]
#[ignore = "isolated distinct-token allocation report; run with --release --ignored --nocapture \
            --test-threads=1"]
async fn given_distinct_multi_audience_tokens_when_verifying_then_reports_allocations() {
    let verifier = build_verifier();
    let mut policy = policy();
    policy.client_id = None;
    let tokens = (0..32)
        .map(|index| {
            let mut claims = valid_claims();
            claims.registered.jti = Some(format!("token-{index}"));
            claims.registered.aud = Some(crate::Audience::Multiple(vec![
                "aux-api".to_owned(),
                "second-api".to_owned(),
            ]));
            token(claims)
        })
        .collect::<Vec<_>>();
    verifier
        .verify_json_claims_only(&token(valid_claims()), &policy)
        .await
        .unwrap();
    let guard = alloc_counter::AllocationGuard::start(
        module_path!(),
        "distinct_jwt_verification",
        file!(),
        line!(),
        Some("cached_keys"),
    );
    for token in &tokens {
        let claims = verifier
            .verify_json_claims_only(token, &policy)
            .await
            .unwrap();
        assert!(claims["jti"].as_str().unwrap().starts_with("token-"));
    }
    let report = guard.finish();
    println!(
        "distinct_multi_audience: {} allocations, {} bytes (32 tokens)",
        report.allocation_count, report.allocated_bytes
    );
    alloc_counter::emit_report(&report).unwrap();
    assert!(
        report.allocation_count <= 864,
        "allocation regression: {report:?}"
    );
    assert!(
        report.allocated_bytes <= 54358,
        "allocated-byte regression: {report:?}"
    );
}
