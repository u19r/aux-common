use http_request::{AllowedDomain, HttpRequestError, TenantHttpClient};

#[tokio::test]
async fn cloned_client_shares_policy_and_pending_request_keeps_it_alive() {
    let client = TenantHttpClient::new("tenant", vec![AllowedDomain::exact("example.com")])
        .expect("valid tenant policy");
    let shared = client.clone();
    assert!(std::ptr::eq(client.tenant_id(), shared.tenant_id()));

    let request = shared.get("https://disallowed.example.com/");
    drop(shared);
    drop(client);
    assert!(matches!(
        request.send().await,
        Err(HttpRequestError::SsrfBlocked { .. })
    ));
}
