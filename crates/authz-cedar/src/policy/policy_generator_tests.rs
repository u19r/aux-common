use authz_types::{
    AcrLevel, ActionDefinition, ConfigurationModel, ResourceType, RoleActionRef, Scope, StepUpRule,
};
use cedar_policy::PolicySet;

use crate::{
    BUNDLE_GENERATOR_VERSION,
    bundle::{document_action, document_model, document_permission, role},
    generate_static_policies, generate_static_policies_for_resource,
    policy::{
        PolicyDocument, generate_policy_document_for_resource,
        policy_generator::balanced_boolean_expr,
    },
};

const PERMISSION_AUTHORITY: &str = r#"(context._authz.token_is_full_access || context._authz.token_permission_ids.contains("document:reader"))"#;

fn token_guard(authority: &str) -> String {
    format!(
        "(!context._authz.token_present || ((context._authz.token_valid && \
         (!context._authz.token_resource_filter_enabled || resource in \
         context._authz.token_resource_filter)) && ((!context._authz.token_org_id_present || \
         (resource has org_id && (resource.org_id == context._authz.token_org_id && \
         context._authz.token_owner_org_ids.contains(context._authz.token_org_id)))) && \
         {authority})))"
    )
}

fn role_policy(effect: &str, action: &str, condition: &str) -> String {
    format!(
        "{effect}(\n  principal in ?principal,\n  action == \
         Authz::Action::\"document:{action}\",\n  resource is Authz::Document\n){condition};"
    )
}

fn when(condition: &str) -> String {
    format!(" when {{ {condition} }}")
}

fn document(model: ConfigurationModel) -> PolicyDocument {
    let config = model.into_validated().expect("valid config");
    generate_policy_document_for_resource(&config, "document").expect("policies")
}

fn template_texts(document: &PolicyDocument) -> Vec<&str> {
    document
        .template_groups
        .iter()
        .map(|group| group.template_text.as_str())
        .collect()
}

fn reader_model(scopes: &[Scope]) -> ConfigurationModel {
    document_model(
        &["read"],
        vec![document_permission("document:reader", &["read"], &[])],
        vec![role("reader", &[("document:reader", scopes)])],
    )
}

fn reader_model_with_step_up(rule: StepUpRule) -> ConfigurationModel {
    let mut model = reader_model(&[Scope::Tenant]);
    model.default_step_up_rule = Some(rule.rule_id.clone());
    model.step_up_rules = vec![rule];
    model
}

#[test]
fn boolean_expression_depth_grows_logarithmically() {
    let terms = (0..64)
        .map(|index| format!("term{index}"))
        .collect::<Vec<_>>();

    let expression = balanced_boolean_expr(&terms, "&&");
    let mut depth = 0_u8;
    let mut maximum_depth = 0_u8;
    for character in expression.chars() {
        match character {
            '(' => {
                depth += 1;
                maximum_depth = maximum_depth.max(depth);
            }
            ')' => depth -= 1,
            _ => {}
        }
    }

    assert_eq!(0, depth, "the generated expression must be balanced");
    assert_eq!(6, maximum_depth, "64 terms require six binary levels");
    assert_eq!(63, expression.matches(" && ").count());
}

/// The tests from here to the end of the step-up guards pin the whole output
/// of the generator. When one of them has to change, raise
/// `BUNDLE_GENERATOR_VERSION` and this number with it: a stored bundle is
/// reused as long as the version stays the same.
#[test]
fn given_the_pinned_policy_texts_when_the_generator_changes_then_its_version_changes() {
    assert_eq!(3, BUNDLE_GENERATOR_VERSION);
}

#[test]
fn given_each_policy_kind_when_generating_then_the_full_text_is_exact() {
    // Given a role that allows and refuses by permission and by its own
    // actions.
    let mut reader = role("reader", &[("document:reader", &[Scope::Tenant])]);
    reader.actions = vec![document_action("share", Scope::Tenant)];
    reader.not_actions = vec![document_action("purge", Scope::Public)];
    let document = document(document_model(
        &["read", "write", "share", "purge"],
        vec![document_permission(
            "document:reader",
            &["read"],
            &["write"],
        )],
        vec![reader],
    ));

    // Then a permit names the authority a key must carry, and a deny asks
    // nothing of the key: it holds for every key of the person.
    assert_eq!(
        template_texts(&document),
        [
            role_policy("permit", "read", &when(&token_guard(PERMISSION_AUTHORITY))),
            role_policy("forbid", "write", ""),
            role_policy(
                "permit",
                "share",
                &when(&token_guard("context._authz.token_is_full_access"))
            ),
            role_policy(
                "forbid",
                "purge",
                &when(
                    "(!(resource has is_public) || (resource has is_public && resource.is_public \
                     == true))"
                )
            ),
        ]
    );
    let [public_read] = document.static_policies.as_slice() else {
        panic!("one public read policy");
    };
    assert_eq!(
        public_read.policy_text,
        format!(
            "permit(\n  principal,\n  action == Authz::Action::\"document:read\",\n  resource is \
             Authz::Document\n) when {{ (resource has is_public && resource.is_public == true && \
             {}) }};",
            token_guard("context._authz.token_allows_public_read")
        )
    );
}

#[test]
fn given_each_scope_when_generating_then_the_guard_is_exact() {
    let resource_grant = "context._authz.resource_scopes.contains({ role: \
                          Authz::Role::\"reader\", resource: resource })";
    // An org scope matches any of the person's organizations, or a grant of
    // this role on this exact resource.
    let org = format!(
        "((resource has org_id && principal has org_ids && \
         principal.org_ids.contains(resource.org_id)) || {resource_grant})"
    );
    for (scope, guard) in [
        (Scope::Org, org.as_str()),
        (Scope::resource("document"), resource_grant),
        (
            Scope::Public,
            "(resource has is_public && resource.is_public == true)",
        ),
    ] {
        let document = document(reader_model(std::slice::from_ref(&scope)));
        assert_eq!(
            template_texts(&document),
            [role_policy(
                "permit",
                "read",
                &when(&format!(
                    "({guard} && {})",
                    token_guard(PERMISSION_AUTHORITY)
                ))
            )],
            "{scope:?}"
        );
    }
}

#[test]
fn given_each_scope_when_generating_a_deny_then_an_undecidable_scope_refuses() {
    let resource_grant = "context._authz.resource_scopes.contains({ role: \
                          Authz::Role::\"reader\", resource: resource })";
    let org = format!(
        "(!(resource has org_id) || ((resource has org_id && principal has org_ids && \
         principal.org_ids.contains(resource.org_id)) || {resource_grant}))"
    );
    for (scope, condition) in [
        (Scope::Tenant, String::new()),
        (Scope::Org, when(&org)),
        (Scope::resource("document"), when(resource_grant)),
        (
            Scope::Public,
            when(
                "(!(resource has is_public) || (resource has is_public && resource.is_public == \
                 true))",
            ),
        ),
    ] {
        let mut reader = role("reader", &[]);
        reader.actions = vec![document_action("read", Scope::Tenant)];
        reader.not_actions = vec![document_action("purge", scope.clone())];
        let document = document(document_model(&["read", "purge"], Vec::new(), vec![reader]));
        assert_eq!(
            template_texts(&document)[1],
            role_policy("forbid", "purge", &condition),
            "{scope:?}"
        );
    }
}

#[test]
fn given_each_step_up_rule_shape_when_generating_then_the_guard_is_exact() {
    let recent = StepUpRule {
        rule_id: "recent".into(),
        name: "Recent".into(),
        description: None,
        required_acr: AcrLevel::RecentAuth,
        max_auth_age_seconds: Some(300),
        max_mfa_age_seconds: None,
        required_amr: Vec::new(),
        applies_to_api_keys: false,
    };
    let multi_factor = StepUpRule {
        rule_id: "mfa".into(),
        name: "Require MFA".into(),
        description: None,
        required_acr: AcrLevel::MultiFactor,
        max_auth_age_seconds: None,
        max_mfa_age_seconds: Some(120),
        required_amr: vec!["webauthn".into(), "otp".into()],
        applies_to_api_keys: true,
    };
    for (rule, guard) in [
        // Only the subject's own valid key skips a rule that exempts keys.
        (
            recent,
            "(context._authz.capacity_accounting || ((context._authz.token_is_subject_credential \
             && context._authz.token_valid) || (context._authz.session_present && \
             (context._authz.session_acr == 4 && context._authz.session_auth_age_present && \
             context._authz.session_auth_age_seconds <= 300))))",
        ),
        // The freshness marker, 4, is no higher assurance than MFA.
        (
            multi_factor,
            "(context._authz.capacity_accounting || ((context._authz.session_present && \
             (context._authz.session_acr >= 2 && context._authz.session_acr != 4)) && \
             (context._authz.session_mfa_age_present && context._authz.session_mfa_age_seconds <= \
             120 && (context._authz.session_amr.contains(\"webauthn\") || \
             context._authz.session_amr.contains(\"otp\")))))",
        ),
    ] {
        let document = document(reader_model_with_step_up(rule));
        assert_eq!(
            template_texts(&document),
            [role_policy(
                "permit",
                "read",
                &when(&format!(
                    "({} && {guard})",
                    token_guard(PERMISSION_AUTHORITY)
                ))
            )]
        );
    }
}

#[test]
fn given_a_step_up_rule_when_generating_denies_then_they_do_not_require_it() {
    // Given a rule for every action, and a role with an allow and a deny.
    let mut editor = role("editor", &[]);
    editor.actions = vec![document_action("share", Scope::Tenant)];
    editor.not_actions = vec![document_action("write", Scope::Tenant)];
    let mut model = document_model(&["share", "write"], Vec::new(), vec![editor]);
    model.step_up_rules = vec![StepUpRule::require_acr(
        "mfa",
        "Require MFA",
        AcrLevel::MultiFactor,
    )];
    model.default_step_up_rule = Some("mfa".into());

    // Then only the allow waits for step-up.
    let document = document(model);
    let [permit, forbid] = template_texts(&document)[..] else {
        panic!("one permit and one forbid");
    };
    assert!(permit.contains("context._authz.session_present"));
    assert_eq!(forbid, role_policy("forbid", "write", ""));
}

#[test]
fn given_hostile_required_amr_when_generating_policies_then_literals_are_escaped() {
    for (hostile_amr, escaped) in [
        (
            r#"otp") || true || (context._authz.session_amr.contains("x"#,
            r#"otp\") || true"#,
        ),
        (
            "quote\" slash\\ newline\n carriage\r tab\t backspace\u{08} formfeed\u{0c} \
             control\u{01}",
            r#"quote\" slash\\ newline\n carriage\r tab\t backspace\u{8} formfeed\u{c} control\u{1}"#,
        ),
    ] {
        let config = reader_model_with_step_up(StepUpRule::require_amr(
            "hostile",
            "Hostile AMR",
            vec![hostile_amr.to_string()],
        ))
        .into_validated()
        .expect("valid config");

        // The generated document parses, and the hostile bytes stay inside
        // one string literal.
        let policies = generate_static_policies(&config).expect("policies");
        let policy_set = PolicySet::from_json_str(&policies).expect("policy set");
        let text = policy_set
            .templates()
            .map(|template| template.to_cedar())
            .collect::<String>();
        assert!(text.contains(escaped), "{text}");
    }
}

#[test]
fn write_only_resource_does_not_gain_implicit_public_read_policy() {
    let document = document(document_model(&["write"], Vec::new(), Vec::new()));

    assert!(document.static_policies.is_empty());
    assert!(document.template_groups.is_empty());
}

#[test]
fn matching_role_shapes_share_one_template_and_one_link_per_role() {
    let document = document(document_model(
        &["read"],
        vec![document_permission("document:reader", &["read"], &[])],
        vec![
            role("reader-a", &[("document:reader", &[Scope::Public])]),
            role("reader-b", &[("document:reader", &[Scope::Public])]),
        ],
    ));

    let [group] = document.template_groups.as_slice() else {
        panic!("a shared shape is one template");
    };
    let role_ids = group
        .links
        .iter()
        .map(|link| link.role_id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(role_ids, ["reader-a", "reader-b"]);
}

#[test]
fn given_two_permissions_with_one_action_when_generating_then_each_keeps_its_own_scope() {
    // Given one action allowed publicly by one permission and tenant-wide by
    // another.
    let document = document(document_model(
        &["read"],
        vec![
            document_permission("document:reader", &["read"], &[]),
            document_permission("document:auditor", &["read"], &[]),
        ],
        vec![role(
            "reader",
            &[
                ("document:reader", &[Scope::Public]),
                ("document:auditor", &[Scope::Tenant]),
            ],
        )],
    ));

    // Then a key with only the public permission cannot use the tenant-wide
    // policy, because each policy names its own permission.
    let [public, tenant] = template_texts(&document)[..] else {
        panic!("one template per permission");
    };
    assert!(public.contains("resource.is_public") && public.contains(PERMISSION_AUTHORITY));
    assert!(!tenant.contains("is_public") && !tenant.contains("document:reader"));
    assert!(tenant.contains(r#"token_permission_ids.contains("document:auditor")"#));
}

#[test]
fn given_multiple_resources_when_filtering_policy_generation_then_only_the_requested_resource_is_emitted()
 {
    // Given a validated model whose permissions and direct role actions span
    // two resources.
    let mut editor = role("editor", &[("document:editor", &[Scope::Tenant])]);
    editor.actions = vec![RoleActionRef {
        resource_type: "image".into(),
        action_name: "read".into(),
        scopes: vec![Scope::Org],
    }];
    editor.not_actions = vec![document_action("write", Scope::Tenant)];
    let mut model = document_model(
        &["read", "write"],
        vec![document_permission(
            "document:editor",
            &["read", "write"],
            &[],
        )],
        vec![editor],
    );
    model.resource_types.push(ResourceType {
        id: "image".into(),
        name: "Image".into(),
        description: None,
        actions: vec![ActionDefinition {
            name: "read".into(),
            description: None,
        }],
        context_schema: None,
    });
    let config = model.into_validated().expect("valid config");

    // When generating a policy slice for each resource independently, then
    // each result contains only its own resource, and an unknown filter
    // produces nothing.
    for (resource_type, other, templates, policies) in [
        ("document", "image:", 3, 4),
        ("image", "document:", 1, 2),
        ("missing", "document:", 0, 0),
    ] {
        let json = generate_static_policies_for_resource(&config, resource_type).expect("policies");
        let policy_set = PolicySet::from_json_str(&json).expect("policy set");
        assert_eq!(policy_set.num_of_templates(), templates, "{resource_type}");
        assert_eq!(policy_set.num_of_policies(), policies, "{resource_type}");
        assert!(!json.contains(other), "{resource_type}: {json}");
    }
}
