use std::{collections::HashMap, str::FromStr};

use authz_types::{
    ActionDefinition, ConfigurationModel, Permission, PermissionActionRef, PermissionId,
    ResourceType, Role, RolePermission, Scope, StepUpConfig, StepUpRule,
};
use cedar_policy::{EntityUid, Policy, PolicyId, PolicySet, SlotId, Template};
use sha2::{Digest, Sha256};

use crate::{
    BUNDLE_GENERATOR_VERSION, BUNDLE_POLICY_MAX_BYTES, CompiledBundle, MAX_SCHEMA_SLICES,
    SLICE_SOFT_MAX_BYTES, SchemaSlice,
    bundle::{
        bundle_compiler::fingerprint_for_generator, document_model, document_permission, role,
        validate_policy_set,
    },
    compile_policy_bundle, compile_policy_sets, configuration_fingerprint,
    constants::GENERATED_POLICY_MAX_DEREF_LEVEL,
    parse_policy_sets, parse_policy_sets_for_config, validate_bundle_integrity,
};

#[test]
fn validation_given_unknown_action_then_rejects_policy_set() {
    let config = basic_config();
    let schema = crate::generate_schema_for_resource(&config, "document").expect("schema");
    let policies = PolicySet::from_str(
        r#"permit(principal, action == Authz::Action::"document:unknown", resource);"#,
    )
    .expect("syntactically valid policy");

    let result = validate_policy_set(&schema, &policies, 0);

    assert!(
        result.is_err(),
        "unknown action must fail strict validation"
    );
}

fn validate_policy_text(
    config: &authz_types::ValidatedConfigurationModel,
    policy: &str,
) -> Result<(), crate::CedarError> {
    let schema = crate::generate_schema_for_resource(config, "document").expect("schema");
    let policies = PolicySet::from_str(policy).expect("syntactically valid policy");
    validate_policy_set(&schema, &policies, GENERATED_POLICY_MAX_DEREF_LEVEL)
}

#[test]
fn validation_given_action_resource_type_mismatch_then_rejects_policy_set() {
    let result = validate_policy_text(
        &basic_config(),
        r#"permit(principal, action == Authz::Action::"document:read", resource is Authz::Org);"#,
    );
    assert!(result.is_err());
}

#[test]
fn validation_given_optional_attribute_without_has_then_rejects_policy_set() {
    let result = validate_policy_text(
        &basic_config(),
        r#"permit(principal, action == Authz::Action::"document:read", resource) when { resource.org_id == "org_acme" };"#,
    );
    assert!(result.is_err());
}

#[test]
fn validation_given_incorrect_comparison_type_then_rejects_policy_set() {
    let result = validate_policy_text(
        &basic_config(),
        r#"permit(principal, action == Authz::Action::"document:read", resource) when { resource.is_public == "true" };"#,
    );
    assert!(result.is_err());
}

#[test]
fn validation_given_policy_from_another_schema_slice_then_rejects_policy_set() {
    let result = validate_policy_text(
        &basic_config(),
        r#"permit(principal, action == Authz::Action::"issue:read", resource is Authz::Issue);"#,
    );
    assert!(result.is_err());
}

#[test]
fn validation_given_template_link_bound_to_incompatible_principal_then_rejects_policy_set() {
    let config = basic_config();
    let schema = crate::generate_schema_for_resource(&config, "document").expect("schema");
    let template = Template::parse(
        Some(PolicyId::new("template_read")),
        r#"permit(principal in ?principal, action == Authz::Action::"document:read", resource);"#,
    )
    .expect("template");
    let mut policies = PolicySet::new();
    policies.add_template(template).expect("add template");
    policies
        .link(
            PolicyId::new("template_read"),
            PolicyId::new("linked_read"),
            HashMap::from([(
                SlotId::principal(),
                EntityUid::from_str(r#"Authz::Document::"doc1""#).expect("uid"),
            )]),
        )
        .expect("link is syntactically complete");

    let result = validate_policy_set(&schema, &policies, GENERATED_POLICY_MAX_DEREF_LEVEL);

    assert!(result.is_err());
}

fn base_resource() -> ResourceType {
    ResourceType {
        id: "document".into(),
        name: "Document".into(),
        description: None,
        actions: vec![
            ActionDefinition {
                name: "read".into(),
                description: None,
            },
            ActionDefinition {
                name: "write".into(),
                description: None,
            },
        ],
        context_schema: None,
    }
}

fn basic_config() -> authz_types::ValidatedConfigurationModel {
    ConfigurationModel {
        resource_types: vec![base_resource()],
        permissions: vec![],
        roles: vec![],
        scope_mappings: vec![],
        authn_providers: vec![],
        step_up_rules: vec![],
        step_up_config: HashMap::new(),
        default_step_up_rule: None,
        description: None,
    }
    .into_validated()
    .expect("valid basic config")
}

fn permission_actions(resource_type: &str, action_names: &[&str]) -> Vec<PermissionActionRef> {
    action_names
        .iter()
        .map(|action_name| PermissionActionRef {
            resource_type: resource_type.into(),
            action_name: (*action_name).into(),
        })
        .collect()
}

fn parse_policy_set(payload: &str) -> PolicySet {
    PolicySet::from_json_str(payload).expect("policy set json")
}

#[test]
fn manifest_includes_slices() {
    let config = ConfigurationModel {
        resource_types: vec![base_resource()],
        permissions: vec![Permission {
            id: "document:editor".into(),
            name: "Editor".into(),
            actions: permission_actions("document", &["read", "write"]),
            not_actions: vec![],
            description: None,
        }],
        roles: vec![Role {
            id: "editor".into(),
            name: "Editor".into(),
            description: None,
            permissions: vec![RolePermission {
                permission_id: PermissionId::new("document:editor").expect("permission id"),
                scopes: vec![Scope::Tenant],
            }],
            actions: vec![],
            not_actions: vec![],
            assignment_policy: crate::bundle::permanent_assignment_policy(),
        }],
        scope_mappings: Vec::new(),
        description: None,
        authn_providers: vec![],
        step_up_rules: Vec::new(),
        step_up_config: HashMap::new(),
        default_step_up_rule: None,
    };

    let config = config.into_validated().expect("valid config");
    let bundle = compile_policy_bundle(&config, 1).expect("bundle");
    assert_eq!(1, bundle.schema_slices.len());
    assert_eq!(1, bundle.policy_slices.len());
    assert!(bundle.base_schema_json.len() > 10);
    assert_eq!(1, bundle.manifest.policy_slices.len());
    assert_eq!("document", bundle.manifest.policy_slices[0].key);
}

#[test]
fn policy_slice_chunks_when_soft_limit_is_exceeded() {
    // Build enough roles to force chunking for a single resource type.
    let action_names = (0..128).map(|idx| format!("a{idx}")).collect::<Vec<_>>();
    let mut roles = Vec::new();
    let role_suffix = "x".repeat(118);
    for idx in 0..200 {
        roles.push(Role {
            id: format!("role_{idx}_{role_suffix}"),
            name: format!("Bulk {idx}"),
            description: None,
            permissions: vec![RolePermission {
                permission_id: PermissionId::new("document:editor").expect("permission id"),
                scopes: vec![Scope::Tenant],
            }],
            actions: vec![],
            not_actions: vec![],
            assignment_policy: crate::bundle::permanent_assignment_policy(),
        });
    }

    let config = ConfigurationModel {
        resource_types: vec![ResourceType {
            id: "document".into(),
            name: "Document".into(),
            description: None,
            actions: action_names
                .iter()
                .map(|name| ActionDefinition {
                    name: name.clone(),
                    description: None,
                })
                .collect(),
            context_schema: None,
        }],
        permissions: vec![Permission {
            id: "document:editor".into(),
            name: "Editor".into(),
            actions: action_names
                .iter()
                .map(|action_name| PermissionActionRef {
                    resource_type: "document".into(),
                    action_name: action_name.clone(),
                })
                .collect(),
            not_actions: vec![],
            description: None,
        }],
        roles,
        scope_mappings: Vec::new(),
        description: None,
        authn_providers: vec![],
        step_up_rules: Vec::new(),
        step_up_config: HashMap::new(),
        default_step_up_rule: None,
    };

    let config = config.into_validated().expect("valid config");
    let (bundle, generated) = crate::bundle::compile_policy_bundle_with_policy_sets(&config, 1)
        .expect("bundle and strictly checked policies");
    assert!(
        bundle.policy_slices.len() > 1,
        "expected multiple policy slices for oversized resource policy set"
    );
    assert!(
        bundle
            .policy_slices
            .iter()
            .all(|slice| slice.size_bytes <= SLICE_SOFT_MAX_BYTES)
    );
    let reparsed = parse_policy_sets(&bundle).expect("policies from public JSON");
    assert_eq!(generated.by_resource_type, reparsed.by_resource_type);
    for slice in &bundle.policy_slices {
        let policy_set = parse_policy_set(&slice.policies_json);
        for linked in policy_set.policies().filter(|policy| !policy.is_static()) {
            let template_id = linked.template_id().expect("template id");
            assert!(
                policy_set.template(template_id).is_some(),
                "slice must include linked policy template"
            );
        }
    }
}

#[test]
fn bundle_compilation_is_deterministic() {
    let config = ConfigurationModel {
        resource_types: vec![base_resource()],
        permissions: vec![Permission {
            id: "document:editor".into(),
            name: "Editor".into(),
            actions: permission_actions("document", &["read", "write"]),
            not_actions: vec![],
            description: None,
        }],
        roles: vec![
            Role {
                id: "role_a".into(),
                name: "Role A".into(),
                description: None,
                permissions: vec![RolePermission {
                    permission_id: PermissionId::new("document:editor").expect("permission id"),
                    scopes: vec![Scope::Tenant],
                }],
                actions: vec![],
                not_actions: vec![],
                assignment_policy: crate::bundle::permanent_assignment_policy(),
            },
            Role {
                id: "role_b".into(),
                name: "Role B".into(),
                description: None,
                permissions: vec![RolePermission {
                    permission_id: PermissionId::new("document:editor").expect("permission id"),
                    scopes: vec![Scope::Org],
                }],
                actions: vec![],
                not_actions: vec![],
                assignment_policy: crate::bundle::permanent_assignment_policy(),
            },
        ],
        scope_mappings: Vec::new(),
        description: None,
        authn_providers: vec![],
        step_up_rules: Vec::new(),
        step_up_config: HashMap::new(),
        default_step_up_rule: None,
    }
    .into_validated()
    .expect("valid config");

    let bundle_a = compile_policy_bundle(&config, 1).expect("bundle a");
    let bundle_b = compile_policy_bundle(&config, 1).expect("bundle b");
    assert_eq!(bundle_a.policy_slices, bundle_b.policy_slices);
}

#[test]
fn compiled_bundle_round_trips_through_public_json() {
    let config = ConfigurationModel {
        resource_types: vec![base_resource()],
        permissions: vec![Permission {
            id: "document:editor".into(),
            name: "Editor".into(),
            actions: permission_actions("document", &["read", "write"]),
            not_actions: vec![],
            description: None,
        }],
        roles: vec![Role {
            id: "editor".into(),
            name: "Editor".into(),
            description: None,
            permissions: vec![RolePermission {
                permission_id: PermissionId::new("document:editor").expect("permission id"),
                scopes: vec![Scope::Tenant],
            }],
            actions: vec![],
            not_actions: vec![],
            assignment_policy: crate::bundle::permanent_assignment_policy(),
        }],
        scope_mappings: Vec::new(),
        description: None,
        authn_providers: vec![],
        step_up_rules: Vec::new(),
        step_up_config: HashMap::new(),
        default_step_up_rule: None,
    }
    .into_validated()
    .expect("valid config");

    let bundle = compile_policy_bundle(&config, 42).expect("bundle");
    let json = bundle.as_json().expect("bundle json");
    let decoded: crate::CompiledBundle = serde_json::from_str(&json).expect("decoded bundle");

    assert_eq!(decoded, bundle);
    assert_eq!(decoded.version, 42);
    let generated =
        parse_policy_sets_for_config(&config, &decoded).expect("strictly checked policies");
    let reparsed = parse_policy_sets(&decoded).expect("policies from public JSON");
    assert_eq!(generated.by_resource_type, reparsed.by_resource_type);
    let compiled = compile_policy_sets(&config).expect("policies without a bundle");
    assert_eq!(compiled.by_resource_type, generated.by_resource_type);
}

#[test]
fn native_policy_set_rejects_policy_template_and_link_id_collisions() {
    let mut policies = PolicySet::new();
    let policy = Policy::parse(
        Some(PolicyId::new("shared_id")),
        r#"permit(principal, action, resource);"#,
    )
    .expect("static policy");
    policies.add(policy.clone()).expect("first policy");
    assert!(
        policies.add(policy).is_err(),
        "duplicate policy id must fail"
    );

    let colliding_template = Template::parse(
        Some(PolicyId::new("shared_id")),
        r#"permit(principal in ?principal, action, resource);"#,
    )
    .expect("template");
    assert!(
        policies.add_template(colliding_template).is_err(),
        "template id must not collide with a policy id"
    );

    let template = Template::parse(
        Some(PolicyId::new("template_id")),
        r#"permit(principal in ?principal, action, resource);"#,
    )
    .expect("template");
    policies.add_template(template).expect("unique template");
    let values = HashMap::from([(
        SlotId::principal(),
        EntityUid::from_str(r#"Authz::Role::"reader""#).expect("role uid"),
    )]);
    policies
        .link(
            PolicyId::new("template_id"),
            PolicyId::new("linked_id"),
            values.clone(),
        )
        .expect("first link");
    assert!(
        policies
            .link(
                PolicyId::new("template_id"),
                PolicyId::new("linked_id"),
                values,
            )
            .is_err(),
        "linked policy id collision must fail"
    );
}

#[test]
fn native_policy_set_rejects_incomplete_slot_binding() {
    let template = Template::parse(
        Some(PolicyId::new("template_id")),
        r#"permit(principal in ?principal, action, resource);"#,
    )
    .expect("template");
    let mut policies = PolicySet::new();
    policies.add_template(template).expect("template");

    assert!(
        policies
            .link(
                PolicyId::new("template_id"),
                PolicyId::new("linked_id"),
                HashMap::new(),
            )
            .is_err(),
        "missing principal slot must fail"
    );
}

#[test]
fn generated_policy_set_losslessly_round_trips_through_pst_json_and_cedar_text() {
    let bundle = compile_policy_bundle(&basic_config(), 1).expect("bundle");
    let original = PolicySet::from_json_str(&bundle.policy_slices[0].policies_json)
        .expect("generated policy JSON");
    let original_policy_count = original.num_of_policies();
    let original_template_count = original.num_of_templates();
    let pst = original.to_pst().expect("generated PST");
    let from_pst = PolicySet::from_pst(pst.clone()).expect("PST policy set");
    assert_eq!(from_pst.to_pst().expect("round-trip PST"), pst);

    let json = from_pst.clone().to_json().expect("PST JSON");
    let from_json = PolicySet::from_json_value(json).expect("parsed PST JSON");
    assert_eq!(from_json.num_of_policies(), original_policy_count);
    assert_eq!(from_json.num_of_templates(), original_template_count);

    let cedar_text = from_json.to_string();
    let from_text = PolicySet::from_str(&cedar_text).expect("diagnostic Cedar text");
    assert_eq!(from_text.num_of_policies(), original_policy_count);
}

#[test]
fn parsed_bundles_reject_oversized_policy_slices_before_cedar_parsing() {
    let mut bundle = compile_policy_bundle(&basic_config(), 1).expect("bundle");
    bundle.policy_slices[0].policies_json = "x".repeat(SLICE_SOFT_MAX_BYTES + 1);

    let error = parse_policy_sets(&bundle).expect_err("oversized policy slices must be bounded");
    assert!(
        error
            .to_string()
            .contains("policy slice exceeds size limit")
    );
}

#[test]
fn parsed_bundles_reject_excessive_schema_counts_before_hashing() {
    let config = basic_config();
    let mut bundle = compile_policy_bundle(&config, 1).expect("bundle");
    bundle.schema_slices = vec![
        SchemaSlice {
            resource_type: "document".into(),
            schema_json: String::new(),
            size_bytes: 0,
        };
        MAX_SCHEMA_SLICES + 1
    ];

    let error = validate_bundle_integrity(&bundle)
        .expect_err("bundles with excessive schema counts must be rejected");
    assert!(
        error
            .to_string()
            .contains("schema slice count exceeds maximum")
    );
}

#[test]
fn compiled_bundle_manifest_binds_all_payloads_with_digests() {
    let bundle = compile_policy_bundle(&basic_config(), 7).expect("bundle");

    assert_eq!(bundle.manifest.version, 7);
    assert_eq!(bundle.manifest.config_fingerprint.len(), 64);
    assert_eq!(bundle.manifest.base_schema_sha256.len(), 64);
    assert!(
        bundle
            .manifest
            .schema_slices
            .iter()
            .all(|slice| slice.sha256.len() == 64)
    );
    assert!(
        bundle
            .manifest
            .policy_slices
            .iter()
            .all(|slice| slice.sha256.len() == 64)
    );
    parse_policy_sets(&bundle).expect("compiled bundle integrity");
}

#[test]
fn parsed_bundle_rejects_missing_or_mutated_integrity_metadata() {
    let original = compile_policy_bundle(&basic_config(), 1).expect("bundle");

    let mut missing_fingerprint = original.clone();
    missing_fingerprint.manifest.config_fingerprint = String::new();
    let error = parse_policy_sets(&missing_fingerprint).expect_err("empty fingerprint must reject");
    assert!(
        error
            .to_string()
            .contains("configuration fingerprint is empty")
    );

    let mut mutated_payload = original.clone();
    mutated_payload.policy_slices[0].policies_json.push(' ');
    let error = parse_policy_sets(&mutated_payload).expect_err("mutated payload must reject");
    assert!(
        error
            .to_string()
            .contains("policy slice size metadata mismatch")
    );

    let mut mutated_manifest = original;
    mutated_manifest.manifest.base_schema_sha256 = "0".repeat(64);
    let error = parse_policy_sets(&mutated_manifest).expect_err("mutated manifest must reject");
    assert!(error.to_string().contains("base schema digest mismatch"));
}

fn step_up_model(
    action_rules: impl IntoIterator<Item = (&'static str, &'static str)>,
) -> ConfigurationModel {
    let mut action_rule_map = HashMap::new();
    for (action, rule) in action_rules {
        action_rule_map.insert(action.to_string(), rule.to_string());
    }

    let mut step_up_config = HashMap::new();
    step_up_config.insert(
        "document".to_string(),
        StepUpConfig {
            default_rule: None,
            action_rules: action_rule_map,
        },
    );

    ConfigurationModel {
        resource_types: vec![base_resource()],
        permissions: Vec::new(),
        roles: Vec::new(),
        scope_mappings: Vec::new(),
        authn_providers: Vec::new(),
        step_up_rules: vec![
            StepUpRule::require_acr("rule_read", "Read rule", authz_types::AcrLevel::MultiFactor),
            StepUpRule::require_acr(
                "rule_write",
                "Write rule",
                authz_types::AcrLevel::HardwareToken,
            ),
        ],
        step_up_config,
        default_step_up_rule: None,
        description: None,
    }
}

fn digest(payload: &str) -> String {
    Sha256::digest(payload.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn given_step_up_maps_inserted_in_different_orders_when_fingerprinted_then_digest_is_stable() {
    // Given the same validated step-up configuration with object keys inserted
    // in reverse order.
    let first = step_up_model([("read", "rule_read"), ("write", "rule_write")])
        .into_validated()
        .expect("first configuration should validate");
    let second = step_up_model([("write", "rule_write"), ("read", "rule_read")])
        .into_validated()
        .expect("second configuration should validate");

    // When each configuration is converted to its bundle identity.
    let first_fingerprint = configuration_fingerprint(&first).expect("first fingerprint");
    let second_fingerprint = configuration_fingerprint(&second).expect("second fingerprint");

    // Then map insertion order cannot change the canonical identity.
    assert_eq!(first_fingerprint, second_fingerprint);
}

#[test]
fn given_authorization_bearing_rule_change_when_fingerprinted_then_digest_changes() {
    // Given valid configurations that require different assurance for reads or
    // writes.
    let multi_factor = step_up_model([("read", "rule_read")])
        .into_validated()
        .expect("multi-factor configuration should validate");
    let hardware_token = step_up_model([("read", "rule_write")])
        .into_validated()
        .expect("hardware-token configuration should validate");
    let read_and_write = step_up_model([("read", "rule_read"), ("write", "rule_write")])
        .into_validated()
        .expect("read-and-write configuration should validate");

    // When each authorization configuration is converted to its bundle
    // identity.
    let multi_factor_fingerprint =
        configuration_fingerprint(&multi_factor).expect("multi-factor fingerprint");
    let hardware_token_fingerprint =
        configuration_fingerprint(&hardware_token).expect("hardware-token fingerprint");
    let read_and_write_fingerprint =
        configuration_fingerprint(&read_and_write).expect("read-and-write fingerprint");

    // Then changing the required assurance or adding a protected action cannot
    // reuse the old bundle identity.
    assert_ne!(multi_factor_fingerprint, hardware_token_fingerprint);
    assert_ne!(multi_factor_fingerprint, read_and_write_fingerprint);
}

#[test]
fn given_descriptive_only_change_when_fingerprinted_then_digest_remains_bound_to_authorization() {
    // Given two configurations that differ only in the human-readable
    // description.
    let mut described_model = step_up_model([("read", "rule_read")]);
    described_model.description = Some("release note".into());
    let described = described_model
        .into_validated()
        .expect("described configuration should validate");
    let undescribed = step_up_model([("read", "rule_read")])
        .into_validated()
        .expect("undescribed configuration should validate");

    // When each configuration is fingerprinted for a persisted bundle.
    let described_fingerprint =
        configuration_fingerprint(&described).expect("described fingerprint");
    let undescribed_fingerprint =
        configuration_fingerprint(&undescribed).expect("undescribed fingerprint");

    // Then descriptive metadata does not invalidate the authorization artifact.
    assert_eq!(described_fingerprint, undescribed_fingerprint);
}

#[test]
fn given_repeated_role_grants_when_compiling_then_oversized_template_fails_closed() {
    // Given the maximum number of repeated grants on one role, each with the
    // same action shape.
    let permission_id = PermissionId::new("document:editor").expect("permission id");
    let repeated_permissions = (0..1024)
        .map(|_| RolePermission {
            permission_id: permission_id.clone(),
            scopes: vec![Scope::Tenant],
        })
        .collect();
    let model = ConfigurationModel {
        resource_types: vec![base_resource()],
        permissions: vec![Permission {
            id: "document:editor".into(),
            name: "Editor".into(),
            actions: vec![PermissionActionRef {
                resource_type: "document".into(),
                action_name: "read".into(),
            }],
            not_actions: Vec::new(),
            description: None,
        }],
        roles: vec![Role {
            id: format!("role_{}", "x".repeat(52)),
            name: "Bulk role".into(),
            description: None,
            permissions: repeated_permissions,
            actions: Vec::new(),
            not_actions: Vec::new(),
            assignment_policy: crate::bundle::permanent_assignment_policy(),
        }],
        scope_mappings: Vec::new(),
        authn_providers: Vec::new(),
        step_up_rules: Vec::new(),
        step_up_config: HashMap::new(),
        default_step_up_rule: None,
        description: None,
    };
    let config = model
        .into_validated()
        .expect("repeated grants should remain within the validated count limit");

    // When the compiler tries to fit the generated template and its links into
    // one slice.
    let error = compile_policy_bundle(&config, 1)
        .expect_err("a template larger than the slice limit must be rejected");

    // Then oversized policy input is rejected before a bundle can be published.
    assert!(
        error
            .to_string()
            .contains("policy slice exceeds soft limit")
    );
}

#[test]
fn given_policies_over_the_total_limit_when_compiling_then_publication_is_refused() {
    // Given a valid model whose slices each fit, while together they exceed
    // what a runtime loads. One long sign-in method makes every policy large.
    let policy_bytes = 100 * 1024;
    let action_names = (0..=BUNDLE_POLICY_MAX_BYTES / policy_bytes)
        .map(|index| format!("a{index}"))
        .collect::<Vec<_>>();
    let actions = action_names.iter().map(String::as_str).collect::<Vec<_>>();
    let mut model = document_model(
        &actions,
        vec![document_permission("document:editor", &actions, &[])],
        vec![role("editor", &[("document:editor", &[Scope::Tenant])])],
    );
    model.step_up_rules = vec![StepUpRule::require_amr(
        "long",
        "Long method",
        vec!["x".repeat(policy_bytes)],
    )];
    model.default_step_up_rule = Some("long".into());
    let config = model.into_validated().expect("valid config");

    // When it is compiled for publication.
    let error = compile_policy_bundle(&config, 1)
        .expect_err("a bundle that no runtime loads must not be published");

    // Then it is refused with the limit that loading applies.
    assert!(
        error.to_string().contains("policy bundle exceeds maximum"),
        "{error}"
    );
}

#[test]
fn given_one_model_when_the_generator_version_changes_then_the_fingerprint_changes() {
    // Given one model compiled by this generator and by the one before it.
    let config = basic_config();
    let current = configuration_fingerprint(&config).expect("current fingerprint");
    let previous = fingerprint_for_generator(&config, BUNDLE_GENERATOR_VERSION - 1)
        .expect("previous fingerprint");
    let mut bundle = compile_policy_bundle(&config, 1).expect("bundle");
    assert_eq!(bundle.manifest.config_fingerprint, current);

    // When the earlier generator's bundle is loaded for the same model.
    bundle.manifest.config_fingerprint = previous;
    let error = parse_policy_sets_for_config(&config, &bundle)
        .expect_err("policies of another generator must not be used");

    // Then it is refused by its fingerprint.
    assert!(error.to_string().contains("fingerprint does not match"));
}

#[test]
fn given_compiled_bundle_when_serialized_and_decoded_then_integrity_metadata_survives() {
    // Given a valid public bundle with a schema and policy payload.
    let config = step_up_model([("read", "rule_read")])
        .into_validated()
        .expect("configuration should validate");
    let bundle = compile_policy_bundle(&config, 9).expect("bundle should compile");

    // When it crosses the public JSON boundary and is decoded again.
    let json = bundle.as_json().expect("bundle JSON");
    let decoded: CompiledBundle = serde_json::from_str(&json).expect("decoded bundle");

    // Then payload sizes and SHA-256 metadata remain exactly bound to their
    // bytes.
    assert_eq!(decoded, bundle);
    assert_eq!(
        decoded.manifest.base_schema_sha256,
        digest(&decoded.base_schema_json)
    );
    for (slice, metadata) in decoded
        .schema_slices
        .iter()
        .zip(decoded.manifest.schema_slices.iter())
    {
        assert_eq!(metadata.size_bytes, slice.schema_json.len());
        assert_eq!(metadata.sha256, digest(&slice.schema_json));
    }
    for (slice, metadata) in decoded
        .policy_slices
        .iter()
        .zip(decoded.manifest.policy_slices.iter())
    {
        assert_eq!(metadata.size_bytes, slice.policies_json.len());
        assert_eq!(metadata.sha256, digest(&slice.policies_json));
    }
    validate_bundle_integrity(&decoded).expect("decoded bundle integrity");
}
