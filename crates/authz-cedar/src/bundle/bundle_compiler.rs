use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use authz_types::ValidatedConfigurationModel;
use cedar_policy::{
    EntityId, EntityTypeName, EntityUid, Policy, PolicyId, PolicySet, SlotId, Template,
};
use serde::{Deserialize, Serialize};

use crate::{
    BUNDLE_GENERATOR_VERSION, BundleManifest, CedarError, ParsedPolicySets, PolicySlice,
    SLICE_SOFT_MAX_BYTES, SchemaSlice, SliceMeta,
    bundle::{check_bundle_limits, enforce_size, sha256_hex, validate_policy_set},
    constants::GENERATED_POLICY_MAX_DEREF_LEVEL,
    policy::{
        PolicyDocument, StaticPolicyEntry, TemplateGroup, TemplateLinkEntry,
        generate_policy_document_for_resource,
    },
    schema::{
        ensure_unique_resource_entity_names, generate_base_schema, generate_schema_for_resource,
    },
};

/// Compiles the policies that a runtime evaluates, without the payloads of a
/// bundle. The policies are the same as those of [`compile_policy_bundle`],
/// which publication uses to apply the size limits.
pub fn compile_policy_sets(
    config: &ValidatedConfigurationModel,
) -> Result<ParsedPolicySets, CedarError> {
    ensure_unique_resource_entity_names(config)?;
    let by_resource_type = config
        .resource_types
        .iter()
        .map(|resource_type| {
            let compiled = CompiledResource::compile(config, &resource_type.id)?;
            Ok((resource_type.id.clone(), Arc::new(compiled.policies)))
        })
        .collect::<Result<HashMap<_, _>, CedarError>>()?;
    Ok(ParsedPolicySets { by_resource_type })
}

/// Compile a sharded policy bundle (per-resource slices) for a specific config
/// version.
pub fn compile_policy_bundle(
    config: &ValidatedConfigurationModel,
    version: u64,
) -> Result<CompiledBundle, CedarError> {
    compile_policy_bundle_with_policy_sets(config, version).map(|(bundle, _)| bundle)
}

pub(crate) fn compile_policy_bundle_with_policy_sets(
    config: &ValidatedConfigurationModel,
    version: u64,
) -> Result<(CompiledBundle, ParsedPolicySets), CedarError> {
    ensure_unique_resource_entity_names(config)?;
    let config_fingerprint = configuration_fingerprint(config)?;
    let base_schema_json = generate_base_schema()?;
    enforce_size("base schema", base_schema_json.len())?;

    let mut schema_slices = Vec::new();
    let mut policy_slices = Vec::new();
    let mut by_resource_type = HashMap::with_capacity(config.resource_types.len());
    for rt in &config.resource_types {
        let CompiledResource {
            schema_json,
            document,
            policies,
        } = CompiledResource::compile(config, &rt.id)?;
        let schema_size = schema_json.len();
        enforce_size("schema slice", schema_size)?;
        policy_slices.extend(split_policy_slices(&rt.id, &document)?);
        schema_slices.push(SchemaSlice {
            resource_type: rt.id.clone(),
            schema_json,
            size_bytes: schema_size,
        });
        by_resource_type.insert(rt.id.clone(), Arc::new(policies));
    }

    let mut policy_slice_counts: HashMap<String, usize> = HashMap::new();
    let manifest = BundleManifest {
        version,
        config_fingerprint,
        base_schema_sha256: sha256_hex(base_schema_json.as_bytes()),
        schema_slices: schema_slices
            .iter()
            .map(|s| SliceMeta {
                key: s.resource_type.clone(),
                size_bytes: s.size_bytes,
                sha256: sha256_hex(s.schema_json.as_bytes()),
            })
            .collect(),
        policy_slices: policy_slices
            .iter()
            .map(|s| SliceMeta {
                key: {
                    let entry = policy_slice_counts
                        .entry(s.resource_type.clone())
                        .or_insert(0);
                    let key = if *entry == 0 {
                        s.resource_type.clone()
                    } else {
                        format!("{}#{entry}", s.resource_type)
                    };
                    *entry += 1;
                    key
                },
                size_bytes: s.size_bytes,
                sha256: sha256_hex(s.policies_json.as_bytes()),
            })
            .collect(),
        compiled_at_ms: None,
    };

    let bundle = CompiledBundle {
        base_schema_json,
        schema_slices,
        policy_slices,
        manifest,
        version,
    };
    check_bundle_limits(&bundle)
        .map_err(|error| CedarError::bundle_compilation(error.to_string()))?;
    Ok((bundle, ParsedPolicySets { by_resource_type }))
}

/// The generated and strictly validated policy of one resource type.
struct CompiledResource {
    schema_json: String,
    document: NativePolicyDocument,
    policies: PolicySet,
}

impl CompiledResource {
    fn compile(
        config: &ValidatedConfigurationModel,
        resource_type: &str,
    ) -> Result<Self, CedarError> {
        let schema_json = generate_schema_for_resource(config, resource_type)?;
        let document = NativePolicyDocument::from_policy_document(
            &generate_policy_document_for_resource(config, resource_type)?,
        )?;
        let policies = policy_set_from(&document.static_policies, &document.template_groups)?;
        validate_policy_set(&schema_json, &policies, GENERATED_POLICY_MAX_DEREF_LEVEL)?;
        Ok(Self {
            schema_json,
            document,
            policies,
        })
    }
}

/// Return the stable SHA-256 identity of the generator and the validated
/// configuration that produce a bundle. Runtime consumers compare this value
/// before parsing policy JSON, so neither a bundle from another configuration
/// nor one from another generator can be reused.
pub fn configuration_fingerprint(
    config: &ValidatedConfigurationModel,
) -> Result<String, CedarError> {
    fingerprint_for_generator(config, BUNDLE_GENERATOR_VERSION)
}

pub(super) fn fingerprint_for_generator(
    config: &ValidatedConfigurationModel,
    generator_version: u32,
) -> Result<String, CedarError> {
    // The persisted configuration payload deliberately omits the descriptive
    // top-level note (see AuxFn's ConfigEntity persistence path).  Excluding
    // it here keeps the bundle identity tied to authorization semantics and
    // makes a bundle compiled before persistence reusable after hydration.
    let mut model = (**config).clone();
    model.description = None;
    let value = serde_json::to_value(model)
        .map_err(|_| CedarError::bundle_compilation("configuration serialization failed"))?;
    let canonical = canonicalize_json(value);
    let bytes = serde_json::to_vec(&(generator_version, canonical))
        .map_err(|_| CedarError::bundle_compilation("configuration canonicalization failed"))?;
    Ok(sha256_hex(bytes))
}

fn canonicalize_json(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(object) => {
            let sorted = object.into_iter().collect::<BTreeMap<_, _>>();
            let mut canonical = serde_json::Map::with_capacity(sorted.len());
            for (key, value) in sorted {
                canonical.insert(key, canonicalize_json(value));
            }
            serde_json::Value::Object(canonical)
        }
        serde_json::Value::Array(values) => serde_json::Value::Array(
            values
                .into_iter()
                .map(canonicalize_json)
                .collect::<Vec<_>>(),
        ),
        scalar => scalar,
    }
}

fn split_policy_slices(
    resource_type: &str,
    prepared: &NativePolicyDocument,
) -> Result<Vec<PolicySlice>, CedarError> {
    if prepared.template_groups.is_empty() {
        let payload = serialize_policy_payload(prepared.static_policies.as_slice(), &[])
            .map_err(|_| policy_slice_error())?;
        let size = payload.len();
        enforce_size("policy slice", size)?;
        return Ok(vec![PolicySlice {
            resource_type: resource_type.to_string(),
            policies_json: payload,
            size_bytes: size,
        }]);
    }

    let mut slices = Vec::new();
    let mut include_static_policies = !prepared.static_policies.is_empty();
    let mut start_idx = 0_usize;
    'next_slice: while start_idx < prepared.template_groups.len() {
        let static_policies = if include_static_policies {
            prepared.static_policies.as_slice()
        } else {
            &[]
        };
        let mut candidate_set = policy_set_with_static_policies(static_policies)?;
        let mut end_idx = start_idx;
        let mut largest_fitting_chunk: Option<(usize, String)> = None;

        while end_idx < prepared.template_groups.len() {
            add_template_group(&mut candidate_set, &prepared.template_groups[end_idx])?;
            let candidate_payload =
                serialize_policy_set(&candidate_set).map_err(|_| policy_slice_error())?;

            if candidate_payload.len() <= SLICE_SOFT_MAX_BYTES {
                largest_fitting_chunk = Some((end_idx, candidate_payload));
                end_idx += 1;
                continue;
            }

            if let Some((last_fit_end_idx, payload)) = largest_fitting_chunk.take() {
                let payload_size = payload.len();
                slices.push(PolicySlice {
                    resource_type: resource_type.to_string(),
                    policies_json: payload,
                    size_bytes: payload_size,
                });
                start_idx = last_fit_end_idx + 1;
                include_static_policies = false;
                continue 'next_slice;
            }

            if include_static_policies {
                let static_only_payload = serialize_policy_payload(static_policies, &[])
                    .map_err(|_| policy_slice_error())?;
                let static_only_size = static_only_payload.len();
                enforce_size("policy slice", static_only_size)?;
                slices.push(PolicySlice {
                    resource_type: resource_type.to_string(),
                    policies_json: static_only_payload,
                    size_bytes: static_only_size,
                });
                include_static_policies = false;
                continue 'next_slice;
            }

            return Err(CedarError::bundle_compilation(format!(
                "policy slice exceeds soft limit {SLICE_SOFT_MAX_BYTES} bytes: {}",
                candidate_payload.len()
            )));
        }

        let Some((last_fit_end_idx, payload)) = largest_fitting_chunk.take() else {
            break;
        };
        let payload_size = payload.len();
        slices.push(PolicySlice {
            resource_type: resource_type.to_string(),
            policies_json: payload,
            size_bytes: payload_size,
        });
        start_idx = last_fit_end_idx + 1;
        include_static_policies = false;
    }

    if include_static_policies {
        let static_only_payload =
            serialize_policy_payload(prepared.static_policies.as_slice(), &[])
                .map_err(|_| policy_slice_error())?;
        let static_only_size = static_only_payload.len();
        enforce_size("policy slice", static_only_size)?;
        slices.push(PolicySlice {
            resource_type: resource_type.to_string(),
            policies_json: static_only_payload,
            size_bytes: static_only_size,
        });
    }

    Ok(slices)
}

#[derive(Debug)]
struct NativePolicyDocument {
    static_policies: Vec<Policy>,
    template_groups: Vec<NativeTemplateGroup>,
}

impl NativePolicyDocument {
    fn from_policy_document(document: &PolicyDocument) -> Result<Self, CedarError> {
        Ok(Self {
            static_policies: document
                .static_policies
                .iter()
                .map(parse_static_policy)
                .collect::<Result<Vec<_>, _>>()?,
            template_groups: document
                .template_groups
                .iter()
                .map(NativeTemplateGroup::from_template_group)
                .collect::<Result<Vec<_>, _>>()?,
        })
    }
}

fn parse_static_policy(policy: &StaticPolicyEntry) -> Result<Policy, CedarError> {
    Policy::parse(
        Some(PolicyId::new(policy.policy_id.clone())),
        policy.policy_text.as_str(),
    )
    .map_err(|_| CedarError::policy_generation("policy syntax is invalid"))
}

#[derive(Debug)]
struct NativeTemplateGroup {
    template: Template,
    links: Vec<NativeTemplateLink>,
}

impl NativeTemplateGroup {
    fn from_template_group(group: &TemplateGroup) -> Result<Self, CedarError> {
        let template = Template::parse(
            Some(PolicyId::new(group.template_id.clone())),
            group.template_text.as_str(),
        )
        .map_err(|_| CedarError::policy_generation("policy template syntax is invalid"))?;
        Ok(Self {
            template,
            links: group
                .links
                .iter()
                .map(NativeTemplateLink::from_template_link)
                .collect::<Result<Vec<_>, _>>()?,
        })
    }
}

#[derive(Debug)]
struct NativeTemplateLink {
    policy_id: PolicyId,
    principal: EntityUid,
}

impl NativeTemplateLink {
    fn from_template_link(link: &TemplateLinkEntry) -> Result<Self, CedarError> {
        let entity_type = "Authz::Role"
            .parse::<EntityTypeName>()
            .map_err(|_| CedarError::policy_generation("role entity type is invalid"))?;
        let entity_id = EntityId::new(link.role_id.clone());
        Ok(Self {
            policy_id: PolicyId::new(link.policy_id.clone()),
            principal: EntityUid::from_type_name_and_id(entity_type, entity_id),
        })
    }
}

fn serialize_policy_payload(
    static_policies: &[Policy],
    template_groups: &[NativeTemplateGroup],
) -> Result<String, CedarError> {
    serialize_policy_set(&policy_set_from(static_policies, template_groups)?)
}

fn policy_set_from(
    static_policies: &[Policy],
    template_groups: &[NativeTemplateGroup],
) -> Result<PolicySet, CedarError> {
    let mut policies = policy_set_with_static_policies(static_policies)?;
    for group in template_groups {
        add_template_group(&mut policies, group)?;
    }
    Ok(policies)
}

fn policy_set_with_static_policies(static_policies: &[Policy]) -> Result<PolicySet, CedarError> {
    let mut policies = PolicySet::new();
    for policy in static_policies {
        policies
            .add(policy.clone())
            .map_err(|_| CedarError::policy_generation("policy set rejected a policy"))?;
    }
    Ok(policies)
}

fn add_template_group(
    policies: &mut PolicySet,
    group: &NativeTemplateGroup,
) -> Result<(), CedarError> {
    let template_id = group.template.id().clone();
    policies
        .add_template(group.template.clone())
        .map_err(|_| CedarError::policy_generation("policy set rejected a template"))?;
    for link in &group.links {
        policies
            .link(
                template_id.clone(),
                link.policy_id.clone(),
                HashMap::from([(SlotId::principal(), link.principal.clone())]),
            )
            .map_err(|_| CedarError::policy_generation("policy template link is invalid"))?;
    }
    Ok(())
}

fn serialize_policy_set(policies: &PolicySet) -> Result<String, CedarError> {
    let json = policies
        .clone()
        .to_json()
        .map_err(|_| CedarError::policy_generation("policy set serialization failed"))?;
    serde_json::to_string(&json)
        .map_err(|_| CedarError::policy_generation("policy JSON serialization failed"))
}

fn policy_slice_error() -> CedarError {
    CedarError::bundle_compilation("failed serializing policy slice")
}

/// Sharded compiled bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledBundle {
    pub base_schema_json: String,
    pub schema_slices: Vec<SchemaSlice>,
    pub policy_slices: Vec<PolicySlice>,
    pub manifest: BundleManifest,
    pub version: u64,
}

impl CompiledBundle {
    pub fn as_json(&self) -> Result<String, CedarError> {
        serde_json::to_string(self)
            .map_err(|_| CedarError::bundle_compilation("compiled bundle serialization failed"))
    }
}
