use std::collections::HashMap;

use cedar_policy::{PolicySet, Schema, ValidationMode, Validator};

use crate::{
    BUNDLE_MANIFEST_MAX_BYTES, BUNDLE_POLICY_MAX_BYTES, BUNDLE_SCHEMA_MAX_BYTES, BundleLimitError,
    BundleManifest, CedarError, CompiledBundle, MAX_POLICY_SLICES, MAX_SCHEMA_SLICES,
    SLICE_SOFT_MAX_BYTES, SchemaSlice, SliceMeta, bundle::sha256_hex,
};

pub(crate) fn validate_policy_set(
    schema_json: &str,
    policy_set: &PolicySet,
    max_deref_level: u32,
) -> Result<(), CedarError> {
    let schema = Schema::from_json_str(schema_json)
        .map_err(|_| CedarError::bundle_compilation("invalid Cedar schema"))?;
    let result = Validator::new(schema).validate_with_level(
        policy_set,
        ValidationMode::Strict,
        max_deref_level,
    );
    if result.validation_passed_without_warnings() {
        return Ok(());
    }

    Err(CedarError::bundle_compilation(format!(
        "Cedar strict validation failed at maximum dereference level {max_deref_level}"
    )))
}

/// Checks every size and count limit of a bundle without reading its payloads.
///
/// The compiler applies this to its own output, so a configuration that is too
/// large is refused when it is published and not when it is loaded.
pub(crate) fn check_bundle_limits(bundle: &CompiledBundle) -> Result<(), BundleLimitError> {
    let manifest = &bundle.manifest;
    if bundle.schema_slices.len() > MAX_SCHEMA_SLICES {
        return Err(BundleLimitError::SchemaSliceCount);
    }
    if bundle.policy_slices.len() > MAX_POLICY_SLICES {
        return Err(BundleLimitError::PolicySliceCount);
    }
    if manifest.schema_slices.len() > MAX_SCHEMA_SLICES {
        return Err(BundleLimitError::SchemaManifestCount);
    }
    if manifest.policy_slices.len() > MAX_POLICY_SLICES {
        return Err(BundleLimitError::PolicyManifestCount);
    }
    if bundle.base_schema_json.len() > SLICE_SOFT_MAX_BYTES {
        return Err(BundleLimitError::BaseSchemaSize);
    }

    let mut schema_bytes = 0;
    for slice in &bundle.schema_slices {
        if slice.schema_json.len() > SLICE_SOFT_MAX_BYTES {
            return Err(BundleLimitError::SchemaSliceSize);
        }
        schema_bytes += slice.schema_json.len();
    }
    if schema_bytes > BUNDLE_SCHEMA_MAX_BYTES {
        return Err(BundleLimitError::SchemaBundleSize);
    }

    let manifest_bytes = manifest
        .schema_slices
        .iter()
        .chain(&manifest.policy_slices)
        .map(|meta| meta.key.len() + meta.sha256.len() + std::mem::size_of::<SliceMeta>())
        .sum::<usize>();
    if manifest_bytes > BUNDLE_MANIFEST_MAX_BYTES {
        return Err(BundleLimitError::ManifestSize);
    }

    let mut policy_bytes = 0;
    for slice in &bundle.policy_slices {
        if slice.policies_json.len() > SLICE_SOFT_MAX_BYTES {
            return Err(BundleLimitError::PolicySliceSize);
        }
        policy_bytes += slice.policies_json.len();
    }
    if policy_bytes > BUNDLE_POLICY_MAX_BYTES {
        return Err(BundleLimitError::PolicyBundleSize);
    }
    Ok(())
}

/// Validate the self-describing integrity metadata on an untrusted bundle.
///
/// This check is intentionally independent from configuration validation: it
/// detects payload/manifest mismatches before Cedar parses attacker-controlled
/// JSON, while [`crate::validate_bundle_for_config`] binds the same bundle to
/// the configuration that the runtime is about to use.
pub fn validate_bundle_integrity(bundle: &CompiledBundle) -> Result<(), CedarError> {
    check_bundle_limits(bundle).map_err(|error| bundle_integrity_error(error.to_string()))?;
    let manifest = &bundle.manifest;
    if manifest.version != bundle.version {
        return Err(bundle_integrity_error(
            "manifest version does not match bundle version",
        ));
    }

    let config_fingerprint =
        required_digest(&manifest.config_fingerprint, "configuration fingerprint")?;
    if config_fingerprint.len() != 64 || !is_lower_hex(config_fingerprint) {
        return Err(bundle_integrity_error(
            "configuration fingerprint is not a SHA-256 hex digest",
        ));
    }

    let base_schema_digest = required_digest(&manifest.base_schema_sha256, "base schema digest")?;
    if base_schema_digest != sha256_hex(bundle.base_schema_json.as_bytes()) {
        return Err(bundle_integrity_error("base schema digest mismatch"));
    }

    let schema_actual = bundle
        .schema_slices
        .iter()
        .map(schema_integrity_record)
        .collect::<Result<Vec<_>, _>>()?;
    let schema_declared = manifest
        .schema_slices
        .iter()
        .map(declared_integrity_record)
        .collect::<Result<Vec<_>, _>>()?;
    if sorted_records(schema_actual) != sorted_records(schema_declared) {
        return Err(bundle_integrity_error("schema slice manifest mismatch"));
    }

    let policy_actual = bundle
        .policy_slices
        .iter()
        .map(|slice| {
            if slice.resource_type.trim().is_empty() {
                return Err(bundle_integrity_error(
                    "policy slice has empty resource type",
                ));
            }
            if slice.size_bytes != slice.policies_json.len() {
                return Err(bundle_integrity_error(
                    "policy slice size metadata mismatch",
                ));
            }
            Ok((
                slice.resource_type.clone(),
                slice.size_bytes,
                sha256_hex(slice.policies_json.as_bytes()),
            ))
        })
        .collect::<Result<Vec<_>, CedarError>>()?;
    let policy_declared = manifest
        .policy_slices
        .iter()
        .map(|meta| {
            let resource_type = policy_manifest_resource_type(&meta.key)?;
            let (_, size_bytes, digest) = declared_integrity_record(meta)?;
            Ok((resource_type, size_bytes, digest))
        })
        .collect::<Result<Vec<_>, CedarError>>()?;
    if sorted_records(policy_actual) != sorted_records(policy_declared) {
        return Err(bundle_integrity_error("policy slice manifest mismatch"));
    }

    validate_policy_manifest_keys(manifest)?;
    Ok(())
}

pub(crate) fn bundle_integrity_error(message: impl Into<String>) -> CedarError {
    CedarError::evaluation(format!("bundle integrity check failed: {}", message.into()))
}

fn required_digest<'a>(digest: &'a str, label: &str) -> Result<&'a str, CedarError> {
    if digest.is_empty() {
        return Err(bundle_integrity_error(format!("{label} is empty")));
    }
    Ok(digest)
}

fn is_lower_hex(value: &str) -> bool {
    value
        .as_bytes()
        .iter()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

fn schema_integrity_record(slice: &SchemaSlice) -> Result<(String, usize, String), CedarError> {
    if slice.resource_type.trim().is_empty() {
        return Err(bundle_integrity_error(
            "schema slice has empty resource type",
        ));
    }
    if slice.size_bytes != slice.schema_json.len() {
        return Err(bundle_integrity_error(
            "schema slice size metadata mismatch",
        ));
    }
    Ok((
        slice.resource_type.clone(),
        slice.size_bytes,
        sha256_hex(slice.schema_json.as_bytes()),
    ))
}

fn declared_integrity_record(meta: &SliceMeta) -> Result<(String, usize, String), CedarError> {
    if meta.key.trim().is_empty() {
        return Err(bundle_integrity_error("slice manifest key is empty"));
    }
    let digest = required_digest(&meta.sha256, "slice digest")?;
    if digest.len() != 64 || !is_lower_hex(digest) {
        return Err(bundle_integrity_error(
            "slice digest is not a SHA-256 hex digest",
        ));
    }
    Ok((meta.key.clone(), meta.size_bytes, digest.to_string()))
}

fn sorted_records(mut records: Vec<(String, usize, String)>) -> Vec<(String, usize, String)> {
    records.sort();
    records
}

fn policy_manifest_resource_type(key: &str) -> Result<String, CedarError> {
    let Some((resource_type, suffix)) = key.split_once('#') else {
        return Ok(key.to_string());
    };
    if resource_type.is_empty() || suffix.parse::<usize>().is_err() {
        return Err(bundle_integrity_error("invalid policy slice manifest key"));
    }
    Ok(resource_type.to_string())
}

fn validate_policy_manifest_keys(manifest: &BundleManifest) -> Result<(), CedarError> {
    let mut by_resource: HashMap<String, Vec<Option<usize>>> = HashMap::new();
    for meta in &manifest.policy_slices {
        let Some((resource_type, suffix)) = meta.key.split_once('#') else {
            by_resource.entry(meta.key.clone()).or_default().push(None);
            continue;
        };
        let index = suffix
            .parse::<usize>()
            .map(Some)
            .map_err(|_| bundle_integrity_error("invalid policy slice manifest key"))?;
        by_resource
            .entry(resource_type.to_string())
            .or_default()
            .push(index);
    }
    for (resource_type, mut indexes) in by_resource {
        indexes.sort();
        let expected = (0..indexes.len())
            .map(|index| if index == 0 { None } else { Some(index) })
            .collect::<Vec<_>>();
        if indexes != expected {
            return Err(bundle_integrity_error(format!(
                "policy slice manifest keys are not contiguous for {resource_type}"
            )));
        }
    }
    Ok(())
}
