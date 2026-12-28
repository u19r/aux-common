use serde::{Deserialize, Serialize};

use crate::{CedarError, SLICE_SOFT_MAX_BYTES};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SchemaSlice {
    pub resource_type: String,
    pub schema_json: String,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicySlice {
    pub resource_type: String,
    pub policies_json: String,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleManifest {
    pub version: u64,
    /// Fingerprint of the generator version and the validated authorization
    /// configuration that produced this bundle.
    pub config_fingerprint: String,
    /// Digest of the base Cedar schema payload.
    pub base_schema_sha256: String,
    pub schema_slices: Vec<SliceMeta>,
    pub policy_slices: Vec<SliceMeta>,
    pub compiled_at_ms: Option<u128>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SliceMeta {
    pub key: String,
    pub size_bytes: usize,
    /// Digest of the persisted slice payload.
    pub sha256: String,
}

pub(crate) fn sha256_hex(payload: impl AsRef<[u8]>) -> String {
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(payload.as_ref());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn enforce_size(label: &str, bytes: usize) -> Result<(), CedarError> {
    if bytes > SLICE_SOFT_MAX_BYTES {
        return Err(CedarError::bundle_compilation(format!(
            "{label} exceeds soft limit {SLICE_SOFT_MAX_BYTES} bytes: {bytes}"
        )));
    }
    Ok(())
}
