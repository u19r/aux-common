mod bundle_compiler;
mod slices;
mod validation;

pub(crate) use bundle_compiler::compile_policy_bundle_with_policy_sets;
pub use bundle_compiler::{
    CompiledBundle, compile_policy_bundle, compile_policy_sets, configuration_fingerprint,
};
pub use slices::{BundleManifest, PolicySlice, SchemaSlice, SliceMeta};
pub(crate) use slices::{enforce_size, sha256_hex};
pub use validation::validate_bundle_integrity;
pub(crate) use validation::{bundle_integrity_error, check_bundle_limits, validate_policy_set};

#[cfg(test)]
mod bundle_compiler_tests;
#[cfg(test)]
mod test_support;

#[cfg(test)]
pub(crate) use test_support::{
    document_action, document_model, document_permission, permanent_assignment_policy, role,
};
