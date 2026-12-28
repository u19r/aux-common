/// Identifies the output of the schema and policy generators. It is part of
/// the bundle fingerprint. A sidecar can hold a bundle from a server with
/// another generator. The fingerprint lets it refuse that bundle on every
/// request without a Cedar compile. Raise the number whenever generated
/// schemas or policies change.
pub const BUNDLE_GENERATOR_VERSION: u32 = 3;

/// Soft ceiling for any persisted slice. Keep this well below backend item-size
/// limits.
pub const SLICE_SOFT_MAX_BYTES: usize = 128 * 1024;
/// Maximum aggregate policy JSON of one bundle.
pub const BUNDLE_POLICY_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of policy slices in one bundle.
pub const MAX_POLICY_SLICES: usize = 4_096;
/// Maximum number of schema slices in one bundle.
pub const MAX_SCHEMA_SLICES: usize = 4_096;
/// Maximum aggregate schema payload of one bundle.
pub const BUNDLE_SCHEMA_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Maximum aggregate manifest metadata of one bundle.
pub const BUNDLE_MANIFEST_MAX_BYTES: usize = 16 * 1024 * 1024;

/// The only action the public-read exemption admits.
pub const PUBLIC_READ_ACTION: &str = "read";

pub(crate) const GENERATED_POLICY_MAX_DEREF_LEVEL: u32 = 1;

pub(crate) const MAX_CONTEXT_NESTING: usize = 16;
pub(crate) const MAX_CONTEXT_COLLECTION_ITEMS: usize = 1_024;
pub(crate) const MAX_CONTEXT_STRING_BYTES: usize = 64 * 1024;

/// `principal.org_ids` holds the subject's organizations among those the
/// requested resource names, so membership of another organization can neither
/// satisfy nor hide this guard.
pub(crate) const ORG_SCOPE_GUARD: &str =
    "resource has org_id && principal has org_ids && principal.org_ids.contains(resource.org_id)";
pub(crate) const PUBLIC_SCOPE_GUARD: &str = "resource has is_public && resource.is_public == true";
