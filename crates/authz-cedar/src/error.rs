use thiserror::Error;

use crate::constants::{BUNDLE_POLICY_MAX_BYTES, MAX_POLICY_SLICES, MAX_SCHEMA_SLICES};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CedarError {
    #[error("Schema generation failed: {message}")]
    SchemaGeneration { message: String },

    #[error("Policy generation failed: {message}")]
    PolicyGeneration { message: String },

    #[error("Template generation failed: {message}")]
    TemplateGeneration { message: String },

    #[error("Bundle compilation failed: {message}")]
    BundleCompilation { message: String },

    #[error("Evaluation failed: {message}")]
    Evaluation { message: String },
}

impl CedarError {
    pub fn schema_generation(message: impl Into<String>) -> Self {
        Self::SchemaGeneration {
            message: message.into(),
        }
    }

    pub fn policy_generation(message: impl Into<String>) -> Self {
        Self::PolicyGeneration {
            message: message.into(),
        }
    }

    pub fn template_generation(message: impl Into<String>) -> Self {
        Self::TemplateGeneration {
            message: message.into(),
        }
    }

    pub fn bundle_compilation(message: impl Into<String>) -> Self {
        Self::BundleCompilation {
            message: message.into(),
        }
    }

    pub fn evaluation(message: impl Into<String>) -> Self {
        Self::Evaluation {
            message: message.into(),
        }
    }
}

/// A resource limit that a compiled bundle exceeds. Publication and loading
/// apply the same limits, so a published bundle always loads.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BundleLimitError {
    #[error("schema slice count exceeds maximum of {}", MAX_SCHEMA_SLICES)]
    SchemaSliceCount,

    #[error("policy slice count exceeds maximum of {}", MAX_POLICY_SLICES)]
    PolicySliceCount,

    #[error("schema manifest count exceeds maximum of {}", MAX_SCHEMA_SLICES)]
    SchemaManifestCount,

    #[error("policy manifest count exceeds maximum of {}", MAX_POLICY_SLICES)]
    PolicyManifestCount,

    #[error("base schema exceeds size limit")]
    BaseSchemaSize,

    #[error("schema slice exceeds size limit")]
    SchemaSliceSize,

    #[error("schema bundle exceeds size limit")]
    SchemaBundleSize,

    #[error("bundle manifest exceeds size limit")]
    ManifestSize,

    #[error("policy slice exceeds size limit")]
    PolicySliceSize,

    #[error("policy bundle exceeds maximum of {} bytes", BUNDLE_POLICY_MAX_BYTES)]
    PolicyBundleSize,
}
