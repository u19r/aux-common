use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{MetadataSsoBinding, SamlError, metadata::constants::*};

const MAX_CERTIFICATE_INPUT_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataWarning {
    MultipleSigningCertificates,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CertificateDer {
    bytes: Vec<u8>,
    not_before_seconds: i64,
    not_after_seconds: i64,
}

impl std::fmt::Debug for CertificateDer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CertificateDer([redacted])")
    }
}

impl CertificateDer {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Decode one PEM certificate or base64 DER. This establishes structure,
    /// not trust or whether the certificate is current.
    pub fn parse(input: &str) -> Result<Self, SamlError> {
        Self::from_der(Self::decode(input)?)
    }

    /// The digest covers the complete certificate DER.
    #[must_use]
    pub fn fingerprint_sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.bytes).into()
    }

    /// Validate representable, increasing validity instants without reading a
    /// clock. RFC 5280 writes "no expiration date" as 99991231235959Z, which is
    /// after the last `Timestamp`, so an end that late is that last instant.
    pub fn validity(&self) -> Result<(Timestamp, Timestamp), SamlError> {
        let instant = |seconds: i64| {
            Timestamp::from_second(seconds).map_err(|_| SamlError::InvalidCertificate)
        };
        let not_before = instant(self.not_before_seconds)?;
        let not_after = instant(self.not_after_seconds.min(Timestamp::MAX.as_second()))?;
        if not_before >= not_after {
            return Err(SamlError::InvalidCertificate);
        }
        Ok((not_before, not_after))
    }

    pub(crate) fn decode(input: &str) -> Result<Vec<u8>, SamlError> {
        if input.len() > MAX_CERTIFICATE_INPUT_BYTES {
            return Err(SamlError::InvalidCertificate);
        }
        let text = input.trim();
        if text.contains("BEGIN CERTIFICATE") {
            let blocks = pem::parse_many(text).map_err(|_| SamlError::InvalidCertificate)?;
            if blocks.len() != 1 || !text.ends_with("-----END CERTIFICATE-----") {
                return Err(SamlError::InvalidCertificate);
            }
            let certificate = blocks
                .into_iter()
                .next()
                .ok_or(SamlError::InvalidCertificate)?;
            if certificate.tag() != "CERTIFICATE" {
                return Err(SamlError::InvalidCertificate);
            }
            Ok(certificate.into_contents())
        } else {
            let encoded = text.split_whitespace().collect::<String>();
            STANDARD
                .decode(&encoded)
                .or_else(|_| STANDARD_NO_PAD.decode(&encoded))
                .map_err(|_| SamlError::InvalidCertificate)
        }
    }

    pub(crate) fn parse_der(bytes: &[u8]) -> Result<X509Certificate<'_>, SamlError> {
        if bytes.is_empty() || bytes.len() > 64 * 1024 {
            return Err(SamlError::InvalidCertificate);
        }
        let (remaining, certificate) =
            X509Certificate::from_der(bytes).map_err(|_| SamlError::InvalidCertificate)?;
        if !remaining.is_empty() {
            return Err(SamlError::InvalidCertificate);
        }
        Ok(certificate)
    }

    fn from_der(bytes: Vec<u8>) -> Result<Self, SamlError> {
        let certificate = Self::parse_der(&bytes)?;
        let not_before_seconds = certificate.validity().not_before.timestamp();
        let not_after_seconds = certificate.validity().not_after.timestamp();
        Ok(Self {
            bytes,
            not_before_seconds,
            not_after_seconds,
        })
    }
}

/// Exact SHA-256 certificate pins selected by the application trust policy.
///
/// Metadata parsing only establishes that a certificate is well-formed. It
/// never establishes identity-provider trust. Callers must build this policy
/// from an independently trusted configuration source and validate the parsed
/// metadata before retaining or using its certificates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateTrustPolicy {
    fingerprints: Vec<[u8; 32]>,
}

impl CertificateTrustPolicy {
    /// Build a policy from one or more exact SHA-256 DER certificate
    /// fingerprints. Empty policies are rejected so an omitted trust source
    /// cannot accidentally become an allow-all policy.
    pub fn from_sha256_fingerprints(mut fingerprints: Vec<[u8; 32]>) -> Result<Self, SamlError> {
        if fingerprints.is_empty() {
            return Err(SamlError::InvalidInput(
                "at least one trusted certificate fingerprint is required".to_string(),
            ));
        }
        fingerprints.sort_unstable();
        fingerprints.dedup();
        Ok(Self { fingerprints })
    }

    fn accepts_certificate(&self, certificate: &CertificateDer) -> bool {
        self.fingerprints
            .binary_search(&certificate.fingerprint_sha256())
            .is_ok()
    }
}

/// Metadata parsed from XML without authenticating the XML document.
///
/// The values are bounded and structurally validated, but the document can
/// still have been supplied by an attacker. Use
/// [`VerifiedMetadata::try_from`] when metadata authenticity is required.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedMetadata {
    entity_id: String,
    sso_url: String,
    certificates: Vec<CertificateDer>,
    warnings: Vec<MetadataWarning>,
}

impl UnverifiedMetadata {
    /// Parse metadata for HTTP-POST requests without verifying an XML
    /// signature. Call `parse_unverified_for_binding` when using another
    /// request binding.
    ///
    /// The returned value is structurally validated but remains attacker
    /// controlled. Use [`VerifiedMetadata::try_from`] when metadata
    /// authenticity is required.
    pub fn parse_unverified(xml: &str, now: Timestamp) -> Result<Self, SamlError> {
        Self::parse_unverified_for_binding(xml, now, MetadataSsoBinding::HttpPost)
    }

    /// Parse metadata for the exact request binding the caller will send.
    /// No other advertised binding is used as a fallback. Certificate trust
    /// and metadata authenticity still require the caller's separate checks.
    pub fn parse_unverified_for_binding(
        xml: &str,
        now: Timestamp,
        binding: MetadataSsoBinding,
    ) -> Result<Self, SamlError> {
        let root = xml_security::UnverifiedElement::try_from(xml)?;
        root.reject_xml_encryption()?;
        Self::from_unverified_element(&root, now, binding)
    }

    #[must_use]
    pub fn entity_id(&self) -> &str {
        &self.entity_id
    }

    #[must_use]
    pub fn sso_url(&self) -> &str {
        &self.sso_url
    }

    #[must_use]
    pub fn certificates(&self) -> &[CertificateDer] {
        &self.certificates
    }

    #[must_use]
    pub fn warnings(&self) -> &[MetadataWarning] {
        &self.warnings
    }

    /// Require every signing certificate in this document to match the
    /// caller-supplied exact pin set.
    pub fn validate_trust(&self, policy: &CertificateTrustPolicy) -> Result<(), SamlError> {
        if self
            .certificates
            .iter()
            .all(|certificate| policy.accepts_certificate(certificate))
        {
            Ok(())
        } else {
            Err(SamlError::CertificateNotTrusted)
        }
    }
}

impl UnverifiedMetadata {
    fn from_unverified_element(
        root: &xml_security::UnverifiedElement,
        now: Timestamp,
        binding: MetadataSsoBinding,
    ) -> Result<Self, SamlError> {
        // Federation metadata (Entra ID, AD FS) carries an enveloped
        // ds:Signature. This parser never reads it: trust comes from the
        // administrator importing this exact content and from the caller's
        // certificate pins, not from the document signature.
        validate_valid_until(root, now, "metadata")?;
        let entity = find_entity_descriptor(root)?;
        if !std::ptr::eq(entity, root) {
            validate_valid_until(entity, now, "EntityDescriptor")?;
        }
        let entity_id = entity
            .attr("entityID")
            .ok_or_else(|| SamlError::InvalidInput("metadata entityID is required".to_string()))?
            .to_string();
        if entity_id.trim().is_empty() {
            return Err(SamlError::InvalidInput(
                "metadata entityID must not be empty".to_string(),
            ));
        }
        let mut idp_descriptors = entity.child_elements().filter(|child| {
            child.name() == "IDPSSODescriptor" && child.namespace() == Some(SAML_METADATA_NS)
        });
        let idp = idp_descriptors
            .next()
            .ok_or_else(|| SamlError::InvalidInput("IDPSSODescriptor is required".to_string()))?;
        if idp_descriptors.next().is_some() {
            return Err(SamlError::Unsupported(
                "multiple IDPSSODescriptor values are not supported".to_string(),
            ));
        }
        let sso_url = binding.parse_sso_url(idp)?;
        let mut warnings = Vec::new();
        let certificates = extract_certificates(idp, &mut warnings)?;
        Ok(UnverifiedMetadata {
            entity_id,
            sso_url,
            certificates,
            warnings,
        })
    }
}

/// Metadata whose XML document was verified against caller-supplied signing
/// certificates and whose advertised signing certificates match the supplied
/// trust policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMetadata(UnverifiedMetadata);

/// Input to [`VerifiedMetadata::try_from`].
pub struct MetadataVerification<'a, C> {
    xml: &'a str,
    trusted_signing_certificates: &'a [C],
    trust_policy: &'a CertificateTrustPolicy,
    now: Timestamp,
}

impl<'a, C> MetadataVerification<'a, C> {
    #[must_use]
    pub const fn new(
        xml: &'a str,
        trusted_signing_certificates: &'a [C],
        trust_policy: &'a CertificateTrustPolicy,
        now: Timestamp,
    ) -> Self {
        Self {
            xml,
            trusted_signing_certificates,
            trust_policy,
            now,
        }
    }
}

impl VerifiedMetadata {
    #[must_use]
    pub fn entity_id(&self) -> &str {
        self.0.entity_id()
    }

    #[must_use]
    pub fn sso_url(&self) -> &str {
        self.0.sso_url()
    }

    #[must_use]
    pub fn certificates(&self) -> &[CertificateDer] {
        self.0.certificates()
    }

    #[must_use]
    pub fn warnings(&self) -> &[MetadataWarning] {
        self.0.warnings()
    }
}

impl<C: AsRef<str>> TryFrom<MetadataVerification<'_, C>> for VerifiedMetadata {
    type Error = SamlError;

    fn try_from(input: MetadataVerification<'_, C>) -> Result<Self, Self::Error> {
        let verified =
            crate::crypto::verify_saml_xml(input.xml, input.trusted_signing_certificates)?;
        let parsed = UnverifiedMetadata::from_unverified_element(
            verified.signed_element().as_unverified(),
            input.now,
            MetadataSsoBinding::HttpPost,
        )?;
        parsed.validate_trust(input.trust_policy)?;
        Ok(Self(parsed))
    }
}

fn validate_valid_until(
    element: &xml_security::UnverifiedElement,
    now: Timestamp,
    element_name: &str,
) -> Result<(), SamlError> {
    // SAML Metadata 2.3.2 makes validUntil optional; absence means the
    // document carries no expiry of its own.
    let Some(valid_until) = element.attr("validUntil") else {
        return Ok(());
    };
    if !is_rfc3339_datetime(valid_until) {
        return Err(SamlError::InvalidInput(format!(
            "{element_name} validUntil is invalid"
        )));
    }
    let valid_until = valid_until
        .parse::<Timestamp>()
        .map_err(|_| SamlError::InvalidInput(format!("{element_name} validUntil is invalid")))?;
    if valid_until <= now {
        return Err(SamlError::InvalidInput(format!(
            "{element_name} validUntil has passed"
        )));
    }
    Ok(())
}

// Keep the RFC 3339 wire format: Jiff also accepts calendar annotations and
// abbreviated times, which these protocol inputs have never accepted.
fn is_rfc3339_datetime(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't' | b' '))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return false;
    }
    let mut suffix = &bytes[19..];
    if suffix.first() == Some(&b'.') {
        suffix = &suffix[1..];
        let digits = suffix
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if digits == 0 {
            return false;
        }
        suffix = &suffix[digits..];
    }
    matches!(suffix, [b'Z' | b'z'])
        || (suffix.len() == 6
            && matches!(suffix[0], b'+' | b'-')
            && suffix[3] == b':'
            && [suffix[1], suffix[2], suffix[4], suffix[5]]
                .iter()
                .all(u8::is_ascii_digit))
}

fn find_entity_descriptor(
    root: &xml_security::UnverifiedElement,
) -> Result<&xml_security::UnverifiedElement, SamlError> {
    if root.name() == "EntityDescriptor" && root.namespace() == Some(SAML_METADATA_NS) {
        return Ok(root);
    }
    if root.name() == "EntitiesDescriptor" && root.namespace() == Some(SAML_METADATA_NS) {
        let mut entities = root.child_elements().filter(|child| {
            child.name() == "EntityDescriptor" && child.namespace() == Some(SAML_METADATA_NS)
        });
        let Some(entity) = entities.next() else {
            return Err(SamlError::InvalidInput(
                "EntityDescriptor is required".to_string(),
            ));
        };
        if entities.next().is_some() {
            return Err(SamlError::Unsupported(
                "multiple EntityDescriptor values are not supported".to_string(),
            ));
        }
        return Ok(entity);
    }
    Err(SamlError::InvalidInput(
        "EntityDescriptor is required".to_string(),
    ))
}

fn extract_certificates(
    idp: &xml_security::UnverifiedElement,
    warnings: &mut Vec<MetadataWarning>,
) -> Result<Vec<CertificateDer>, SamlError> {
    let mut signing = Vec::new();
    for descriptor in idp.child_elements().filter(|child| {
        child.name() == "KeyDescriptor" && child.namespace() == Some(SAML_METADATA_NS)
    }) {
        let target = match descriptor.attr("use") {
            Some("signing") => &mut signing,
            Some("encryption") => continue,
            Some(_) => {
                return Err(SamlError::Unsupported(
                    "unsupported KeyDescriptor use".to_string(),
                ));
            }
            None => {
                return Err(SamlError::InvalidInput(
                    "KeyDescriptor use is required".to_string(),
                ));
            }
        };
        let key_infos = descriptor
            .child_elements()
            .map(|child| {
                if child.namespace() == Some(NS_DS) && child.name() == "RetrievalMethod" {
                    return Err(SamlError::Unsupported(
                        "remote XML Signature key retrieval is not supported".to_string(),
                    ));
                }
                if child.namespace() == Some(NS_DS) && child.name() == "KeyInfo" {
                    Ok(child)
                } else {
                    Err(SamlError::Unsupported(
                        "KeyDescriptor contains an unsupported child".to_string(),
                    ))
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        if key_infos.len() != 1 {
            return Err(SamlError::InvalidInput(
                "exactly one ds:KeyInfo is required for a signing KeyDescriptor".to_string(),
            ));
        }
        let certificates = parse_key_info_certificates(key_infos[0])?;
        target.extend(certificates);
    }
    let mut certificates = signing;
    if certificates.is_empty() {
        return Err(SamlError::InvalidInput(
            "at least one X509Certificate is required".to_string(),
        ));
    }
    if certificates.len() > 1 {
        warnings.push(MetadataWarning::MultipleSigningCertificates);
    }
    certificates.sort_by(|left, right| left.bytes.cmp(&right.bytes));
    certificates.dedup_by(|left, right| left.bytes == right.bytes);
    Ok(certificates)
}

/// Collect the certificates in one KeyDescriptor's `ds:KeyInfo`.
///
/// Descriptive hints such as Keycloak's `ds:KeyName` or `ds:X509SubjectName`
/// are ignored (XMLDSig section 4.4); only `ds:X509Certificate` values are
/// retained, and remote key retrieval stays rejected.
fn parse_key_info_certificates(
    key_info: &xml_security::UnverifiedElement,
) -> Result<Vec<CertificateDer>, SamlError> {
    let mut certificates = Vec::new();
    for child in key_info.child_elements() {
        match ds_name(child) {
            Some("X509Data") => {
                for element in child.child_elements() {
                    match ds_name(element) {
                        Some("X509Certificate") => certificates.push(parse_certificate(element)?),
                        Some("X509SubjectName" | "X509SKI" | "X509CRL") => {
                            ensure_key_hint_leaf(element)?;
                        }
                        Some("X509IssuerSerial") => {
                            for part in element.child_elements() {
                                if !matches!(
                                    ds_name(part),
                                    Some("X509IssuerName" | "X509SerialNumber")
                                ) {
                                    return Err(SamlError::Unsupported(
                                        "ds:X509IssuerSerial contains an unsupported child"
                                            .to_string(),
                                    ));
                                }
                                ensure_key_hint_leaf(part)?;
                            }
                        }
                        _ => {
                            return Err(SamlError::Unsupported(
                                "ds:X509Data contains an unsupported child".to_string(),
                            ));
                        }
                    }
                }
            }
            Some("KeyName") => ensure_key_hint_leaf(child)?,
            Some("RetrievalMethod") => {
                return Err(SamlError::Unsupported(
                    "remote XML Signature key retrieval is not supported".to_string(),
                ));
            }
            _ => {
                return Err(SamlError::Unsupported(
                    "ds:KeyInfo contains an unsupported child".to_string(),
                ));
            }
        }
    }
    if certificates.is_empty() {
        return Err(SamlError::InvalidInput(
            "at least one X509Certificate is required".to_string(),
        ));
    }
    Ok(certificates)
}

fn parse_certificate(
    element: &xml_security::UnverifiedElement,
) -> Result<CertificateDer, SamlError> {
    if element.child_elements().next().is_some() {
        return Err(SamlError::InvalidInput(
            "X509Certificate must contain text only".to_string(),
        ));
    }
    let text = element
        .text_content()
        .ok_or_else(|| SamlError::InvalidInput("empty X509Certificate".to_string()))?;
    let encoded = text.split_whitespace().collect::<String>();
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| SamlError::InvalidCertificate)?;
    CertificateDer::from_der(bytes)
}

/// Ignored hints still must be text-only so nested key material cannot hide
/// inside them.
fn ensure_key_hint_leaf(element: &xml_security::UnverifiedElement) -> Result<(), SamlError> {
    if element.child_elements().next().is_some() {
        return Err(SamlError::Unsupported(
            "ds:KeyInfo hints must contain text only".to_string(),
        ));
    }
    Ok(())
}

fn ds_name(element: &xml_security::UnverifiedElement) -> Option<&str> {
    (element.namespace() == Some(NS_DS)).then(|| element.name())
}
