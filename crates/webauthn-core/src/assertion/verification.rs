use ciborium::value::Value;

use crate::{
    WebAuthnError,
    cbor::{decode_bounded_cbor, parse_cose_key, split_first_item},
    client_data::parse_client_data,
    constants::{
        COSE_KEY_LIMITS, EXTENSION_DATA_LIMITS, MAX_AUTHENTICATOR_DATA_BYTES, MAX_COSE_KEY_BYTES,
        MAX_CREDENTIAL_ID_BYTES, MAX_SIGNATURE_BYTES, MAX_USER_HANDLE_BYTES,
    },
    signature::verify_ceremony_signature,
    types::{AssertionInput, AssertionResult, CosePublicKey, SignCountStatus, UserVerification},
};

pub(crate) struct ParsedAuthenticatorData {
    pub(crate) rp_id_hash: [u8; 32],
    pub(crate) flags: u8,
    pub(crate) sign_count: u32,
    pub(crate) attested: Option<AttestedCredentialData>,
}

pub(crate) struct AttestedCredentialData {
    pub(crate) aaguid: [u8; 16],
    pub(crate) credential_id: Vec<u8>,
    /// Exactly the bytes of the COSE key, without extension data.
    pub(crate) cose_key: Vec<u8>,
    pub(crate) public_key: CosePublicKey,
}

pub fn verify_assertion(input: AssertionInput<'_>) -> Result<AssertionResult, WebAuthnError> {
    if input.credential_id.is_empty() || input.credential_id.len() > MAX_CREDENTIAL_ID_BYTES {
        return Err(WebAuthnError::Malformed);
    }
    if input.authenticator_data.len() > MAX_AUTHENTICATOR_DATA_BYTES
        || input.signature.len() > MAX_SIGNATURE_BYTES
        || input.credential_public_key_cose.len() > MAX_COSE_KEY_BYTES
    {
        return Err(WebAuthnError::Malformed);
    }
    let user_handle = check_user_handle(input.user_handle, input.policy)?;
    parse_client_data(input.client_data_json, "webauthn.get", input.policy)?;
    let parsed = parse_authenticator_data(
        input.authenticator_data,
        input.policy.expected_rp_id_hash(),
        false,
        input.policy.user_verification(),
    )?;
    if parsed.rp_id_hash != *input.policy.expected_rp_id_hash() {
        return Err(WebAuthnError::RpIdHashMismatch);
    }
    let key = parse_cose_key(input.credential_public_key_cose)?;
    if key.algorithm() != input.credential_algorithm {
        return Err(WebAuthnError::UnsupportedCoseKey);
    }
    verify_ceremony_signature(
        &key,
        input.authenticator_data,
        input.client_data_json,
        input.signature,
    )?;
    Ok(AssertionResult {
        credential_id: input.credential_id.to_vec(),
        user_handle,
        user_verified: parsed.flags & 0x04 != 0,
        sign_count: parsed.sign_count,
        sign_count_status: classify_counter(input.previous_sign_count, parsed.sign_count),
    })
}

fn check_user_handle(
    user_handle: Option<&[u8]>,
    policy: &crate::RpPolicy,
) -> Result<Option<Vec<u8>>, WebAuthnError> {
    if let Some(handle) = user_handle
        && (handle.is_empty() || handle.len() > MAX_USER_HANDLE_BYTES)
    {
        return Err(WebAuthnError::Malformed);
    }
    match (policy.expected_user_handle(), user_handle) {
        (None, None) => Ok(None),
        (None, Some(handle)) => Ok(Some(handle.to_vec())),
        (Some(_), None) => Err(WebAuthnError::UserHandleMismatch),
        (Some(expected), Some(actual)) if expected == actual => Ok(Some(actual.to_vec())),
        (Some(_), Some(_)) => Err(WebAuthnError::UserHandleMismatch),
    }
}

pub(crate) fn parse_authenticator_data(
    bytes: &[u8],
    expected_rp_id_hash: &[u8; 32],
    require_attested_data: bool,
    user_verification: UserVerification,
) -> Result<ParsedAuthenticatorData, WebAuthnError> {
    if bytes.len() < 37 || bytes.len() > MAX_AUTHENTICATOR_DATA_BYTES {
        return Err(WebAuthnError::Malformed);
    }
    let rp_id_hash: [u8; 32] = bytes[..32]
        .try_into()
        .map_err(|_| WebAuthnError::Malformed)?;
    if &rp_id_hash != expected_rp_id_hash {
        return Err(WebAuthnError::RpIdHashMismatch);
    }
    let flags = bytes[32];
    if flags & 0x02 != 0 || flags & 0x20 != 0 || flags & 0x10 != 0 && flags & 0x08 == 0 {
        return Err(WebAuthnError::Malformed);
    }
    if flags & 0x01 == 0 {
        return Err(WebAuthnError::UserPresenceMissing);
    }
    if matches!(user_verification, UserVerification::Required) && flags & 0x04 == 0 {
        return Err(WebAuthnError::UserVerificationRequired);
    }
    let sign_count = u32::from_be_bytes(
        bytes[33..37]
            .try_into()
            .map_err(|_| WebAuthnError::Malformed)?,
    );
    let has_attested_data = flags & 0x40 != 0;
    if has_attested_data && !require_attested_data {
        return Err(WebAuthnError::Malformed);
    }
    if require_attested_data && !has_attested_data {
        return Err(WebAuthnError::Malformed);
    }
    if !has_attested_data {
        check_extension_data(flags, &bytes[37..])?;
        return Ok(ParsedAuthenticatorData {
            rp_id_hash,
            flags,
            sign_count,
            attested: None,
        });
    }
    if bytes.len() < 55 {
        return Err(WebAuthnError::Malformed);
    }
    let mut aaguid = [0_u8; 16];
    aaguid.copy_from_slice(&bytes[37..53]);
    let credential_id_len = u16::from_be_bytes(
        bytes[53..55]
            .try_into()
            .map_err(|_| WebAuthnError::Malformed)?,
    ) as usize;
    if credential_id_len == 0
        || credential_id_len > MAX_CREDENTIAL_ID_BYTES
        || bytes.len() < 55 + credential_id_len
    {
        return Err(WebAuthnError::Malformed);
    }
    let (credential_id, key_and_extensions) = bytes[55..].split_at(credential_id_len);
    let (cose_key, extension_data) = split_first_item(key_and_extensions, COSE_KEY_LIMITS)?;
    let public_key = parse_cose_key(cose_key)?;
    check_extension_data(flags, extension_data)?;
    Ok(ParsedAuthenticatorData {
        rp_id_hash,
        flags,
        sign_count,
        attested: Some(AttestedCredentialData {
            aaguid,
            credential_id: credential_id.to_vec(),
            cose_key: cose_key.to_vec(),
            public_key,
        }),
    })
}

/// Checks the bytes after the fixed fields against the ED flag (WebAuthn L3
/// section 6.1): none when it is clear, one CTAP2 canonical map keyed by
/// extension identifiers when it is set.
///
/// The relying party requests no extension, but browsers and keys may add
/// outputs such as `credProtect` (L3 sections 7.1 and 7.2). Their content is
/// dropped here, so it cannot influence a decision.
fn check_extension_data(flags: u8, bytes: &[u8]) -> Result<(), WebAuthnError> {
    if flags & 0x80 == 0 {
        return bytes
            .is_empty()
            .then_some(())
            .ok_or(WebAuthnError::Malformed);
    }
    match decode_bounded_cbor(bytes, EXTENSION_DATA_LIMITS) {
        Ok(Value::Map(entries)) if entries.iter().all(|(name, _)| name.is_text()) => Ok(()),
        _ => Err(WebAuthnError::UnsupportedExtensions),
    }
}

pub(crate) fn classify_counter(previous: u32, current: u32) -> SignCountStatus {
    match (previous, current) {
        (0, 0) => SignCountStatus::ZeroCounter,
        (0, value) => SignCountStatus::Initial { value },
        (previous, current) if current > previous => {
            SignCountStatus::Increased { previous, current }
        }
        (previous, current) => SignCountStatus::NotIncreased { previous, current },
    }
}
