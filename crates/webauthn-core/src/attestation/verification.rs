use ciborium::value::Value;

use crate::{
    WebAuthnError,
    assertion::parse_authenticator_data,
    cbor::{decode_bounded_cbor, integer},
    client_data::parse_client_data,
    constants::{ATTESTATION_OBJECT_LIMITS, MAX_SIGNATURE_BYTES},
    signature::verify_ceremony_signature,
    types::{AttestationInput, CoseAlgorithm, RegistrationResult},
};

/// Verifies a registration that asked for `none` attestation conveyance.
///
/// Browsers then return an empty `none` statement, except that they pass a
/// self attestation through unchanged (WebAuthn L3 section 5.1.3). Its
/// signature is verified with the credential key and, like `none`, says
/// nothing about the authenticator model.
pub fn verify_none_attestation(
    input: AttestationInput<'_>,
) -> Result<RegistrationResult, WebAuthnError> {
    let value = decode_bounded_cbor(input.attestation_object, ATTESTATION_OBJECT_LIMITS)?;
    parse_client_data(input.client_data_json, "webauthn.create", input.policy)?;
    let Value::Map(entries) = value else {
        return Err(WebAuthnError::Malformed);
    };
    let mut fmt = None;
    let mut auth_data = None;
    let mut att_stmt = None;
    for (key, value) in entries {
        let Value::Text(key) = key else {
            return Err(WebAuthnError::Malformed);
        };
        match key.as_str() {
            "fmt" => {
                fmt = match value {
                    Value::Text(value) => Some(value),
                    _ => return Err(WebAuthnError::Malformed),
                }
            }
            "authData" => {
                auth_data = match value {
                    Value::Bytes(value) => Some(value),
                    _ => return Err(WebAuthnError::Malformed),
                }
            }
            "attStmt" => att_stmt = Some(value),
            _ => return Err(WebAuthnError::Malformed),
        }
    }
    let self_attestation = match (fmt.as_deref(), &att_stmt) {
        (Some("none"), Some(Value::Map(members))) if members.is_empty() => None,
        (Some("none"), _) => return Err(WebAuthnError::Malformed),
        (Some("packed"), Some(Value::Map(members))) => {
            Some(SelfAttestation::from_statement(members)?)
        }
        _ => return Err(WebAuthnError::UnsupportedAttestation),
    };
    let auth_data = auth_data.ok_or(WebAuthnError::Malformed)?;
    let parsed = parse_authenticator_data(
        &auth_data,
        input.policy.expected_rp_id_hash(),
        true,
        input.policy.user_verification(),
    )?;
    let Some(attested) = parsed.attested else {
        return Err(WebAuthnError::Malformed);
    };
    if let Some(statement) = self_attestation {
        if statement.algorithm != attested.public_key.algorithm() {
            return Err(WebAuthnError::Malformed);
        }
        verify_ceremony_signature(
            &attested.public_key,
            &auth_data,
            input.client_data_json,
            statement.signature,
        )?;
    }
    Ok(RegistrationResult {
        credential_id: attested.credential_id,
        public_key_cose: attested.cose_key,
        public_key: attested.public_key,
        aaguid: attested.aaguid,
        sign_count: parsed.sign_count,
        user_verified: parsed.flags & 0x04 != 0,
        backup_eligible: parsed.flags & 0x08 != 0,
        backup_state: parsed.flags & 0x10 != 0,
    })
}

/// A `packed` statement without `x5c`: signed with the credential key itself
/// (WebAuthn L3 section 8.2).
struct SelfAttestation<'a> {
    algorithm: CoseAlgorithm,
    signature: &'a [u8],
}

impl<'a> SelfAttestation<'a> {
    /// Any other member, `x5c` included, makes it an attestation that is not
    /// supported.
    fn from_statement(members: &'a [(Value, Value)]) -> Result<Self, WebAuthnError> {
        let [
            (Value::Text(algorithm_name), algorithm),
            (Value::Text(signature_name), Value::Bytes(signature)),
        ] = members
        else {
            return Err(WebAuthnError::UnsupportedAttestation);
        };
        if algorithm_name != "alg" || signature_name != "sig" {
            return Err(WebAuthnError::UnsupportedAttestation);
        }
        if signature.len() > MAX_SIGNATURE_BYTES {
            return Err(WebAuthnError::Malformed);
        }
        let algorithm = integer(algorithm)
            .and_then(CoseAlgorithm::from_identifier)
            .ok_or(WebAuthnError::UnsupportedAttestation)?;
        Ok(Self {
            algorithm,
            signature,
        })
    }
}
