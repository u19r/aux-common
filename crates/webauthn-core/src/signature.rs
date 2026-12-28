//! Signature verification for each supported COSE algorithm.

use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};
use rsa::{BoxedUint, Pkcs1v15Sign, PublicKey};
use sha2::{Digest as _, Sha256};

use crate::{WebAuthnError, constants::normalize_low_s_signature, types::CosePublicKey};

/// Verifies a signature over the authenticator data and the client data hash,
/// the message of an assertion and of a packed attestation statement.
pub(crate) fn verify_ceremony_signature(
    key: &CosePublicKey,
    authenticator_data: &[u8],
    client_data_json: &[u8],
    signature: &[u8],
) -> Result<(), WebAuthnError> {
    let client_data_hash = Sha256::digest(client_data_json);
    let mut message = Vec::with_capacity(authenticator_data.len() + client_data_hash.len());
    message.extend_from_slice(authenticator_data);
    message.extend_from_slice(&client_data_hash);
    verify_signature(key, &message, signature)
}

/// Verifies `signature` over `message` with the credential key. ES256 takes
/// a DER signature (normalized to low-S), EdDSA a 64-byte signature checked
/// with strict (non-malleable) verification, and RS256 a PKCS#1 v1.5
/// signature as long as the modulus.
fn verify_signature(
    key: &CosePublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), WebAuthnError> {
    match key {
        CosePublicKey::Es256 { x, y } => verify_es256(x, y, message, signature),
        CosePublicKey::EdDsa { x } => verify_ed25519(x, message, signature),
        CosePublicKey::Rs256 { n, e } => {
            let key = PublicKey::new(
                BoxedUint::from_be_slice_vartime(n),
                BoxedUint::from_be_slice_vartime(e),
            )
            .map_err(|_| WebAuthnError::UnsupportedCoseKey)?;
            key.verify(
                Pkcs1v15Sign::new::<Sha256>(),
                &Sha256::digest(message),
                signature,
            )
            .map_err(|_| WebAuthnError::InvalidSignature)
        }
    }
}

fn verify_es256(
    x: &[u8; 32],
    y: &[u8; 32],
    message: &[u8],
    signature: &[u8],
) -> Result<(), WebAuthnError> {
    let mut encoded = [0_u8; 65];
    encoded[0] = 0x04;
    encoded[1..33].copy_from_slice(x);
    encoded[33..].copy_from_slice(y);
    let verifying_key =
        VerifyingKey::from_sec1_bytes(&encoded).map_err(|_| WebAuthnError::UnsupportedCoseKey)?;
    let signature = Signature::from_der(signature).map_err(|_| WebAuthnError::InvalidSignature)?;
    verifying_key
        .verify(message, &normalize_low_s_signature(&signature))
        .map_err(|_| WebAuthnError::InvalidSignature)
}

fn verify_ed25519(x: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<(), WebAuthnError> {
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(x)
        .map_err(|_| WebAuthnError::UnsupportedCoseKey)?;
    let signature = ed25519_dalek::Signature::from_slice(signature)
        .map_err(|_| WebAuthnError::InvalidSignature)?;
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| WebAuthnError::InvalidSignature)
}
