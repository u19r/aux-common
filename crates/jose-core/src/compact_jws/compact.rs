use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::{
    JoseError, ProtectedHeader,
    compact_jws::constants::{MAX_COMPACT_JWS_BYTES, MAX_SIGNATURE_B64_BYTES},
    key_material::PreparedVerifier,
};

/// Canonical bytes of a validated protected header, shared across signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedJwsHeader(String);

impl EncodedJwsHeader {
    pub fn new(header: &ProtectedHeader) -> Result<Self, JoseError> {
        header.encode().map(Self)
    }

    /// Reserve room for a known signature size without including it in the
    /// signed input.
    #[must_use]
    pub fn signing_input(&self, payload: &[u8], signature_bytes: usize) -> String {
        let suffix = if signature_bytes == 0 {
            0
        } else {
            1 + base64::encoded_len(signature_bytes, false)
                .unwrap_or_default()
                .min(MAX_SIGNATURE_B64_BYTES)
        };
        let mut input = String::with_capacity(
            self.0.len()
                + 1
                + base64::encoded_len(payload.len(), false).unwrap_or_default()
                + suffix,
        );
        input.push_str(&self.0);
        input.push('.');
        URL_SAFE_NO_PAD.encode_string(payload, &mut input);
        input
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedJwsInput {
    encoded: String,
}

impl PreparedJwsInput {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.encoded
    }

    #[must_use]
    pub fn finish(&self, signature: &[u8]) -> String {
        finish_compact_jws(&self.encoded, signature)
    }
}

#[must_use]
pub fn finish_compact_jws(signing_input: &str, signature: &[u8]) -> String {
    let mut output = String::with_capacity(
        signing_input.len() + 1 + base64::encoded_len(signature.len(), false).unwrap_or_default(),
    );
    output.push_str(signing_input);
    finish_compact_jws_owned(output, signature)
}

#[must_use]
pub fn finish_compact_jws_owned(mut signing_input: String, signature: &[u8]) -> String {
    signing_input
        .reserve_exact(1 + base64::encoded_len(signature.len(), false).unwrap_or_default());
    signing_input.push('.');
    URL_SAFE_NO_PAD.encode_string(signature, &mut signing_input);
    signing_input
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactJws {
    pub header: ProtectedHeader,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

impl CompactJws {
    pub fn prepare(
        header: &ProtectedHeader,
        payload: &[u8],
    ) -> Result<PreparedJwsInput, JoseError> {
        Ok(PreparedJwsInput {
            encoded: EncodedJwsHeader::new(header)?.signing_input(payload, 0),
        })
    }

    pub fn decode(compact: &str) -> Result<Self, JoseError> {
        if compact.len() > MAX_COMPACT_JWS_BYTES {
            return Err(JoseError::InvalidCompactShape);
        }
        let mut parts = compact.split('.');
        let Some(header_segment) = parts.next() else {
            return Err(JoseError::InvalidCompactShape);
        };
        let Some(payload_segment) = parts.next() else {
            return Err(JoseError::InvalidCompactShape);
        };
        let Some(signature_segment) = parts.next() else {
            return Err(JoseError::InvalidCompactShape);
        };
        if parts.next().is_some()
            || header_segment.is_empty()
            || signature_segment.is_empty()
            || signature_segment.len() > MAX_SIGNATURE_B64_BYTES
        {
            return Err(JoseError::InvalidCompactShape);
        }
        let header = ProtectedHeader::decode(header_segment)?;
        let payload = decode_canonical(payload_segment)?;
        let signature = decode_canonical(signature_segment)?;
        Ok(Self {
            header,
            payload,
            signature,
        })
    }

    /// Verifies the signature with a verifier prepared for the header
    /// algorithm.
    ///
    /// ES256 and ES384 signatures are malleable, so two distinct compact
    /// strings can carry the same verified header and payload. Never key replay
    /// detection or deduplication on token or signature bytes; key them on
    /// signed claims such as `jti`.
    pub fn verify(&self, verifier: &PreparedVerifier) -> Result<(), JoseError> {
        if verifier.algorithm() != self.header.algorithm() {
            return Err(JoseError::InvalidSignature);
        }
        let signing_input = Self::prepare(&self.header, &self.payload)?;
        verifier.verify(signing_input.as_str().as_bytes(), &self.signature)
    }
}

fn decode_canonical(encoded: &str) -> Result<Vec<u8>, JoseError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| JoseError::InvalidBase64)?;
    if URL_SAFE_NO_PAD.encode(&decoded) != encoded {
        return Err(JoseError::InvalidBase64);
    }
    Ok(decoded)
}
