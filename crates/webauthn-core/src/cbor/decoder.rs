use ciborium::value::Value;
use p256::PublicKey;

use crate::{
    WebAuthnError,
    constants::{COSE_KEY_LIMITS, CborLimits, MAX_RSA_MODULUS_BITS, MIN_RSA_MODULUS_BITS},
    types::{CoseAlgorithm, CosePublicKey},
};

/// The last of the integer and string major types, 0 to 3.
const MAJOR_TYPE_TEXT: u8 = 3;

const KEY_TYPE_OKP: i64 = 1;
const KEY_TYPE_EC2: i64 = 2;
const KEY_TYPE_RSA: i64 = 3;
const CURVE_P256: i64 = 1;
const CURVE_ED25519: i64 = 6;

/// Parses a canonical COSE_Key for one supported algorithm. Key type,
/// algorithm and curve must agree, and the map carries only the parameters
/// that key type defines (RFC 9053 section 7, RFC 8230 section 4).
pub fn parse_cose_key(bytes: &[u8]) -> Result<CosePublicKey, WebAuthnError> {
    let value = decode_bounded_cbor(bytes, COSE_KEY_LIMITS)?;
    let Value::Map(entries) = value else {
        return Err(WebAuthnError::UnsupportedCoseKey);
    };
    let mut parameters = CoseKeyParameters::default();
    for (label, value) in entries {
        let label = integer(&label).ok_or(WebAuthnError::UnsupportedCoseKey)?;
        parameters.insert(label, value)?;
    }
    let algorithm = parameters
        .algorithm
        .and_then(CoseAlgorithm::from_identifier)
        .ok_or(WebAuthnError::UnsupportedCoseKey)?;
    match (parameters.key_type, algorithm) {
        (Some(KEY_TYPE_EC2), CoseAlgorithm::Es256) => parameters.into_es256(),
        (Some(KEY_TYPE_OKP), CoseAlgorithm::EdDsa) => parameters.into_ed25519(),
        (Some(KEY_TYPE_RSA), CoseAlgorithm::Rs256) => parameters.into_rs256(),
        _ => Err(WebAuthnError::UnsupportedCoseKey),
    }
}

/// Labels 1 (`kty`) and 3 (`alg`) are common; -1, -2 and -3 mean `crv`, `x`
/// and `y` for EC2 and OKP keys and `n` and `e` for RSA keys.
#[derive(Default)]
struct CoseKeyParameters {
    key_type: Option<i64>,
    algorithm: Option<i64>,
    minus_one: Option<Value>,
    minus_two: Option<Value>,
    minus_three: Option<Value>,
}

impl CoseKeyParameters {
    fn insert(&mut self, label: i64, value: Value) -> Result<(), WebAuthnError> {
        let slot = match label {
            1 => return Self::store_integer(&mut self.key_type, &value),
            3 => return Self::store_integer(&mut self.algorithm, &value),
            -1 => &mut self.minus_one,
            -2 => &mut self.minus_two,
            -3 => &mut self.minus_three,
            _ => return Err(WebAuthnError::UnsupportedCoseKey),
        };
        if slot.replace(value).is_some() {
            return Err(WebAuthnError::Malformed);
        }
        Ok(())
    }

    fn store_integer(slot: &mut Option<i64>, value: &Value) -> Result<(), WebAuthnError> {
        let value = integer(value).ok_or(WebAuthnError::UnsupportedCoseKey)?;
        if slot.replace(value).is_some() {
            return Err(WebAuthnError::Malformed);
        }
        Ok(())
    }

    fn into_es256(self) -> Result<CosePublicKey, WebAuthnError> {
        if self.minus_one.as_ref().and_then(integer) != Some(CURVE_P256) {
            return Err(WebAuthnError::UnsupportedCoseKey);
        }
        let x = exact_coordinate(bytes_value(self.minus_two)?)?;
        let y = exact_coordinate(bytes_value(self.minus_three)?)?;
        let mut encoded = [0_u8; 65];
        encoded[0] = 0x04;
        encoded[1..33].copy_from_slice(&x);
        encoded[33..].copy_from_slice(&y);
        PublicKey::from_sec1_bytes(&encoded).map_err(|_| WebAuthnError::UnsupportedCoseKey)?;
        Ok(CosePublicKey::Es256 { x, y })
    }

    fn into_ed25519(self) -> Result<CosePublicKey, WebAuthnError> {
        if self.minus_one.as_ref().and_then(integer) != Some(CURVE_ED25519)
            || self.minus_three.is_some()
        {
            return Err(WebAuthnError::UnsupportedCoseKey);
        }
        let x = exact_coordinate(bytes_value(self.minus_two)?)?;
        // Decompression refuses encodings that are not curve points.
        ed25519_dalek::VerifyingKey::from_bytes(&x)
            .map_err(|_| WebAuthnError::UnsupportedCoseKey)?;
        Ok(CosePublicKey::EdDsa { x })
    }

    /// RFC 8230 encodes `n` and `e` as unsigned big-endian byte strings. A
    /// leading zero octet would give one key two encodings, so it is refused.
    fn into_rs256(self) -> Result<CosePublicKey, WebAuthnError> {
        if self.minus_three.is_some() {
            return Err(WebAuthnError::UnsupportedCoseKey);
        }
        let n = bytes_value(self.minus_one)?;
        let e = bytes_value(self.minus_two)?;
        let modulus_bits = match n.first() {
            Some(&first) if first != 0 => n.len() * 8 - first.leading_zeros() as usize,
            _ => return Err(WebAuthnError::UnsupportedCoseKey),
        };
        if !(MIN_RSA_MODULUS_BITS..=MAX_RSA_MODULUS_BITS).contains(&modulus_bits)
            || !is_valid_rsa_exponent(&e)
        {
            return Err(WebAuthnError::UnsupportedCoseKey);
        }
        Ok(CosePublicKey::Rs256 { n, e })
    }
}

/// An odd public exponent of at least 3 that fits in 32 bits, encoded
/// without leading zero octets.
fn is_valid_rsa_exponent(exponent: &[u8]) -> bool {
    let is_minimal = exponent.first().is_some_and(|first| *first != 0);
    let is_odd = exponent.last().is_some_and(|last| last & 1 == 1);
    let value = exponent
        .iter()
        .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));
    is_minimal && is_odd && exponent.len() <= 4 && value >= 3
}

/// Splits `bytes` after its first CBOR item, which must be canonical and fit
/// `limits`. The item is measured, not decoded; the rest is not read.
pub(crate) fn split_first_item(
    bytes: &[u8],
    limits: CborLimits,
) -> Result<(&[u8], &[u8]), WebAuthnError> {
    let window = &bytes[..bytes.len().min(limits.bytes)];
    let length = CborScanner::new(window, limits).scan()?;
    Ok(bytes.split_at(length))
}

/// Decodes `bytes` as exactly one canonical CBOR item that fits `limits`.
pub(crate) fn decode_bounded_cbor(
    bytes: &[u8],
    limits: CborLimits,
) -> Result<Value, WebAuthnError> {
    let (_, trailing) = split_first_item(bytes, limits)?;
    if !trailing.is_empty() {
        return Err(WebAuthnError::Malformed);
    }
    ciborium::de::from_reader(bytes).map_err(|_| WebAuthnError::Malformed)
}

/// Reads one item as CTAP2 canonical CBOR (CTAP 2.1 section 8), at every
/// level: shortest integers and lengths, definite lengths, map keys in order
/// without duplicates, and no tags. A float keeps the width it was sent in,
/// because CTAP counts the width as part of the value.
///
/// The decoder may read two encodings as one value: a float in two widths, and
/// `undefined` as `null`. A key is therefore an integer or a string, whose
/// canonical encoding is unique, and `undefined` is refused.
struct CborScanner<'a> {
    bytes: &'a [u8],
    limits: CborLimits,
    position: usize,
    items: usize,
    open: Vec<OpenContainer<'a>>,
}

/// An array or map whose items are still being read.
enum OpenContainer<'a> {
    Array {
        remaining: usize,
    },
    Map {
        /// Entries that have not started.
        remaining: usize,
        /// Where the key starts whose value comes next.
        key_start: Option<usize>,
        previous_key: Option<&'a [u8]>,
    },
}

impl<'a> CborScanner<'a> {
    fn new(bytes: &'a [u8], limits: CborLimits) -> Self {
        Self {
            bytes,
            limits,
            position: 0,
            items: 0,
            open: Vec::new(),
        }
    }

    /// Walks one item and returns its encoded length.
    fn scan(mut self) -> Result<usize, WebAuthnError> {
        self.read_item()?;
        while let Some(container) = self.open.last_mut() {
            if container.start_next_item(self.bytes, self.position)? {
                self.read_item()?;
            } else {
                self.open.pop();
            }
        }
        Ok(self.position)
    }

    /// Reads a scalar or string whole, or the header of an array or map.
    fn read_item(&mut self) -> Result<(), WebAuthnError> {
        self.items += 1;
        if self.items > self.limits.items {
            return Err(WebAuthnError::Malformed);
        }
        let byte = self.read_byte()?;
        let (major, additional) = (byte >> 5, byte & 0x1f);
        match major {
            0 | 1 => self.read_argument(additional).map(drop),
            2 | 3 => {
                let length = self.read_length(additional)?;
                self.skip(length)
            }
            4 => {
                let remaining = self.read_length(additional)?;
                self.push_container(OpenContainer::Array { remaining })
            }
            5 => {
                let remaining = self.read_length(additional)?;
                self.push_container(OpenContainer::Map {
                    remaining,
                    key_start: None,
                    previous_key: None,
                })
            }
            7 => self.read_simple(additional),
            _ => Err(WebAuthnError::Malformed),
        }
    }

    fn push_container(&mut self, container: OpenContainer<'a>) -> Result<(), WebAuthnError> {
        if self.open.len() >= self.limits.depth {
            return Err(WebAuthnError::Malformed);
        }
        self.open.push(container);
        Ok(())
    }

    /// The argument of an item header, refused when a shorter form holds it.
    fn read_argument(&mut self, additional: u8) -> Result<u64, WebAuthnError> {
        let (length, smallest) = match additional {
            0..=23 => return Ok(u64::from(additional)),
            24 => (1, 24),
            25 => (2, 1 << 8),
            26 => (4, 1 << 16),
            27 => (8, 1 << 32),
            _ => return Err(WebAuthnError::Malformed),
        };
        let value = self
            .read_bytes(length)?
            .iter()
            .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));
        if value < smallest {
            return Err(WebAuthnError::Malformed);
        }
        Ok(value)
    }

    fn read_length(&mut self, additional: u8) -> Result<usize, WebAuthnError> {
        self.read_argument(additional)?
            .try_into()
            .map_err(|_| WebAuthnError::Malformed)
    }

    fn read_simple(&mut self, additional: u8) -> Result<(), WebAuthnError> {
        match additional {
            0..=22 => Ok(()),
            // RFC 8949 section 3.3: values below 32 have no two-byte form.
            24 if self.read_byte()? >= 32 => Ok(()),
            25 => self.skip(2),
            26 => self.skip(4),
            27 => self.skip(8),
            _ => Err(WebAuthnError::Malformed),
        }
    }

    fn read_byte(&mut self) -> Result<u8, WebAuthnError> {
        self.read_bytes(1).map(|bytes| bytes[0])
    }

    fn skip(&mut self, length: usize) -> Result<(), WebAuthnError> {
        self.read_bytes(length).map(drop)
    }

    fn read_bytes(&mut self, length: usize) -> Result<&'a [u8], WebAuthnError> {
        let bytes = self.bytes;
        let end = self
            .position
            .checked_add(length)
            .ok_or(WebAuthnError::Malformed)?;
        let read = bytes
            .get(self.position..end)
            .ok_or(WebAuthnError::Malformed)?;
        self.position = end;
        Ok(read)
    }
}

impl<'a> OpenContainer<'a> {
    /// Starts the item at `position`; `false` when the container is complete.
    /// A map value starts where its key ends, so the key is checked there.
    fn start_next_item(&mut self, bytes: &'a [u8], position: usize) -> Result<bool, WebAuthnError> {
        let remaining = match self {
            Self::Array { remaining } => remaining,
            Self::Map {
                remaining,
                key_start,
                previous_key,
            } => {
                if let Some(start) = key_start.take() {
                    let key = &bytes[start..position];
                    if major_type(key) > MAJOR_TYPE_TEXT
                        || previous_key
                            .is_some_and(|previous| canonical_key_cmp(previous, key).is_ge())
                    {
                        return Err(WebAuthnError::Malformed);
                    }
                    *previous_key = Some(key);
                    return Ok(true);
                }
                *key_start = Some(position);
                remaining
            }
        };
        if *remaining == 0 {
            return Ok(false);
        }
        *remaining -= 1;
        Ok(true)
    }
}

/// The major type of an item that was read, so it has at least one byte.
fn major_type(item: &[u8]) -> u8 {
    item[0] >> 5
}

/// CTAP 2.1 section 8: by major type, then length, then bytes.
fn canonical_key_cmp(left: &[u8], right: &[u8]) -> std::cmp::Ordering {
    major_type(left)
        .cmp(&major_type(right))
        .then_with(|| left.len().cmp(&right.len()))
        .then_with(|| left.cmp(right))
}

pub(crate) fn integer(value: &Value) -> Option<i64> {
    let Value::Integer(value) = value else {
        return None;
    };
    let value: i128 = (*value).into();
    i64::try_from(value).ok()
}

fn bytes_value(value: Option<Value>) -> Result<Vec<u8>, WebAuthnError> {
    match value {
        Some(Value::Bytes(bytes)) => Ok(bytes),
        _ => Err(WebAuthnError::UnsupportedCoseKey),
    }
}

fn exact_coordinate(bytes: Vec<u8>) -> Result<[u8; 32], WebAuthnError> {
    bytes
        .try_into()
        .map_err(|_| WebAuthnError::UnsupportedCoseKey)
}
