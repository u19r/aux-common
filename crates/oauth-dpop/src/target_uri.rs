use http::Uri;

use crate::{DpopError, constants::MAX_URI_BYTES};

/// Validated ASCII HTTPS target with RFC 3986 path normalization and no
/// query/fragment. Parsing normalizes a client `htu`; request targets built
/// with [`Self::join_path`] or [`Self::resolve_request_uri`] reject dot
/// segments instead.
#[derive(Clone, PartialEq, Eq)]
pub struct DpopTargetUri {
    encoded: String,
    authority_end: usize,
}

impl TryFrom<&str> for DpopTargetUri {
    type Error = DpopError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl std::str::FromStr for DpopTargetUri {
    type Err = DpopError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() > MAX_URI_BYTES
            || !value.is_ascii()
            || value
                .bytes()
                .any(|byte| byte <= 32 || byte == 127 || byte == b'\\')
        {
            return Err(DpopError::InvalidTarget);
        }
        let without_fragment = value.split('#').next().ok_or(DpopError::InvalidTarget)?;
        let uri: Uri = without_fragment
            .parse()
            .map_err(|_| DpopError::InvalidTarget)?;
        if !uri
            .scheme_str()
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"))
        {
            return Err(DpopError::InvalidTarget);
        }
        let mut encoded = String::with_capacity(without_fragment.len() + 1);
        encoded.push_str("https://");
        append_authority(
            &mut encoded,
            uri.authority().ok_or(DpopError::InvalidTarget)?,
        )?;
        let authority_end = encoded.len();
        let path = uri.path();
        if path.contains('%') || path.split('/').any(|part| matches!(part, "." | "..")) {
            encoded.push_str(&normalize_path(path)?);
        } else {
            encoded.push_str(path);
        }
        Ok(Self {
            encoded,
            authority_end,
        })
    }
}

impl DpopTargetUri {
    /// Configuration cannot embed request query parameters or a fragment.
    pub fn parse_base(value: &str) -> Result<Self, DpopError> {
        if value.contains(['?', '#']) {
            return Err(DpopError::InvalidTarget);
        }
        Self::try_from(value)
    }

    pub fn as_str(&self) -> &str {
        &self.encoded
    }

    pub fn authority(&self) -> &str {
        self.encoded
            .get("https://".len()..self.authority_end)
            .expect("validated ASCII HTTPS authority")
    }

    /// Resolve a listener request beneath its explicit public base.
    /// Absolute-form requests must already be within that base and retain
    /// their original path. Requests with dot segments are rejected; see
    /// [`Self::join_path`].
    pub fn resolve_request_uri(&self, uri: &http::Uri) -> Result<Self, DpopError> {
        if uri.scheme().is_none() {
            return self.join_path(uri.path());
        }
        reject_dot_segments(uri.path())?;
        self.require_beneath_base(Self::try_from(uri.to_string().as_str())?)
    }

    /// Join an origin-form request path beneath this base.
    ///
    /// Routers dispatch on the raw request path, so the server-side target
    /// must be the routed path rather than an RFC 3986 normalized alias of it.
    /// A `.` or `..` segment, raw or percent-encoded, is rejected instead of
    /// removed: removal would bind a proof minted for one resource to a
    /// differently routed request, or resolve outside the base. The `htu`
    /// claim is still normalized when it is parsed.
    pub fn join_path(&self, path: &str) -> Result<Self, DpopError> {
        let relative = path.strip_prefix('/').ok_or(DpopError::InvalidTarget)?;
        reject_dot_segments(path)?;
        let target = Self::try_from(format!("{}/{relative}", self.base_prefix()).as_str())?;
        self.require_beneath_base(target)
    }

    fn base_prefix(&self) -> &str {
        self.encoded.strip_suffix('/').unwrap_or(&self.encoded)
    }

    fn require_beneath_base(&self, target: Self) -> Result<Self, DpopError> {
        let is_beneath = target
            .as_str()
            .strip_prefix(self.base_prefix())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
        if target.authority() != self.authority() || !is_beneath {
            return Err(DpopError::InvalidTarget);
        }
        Ok(target)
    }
}

impl std::fmt::Debug for DpopTargetUri {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DpopTargetUri([REDACTED])")
    }
}

fn normalize_path(path: &str) -> Result<String, DpopError> {
    let decoded = normalize_percent(path)?;
    let mut segments = Vec::new();
    let mut parts = decoded.split('/').peekable();
    while let Some(segment) = parts.next() {
        match segment {
            "." => {
                if parts.peek().is_none() {
                    segments.push("");
                }
            }
            ".." => {
                if segments.len() > 1 {
                    segments.pop();
                }
                if parts.peek().is_none() {
                    segments.push("");
                }
            }
            _ => segments.push(segment),
        }
    }
    let normalized = segments.join("/");
    Ok(if normalized.is_empty() {
        "/".to_owned()
    } else {
        normalized
    })
}

fn reject_dot_segments(path: &str) -> Result<(), DpopError> {
    let decoded;
    let path = if path.contains('%') {
        decoded = normalize_percent(path)?;
        &decoded
    } else {
        path
    };
    if path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(DpopError::InvalidTarget);
    }
    Ok(())
}

fn normalize_percent(path: &str) -> Result<String, DpopError> {
    let mut result = String::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            result.push(char::from(byte));
            continue;
        }
        let high = bytes
            .next()
            .and_then(parse_hex_value)
            .ok_or(DpopError::InvalidTarget)?;
        let low = bytes
            .next()
            .and_then(parse_hex_value)
            .ok_or(DpopError::InvalidTarget)?;
        let decoded = high * 16 + low;
        if decoded.is_ascii_alphanumeric() || b"-._~".contains(&decoded) {
            result.push(char::from(decoded));
        } else {
            result.push('%');
            result.push(char::from(b"0123456789ABCDEF"[usize::from(high)]));
            result.push(char::from(b"0123456789ABCDEF"[usize::from(low)]));
        }
    }
    Ok(result)
}

fn parse_hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn append_authority(
    encoded: &mut String,
    authority: &http::uri::Authority,
) -> Result<(), DpopError> {
    use std::fmt::Write;
    if authority.as_str().contains('@') || authority.host().is_empty() {
        return Err(DpopError::InvalidTarget);
    }
    let host = authority.host();
    if host.starts_with('[') {
        let address = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .ok_or(DpopError::InvalidTarget)?;
        address
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| DpopError::InvalidTarget)?;
    } else if !host
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
    {
        return Err(DpopError::InvalidTarget);
    }
    let suffix = authority
        .as_str()
        .strip_prefix(authority.host())
        .ok_or(DpopError::InvalidTarget)?;
    let port = parse_port(suffix)?;
    encoded.push_str(host);
    encoded.make_ascii_lowercase();
    if let Some(port) = port.filter(|port| *port != 443) {
        write!(encoded, ":{port}").map_err(|_| DpopError::InvalidTarget)?;
    }
    Ok(())
}

fn parse_port(suffix: &str) -> Result<Option<u16>, DpopError> {
    if suffix.is_empty() {
        return Ok(None);
    }
    let digits = suffix
        .strip_prefix(':')
        .filter(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or(DpopError::InvalidTarget)?;
    digits
        .parse::<u16>()
        .map(Some)
        .map_err(|_| DpopError::InvalidTarget)
}
