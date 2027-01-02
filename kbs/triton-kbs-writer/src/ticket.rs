//! Scheduler write tickets: compact ES384 JWS tokens in the scheduler's JWT format. The
//! header is `{"alg":"ES384","kid":"machine-scheduler-kbs-v<N>","typ":"JWT"}` and the signature
//! is the raw 96-byte R || S. Every other algorithm and curve is refused.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::ecdsa::signature::Verifier as _;
use p384::ecdsa::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::Value;

/// The ticket issuer, the scheduler's public API.
pub const ISSUER: &str = "https://api.ontriton.io";
/// The scope of a customer's ticket: it writes and lists the owner's own names.
pub const WRITE_SCOPE: &str = "kbs:write";
/// The scope of the operator's ticket for an owner's registry credential.
pub const OPERATOR_SCOPE: &str = "kbs:op:registry-auth";
/// The scope of a ticket that reads the usage of every owner.
pub const USAGE_SCOPE: &str = "kbs:usage";
/// The `sub` of a usage ticket. It names no account.
pub const USAGE_SUBJECT: &str = "triton-usage";
/// The longest ticket lifetime, `exp - iat`, in seconds.
pub const MAX_LIFETIME: i64 = 300;
/// Clock skew allowed between the scheduler and this VM, in seconds.
pub const LEEWAY: i64 = 30;
/// The longest ticket this verifier parses.
pub const MAX_TICKET_LEN: usize = 4096;

/// The public ticket keys compiled into the image.
pub const TICKET_KEYS: &str = include_str!("../../trustee/ticket-keys.json");

/// Why a ticket was refused. Every variant is a 401 except [`Ticket::owner`] mismatches,
/// which the API checks itself.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TicketError {
    #[error("malformed ticket: {0}")]
    Malformed(&'static str),
    #[error("unsupported header: {0}")]
    Header(&'static str),
    #[error("unknown key id")]
    UnknownKid,
    #[error("bad signature")]
    Signature,
    #[error("claim {0} is missing or wrong")]
    Claim(&'static str),
    #[error("expired")]
    Expired,
    #[error("issued in the future")]
    NotYetValid,
}

/// A verified ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    /// `sub`: the account that may write, equal to `account_id`, or [`USAGE_SUBJECT`].
    pub owner: String,
    /// The ticket ID, for the audit log only.
    pub jti: String,
    pub kid: String,
    /// What the ticket is for.
    pub role: Role,
}

/// Who a ticket is for. A ticket has one role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// `kbs:write`: the owner's own names, `<owner>/<type>/<tag>`, and their list.
    Customer,
    /// `kbs:op:registry-auth`: `triton-op/<owner>/registry-auth` alone.
    Operator,
    /// `kbs:usage`: the usage totals alone, and no names.
    Usage,
}

/// One entry of `ticket-keys.json`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyEntry {
    kid: String,
    jwk: Jwk,
}

/// The JWK as the scheduler's key export writes it. `alg`, `use` and `kid` are optional.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Jwk {
    kty: String,
    crv: String,
    x: String,
    y: String,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, rename = "use")]
    use_: Option<String>,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    keys: Vec<KeyEntry>,
}

/// The header fields the scheduler writes. Any other field is refused.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    kid: String,
    #[serde(default)]
    typ: Option<String>,
}

/// The trusted ticket keys by `kid`, and the one audience that a ticket must name.
#[derive(Debug, Clone, Default)]
pub struct Keys {
    keys: BTreeMap<String, VerifyingKey>,
    /// The host name of this KBS series. Without one, no ticket verifies.
    audience: Option<String>,
}

/// A ticket audience: a lowercase DNS name of at most 253 bytes.
fn audience_ok(name: &str) -> bool {
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    name.len() <= 253 && name.contains('.') && name.split('.').all(label_ok)
}

impl Keys {
    /// Parses `{"keys":[{"kid":"..","jwk":{"kty":"EC","crv":"P-384","x":"..","y":".."}}]}`.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let file: KeyFile = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let mut keys = BTreeMap::new();
        for entry in file.keys {
            if !kid_ok(&entry.kid) {
                return Err(format!("bad kid {:?}", entry.kid));
            }
            if entry.jwk.kid.as_deref().is_some_and(|k| k != entry.kid)
                || entry.jwk.alg.as_deref().is_some_and(|a| a != "ES384")
                || entry.jwk.use_.as_deref().is_some_and(|u| u != "sig")
            {
                return Err(format!("{}: the JWK kid, alg or use is wrong", entry.kid));
            }
            let key = jwk_key(&entry.jwk).map_err(|e| format!("{}: {e}", entry.kid))?;
            if keys.insert(entry.kid.clone(), key).is_some() {
                return Err(format!("duplicate kid {}", entry.kid));
            }
        }
        Ok(Self {
            keys,
            audience: None,
        })
    }

    /// These keys for the series whose host name is `audience`. The key holder names it, and a
    /// ticket for another series or for no series fails.
    pub fn for_audience(mut self, audience: &str) -> Result<Self, String> {
        if !audience_ok(audience) {
            return Err(format!("bad ticket audience {audience:?}"));
        }
        self.audience = Some(audience.to_owned());
        Ok(self)
    }

    pub fn audience(&self) -> Option<&str> {
        self.audience.as_deref()
    }

    /// The keys compiled into this build. A test build also trusts the test key.
    pub fn compiled() -> Result<Self, String> {
        #[allow(unused_mut)]
        let mut keys = Self::from_json(TICKET_KEYS)?;
        #[cfg(feature = "insecure-test-keys")]
        {
            let test = Self::from_json(crate::testing::TEST_TICKET_KEYS)?;
            for (kid, key) in test.keys {
                if keys.keys.insert(kid.clone(), key).is_some() {
                    return Err(format!("test kid {kid} is also a release kid"));
                }
            }
        }
        Ok(keys)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn kids(&self) -> impl Iterator<Item = &str> {
        self.keys.keys().map(String::as_str)
    }

    /// Verifies `token` at unix time `now`.
    pub fn verify(&self, token: &str, now: i64) -> Result<Ticket, TicketError> {
        if token.len() > MAX_TICKET_LEN {
            return Err(TicketError::Malformed("too long"));
        }
        let mut parts = token.split('.');
        let (Some(h64), Some(c64), Some(s64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(TicketError::Malformed("not three parts"));
        };
        let header: Header = serde_json::from_slice(&b64(h64)?)
            .map_err(|_| TicketError::Malformed("header is not the expected JSON"))?;
        if header.alg != "ES384" {
            return Err(TicketError::Header("alg must be ES384"));
        }
        if header.typ.as_deref().is_some_and(|t| t != "JWT") {
            return Err(TicketError::Header("typ must be JWT"));
        }
        let key = self.keys.get(&header.kid).ok_or(TicketError::UnknownKid)?;
        let sig = b64(s64)?;
        let sig = Signature::from_slice(&sig).map_err(|_| TicketError::Signature)?;
        let signed = &token[..h64.len() + 1 + c64.len()];
        key.verify(signed.as_bytes(), &sig)
            .map_err(|_| TicketError::Signature)?;

        let claims: Value = serde_json::from_slice(&b64(c64)?)
            .map_err(|_| TicketError::Malformed("claims are not JSON"))?;
        let claims = claims
            .as_object()
            .ok_or(TicketError::Malformed("claims are not an object"))?;
        let text = |name: &'static str| {
            claims
                .get(name)
                .and_then(Value::as_str)
                .ok_or(TicketError::Claim(name))
        };
        let int = |name: &'static str| {
            claims
                .get(name)
                .and_then(Value::as_i64)
                .ok_or(TicketError::Claim(name))
        };
        if text("iss")? != ISSUER {
            return Err(TicketError::Claim("iss"));
        }
        let aud_ok = match (&self.audience, claims.get("aud")) {
            (Some(own), Some(Value::String(a))) => a == own,
            (Some(own), Some(Value::Array(a))) => a.iter().any(|v| v == own.as_str()),
            _ => false,
        };
        if !aud_ok {
            return Err(TicketError::Claim("aud"));
        }
        let has = |scope: &str| match claims.get("scope") {
            Some(Value::String(s)) => s.split(' ').any(|s| s == scope),
            Some(Value::Array(a)) => a.iter().any(|v| v == scope),
            _ => false,
        };
        // One role for each ticket. Any other scope value beside it has no meaning here.
        let role = match (has(WRITE_SCOPE), has(OPERATOR_SCOPE), has(USAGE_SCOPE)) {
            (true, false, false) => Role::Customer,
            (false, true, false) => Role::Operator,
            (false, false, true) => Role::Usage,
            _ => return Err(TicketError::Claim("scope")),
        };
        let sub = text("sub")?;
        let (sub_ok, account_ok) = match role {
            Role::Usage => (sub == USAGE_SUBJECT, !claims.contains_key("account_id")),
            Role::Customer | Role::Operator => (owner_ok(sub), text("account_id") == Ok(sub)),
        };
        if !sub_ok {
            return Err(TicketError::Claim("sub"));
        }
        if !account_ok {
            return Err(TicketError::Claim("account_id"));
        }
        let (iat, exp) = (int("iat")?, int("exp")?);
        // A lifetime that overflows is longer than any limit.
        if !matches!(exp.checked_sub(iat), Some(1..=MAX_LIFETIME)) {
            return Err(TicketError::Claim("exp"));
        }
        if now >= exp.saturating_add(LEEWAY) {
            return Err(TicketError::Expired);
        }
        if iat > now.saturating_add(LEEWAY) {
            return Err(TicketError::NotYetValid);
        }
        if let Some(nbf) = claims.get("nbf") {
            let nbf = nbf.as_i64().ok_or(TicketError::Claim("nbf"))?;
            if nbf > now.saturating_add(LEEWAY) {
                return Err(TicketError::NotYetValid);
            }
        }
        let jti = text("jti")?;
        if !kid_ok(jti) {
            return Err(TicketError::Claim("jti"));
        }
        Ok(Ticket {
            owner: sub.to_owned(),
            jti: jti.to_owned(),
            kid: header.kid,
            role,
        })
    }
}

/// Unpadded base64url, as JWS requires. Padding and other alphabets fail.
fn b64(part: &str) -> Result<Vec<u8>, TicketError> {
    if part.is_empty() {
        return Err(TicketError::Malformed("empty part"));
    }
    URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| TicketError::Malformed("not base64url"))
}

fn jwk_key(jwk: &Jwk) -> Result<VerifyingKey, String> {
    if jwk.kty != "EC" || jwk.crv != "P-384" {
        return Err("the key must be an EC P-384 JWK".into());
    }
    let coord = |c: &str| {
        URL_SAFE_NO_PAD
            .decode(c)
            .ok()
            .filter(|b| b.len() == 48)
            .ok_or_else(|| "a coordinate is not 48 bytes of base64url".to_string())
    };
    let mut sec1 = vec![4u8];
    sec1.extend(coord(&jwk.x)?);
    sec1.extend(coord(&jwk.y)?);
    VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| "the point is not on P-384".into())
}

/// A `kid` or `jti`: 1 to 128 ASCII letters, digits, `.`, `_` or `-`. Safe to log.
fn kid_ok(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// An account ID: a lowercase UUID, as the scheduler's `valid_owner` accepts.
pub fn owner_ok(owner: &str) -> bool {
    let b = owner.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        })
}

#[cfg(test)]
mod tests;
