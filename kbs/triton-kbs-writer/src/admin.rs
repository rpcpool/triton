//! Admin tokens for Trustee's loopback admin API. The init makes the key pair at each boot and
//! gives Trustee the public half. Trustee's `regex_acl` limits the role to resource writes,
//! deletes and the name list.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::SecretKey;
use p384::ecdsa::signature::Signer as _;
use p384::ecdsa::{Signature, SigningKey};
use p384::pkcs8::DecodePrivateKey as _;
use serde_json::json;

/// `issuer` of the identity provider in `kbs.toml`.
pub const ISSUER: &str = "triton-kbs-writer";
/// `audience` of the identity provider in `kbs.toml`.
pub const AUDIENCE: &str = "triton-kbs-admin";
/// The role in `kbs.toml`'s `regex_acl`.
pub const ROLE: &str = "resource-writer";
/// The admin token lifetime. Each Trustee call gets a new token.
pub const LIFETIME: i64 = 60;

/// The per-boot admin signing key.
pub struct AdminKey {
    key: SigningKey,
}

impl AdminKey {
    /// Reads the PKCS#8 PEM private key that the init wrote.
    pub fn from_pem(pem: &str) -> Result<Self, String> {
        let secret = SecretKey::from_pkcs8_pem(pem).map_err(|e| e.to_string())?;
        Ok(Self {
            key: SigningKey::from(&secret),
        })
    }

    #[cfg(any(test, feature = "insecure-test-keys"))]
    pub fn from_signing_key(key: SigningKey) -> Self {
        Self { key }
    }

    /// A compact ES384 JWT for Trustee's `bearer_jwt` provider, valid from `now`.
    pub fn token(&self, now: i64) -> String {
        let b64 = |v: &serde_json::Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let header = json!({ "alg": "ES384", "typ": "JWT" });
        let claims = json!({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "role": ROLE,
            "iat": now,
            "exp": now + LIFETIME,
        });
        let input = format!("{}.{}", b64(&header), b64(&claims));
        let sig: Signature = self.key.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trustee's identity provider and ACL in `kbs.toml` name this issuer, audience, role and key.
    #[test]
    fn kbs_toml_trusts_this_writer() {
        let toml = include_str!("../../trustee/kbs.toml");
        let dir = std::path::Path::new(crate::ADMIN_KEY).parent().unwrap();
        let idp = format!(
            "  {{ issuer = \"{ISSUER}\", audience = \"{AUDIENCE}\", public_key_uri = \"{}/admin.pub\" }},",
            dir.display()
        );
        assert!(toml.lines().any(|l| l == idp), "{idp}");
        let acl = format!(
            "acls = [{{ role = \"{ROLE}\", allowed_endpoints = \"^/kbs/v0/resource(/[^/]+/[^/]+/[^/]+|[?]usage=[0-9]+&after=[0-9a-f-]*)?$\" }}]"
        );
        assert!(toml.lines().any(|l| l == acl), "{acl}");
    }
}
