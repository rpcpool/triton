//! Trustee requests a fresh MAC key after evaluating the attested guest's resource policy.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{Json, extract::State, http::StatusCode};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::api::{App, Resource};

const LIMIT: usize = 1024;
const TTL: Duration = Duration::from_secs(60);

struct Grant {
    target: Resource,
    key: Zeroizing<String>,
    issued: Instant,
}

#[derive(Default)]
pub struct Grants(Mutex<HashMap<String, Grant>>);

/// The front rejects this internal route. Trustee calls it over loopback only.
pub async fn issue(
    State(app): State<Arc<App>>,
    Json((owner, name)): Json<(String, String)>,
) -> Result<String, StatusCode> {
    let target = Resource::parse(&owner, "secret", &name).ok_or(StatusCode::BAD_REQUEST)?;
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *bytes).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let key = hex::encode(*bytes);
    let mut grants = app.grants.0.lock().unwrap();
    grants.retain(|_, grant| grant.issued.elapsed() < TTL);
    let id = &key[..16];
    if grants.len() >= LIMIT || grants.contains_key(id) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    grants.insert(
        id.to_owned(),
        Grant {
            target,
            key: Zeroizing::new(key.clone()),
            issued: Instant::now(),
        },
    );
    Ok(key)
}

impl Grants {
    pub fn consume(&self, proof: &str, target: &Resource, body: &[u8]) -> bool {
        let Some((id, mac)) = proof.split_once('.') else {
            return false;
        };
        if id.len() != 16 || mac.len() != 64 {
            return false;
        }
        let Ok(tag) = hex::decode(mac) else {
            return false;
        };
        let mut grants = self.0.lock().unwrap();
        let Some(grant) = grants.get(id) else {
            return false;
        };
        if grant.issued.elapsed() >= TTL || grant.target != *target {
            return false;
        }
        let mut verifier = Hmac::<Sha256>::new_from_slice(grant.key.as_bytes())
            .expect("HMAC accepts any key length");
        verifier.update(body);
        if verifier.verify_slice(&tag).is_err() {
            return false;
        }
        grants.remove(id);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_grant_rejects_a_valid_proof() {
        let grants = Grants::default();
        let target = Resource::parse(crate::testing::TEST_OWNER, "secret", "db").unwrap();
        let key = "ab".repeat(32);
        let id = &key[..16];
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
        mac.update(b"value");
        let proof = format!("{id}.{}", hex::encode(mac.finalize().into_bytes()));
        grants.0.lock().unwrap().insert(
            id.into(),
            Grant {
                target: target.clone(),
                key: Zeroizing::new(key),
                issued: Instant::now() - TTL,
            },
        );
        assert!(!grants.consume(&proof, &target, b"value"));
    }
}
