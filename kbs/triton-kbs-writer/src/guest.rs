//! Trustee requests a fresh MAC key after evaluating the attested guest's resource policy.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{Json, extract::State, http::StatusCode};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use triton_approval::Space;

use crate::api::{App, Resource};
use crate::records::host_data_ok;

const LIMIT: usize = 4096;
const TTL: Duration = Duration::from_secs(60);

/// One own secret, and the HOST_DATA of the Machine that asked for the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host_data: String,
    pub space: Space,
    owner: String,
    name: String,
}

impl Target {
    fn parse([host_data, space, owner, name]: [String; 4]) -> Option<Self> {
        let space: Space = space.parse().ok()?;
        Resource::parse(&owner, &format!("_machine.{space}"), &name)?;
        host_data_ok(&host_data).then_some(Self {
            host_data,
            space,
            owner,
            name,
        })
    }

    pub fn resource(&self) -> Resource {
        let kind = format!("_machine.{}", self.space);
        Resource::parse(&self.owner, &kind, &self.name).expect("checked by parse")
    }
}

struct Grant {
    target: Target,
    key: Zeroizing<String>,
    issued: Instant,
}

#[derive(Default)]
pub struct Grants(Mutex<HashMap<String, Grant>>);

/// The front rejects this internal route. Trustee calls it over loopback only.
pub async fn issue(
    State(app): State<Arc<App>>,
    Json(names): Json<[String; 4]>,
) -> Result<String, StatusCode> {
    let target = Target::parse(names).ok_or(StatusCode::BAD_REQUEST)?;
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
    /// Takes the grant that `proof` names when it is for this owner, name and body.
    pub fn consume(&self, proof: &str, owner: &str, name: &str, body: &[u8]) -> Option<Target> {
        let (id, mac) = proof.split_once('.')?;
        if id.len() != 16 || mac.len() != 64 {
            return None;
        }
        let tag = hex::decode(mac).ok()?;
        let mut grants = self.0.lock().unwrap();
        let grant = grants.get(id)?;
        let asked = grant.target.owner == owner && grant.target.name == name;
        if grant.issued.elapsed() >= TTL || !asked {
            return None;
        }
        let mut verifier = Hmac::<Sha256>::new_from_slice(grant.key.as_bytes())
            .expect("HMAC accepts any key length");
        verifier.update(body);
        verifier.verify_slice(&tag).ok()?;
        grants.remove(id).map(|grant| grant.target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_grant_rejects_a_valid_proof() {
        let grants = Grants::default();
        let owner = crate::testing::TEST_OWNER;
        let names = [&"ab".repeat(32), &"ab".repeat(24), owner, "db"];
        let target = Target::parse(names.map(String::from)).unwrap();
        let key = "ab".repeat(32);
        let id = &key[..16];
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
        mac.update(b"value");
        let proof = format!("{id}.{}", hex::encode(mac.finalize().into_bytes()));
        grants.0.lock().unwrap().insert(
            id.into(),
            Grant {
                target,
                key: Zeroizing::new(key),
                issued: Instant::now() - TTL,
            },
        );
        assert_eq!(grants.consume(&proof, owner, "db", b"value"), None);
    }
}
