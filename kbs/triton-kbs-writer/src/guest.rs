//! Trustee requests a fresh MAC key after evaluating the attested guest's resource policy.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{Json, extract::State, http::StatusCode};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::api::{App, Resource};

const LIMIT: usize = 4096;
const PER_OWNER_LIMIT: usize = 32;
const TTL: Duration = Duration::from_secs(60);

struct Grant {
    target: Resource,
    key: Zeroizing<String>,
    issued: Instant,
    seq: u64,
}

#[derive(Default)]
pub struct Grants(Mutex<GrantTable>);

#[derive(Default)]
struct GrantTable {
    entries: HashMap<String, Grant>,
    next_seq: u64,
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The front rejects this internal route. Trustee calls it over loopback only.
pub async fn issue(
    State(app): State<Arc<App>>,
    Json((owner, name)): Json<(String, String)>,
) -> Result<String, StatusCode> {
    let target = Resource::parse(&owner, "secret", &name).ok_or(StatusCode::BAD_REQUEST)?;
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *bytes).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let key = hex::encode(*bytes);
    app.grants.insert(target, key)
}

impl Grants {
    fn insert(&self, target: Resource, key: String) -> Result<String, StatusCode> {
        let mut table = self.0.lock().unwrap();
        table
            .entries
            .retain(|_, grant| grant.issued.elapsed() < TTL);
        // Cap active grants per owner by evicting the owner's oldest grant(s), so no single
        // tenant can exhaust the global table for other tenants.
        loop {
            let owner_count = table
                .entries
                .values()
                .filter(|g| g.target.owner == target.owner)
                .count();
            if owner_count < PER_OWNER_LIMIT {
                break;
            }
            let oldest = table
                .entries
                .iter()
                .filter(|(_, g)| g.target.owner == target.owner)
                .min_by_key(|(_, g)| (g.issued, g.seq))
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    table.entries.remove(&k);
                }
                None => break,
            }
        }
        let id = &key[..16];
        if table.entries.len() >= LIMIT || table.entries.contains_key(id) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let seq = table.next_seq;
        table.next_seq = seq.wrapping_add(1);
        table.entries.insert(
            id.to_owned(),
            Grant {
                target,
                key: Zeroizing::new(key.clone()),
                issued: Instant::now(),
                seq,
            },
        );
        Ok(key)
    }

    /// Parses `<16-hex-id>.<64-hex-mac>` in lowercase hex.
    pub fn parse_proof(proof: &str) -> Option<(&str, &str)> {
        let (id, mac) = proof.split_once('.')?;
        (id.len() == 16 && mac.len() == 64 && is_lower_hex(id) && is_lower_hex(mac))
            .then_some((id, mac))
    }

    /// Read-only check that an unexpired grant with `id` exists for `target`.
    pub fn has_active(&self, id: &str, target: &Resource) -> bool {
        let table = self.0.lock().unwrap();
        table
            .entries
            .get(id)
            .is_some_and(|grant| grant.issued.elapsed() < TTL && grant.target == *target)
    }

    pub fn consume(&self, proof: &str, target: &Resource, body: &[u8]) -> bool {
        let Some((id, mac)) = Self::parse_proof(proof) else {
            return false;
        };
        let Ok(tag) = hex::decode(mac) else {
            return false;
        };
        let mut table = self.0.lock().unwrap();
        let Some(grant) = table.entries.get(id) else {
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
        table.entries.remove(id);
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
        let id = key[..16].to_owned();
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
        mac.update(b"value");
        let proof = format!("{id}.{}", hex::encode(mac.finalize().into_bytes()));
        grants.0.lock().unwrap().entries.insert(
            id.clone(),
            Grant {
                target: target.clone(),
                key: Zeroizing::new(key),
                issued: Instant::now() - TTL,
                seq: 0,
            },
        );
        assert!(!grants.has_active(&id, &target));
        assert!(!grants.consume(&proof, &target, b"value"));
    }

    #[test]
    fn one_owner_is_capped_and_cannot_block_another_owner() {
        let grants = Grants::default();
        let owner_a = Resource::parse(crate::testing::TEST_OWNER, "secret", "db").unwrap();
        let owner_b = Resource::parse(crate::testing::OTHER_OWNER, "secret", "db").unwrap();
        let mut keys_a = Vec::new();
        for i in 0u64..60 {
            let key = format!("{i:016x}{:048x}", 0u64);
            let issued = grants.insert(owner_a.clone(), key).unwrap();
            keys_a.push(issued);
        }
        // Owner A is capped at PER_OWNER_LIMIT: the oldest grants were evicted and newest remain.
        assert_eq!(grants.0.lock().unwrap().entries.len(), PER_OWNER_LIMIT);
        assert!(!grants.has_active(&keys_a[0][..16], &owner_a));
        assert!(!grants.has_active(&keys_a[60 - PER_OWNER_LIMIT - 1][..16], &owner_a));
        assert!(grants.has_active(&keys_a[60 - PER_OWNER_LIMIT][..16], &owner_a));
        assert!(grants.has_active(&keys_a[59][..16], &owner_a));

        // Owner B can still issue and consume grants freely.
        let key_b = grants
            .insert(owner_b.clone(), format!("{:016x}{:048x}", 0xbeefu64, 0u64))
            .unwrap();
        assert!(grants.has_active(&key_b[..16], &owner_b));
        let proof_b = crate::testing::guest_proof(&key_b, b"hello");
        let raw_proof = proof_b.strip_prefix("Triton-Guest ").unwrap();
        assert!(grants.consume(raw_proof, &owner_b, b"hello"));
    }
}
