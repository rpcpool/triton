//! Checks a Trustee attestation token: an ES384 EAR JWT that the KBS signs after a guest attests.
//! The `ear` crate checks the signature and the EAR schema; the checks below run on top of it.
//! The claim names follow the Trustee v0.22.0 SNP verifier, as the Trustee attestation policy reads them.

use std::collections::BTreeMap;

use anyhow::{Context as _, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ear::{Ear, TrustTier};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use p384::ecdsa::VerifyingKey;
use p384::pkcs8::DecodePublicKey as _;
use serde::Serialize;
use serde_json::Value;
use triton_attest::Tcb;

use super::kbs::MACHINE_KEY;

/// Launch MEASUREMENT of Kata 4.2.0 SNP guests by VM vCPU count, as the scheduler records them.
const MEASUREMENTS: &str = include_str!("snp-measurements-kata-4.2.0.json");
/// Clock skew allowed between this computer and the broker.
const SKEW_SECS: i64 = 60;

/// The expected MEASUREMENT of a machine created with `vcpus`. Kata adds one vCPU for the VM.
pub fn measurement(vcpus: u32) -> Option<String> {
    let table: BTreeMap<String, String> = serde_json::from_str(MEASUREMENTS).ok()?;
    table.get(&vcpus.checked_add(1)?.to_string()).cloned()
}

/// The minimum of the Turin hosts, as the Trustee attestation policy sets it.
/// The SNP claims carry no FMC version, so the minimum names none.
pub const DEFAULT_MIN_TCB: Tcb = Tcb {
    bootloader: 3,
    tee: 2,
    snp: 6,
    microcode: 98,
    fmc: None,
};

/// Parses `bl=3,tee=2,snp=6,ucode=98`; spaces also separate keys. Missing keys keep their default.
pub fn parse_min_tcb(s: &str) -> Result<Tcb, String> {
    let mut m = DEFAULT_MIN_TCB;
    for kv in s.split([',', ' ']).filter(|kv| !kv.is_empty()) {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| format!("{kv}: want key=value"))?;
        let v: u8 = v.parse().map_err(|_| format!("{kv}: not a number 0-255"))?;
        match k.trim() {
            "bl" | "bootloader" => m.bootloader = v,
            "tee" => m.tee = v,
            "snp" => m.snp = v,
            "ucode" | "microcode" => m.microcode = v,
            k => return Err(format!("unknown TCB component {k}")),
        }
    }
    Ok(m)
}

/// Public keys the broker signs tokens with, with their JWK `kid` if they have one.
#[derive(Debug, Clone)]
pub struct BrokerKeys(Vec<(Option<String>, VerifyingKey)>);

impl BrokerKeys {
    /// Reads PEM certificates or public keys, a JWKS, or a single JWK. Only P-384 keys count.
    pub fn parse(raw: &[u8]) -> anyhow::Result<Self> {
        let text = std::str::from_utf8(raw).context("the broker key is not text")?;
        let keys = if text.trim_start().starts_with('{') {
            jwks(text)?
        } else {
            pem_keys(text)?
        };
        if keys.is_empty() {
            bail!("the broker key has no P-384 public key");
        }
        Ok(Self(keys))
    }

    /// Verifies an ES384 JWS with the keys that match `kid` and parses its claims as an EAR.
    /// Freshness is checked by [`verify`] against the caller's clock, not here.
    fn verify_ear(&self, kid: Option<&str>, jwt: &str) -> Option<Ear> {
        let mut validation = Validation::new(Algorithm::ES384);
        validation.validate_exp = false;
        validation.required_spec_claims.clear();
        self.0
            .iter()
            .filter(|(k, _)| kid.is_none() || k.is_none() || k.as_deref() == kid)
            .find_map(|(_, key)| {
                let point = key.to_sec1_point(false);
                let (x, y) = point.as_bytes().get(1..)?.split_at(48);
                let key = DecodingKey::from_ec_components(
                    &URL_SAFE_NO_PAD.encode(x),
                    &URL_SAFE_NO_PAD.encode(y),
                )
                .ok()?;
                jsonwebtoken::decode::<Ear>(jwt, &key, &validation)
                    .ok()
                    .map(|t| t.claims)
            })
    }
}

fn pem_keys(text: &str) -> anyhow::Result<Vec<(Option<String>, VerifyingKey)>> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after = &rest[start + 11..];
        let label_end = after.find("-----").context("bad PEM header")?;
        let label = &after[..label_end];
        let body_start = label_end + 5;
        let end_marker = format!("-----END {label}-----");
        // The END line comes after the header, so the body is never a reversed range.
        let body = after.get(body_start..).context("bad PEM header")?;
        let body_end = body_start
            + body
                .find(&end_marker)
                .context("PEM block has no END line")?;
        let b64: String = after[body_start..body_end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = STANDARD.decode(b64).context("PEM body is not base64")?;
        let spki = match label {
            "CERTIFICATE" => {
                use x509_cert::der::{Decode as _, Encode as _};
                let cert = x509_cert::Certificate::from_der(&der).context("parse certificate")?;
                cert.tbs_certificate()
                    .subject_public_key_info()
                    .to_der()
                    .context("encode certificate key")?
            }
            "PUBLIC KEY" => der,
            _ => {
                rest = &after[body_end + end_marker.len()..];
                continue;
            }
        };
        if let Ok(k) = VerifyingKey::from_public_key_der(&spki) {
            out.push((None, k));
        }
        rest = &after[body_end + end_marker.len()..];
    }
    Ok(out)
}

fn jwks(text: &str) -> anyhow::Result<Vec<(Option<String>, VerifyingKey)>> {
    let v: Value = serde_json::from_str(text).context("the broker key is not JSON")?;
    let list = match v.get("keys") {
        Some(Value::Array(a)) => a.clone(),
        _ => vec![v],
    };
    let mut out = Vec::new();
    for k in list {
        if k["kty"] != "EC" || k["crv"] != "P-384" {
            continue;
        }
        let coord = |n: &str| -> anyhow::Result<Vec<u8>> {
            let s = k[n].as_str().with_context(|| format!("JWK has no {n}"))?;
            let b = URL_SAFE_NO_PAD
                .decode(s)
                .with_context(|| format!("JWK {n}"))?;
            if b.len() != 48 {
                bail!("JWK {n} is not 48 bytes");
            }
            Ok(b)
        };
        let mut sec1 = vec![4u8];
        sec1.extend(coord("x")?);
        sec1.extend(coord("y")?);
        let key = VerifyingKey::from_sec1_bytes(&sec1)
            .map_err(|_| anyhow!("JWK is not a P-384 point"))?;
        out.push((k["kid"].as_str().map(str::to_owned), key));
    }
    Ok(out)
}

/// What the token must show.
#[derive(Debug, Clone)]
pub struct Expect {
    pub machine_id: String,
    pub host_data: [u8; 32],
    pub measurement: String,
    pub min_tcb: Tcb,
    /// Accepted CHIP_IDs as hex. Empty skips the check.
    pub chip_ids: Vec<String>,
    /// Unix seconds now, and the oldest `iat` accepted.
    pub now: i64,
    pub max_age_secs: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Pass,
    Fail,
    Skip,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub outcome: Outcome,
    pub detail: String,
}

/// Token fields worth printing. Empty when the token lacks them.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub status: String,
    pub chip_id: String,
    pub reported_tcb: String,
    pub measurement: String,
    pub init_data: String,
    pub owner: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

pub fn passed(checks: &[Check]) -> bool {
    checks.iter().all(|c| c.outcome != Outcome::Fail)
}

fn check(name: &'static str, ok: bool, detail: String) -> Check {
    let outcome = if ok { Outcome::Pass } else { Outcome::Fail };
    Check {
        name,
        outcome,
        detail,
    }
}

/// Splits a compact JWS and decodes its header and claims. Nothing here is trusted yet.
fn decode(jwt: &str) -> anyhow::Result<(Value, Value)> {
    let parts: Vec<&str> = jwt.trim().split('.').collect();
    let [h, c, s] = parts[..] else {
        bail!("the token is not a JWS with three parts");
    };
    let json = |part: &str, what: &str| -> anyhow::Result<Value> {
        let raw = URL_SAFE_NO_PAD
            .decode(part)
            .with_context(|| format!("the token {what} is not base64url"))?;
        serde_json::from_slice(&raw).with_context(|| format!("the token {what} is not JSON"))
    };
    URL_SAFE_NO_PAD
        .decode(s)
        .context("the token signature is not base64url")?;
    Ok((json(h, "header")?, json(c, "claims")?))
}

/// The CPU submodule. Trustee names it `cpu0`; any submodule with SNP claims is the fallback.
fn cpu_submod(claims: &Value) -> Option<(&String, &Value)> {
    let subs = claims.get("submods")?.as_object()?;
    subs.get_key_value("cpu0").or_else(|| {
        subs.iter()
            .find(|(_, s)| s["ear.veraison.annotated-evidence"].get("snp").is_some())
    })
}

/// Runs every check. Claims count only when the signature check passes.
pub fn verify(
    jwt: &str,
    keys: &BrokerKeys,
    want: &Expect,
) -> anyhow::Result<(Vec<Check>, Summary)> {
    let (header, claims) = decode(jwt)?;
    let mut checks = Vec::new();

    let alg = header["alg"].as_str().unwrap_or_default();
    let ear = match alg {
        "ES384" => keys.verify_ear(header["kid"].as_str(), jwt.trim()),
        _ => None,
    };
    let sig_ok = ear.is_some();
    checks.push(check(
        "signature",
        sig_ok,
        if alg == "ES384" {
            "ES384 with the given broker key".into()
        } else {
            format!("alg {alg:?}, want ES384")
        },
    ));

    // A token without `iat` or `exp` is not fresh, and no sum here may overflow.
    let (iat, exp) = (claims["iat"].as_i64(), claims["exp"].as_i64());
    let fresh = iat.zip(exp).is_some_and(|(iat, exp)| {
        let age = want.now.checked_sub(iat);
        exp > want.now.saturating_sub(SKEW_SECS)
            && iat <= want.now.saturating_add(SKEW_SECS)
            && age.is_some_and(|age| age <= want.max_age_secs)
    });
    let shown = |t: Option<i64>| t.map_or("missing".to_owned(), |t| t.to_string());
    checks.push(check(
        "fresh",
        fresh,
        format!(
            "iat {}, exp {}, now {}, max age {}s",
            shown(iat),
            shown(exp),
            want.now,
            want.max_age_secs
        ),
    ));

    let (submod, cpu) = match cpu_submod(&claims) {
        Some((name, cpu)) => (name.as_str(), cpu.clone()),
        None => ("", Value::Null),
    };
    let ev = &cpu["ear.veraison.annotated-evidence"];
    let snp = &ev["snp"];
    let status = cpu["ear.status"].as_str().unwrap_or_default();
    // The verified EAR must agree with the raw claim that the checks read.
    let ear_affirms = ear
        .as_ref()
        .and_then(|e| e.submods.get(submod))
        .is_some_and(|a| a.status == TrustTier::Affirming);
    checks.push(check(
        "broker verdict",
        status == "affirming" && ear_affirms,
        format!("ear.status {status:?}, want \"affirming\""),
    ));

    let measurement = snp["measurement"].as_str().unwrap_or_default();
    checks.push(check(
        "measurement",
        measurement.eq_ignore_ascii_case(&want.measurement),
        format!("{measurement}, want {}", want.measurement),
    ));

    let init_data = ev["init_data"].as_str().unwrap_or_default();
    let host_data = hex::encode(want.host_data);
    checks.push(check(
        "host data",
        init_data.eq_ignore_ascii_case(&host_data),
        format!("init_data {init_data}, want the local init-data sha256 {host_data}"),
    ));

    let named = ev["init_data_claims"][MACHINE_KEY]
        .as_str()
        .unwrap_or_default();
    checks.push(check(
        "machine",
        named == want.machine_id,
        format!(
            "init-data {MACHINE_KEY} {named:?}, want {:?}",
            want.machine_id
        ),
    ));

    let flag = |k: &str| snp[k].as_bool();
    checks.push(check(
        "debug off",
        flag("policy_debug_allowed") == Some(false),
        format!("policy_debug_allowed {}", snp["policy_debug_allowed"]),
    ));
    checks.push(check(
        "no migration agent",
        flag("policy_migrate_ma") == Some(false),
        format!("policy_migrate_ma {}", snp["policy_migrate_ma"]),
    ));

    let tcb = |k: &str| snp[format!("reported_tcb_{k}")].as_u64();
    let m = want.min_tcb;
    let got = [tcb("bootloader"), tcb("tee"), tcb("snp"), tcb("microcode")];
    let svn = |v: Option<u64>| v.and_then(|v| u8::try_from(v).ok());
    let reported = match got.map(svn) {
        [Some(bootloader), Some(tee), Some(snp), Some(microcode)] => Some(Tcb {
            bootloader,
            tee,
            snp,
            microcode,
            fmc: None,
        }),
        _ => None,
    };
    let tcb_ok = reported.is_some_and(|r| r.meets(&m));
    let shown = |v: Option<u64>| v.map_or("?".into(), |v| v.to_string());
    let reported = format!(
        "bl={},tee={},snp={},ucode={}",
        shown(got[0]),
        shown(got[1]),
        shown(got[2]),
        shown(got[3])
    );
    checks.push(check(
        "minimum tcb",
        tcb_ok,
        format!("{reported}, want at least {m}"),
    ));

    let chip_id = snp["chip_id"].as_str().unwrap_or_default();
    checks.push(if want.chip_ids.is_empty() {
        Check {
            name: "chip id",
            outcome: Outcome::Skip,
            detail: "no --chip-id given".into(),
        }
    } else {
        check(
            "chip id",
            want.chip_ids
                .iter()
                .any(|c| c.eq_ignore_ascii_case(chip_id)),
            format!("{chip_id}, want one of --chip-id"),
        )
    });

    if !sig_ok {
        for c in checks.iter_mut().skip(1) {
            if c.outcome == Outcome::Pass {
                c.outcome = Outcome::Fail;
                c.detail.push_str(" (unsigned claims)");
            }
        }
    }

    let summary = Summary {
        status: status.into(),
        chip_id: chip_id.into(),
        reported_tcb: reported,
        measurement: measurement.into(),
        init_data: init_data.into(),
        owner: ev["init_data_claims"]["triton.owner"]
            .as_str()
            .unwrap_or_default()
            .into(),
        issued_at: iat.unwrap_or(i64::MIN),
        expires_at: exp.unwrap_or(i64::MIN),
    };
    Ok((checks, summary))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use p384::ecdsa::signature::Signer as _;
    use p384::ecdsa::{Signature, SigningKey};
    use p384::pkcs8::{EncodePublicKey as _, LineEnding};
    use serde_json::json;

    pub const ID: &str = "0123456789abcdef";
    pub const NOW: i64 = 1_793_000_000;
    pub const HOST_DATA: [u8; 32] = [0xab; 32];
    const CHIP: &str = "51970870bf55c8a30000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

    pub fn signing_key(b: u8) -> SigningKey {
        SigningKey::from_slice(&[b; 48]).unwrap()
    }

    pub fn public_pem(k: &SigningKey) -> String {
        k.verifying_key().to_public_key_pem(LineEnding::LF).unwrap()
    }

    /// Claims shaped like a Trustee v0.22.0 EAR token for a good 2-vCPU machine.
    pub fn claims() -> Value {
        json!({
            "eat_profile": "tag:github.com,2023:veraison/ear",
            "ear.verifier-id": {"build": "trustee v0.22.0", "developer": "confidential-containers"},
            "iat": NOW - 10,
            "exp": NOW + 290,
            "submods": {"cpu0": {
                "ear.status": "affirming",
                "ear.veraison.annotated-evidence": {
                    "snp": {
                        "measurement": measurement(2).unwrap(),
                        "chip_id": CHIP,
                        "reported_tcb_bootloader": 3,
                        "reported_tcb_tee": 2,
                        "reported_tcb_snp": 6,
                        "reported_tcb_microcode": 98,
                        "policy_debug_allowed": false,
                        "policy_migrate_ma": false
                    },
                    "init_data": hex::encode(HOST_DATA),
                    "init_data_claims": {"triton.owner": "acct-1", "triton.machine": ID},
                    "report_data": "00",
                    "runtime_data_claims": {}
                }
            }}
        })
    }

    pub fn sign(k: &SigningKey, header: &Value, claims: &Value) -> String {
        let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
        let input = format!("{}.{}", enc(header), enc(claims));
        let sig: Signature = k.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    pub fn token(claims: &Value) -> String {
        sign(
            &signing_key(7),
            &json!({"alg": "ES384", "typ": "JWT"}),
            claims,
        )
    }

    pub fn expect() -> Expect {
        Expect {
            machine_id: ID.into(),
            host_data: HOST_DATA,
            measurement: measurement(2).unwrap(),
            min_tcb: DEFAULT_MIN_TCB,
            chip_ids: vec![],
            now: NOW,
            max_age_secs: 600,
        }
    }

    fn keys() -> BrokerKeys {
        BrokerKeys::parse(public_pem(&signing_key(7)).as_bytes()).unwrap()
    }

    fn failed(jwt: &str, keys: &BrokerKeys, want: &Expect) -> Vec<&'static str> {
        let (checks, _) = verify(jwt, keys, want).unwrap();
        checks
            .iter()
            .filter(|c| c.outcome == Outcome::Fail)
            .map(|c| c.name)
            .collect()
    }

    fn patched(path: &[&str], v: Value) -> Value {
        let mut c = claims();
        let mut at = &mut c;
        for p in &path[..path.len() - 1] {
            at = &mut at[*p];
        }
        at[path[path.len() - 1]] = v;
        c
    }

    const EV: [&str; 3] = ["submods", "cpu0", "ear.veraison.annotated-evidence"];

    fn ev(rest: &[&'static str]) -> Vec<&'static str> {
        EV.iter().copied().chain(rest.iter().copied()).collect()
    }

    #[test]
    fn good_token_passes() {
        let (checks, s) = verify(&token(&claims()), &keys(), &expect()).unwrap();
        assert!(passed(&checks), "{checks:?}");
        assert_eq!(s.owner, "acct-1");
        assert_eq!(s.reported_tcb, "bl=3,tee=2,snp=6,ucode=98");
        let chip = checks.iter().find(|c| c.name == "chip id").unwrap();
        assert_eq!(chip.outcome, Outcome::Skip);
    }

    #[test]
    fn a_token_without_a_usable_time_is_not_fresh() {
        let without = |name: &str| {
            let mut c = claims();
            c.as_object_mut().unwrap().remove(name);
            c
        };
        let stale = [
            without("iat"),
            without("exp"),
            patched(&["iat"], json!("soon")),
            patched(&["iat"], json!(i64::MIN)),
            patched(&["iat"], json!(i64::MIN + 1)),
            patched(&["iat"], json!(NOW - 601)),
            patched(&["iat"], json!(NOW + 61)),
            patched(&["iat"], json!(i64::MAX)),
            patched(&["exp"], json!(i64::MIN)),
            patched(&["exp"], json!(NOW - 60)),
        ];
        for c in &stale {
            let (checks, _) = verify(&token(c), &keys(), &expect()).unwrap();
            let fresh = checks.iter().find(|c| c.name == "fresh").unwrap();
            assert_eq!(fresh.outcome, Outcome::Fail, "{} {}", c["iat"], c["exp"]);
        }
        let (checks, _) = verify(&token(&without("iat")), &keys(), &expect()).unwrap();
        let fresh = checks.iter().find(|c| c.name == "fresh").unwrap();
        assert!(
            fresh.detail.starts_with("iat missing, exp "),
            "{}",
            fresh.detail
        );
        // The clock of the caller may sit at either end of the range.
        for now in [i64::MIN, i64::MAX] {
            let want = Expect { now, ..expect() };
            let failed = failed(&token(&claims()), &keys(), &want);
            assert!(failed.contains(&"fresh"), "{now}");
        }
    }

    #[test]
    fn a_malformed_pem_key_is_an_error() {
        for text in [
            "-----BEGIN -----END -----",
            "-----BEGIN PUBLIC KEY-----END PUBLIC KEY-----",
            "-----BEGIN PUBLIC KEY-----",
            "-----BEGIN PUBLIC KEY",
            "-----BEGIN PUBLIC KEY-----\n!!\n-----END PUBLIC KEY-----",
            "-----BEGIN X-----\n-----END X-----",
            "",
        ] {
            assert!(BrokerKeys::parse(text.as_bytes()).is_err(), "{text:?}");
        }
        BrokerKeys::parse(public_pem(&signing_key(7)).as_bytes()).unwrap();
    }

    #[test]
    fn measurement_table_uses_vcpus_plus_one() {
        assert_eq!(
            measurement(0).unwrap(),
            "ca559e2d6f39c669559a91461c0ad1e8cdf4548c3fe6affb892a92cdc1418c5284ff779f40dbbd8d6d1b3f83a5f4e4b0"
        );
        assert!(measurement(15).is_some() && measurement(16).is_none());
        assert!(measurement(u32::MAX).is_none());
    }

    #[test]
    fn wrong_key_fails_every_check() {
        let other = BrokerKeys::parse(public_pem(&signing_key(8)).as_bytes()).unwrap();
        let f = failed(&token(&claims()), &other, &expect());
        assert!(
            f.contains(&"signature") && f.contains(&"measurement"),
            "{f:?}"
        );
    }

    #[test]
    fn rejects_alg_none_and_hs256() {
        let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
        for alg in ["none", "HS256", "ES384"] {
            let good = token(&claims());
            let sig = good.rsplit('.').next().unwrap();
            let jwt = format!("{}.{}.{sig}", enc(&json!({"alg": alg})), enc(&claims()));
            assert!(
                failed(&jwt, &keys(), &expect()).contains(&"signature"),
                "{alg}"
            );
        }
    }

    #[test]
    fn tampered_claims_fail_the_signature() {
        let good = token(&claims());
        let parts: Vec<&str> = good.split('.').collect();
        let other = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&patched(&ev(&["snp", "policy_debug_allowed"]), json!(true)))
                .unwrap(),
        );
        let jwt = format!("{}.{other}.{}", parts[0], parts[2]);
        assert!(failed(&jwt, &keys(), &expect()).contains(&"signature"));
    }

    #[test]
    fn each_claim_is_checked() {
        let cases: Vec<(Value, &str)> = vec![
            (patched(&["exp"], json!(NOW - 120)), "fresh"),
            (patched(&["iat"], json!(NOW - 3600)), "fresh"),
            (patched(&["iat"], json!(NOW + 3600)), "fresh"),
            (
                patched(&["submods", "cpu0", "ear.status"], json!("warning")),
                "broker verdict",
            ),
            (
                patched(&ev(&["snp", "measurement"]), json!(measurement(3).unwrap())),
                "measurement",
            ),
            (
                patched(&ev(&["init_data"]), json!(hex::encode([0u8; 32]))),
                "host data",
            ),
            (patched(&ev(&["init_data_claims"]), Value::Null), "machine"),
            (
                patched(
                    &ev(&["init_data_claims", "triton.machine"]),
                    json!("fedcba9876543210"),
                ),
                "machine",
            ),
            (
                patched(&ev(&["snp", "policy_debug_allowed"]), json!(true)),
                "debug off",
            ),
            (
                patched(&ev(&["snp", "policy_migrate_ma"]), json!(true)),
                "no migration agent",
            ),
            (
                patched(&ev(&["snp", "reported_tcb_microcode"]), json!(97)),
                "minimum tcb",
            ),
            (
                patched(&ev(&["snp", "reported_tcb_snp"]), Value::Null),
                "minimum tcb",
            ),
        ];
        for (c, name) in cases {
            assert_eq!(failed(&token(&c), &keys(), &expect()), [name], "{c}");
        }
    }

    #[test]
    fn chip_id_list_is_enforced_when_given() {
        let want = Expect {
            chip_ids: vec!["00".repeat(64)],
            ..expect()
        };
        assert_eq!(failed(&token(&claims()), &keys(), &want), ["chip id"]);
        let want = Expect {
            chip_ids: vec![CHIP.to_uppercase()],
            ..expect()
        };
        assert!(failed(&token(&claims()), &keys(), &want).is_empty());
    }

    #[test]
    fn jwks_matches_by_kid() {
        let k = signing_key(7);
        let point = k.verifying_key().to_sec1_point(false);
        let (x, y) = point.as_bytes()[1..].split_at(48);
        let b = |s: &[u8]| URL_SAFE_NO_PAD.encode(s);
        let jwk =
            |kid: &str| json!({"kty": "EC", "crv": "P-384", "kid": kid, "x": b(x), "y": b(y)});
        let set = json!({"keys": [{"kty": "RSA", "n": "x", "e": "AQAB"}, jwk("a")]});
        let keys = BrokerKeys::parse(set.to_string().as_bytes()).unwrap();
        let header = |kid: &str| json!({"alg": "ES384", "kid": kid});
        assert!(failed(&sign(&k, &header("a"), &claims()), &keys, &expect()).is_empty());
        let f = failed(&sign(&k, &header("b"), &claims()), &keys, &expect());
        assert!(f.contains(&"signature"));
        assert!(BrokerKeys::parse(jwk("a").to_string().as_bytes()).is_ok());
        assert!(BrokerKeys::parse(br#"{"keys": []}"#).is_err());
    }

    /// An ES256 token and a P-256 key are refused, each alone and together.
    #[test]
    fn es256_tokens_and_p256_keys_are_refused() {
        use p256::pkcs8::EncodePublicKey as _;
        let k = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let mint = |alg: &str| {
            let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
            let header = json!({"alg": alg, "typ": "JWT"});
            let input = format!("{}.{}", enc(&header), enc(&claims()));
            let sig: p256::ecdsa::Signature = k.sign(input.as_bytes());
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
        };
        for alg in ["ES256", "ES384"] {
            let f = failed(&mint(alg), &keys(), &expect());
            assert!(f.contains(&"signature"), "{alg}: {f:?}");
        }
        // The broker's own key under an ES256 header.
        let header = json!({"alg": "ES256", "typ": "JWT"});
        let f = failed(
            &sign(&signing_key(7), &header, &claims()),
            &keys(),
            &expect(),
        );
        assert!(f.contains(&"signature"), "{f:?}");
        // A P-256 key is no broker key, as PEM or as a JWK under either curve name.
        let pem = k.verifying_key().to_public_key_pem(LineEnding::LF).unwrap();
        assert!(BrokerKeys::parse(pem.as_bytes()).is_err());
        let point = k.verifying_key().to_sec1_point(false);
        let (x, y) = point.as_bytes()[1..].split_at(32);
        let b = |s: &[u8]| URL_SAFE_NO_PAD.encode(s);
        for crv in ["P-256", "P-384"] {
            let jwk = json!({"kty": "EC", "crv": crv, "x": b(x), "y": b(y)});
            assert!(
                BrokerKeys::parse(jwk.to_string().as_bytes()).is_err(),
                "{crv}"
            );
        }
    }

    #[test]
    fn certificate_key_verifies_and_ignores_other_pem() {
        let cert = include_str!("testdata/broker-token.crt");
        let bundle = format!("-----BEGIN JUNK-----\nAAAA\n-----END JUNK-----\n{cert}");
        let keys = BrokerKeys::parse(bundle.as_bytes()).unwrap();
        assert!(failed(&token(&claims()), &keys, &expect()).is_empty());
        assert!(BrokerKeys::parse(b"no key here").is_err());
    }

    #[test]
    fn ear_schema_and_jwt_claims_are_enforced() {
        let mut no_vid = claims();
        no_vid.as_object_mut().unwrap().remove("ear.verifier-id");
        assert!(failed(&token(&no_vid), &keys(), &expect()).contains(&"signature"));
        let mut aud = claims();
        aud["aud"] = json!("someone-else");
        assert!(failed(&token(&aud), &keys(), &expect()).contains(&"signature"));
        let shouting = patched(&["submods", "cpu0", "ear.status"], json!("AFFIRMING"));
        assert_eq!(
            failed(&token(&shouting), &keys(), &expect()),
            ["broker verdict"]
        );
    }

    #[test]
    fn min_tcb_parses() {
        assert_eq!(parse_min_tcb("").unwrap(), DEFAULT_MIN_TCB);
        let m = parse_min_tcb("ucode=100,bl=4").unwrap();
        assert_eq!((m.microcode, m.bootloader, m.tee), (100, 4, 2));
        assert!(parse_min_tcb("fmc=1").is_err() && parse_min_tcb("snp").is_err());
        assert!(parse_min_tcb("snp=256").is_err());
        // clap parses the displayed default back.
        let shown = DEFAULT_MIN_TCB.to_string();
        assert_eq!(parse_min_tcb(&shown).unwrap(), DEFAULT_MIN_TCB);
    }
}
