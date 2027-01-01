//! Checks a Trustee attestation token: an ES384 EAR JWT that the KBS signs after a guest attests.
//! The `ear` crate checks the signature and the EAR schema; the checks below run on top of it.
//! The claim names follow the Trustee v0.23.0 SNP verifier, as the KBS resource policy reads them.

use anyhow::{Context as _, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ear::Ear;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use p384::ecdsa::VerifyingKey;
use p384::pkcs8::DecodePublicKey as _;
use serde::Serialize;
use serde_json::Value;
use triton_attest::tcb::floor;
use triton_attest::{Cpu, Product, Tcb, kata};

use super::kbs::MACHINE_KEY;

/// Clock skew allowed between this computer and the broker.
const SKEW_SECS: i64 = 60;

/// The MEASUREMENT of a machine created with `vcpus` on each known Kata version. Kata adds one
/// vCPU for the VM.
pub fn measurements(vcpus: u32) -> anyhow::Result<Vec<(kata::Version, String)>> {
    let found: Vec<_> = kata::measurements()?
        .into_iter()
        .filter_map(|(version, table)| Some((version, table.get(&vcpus.checked_add(1)?)?.clone())))
        .collect();
    if found.is_empty() {
        bail!("no reference MEASUREMENT for {vcpus} vCPUs");
    }
    Ok(found)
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
                let mut claims = jsonwebtoken::decode::<Value>(jwt, &key, &validation)
                    .ok()?
                    .claims;
                // `ear` compares `exp` with the system clock, without skew. [`verify`] checks `exp`.
                claims.as_object_mut()?.remove("exp");
                serde_json::from_str(&claims.to_string()).ok()
            })
    }
}

fn pem_keys(text: &str) -> anyhow::Result<Vec<(Option<String>, VerifyingKey)>> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let block_start = &rest[start..];
        let end_rel = block_start
            .find("-----END ")
            .context("PEM block has no END line")?;
        let end_tail = &block_start[end_rel + 9..];
        let end_close = end_tail.find("-----").context("bad PEM END line")?;
        let block_len = end_rel + 9 + end_close + 5;
        let block = &block_start[..block_len];
        let mut decoder = pem_rfc7468::Decoder::new_detect_wrap(block.as_bytes())
            .map_err(|e| anyhow!("invalid PEM block: {e}"))?;
        let label = decoder.type_label();
        let mut der = Vec::new();
        decoder
            .decode_to_end(&mut der)
            .map_err(|e| anyhow!("PEM body is not base64: {e}"))?;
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
                rest = &block_start[block_len..];
                continue;
            }
        };
        if let Ok(k) = VerifyingKey::from_public_key_der(&spki) {
            out.push((None, k));
        }
        rest = &block_start[block_len..];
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
    /// The accepted MEASUREMENTs, each with its Kata version.
    pub measurements: Vec<(kata::Version, String)>,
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

/// Splits a compact JWS and decodes its claims. Nothing here is trusted yet.
fn decode_claims(jwt: &str) -> anyhow::Result<Value> {
    let parts: Vec<&str> = jwt.trim().split('.').collect();
    let [_, c, s] = parts[..] else {
        bail!("the token is not a JWS with three parts");
    };
    let raw = URL_SAFE_NO_PAD
        .decode(c)
        .context("the token claims are not base64url")?;
    URL_SAFE_NO_PAD
        .decode(s)
        .context("the token signature is not base64url")?;
    serde_json::from_slice(&raw).context("the token claims are not JSON")
}

/// The CPU submodule. Trustee names it `cpu0`; any submodule with SNP claims is the fallback.
fn cpu_submod(claims: &Value) -> Option<&Value> {
    let subs = claims.get("submods")?.as_object()?;
    subs.get("cpu0").or_else(|| {
        subs.values()
            .find(|s| s["ear_attester_claims"]["tee"] == "snp")
    })
}

/// The `<kind>_tcb_*` claims as text, and as a TCB when all four are numbers in range.
fn tcb_claims(snp: &Value, kind: &str) -> (Option<Tcb>, String) {
    let got = ["bootloader", "tee", "snp", "microcode"]
        .map(|part| snp[format!("{kind}_tcb_{part}")].as_u64());
    let shown = got.map(|v| v.map_or("?".into(), |v| v.to_string()));
    let shown = format!(
        "bl={},tee={},snp={},ucode={}",
        shown[0], shown[1], shown[2], shown[3]
    );
    let svn = |v: Option<u64>| v.and_then(|v| u8::try_from(v).ok());
    let tcb = match got.map(svn) {
        [Some(bootloader), Some(tee), Some(snp), Some(microcode)] => Some(Tcb {
            bootloader,
            tee,
            snp,
            microcode,
            fmc: None,
        }),
        _ => None,
    };
    (tcb, shown)
}

/// The product of the CPU that the signed report names, or why the token gives none.
fn product_claim(snp: &Value) -> Result<(Product, Cpu), String> {
    let part = |claim: &str| {
        let v = snp
            .get(claim)
            .ok_or_else(|| format!("the token has no {claim} claim"))?;
        v.as_u64()
            .and_then(|v| u8::try_from(v).ok())
            .ok_or_else(|| format!("bad {claim} claim {v}"))
    };
    let (family, model) = (part("cpuid_fam_id")?, part("cpuid_mod_id")?);
    let cpu = Cpu { family, model };
    cpu.product()
        .map(|product| (product, cpu))
        .ok_or_else(|| format!("no minimum for CPU family {family:#x} model {model:#x}"))
}

/// Runs every check. Claims count only when the signature check passes.
pub fn verify(
    jwt: &str,
    keys: &BrokerKeys,
    want: &Expect,
) -> anyhow::Result<(Vec<Check>, Summary)> {
    let trimmed = jwt.trim();
    let claims = decode_claims(trimmed)?;
    let header = match jsonwebtoken::decode_header(trimmed) {
        Ok(h) => Some(h),
        Err(e) if matches!(e.kind(), jsonwebtoken::errors::ErrorKind::Json(_)) => None,
        Err(e) => return Err(e).context("decode the token header"),
    };
    let mut checks = Vec::new();

    let ear = match &header {
        Some(h) if h.alg == Algorithm::ES384 => keys.verify_ear(h.kid.as_deref(), trimmed),
        _ => None,
    };
    let sig_ok = ear.is_some();
    checks.push(check(
        "signature",
        sig_ok,
        match &header {
            Some(h) if h.alg == Algorithm::ES384 => "ES384 with the given broker key".into(),
            Some(h) => format!("alg {:?}, want ES384", h.alg),
            None => "unsupported JWT alg, want ES384".into(),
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

    let cpu = cpu_submod(&claims).unwrap_or(&Value::Null);
    let attester = &cpu["ear_attester_claims"];
    let init_data_claims = &cpu["ear_verifier_claims"]["init_data"];
    let snp = &attester["claims"];

    checks.push(check(
        "tee",
        attester["tee"] == "snp",
        format!("tee {}, want \"snp\"", attester["tee"]),
    ));

    let measurement = snp["measurement"].as_str().unwrap_or_default();
    let mut known = want.measurements.iter();
    let running = known.find(|(_, m)| measurement.eq_ignore_ascii_case(m));
    let running = running.map(|(version, _)| *version);
    checks.push(check(
        "measurement",
        running.is_some(),
        match running {
            Some([a, b, c]) => format!("{measurement}, Kata {a}.{b}.{c}"),
            None => format!("{measurement}, want that of a known Kata version"),
        },
    ));
    let min = &init_data_claims[kata::MIN_KEY];
    let detail = format!("init-data {} {min}", kata::MIN_KEY);
    checks.push(match running {
        Some(running) => {
            let min = min.as_str().and_then(kata::version);
            check(
                "minimum kata",
                min.is_some_and(|min| running >= min),
                detail,
            )
        }
        // The check above fails for an unknown version.
        None => Check {
            name: "minimum kata",
            outcome: Outcome::Skip,
            detail,
        },
    });

    let init_data = attester["init_data"].as_str().unwrap_or_default();
    let host_data = hex::encode(want.host_data);
    checks.push(check(
        "host data",
        init_data.eq_ignore_ascii_case(&host_data),
        format!("init_data {init_data}, want the local init-data sha256 {host_data}"),
    ));

    let named = init_data_claims[MACHINE_KEY].as_str().unwrap_or_default();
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

    let (tcb, reported) = tcb_claims(snp, "reported");
    let (launch, launched) = tcb_claims(snp, "launch");
    let product = product_claim(snp);
    for (name, tcb, shown) in [
        ("minimum tcb", tcb, &reported),
        ("minimum launch tcb", launch, &launched),
    ] {
        checks.push(match &product {
            Ok((product, cpu)) => {
                let floor = floor(*product, Some(*cpu));
                check(
                    name,
                    tcb.is_some_and(|tcb| tcb.meets(&floor)),
                    format!("{shown}, want at least {floor} ({product})"),
                )
            }
            Err(why) => check(name, false, format!("{shown}, {why}")),
        });
    }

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
        chip_id: chip_id.into(),
        reported_tcb: reported,
        measurement: measurement.into(),
        init_data: init_data.into(),
        owner: init_data_claims["triton.owner"]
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

    /// Claims shaped like a Trustee v0.23.0 EAR token for a good 2-vCPU machine on Turin.
    pub fn claims() -> Value {
        claims_on(Product::Turin, 0x1a, 0x02)
    }

    /// The same claims for a CPU at the guest floor of its product.
    fn claims_on(product: Product, family: u8, model: u8) -> Value {
        let f = floor(product, Some(Cpu { family, model }));
        json!({
            "eat_profile": "tag:github.com,2024:confidential-containers/Trustee",
            "ear_verifier_id": {"build": "attestation-service 0.1.0", "developer": "https://confidentialcontainers.org"},
            "iat": NOW - 10,
            "exp": NOW + 290,
            "submods": {"cpu0": {
                "ear_status": "contraindicated",
                "ear_attester_claims": {
                    "tee": "snp",
                    "claims": {
                        "measurement": measurements(2).unwrap()[0].1,
                        "chip_id": CHIP,
                        "cpuid_fam_id": family,
                        "cpuid_mod_id": model,
                        "reported_tcb_bootloader": f.bootloader,
                        "reported_tcb_tee": f.tee,
                        "reported_tcb_snp": f.snp,
                        "reported_tcb_microcode": f.microcode,
                        "launch_tcb_bootloader": f.bootloader,
                        "launch_tcb_tee": f.tee,
                        "launch_tcb_snp": f.snp,
                        "launch_tcb_microcode": f.microcode,
                        "policy_debug_allowed": false,
                        "policy_migrate_ma": false
                    },
                    "init_data": hex::encode(HOST_DATA),
                    "report_data": "00"
                },
                "ear_verifier_claims": {
                    "init_data": {"triton.owner": "acct-1", "triton.machine": ID, "triton.min-kata": "4.5.0"},
                    "runtime_data": {}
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
            measurements: measurements(2).unwrap(),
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

    const SNP: [&str; 4] = ["submods", "cpu0", "ear_attester_claims", "claims"];
    const INIT_DATA: [&str; 4] = ["submods", "cpu0", "ear_attester_claims", "init_data"];
    const INIT_DATA_CLAIMS: [&str; 4] = ["submods", "cpu0", "ear_verifier_claims", "init_data"];

    fn snp(claim: &'static str) -> Vec<&'static str> {
        SNP.into_iter().chain([claim]).collect()
    }

    #[test]
    fn good_token_passes() {
        let (checks, s) = verify(&token(&claims()), &keys(), &expect()).unwrap();
        assert!(passed(&checks), "{checks:?}");
        assert_eq!(s.owner, "acct-1");
        assert_eq!(s.reported_tcb, "bl=3,tee=2,snp=8,ucode=123");
        let chip = checks.iter().find(|c| c.name == "chip id").unwrap();
        assert_eq!(chip.outcome, Outcome::Skip);
    }

    /// The committed token, or the one that the KBS workflow issues and names in this variable.
    #[test]
    fn a_token_of_the_pinned_trustee_is_read() {
        let read = |kind: &str| {
            let path = std::env::var("TRITON_TRUSTEE_TOKEN").unwrap_or_else(|_| {
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../triton-attest/tests/data/trustee-snp-token"
                )
                .into()
            });
            std::fs::read_to_string(format!("{path}.{kind}")).unwrap()
        };
        let jwt = read("jwt");
        let keys = BrokerKeys::parse(read("pem").as_bytes()).unwrap();
        // The report of `evidence.json` in the pinned Trustee: no Kata floor, and old firmware.
        let want = Expect {
            machine_id: ID.into(),
            host_data: [0; 32],
            measurements: vec![([4, 5, 0], "6a6519d757e68c2e939c9dbbbc1828498e8de35d2766dd05f1a2cca5059d0cf4ae62a36d75c837974dd50b315506e73e".into())],
            chip_ids: vec!["371c55d6d15cb50f16dc31d39a24e300caaabff4431e841111429b73ec45ad67ea6e687ffae7bf84b54a5d0e6d79b3ef6ff0bd8b4cff94c2163af5c5de8718e8".into()],
            now: decode_claims(&jwt).unwrap()["iat"].as_i64().unwrap(),
            max_age_secs: 600,
        };
        let (checks, s) = verify(&jwt, &keys, &want).unwrap();
        let failed: Vec<_> = checks
            .iter()
            .filter(|c| c.outcome != Outcome::Pass)
            .collect();
        let names: Vec<_> = failed.iter().map(|c| c.name).collect();
        assert_eq!(names[0], "minimum kata", "{failed:?}");
        assert_eq!(names[1..], TCB_CHECKS, "{failed:?}");
        for c in &failed[1..] {
            let floor =
                "bl=10,tee=0,snp=23,ucode=25, want at least bl=10 tee=0 snp=30 ucode=28 (Genoa)";
            assert_eq!(c.detail, floor);
        }
        assert_eq!(s.reported_tcb, "bl=10,tee=0,snp=23,ucode=25");
        assert_eq!(s.owner, "acct-1");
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
            measurements(0).unwrap()[0].1,
            "49ae3e1406c968174673c0ae2287280af36cc2652bcb488621e8d53899b7a0cf5f2a57e022c728739e6a94c8f6d773c5"
        );
        assert!(measurements(15).is_ok() && measurements(16).is_err());
        assert!(measurements(u32::MAX).is_err());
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
            serde_json::to_vec(&patched(&snp("policy_debug_allowed"), json!(true))).unwrap(),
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
                patched(&snp("measurement"), json!(measurements(3).unwrap()[0].1)),
                "measurement",
            ),
            (
                patched(&INIT_DATA, json!(hex::encode([0u8; 32]))),
                "host data",
            ),
            (
                patched(
                    &[&INIT_DATA_CLAIMS[..], &["triton.min-kata"]].concat(),
                    json!("4.10.0"),
                ),
                "minimum kata",
            ),
            (
                patched(
                    &[&INIT_DATA_CLAIMS[..], &["triton.min-kata"]].concat(),
                    Value::Null,
                ),
                "minimum kata",
            ),
            (
                patched(
                    &[&INIT_DATA_CLAIMS[..], &["triton.machine"]].concat(),
                    Value::Null,
                ),
                "machine",
            ),
            (
                patched(
                    &[&INIT_DATA_CLAIMS[..], &["triton.machine"]].concat(),
                    json!("fedcba9876543210"),
                ),
                "machine",
            ),
            (
                patched(&snp("policy_debug_allowed"), json!(true)),
                "debug off",
            ),
            (
                patched(&snp("policy_migrate_ma"), json!(true)),
                "no migration agent",
            ),
            (
                patched(&snp("reported_tcb_bootloader"), json!(2)),
                "minimum tcb",
            ),
            (patched(&snp("reported_tcb_tee"), json!(1)), "minimum tcb"),
            (patched(&snp("reported_tcb_snp"), json!(7)), "minimum tcb"),
            (
                patched(&snp("reported_tcb_microcode"), json!(122)),
                "minimum tcb",
            ),
            (
                patched(&snp("reported_tcb_snp"), Value::Null),
                "minimum tcb",
            ),
        ];
        for (c, name) in cases {
            assert_eq!(failed(&token(&c), &keys(), &expect()), [name], "{c}");
        }
    }

    #[test]
    fn the_token_is_for_an_snp_guest() {
        const TEE: [&str; 4] = ["submods", "cpu0", "ear_attester_claims", "tee"];
        for bad in [
            json!("sample"),
            json!("az-snp-vtpm"),
            json!("SNP"),
            json!(["snp"]),
            Value::Null,
        ] {
            let c = patched(&TEE, bad);
            assert_eq!(failed(&token(&c), &keys(), &expect()), ["tee"], "{c}");
        }
        let mut c = claims();
        let attester = &mut c["submods"]["cpu0"]["ear_attester_claims"];
        attester.as_object_mut().unwrap().remove("tee");
        assert_eq!(failed(&token(&c), &keys(), &expect()), ["tee"]);
    }

    #[test]
    fn the_firmware_at_launch_meets_the_minimum() {
        // The reported TCB of these tokens is at the minimum.
        for (claim, low) in [
            ("launch_tcb_bootloader", 2),
            ("launch_tcb_tee", 1),
            ("launch_tcb_snp", 7),
            ("launch_tcb_microcode", 122),
        ] {
            for bad in [json!(low), json!("255"), json!(256), Value::Null] {
                let c = patched(&snp(claim), bad);
                let f = failed(&token(&c), &keys(), &expect());
                assert_eq!(f, ["minimum launch tcb"], "{claim}");
            }
        }
    }

    const TCB_CHECKS: [&str; 2] = ["minimum tcb", "minimum launch tcb"];

    /// The details of the two TCB checks, which must be the only ones that fail.
    fn tcb_failures(c: &Value) -> Vec<String> {
        let jwt = token(c);
        assert_eq!(failed(&jwt, &keys(), &expect()), TCB_CHECKS, "{c}");
        let (checks, _) = verify(&jwt, &keys(), &expect()).unwrap();
        let tcb = checks.into_iter().filter(|c| TCB_CHECKS.contains(&c.name));
        tcb.map(|c| c.detail).collect()
    }

    #[test]
    fn each_product_has_its_own_minimum() {
        for (product, family, model) in [
            (Product::Milan, 0x19, 0x01),
            (Product::Genoa, 0x19, 0x11),
            (Product::Genoa, 0x19, 0xa0),
            (Product::Turin, 0x1a, 0x02),
            (Product::Turin, 0x1a, 0x11),
        ] {
            let good = claims_on(product, family, model);
            assert!(
                failed(&token(&good), &keys(), &expect()).is_empty(),
                "{product} {model:#x}"
            );
            for (kind, name) in ["reported", "launch"].into_iter().zip(TCB_CHECKS) {
                for part in ["bootloader", "tee", "snp", "microcode"] {
                    let mut c = good.clone();
                    let svn = &mut c["submods"]["cpu0"]["ear_attester_claims"]["claims"]
                        [format!("{kind}_tcb_{part}")];
                    let Some(low) = svn.as_u64().unwrap().checked_sub(1) else {
                        continue;
                    };
                    *svn = json!(low);
                    assert_eq!(
                        failed(&token(&c), &keys(), &expect()),
                        [name],
                        "{product} {kind} {part}"
                    );
                }
            }
        }
    }

    #[test]
    fn an_unknown_cpu_has_no_minimum() {
        for (family, model) in [(0x19, 0x21), (0x1a, 0x24), (0x17, 0x31), (0, 0)] {
            let mut c = claims_on(Product::Milan, family, model);
            for kind in ["reported", "launch"] {
                for part in ["bootloader", "tee", "snp", "microcode"] {
                    c["submods"]["cpu0"]["ear_attester_claims"]["claims"]
                        [format!("{kind}_tcb_{part}")] = json!(255);
                }
            }
            let why = format!("no minimum for CPU family {family:#x} model {model:#x}");
            for detail in tcb_failures(&c) {
                assert!(detail.ends_with(&why), "{detail}");
            }
        }
    }

    #[test]
    fn a_token_without_the_cpu_fails() {
        for claim in ["cpuid_fam_id", "cpuid_mod_id"] {
            let mut c = claims();
            let named = &mut c["submods"]["cpu0"]["ear_attester_claims"]["claims"];
            named.as_object_mut().unwrap().remove(claim);
            for detail in tcb_failures(&c) {
                let why = format!("the token has no {claim} claim");
                assert!(detail.ends_with(&why), "{detail}");
            }
            for bad in [json!("25"), json!(256), json!(-1), Value::Null] {
                for detail in tcb_failures(&patched(&snp(claim), bad.clone())) {
                    assert!(
                        detail.ends_with(&format!("bad {claim} claim {bad}")),
                        "{detail}"
                    );
                }
            }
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
        no_vid.as_object_mut().unwrap().remove("ear_verifier_id");
        assert!(failed(&token(&no_vid), &keys(), &expect()).contains(&"signature"));
        let mut aud = claims();
        aud["aud"] = json!("someone-else");
        assert!(failed(&token(&aud), &keys(), &expect()).contains(&"signature"));
    }
}
