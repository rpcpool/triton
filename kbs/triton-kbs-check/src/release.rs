//! The release run's served genesis doc, live RA-TLS leaf and evidence answer, verified
//! against the release `measurements.json` with the pinned AMD roots, as `triton kbs verify` does.

use std::collections::BTreeMap;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use triton_attest::{
    Allowlist, AllowlistEntry, Cpu, Expectations, GenesisDoc, GuestPolicy, Product, Roots, Tcb,
    Verified, check_server_name, verify_evidence, verify_leaf_for_genesis,
};
use triton_kbs_front::evidence::EvidenceResponse;
use triton_kbs_keyd::config::{RELEASE, server_names};
use x509_cert::der::{DecodePem as _, Encode as _};

/// A release `measurements.json`: the MEASUREMENT of its vCPU type and the launch policy.
#[derive(Deserialize)]
struct Measurements {
    measurements: BTreeMap<String, String>,
    launch: Launch,
}

#[derive(Deserialize)]
struct Launch {
    policy: GuestPolicy,
}

/// The inputs of one release verification.
pub struct Inputs<'a> {
    pub measurements: &'a Path,
    pub genesis: &'a Path,
    pub leaf: &'a Path,
    pub evidence: &'a Path,
    pub nonce: &'a str,
    pub host: &'a str,
}

/// What the verification established. Each step needs the one before it.
#[derive(Debug, Default)]
pub struct Outcome {
    /// The genesis hash, once the doc parsed. The leaf then proves that this KBS has its keys.
    pub genesis: Option<String>,
    /// The leaf names the host and carries the genesis identity.
    pub leaf: bool,
    /// The evidence answer verified for the nonce, the chip and the MEASUREMENT.
    pub evidence: bool,
    /// One line per verified step, then the failure if any.
    pub lines: Vec<String>,
    pub error: Option<String>,
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))
}

/// The allowlist for this build's release: every MEASUREMENT in `measurements.json`.
fn allowlist(raw: &[u8]) -> Result<Allowlist, String> {
    let m: Measurements =
        serde_json::from_slice(raw).map_err(|e| format!("measurements.json: {e}"))?;
    m.launch
        .policy
        .check_confidential()
        .map_err(|e| e.to_string())?;
    let mut releases = Vec::new();
    for (cpu, hex) in &m.measurements {
        let mut measurement = [0u8; 48];
        hex::decode_to_slice(hex, &mut measurement)
            .map_err(|e| format!("the {cpu} MEASUREMENT: {e}"))?;
        releases.push(AllowlistEntry {
            release: RELEASE.into(),
            measurement,
            policy: m.launch.policy,
        });
    }
    if releases.is_empty() {
        return Err("measurements.json holds no MEASUREMENT".into());
    }
    Ok(Allowlist {
        version: 1,
        releases,
    })
}

pub fn verify(inputs: &Inputs<'_>) -> Outcome {
    match Roots::pinned() {
        Ok(roots) => verify_with(inputs, &roots, triton_attest::tcb::floor),
        Err(e) => Outcome {
            error: Some(e.to_string()),
            ..Outcome::default()
        },
    }
}

/// The minimum TCB of a product: [`triton_attest::tcb::floor`] outside tests.
type Floor = fn(Product, Option<Cpu>) -> Tcb;

fn verify_with(inputs: &Inputs<'_>, roots: &Roots, floor: Floor) -> Outcome {
    let mut out = Outcome::default();
    if let Err(e) = steps(inputs, roots, floor, &mut out) {
        out.error = Some(e);
    }
    out
}

/// Requires the reported and launch TCB of the verified report `name` to meet the minimum of its
/// product. [`Expectations`] precedes the product, so it holds no minimum.
fn check_floor(name: &str, v: &Verified, floor: Floor) -> Result<(), String> {
    let floor = floor(v.product, v.cpu);
    if v.tcb.meets(&floor) {
        return Ok(());
    }
    Err(format!(
        "{name}: TCB {} is below the {} minimum {floor}",
        v.tcb, v.product
    ))
}

fn steps(i: &Inputs<'_>, roots: &Roots, floor: Floor, out: &mut Outcome) -> Result<(), String> {
    let allow = allowlist(&read(i.measurements)?)?;
    let expect = Expectations {
        min_tcb: Tcb::ZERO,
        allowlist: &allow,
        report_data: [0; 64],
        host_data: [0; 32],
        vmpl: 0,
    };
    let doc =
        GenesisDoc::from_canonical_json(&read(i.genesis)?).map_err(|e| format!("genesis: {e}"))?;
    let hash = hex::encode(doc.hash().map_err(|e| e.to_string())?);
    out.lines.push(format!(
        "genesis {hash}: release {} series {}",
        doc.release, doc.series
    ));
    out.genesis = Some(hash);

    let leaf = read(i.leaf)?;
    check_server_name(&leaf, i.host).map_err(|e| format!("leaf: {e}"))?;
    // The host is the one that this build names for the series in the genesis doc.
    check_series_host(&doc.series, i.host)?;
    let (served, _) =
        verify_leaf_for_genesis(&leaf, &doc, &expect, roots).map_err(|e| format!("leaf: {e}"))?;
    check_floor("leaf", &served, floor)?;
    out.lines.push(format!(
        "leaf names {} and carries the genesis identity",
        i.host
    ));
    out.leaf = true;

    let answer: EvidenceResponse =
        serde_json::from_slice(&read(i.evidence)?).map_err(|e| format!("evidence: {e}"))?;
    let report = STANDARD
        .decode(&answer.report)
        .map_err(|e| format!("evidence report: {e}"))?;
    let vcek = x509_cert::Certificate::from_pem(answer.vcek_pem.as_bytes())
        .and_then(|c| c.to_der())
        .map_err(|e| format!("evidence VCEK: {e}"))?;
    let mut nonce = [0u8; 32];
    hex::decode_to_slice(i.nonce.trim(), &mut nonce).map_err(|e| format!("nonce: {e}"))?;
    let (live, _) = verify_evidence(
        &report,
        &vcek,
        answer.binding.as_bytes(),
        &nonce,
        &leaf,
        &expect,
        roots,
    )
    .map_err(|e| format!("evidence: {e}"))?;
    check_floor("evidence", &live, floor)?;
    if live.chip_id != served.chip_id || live.measurement != served.measurement {
        return Err("evidence: another chip or MEASUREMENT than the leaf".into());
    }
    out.lines.push(format!(
        "evidence verified for the nonce: measurement {} tcb {}",
        hex::encode(live.measurement),
        live.tcb
    ));
    out.evidence = true;
    Ok(())
}

/// Requires that `host` is a leaf name of the series `label` under this build's templates.
fn check_series_host(label: &str, host: &str) -> Result<(), String> {
    let names = server_names(label).map_err(|e| e.to_string())?;
    let host = host.strip_suffix('.').unwrap_or(host);
    if names.dns.iter().any(|n| n.eq_ignore_ascii_case(host)) {
        return Ok(());
    }
    Err(format!("leaf: {host} is not the host of series {label}"))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::PathBuf;

    use triton_attest::{evidence_report_data, testing};
    use triton_kbs_keyd::boot::genesis_doc;
    use triton_kbs_keyd::keys::DerivedKeys;
    use triton_kbs_keyd::ratls::{Issuer, random_key};
    use triton_kbs_keyd::snp::{Evidence, ReportSource};
    use x509_cert::der::{Decode as _, EncodePem as _, pem::LineEnding};

    use super::*;

    #[test]
    fn the_host_must_be_the_host_of_the_series_in_the_genesis_doc() {
        if option_env!("TRITON_KBS_SERVER_NAME_TEMPLATES").is_some() {
            return;
        }
        check_series_host("a", "kbs-a.ontriton.io").unwrap();
        check_series_host("a", "KBS-A.ontriton.io.").unwrap();
        for other in ["kbs-b.ontriton.io", "kbs.ontriton.io", "kbs.example"] {
            let err = check_series_host("a", other).unwrap_err();
            assert!(err.contains("is not the host of series a"), "{err}");
        }
        assert!(check_series_host("A", "kbs-a.ontriton.io").is_err());
    }

    /// Test-signed reports whose LAUNCH_TCB microcode is `launch`.
    struct Reports {
        measurement: [u8; 48],
        launch: u8,
    }

    impl ReportSource for Reports {
        fn report(&self, report_data: &[u8; 64]) -> triton_kbs_keyd::Result<Evidence> {
            Ok(Evidence {
                report: testing::signed_report(&testing::ReportFields {
                    report_data: *report_data,
                    measurement: self.measurement,
                    launch_tcb: Some(Tcb {
                        microcode: self.launch,
                        ..testing::TCB
                    }),
                    ..Default::default()
                }),
                vcek: testing::VCEK_DER.to_vec(),
            })
        }
    }

    /// The files that the check fetches from a release run.
    pub(crate) struct Files {
        pub measurements: PathBuf,
        pub genesis: PathBuf,
        pub leaf: PathBuf,
        pub evidence: PathBuf,
        pub nonce: PathBuf,
        pub host: String,
    }

    /// [`verify`] under the test AMD root and its TCB.
    pub(crate) fn verify_test(inputs: &Inputs<'_>) -> Outcome {
        verify_with(inputs, &testing::roots(), |_, _| testing::TCB)
    }

    /// Writes the files of a release run whose leaf and evidence reports have these launch SVNs.
    pub(crate) fn files(dir: &Path, leaf: u8, evidence: u8) -> Files {
        let measurement = [0x11; 48];
        let reports = |launch| Reports {
            measurement,
            launch,
        };
        let keys = DerivedKeys::derive(&[7; 32]);
        let doc = genesis_doc(&[7; 32], RELEASE, "a").unwrap();
        let names = server_names("a").unwrap();
        let roots = testing::roots();
        let issued = Issuer::new(&keys, RELEASE, &names)
            .unwrap()
            .issue(&random_key().unwrap().public_key(), &reports(leaf), &roots)
            .unwrap();
        let nonce = [9; 32];
        let answer = reports(evidence)
            .report(&evidence_report_data(&nonce, &issued.binding_hash))
            .unwrap();
        let answer = serde_json::json!({
            "report": STANDARD.encode(&answer.report),
            "vcek_pem": x509_cert::Certificate::from_der(&answer.vcek)
                .unwrap()
                .to_pem(LineEnding::LF)
                .unwrap(),
            "binding": String::from_utf8(issued.binding_json).unwrap(),
        });
        let measurements = serde_json::json!({
            "measurements": {"EPYC-v4": hex::encode(measurement)},
            "launch": {"policy": "0x30000"},
        });

        let file = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        };
        Files {
            measurements: file("measurements.json", measurements.to_string().as_bytes()),
            genesis: file("genesis.json", &doc.canonical_json().unwrap()),
            leaf: file("leaf.der", &issued.leaf_der),
            evidence: file("evidence.json", answer.to_string().as_bytes()),
            nonce: file("nonce", hex::encode(nonce).as_bytes()),
            host: names.dns[0].clone(),
        }
    }

    /// Verifies a release run whose leaf and evidence reports have these launch SVNs.
    fn run(name: &str, leaf: u8, evidence: u8) -> Outcome {
        let dir = std::env::temp_dir().join(format!("kbs-check-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = files(&dir, leaf, evidence);
        let out = verify_test(&Inputs {
            measurements: &f.measurements,
            genesis: &f.genesis,
            leaf: &f.leaf,
            evidence: &f.evidence,
            nonce: &std::fs::read_to_string(&f.nonce).unwrap(),
            host: &f.host,
        });
        std::fs::remove_dir_all(&dir).unwrap();
        out
    }

    #[test]
    fn every_report_meets_the_floor_of_its_cpu() {
        let ok = testing::TCB.microcode;
        let low = ok - 1;
        let out = run("ok", ok, ok);
        assert_eq!(out.error, None);
        assert!(out.genesis.is_some() && out.leaf && out.evidence);

        let below = |out: &Outcome, name: &str| {
            let err = out.error.as_deref().unwrap_or("verified");
            assert!(
                err.starts_with(name) && err.contains("minimum"),
                "{name}: {err}"
            );
        };
        let out = run("leaf", low, ok);
        below(&out, "leaf");
        assert!(!out.leaf);
        let out = run("evidence", ok, low);
        below(&out, "evidence");
        assert!(out.leaf && !out.evidence);
    }

    #[test]
    fn missing_inputs_verify_nothing() {
        let none = Path::new("/nonexistent");
        let out = verify(&Inputs {
            measurements: none,
            genesis: none,
            leaf: none,
            evidence: none,
            nonce: "00",
            host: "kbs.example",
        });
        assert!(out.genesis.is_none() && !out.leaf && !out.evidence);
        assert!(out.error.unwrap().contains("/nonexistent"));
    }

    #[test]
    fn an_empty_measurements_file_fails() {
        let e = allowlist(br#"{"measurements": {}, "launch": {"policy": "0x30000"}}"#);
        assert!(e.is_err());
    }
}
