//! The release run's served genesis record, live RA-TLS leaf and evidence answer, verified
//! against the release `measurements.json` with the pinned AMD roots, as `triton kbs verify` does.

use std::collections::BTreeMap;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use triton_attest::{
    Allowlist, AllowlistEntry, Expectations, GenesisRecord, GuestPolicy, Revocations, Roots,
    check_server_name, verify_evidence, verify_leaf_for_genesis,
};
use triton_kbs_front::evidence::EvidenceResponse;
use triton_kbs_keyd::config::{RELEASE, lowest_seal_tcb, min_seal_tcb, server_names};
use x509_cert::der::{DecodePem as _, Encode as _};

/// A release `measurements.json`: one MEASUREMENT per vCPU type and the launch policy.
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
    /// The record hash, once the record verified.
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
    let mut out = Outcome::default();
    if let Err(e) = steps(inputs, &mut out) {
        out.error = Some(e);
    }
    out
}

fn steps(i: &Inputs<'_>, out: &mut Outcome) -> Result<(), String> {
    let allow = allowlist(&read(i.measurements)?)?;
    let none = Revocations::default();
    let expect = Expectations {
        min_tcb: lowest_seal_tcb(),
        allowlist: &allow,
        revocations: &none,
        report_data: [0; 64],
        host_data: [0; 32],
        vmpl: 0,
    };
    let roots = Roots::pinned().map_err(|e| e.to_string())?;

    let record =
        GenesisRecord::from_json(&read(i.genesis)?).map_err(|e| format!("genesis record: {e}"))?;
    let genesis = record
        .verify(&expect, &roots)
        .map_err(|e| format!("genesis record: {e}"))?;
    let floor = min_seal_tcb(genesis.product);
    if !genesis.tcb.meets(&floor) {
        return Err(format!(
            "genesis record: TCB {} is below the {} seal floor {floor}",
            genesis.tcb, genesis.product
        ));
    }
    let hash = hex::encode(record.hash().map_err(|e| e.to_string())?);
    out.lines.push(format!(
        "genesis {hash} verified: release {} {} measurement {} tcb {}",
        genesis.release,
        genesis.product,
        hex::encode(genesis.measurement),
        genesis.tcb
    ));
    out.genesis = Some(hash);

    let leaf = read(i.leaf)?;
    check_server_name(&leaf, i.host).map_err(|e| format!("leaf: {e}"))?;
    // The host is the one that this build names for the series in the verified record.
    check_series_host(&record.doc.series, i.host)?;
    verify_leaf_for_genesis(&leaf, &record.doc, &expect, &roots)
        .map_err(|e| format!("leaf: {e}"))?;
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
        &roots,
    )
    .map_err(|e| format!("evidence: {e}"))?;
    if live.chip_id != genesis.chip_id || live.measurement != genesis.measurement {
        return Err("evidence: another chip or MEASUREMENT than the genesis record".into());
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
mod tests {
    use super::*;

    #[test]
    fn the_host_must_be_the_host_of_the_series_in_the_record() {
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
