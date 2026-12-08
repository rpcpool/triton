//! `triton-kbs-check`: the verifier of the SNP hardware check, built with the `snp-check` feature.
//! It checks a served genesis record, the live RA-TLS leaf and an evidence answer against a
//! release `measurements.json`, as `triton kbs verify` does. It is never released.

use std::collections::BTreeMap;
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use triton_attest::{
    Allowlist, AllowlistEntry, Expectations, GenesisRecord, GuestPolicy, Revocations, Roots,
    check_server_name, verify_evidence, verify_leaf_for_genesis,
};
use triton_kbs_init::config::{RELEASE, min_seal_tcb, resource_policy_min_tcb};
use triton_kbs_init::evidence::EvidenceResponse;
use x509_cert::der::{DecodePem as _, Encode as _};

const USAGE: &str = "usage: triton-kbs-check --measurements FILE --genesis FILE --leaf FILE \
                     --evidence FILE --nonce HEX --host NAME";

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

#[derive(Default)]
struct Args {
    measurements: String,
    genesis: String,
    leaf: String,
    evidence: String,
    nonce: String,
    host: String,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args::default();
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let value = it.next().ok_or(USAGE)?;
        let slot = match flag.as_str() {
            "--measurements" => &mut args.measurements,
            "--genesis" => &mut args.genesis,
            "--leaf" => &mut args.leaf,
            "--evidence" => &mut args.evidence,
            "--nonce" => &mut args.nonce,
            "--host" => &mut args.host,
            _ => return Err(USAGE.into()),
        };
        *slot = value;
    }
    for v in [
        &args.measurements,
        &args.genesis,
        &args.leaf,
        &args.evidence,
        &args.nonce,
        &args.host,
    ] {
        if v.is_empty() {
            return Err(USAGE.into());
        }
    }
    Ok(args)
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("read {path}: {e}"))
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

fn check(args: &Args) -> Result<(), String> {
    let allow = allowlist(&read(&args.measurements)?)?;
    let none = Revocations::default();
    let expect = Expectations {
        min_tcb: resource_policy_min_tcb(),
        allowlist: &allow,
        revocations: &none,
        report_data: [0; 64],
        host_data: [0; 32],
        vmpl: 0,
    };
    let roots = Roots::pinned().map_err(|e| e.to_string())?;

    let record = GenesisRecord::from_json(&read(&args.genesis)?)
        .map_err(|e| format!("genesis record: {e}"))?;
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
    let hash = record.hash().map_err(|e| e.to_string())?;
    println!(
        "triton-kbs-check: genesis {} verified: release {} {} measurement {} tcb {}",
        hex::encode(hash),
        genesis.release,
        genesis.product,
        hex::encode(genesis.measurement),
        genesis.tcb
    );

    let leaf = read(&args.leaf)?;
    check_server_name(&leaf, &args.host).map_err(|e| format!("leaf: {e}"))?;
    verify_leaf_for_genesis(&leaf, &record.doc, &expect, &roots)
        .map_err(|e| format!("leaf: {e}"))?;
    println!(
        "triton-kbs-check: leaf names {} and carries the genesis identity",
        args.host
    );

    let answer: EvidenceResponse =
        serde_json::from_slice(&read(&args.evidence)?).map_err(|e| format!("evidence: {e}"))?;
    let report = STANDARD
        .decode(&answer.report)
        .map_err(|e| format!("evidence report: {e}"))?;
    let vcek = x509_cert::Certificate::from_pem(answer.vcek_pem.as_bytes())
        .and_then(|c| c.to_der())
        .map_err(|e| format!("evidence VCEK: {e}"))?;
    let mut nonce = [0u8; 32];
    hex::decode_to_slice(&args.nonce, &mut nonce).map_err(|e| format!("nonce: {e}"))?;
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
    println!(
        "triton-kbs-check: evidence verified for the nonce: measurement {} tcb {}",
        hex::encode(live.measurement),
        live.tcb
    );
    Ok(())
}

fn main() -> ExitCode {
    let result = parse_args().and_then(|args| check(&args));
    match result {
        Ok(()) => {
            println!("triton-kbs-check: PASS");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("triton-kbs-check: FAIL {e}");
            ExitCode::FAILURE
        }
    }
}
