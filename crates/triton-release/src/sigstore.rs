//! Offline check of a cosign keyless bundle (`*.sigstore.json`) made by a GitHub Actions release
//! workflow. `sigstore-verify` checks the bundle against the pinned trusted root in
//! `sigstore/trusted_root.json`; this module adds the workflow identity, the Fulcio CI claims
//! and the time rule: every validity window is checked against the bundle's signed time.

use anyhow::{Context as _, ensure};
use sigstore_verify::VerificationResult;
use sigstore_verify::crypto::FulcioCiClaims;
pub use sigstore_verify::trust_root::TrustedRoot;
use sigstore_verify::types::{Bundle, SignatureContent, TimeRange};
use sigstore_verify::{IdentityMatcher, VerificationPolicy};

/// The Sigstore public-good trusted root. `sigstore/README.md` says how to update it.
const TRUSTED_ROOT: &str = include_str!("sigstore/trusted_root.json");

/// The OIDC issuer that GitHub Actions workflows sign with.
pub const GITHUB_ACTIONS_ISSUER: &str = "https://token.actions.githubusercontent.com";
/// The largest bundle the parser reads.
pub const MAX_BUNDLE_LEN: usize = 64 * 1024;

/// The pinned trusted root: Fulcio CAs, Rekor and CT log keys, and timestamp authorities.
pub fn trusted_root() -> anyhow::Result<TrustedRoot> {
    TrustedRoot::from_json(TRUSTED_ROOT).context("parse the pinned Sigstore trusted root")
}

/// The GitHub Actions run that must have signed: a tag push of `workflow` in `repository`,
/// on a GitHub-hosted runner.
pub struct Signer<'a> {
    /// `owner/name`.
    pub repository: &'a str,
    /// GitHub's numeric repository ID. It survives renames and transfers.
    pub repository_id: &'a str,
    /// The workflow file name under `.github/workflows/`.
    pub workflow: &'a str,
    pub tag: &'a str,
    pub issuer: &'a str,
}

impl Signer<'_> {
    /// The certificate's SAN URI.
    pub fn san(&self) -> String {
        format!(
            "https://github.com/{}/.github/workflows/{}@refs/tags/{}",
            self.repository, self.workflow, self.tag
        )
    }
}

/// What a verified bundle proves about time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified {
    /// The earliest signed time of the bundle, in Unix seconds: a Rekor signed entry timestamp
    /// or an RFC 3161 timestamp. The signing certificate was valid at every signed time.
    pub signed_time: i64,
}

/// `root` without each key, log and authority whose validity window leaves out one of `times`.
fn root_valid_at(root: &TrustedRoot, times: &[i64]) -> TrustedRoot {
    let valid = |range: Option<&TimeRange>| {
        range.is_none_or(|r| {
            times
                .iter()
                .all(|t| *t >= r.start.as_second() && r.end.is_none_or(|end| *t <= end.as_second()))
        })
    };
    let mut root = root.clone();
    root.certificate_authorities
        .retain(|ca| valid(ca.valid_for.as_ref()));
    root.timestamp_authorities
        .retain(|tsa| valid(tsa.valid_for.as_ref()));
    root.tlogs
        .retain(|log| valid(log.public_key.valid_for.as_ref()));
    root.ctlogs
        .retain(|log| valid(log.public_key.valid_for.as_ref()));
    root
}

fn signed_times(result: &VerificationResult) -> Vec<i64> {
    let mut times: Vec<i64> = result
        .verified_timestamps()
        .iter()
        .map(|t| t.as_second())
        .collect();
    times.sort_unstable();
    times.dedup();
    times
}

fn check_not_future(times: &[i64], now: i64) -> anyhow::Result<()> {
    ensure!(
        times.iter().all(|&t| t <= now),
        "the bundle carries a signed time in the future of this computer's clock"
    );
    Ok(())
}

/// Verifies that `bundle_json` signs `blob` for `signer`: the Fulcio chain, SCT, transparency
/// log entry and timestamps through `sigstore-verify`, then the SAN, issuer and CI claims.
///
/// Time comes from the bundle. The library checks the certificate against each signed time.
/// A second pass uses only the root entries whose validity window holds every signed time.
/// The system clock is an upper bound alone: a signed time in the clock's future is refused.
pub fn verify_blob(
    blob: &[u8],
    bundle_json: &[u8],
    signer: &Signer<'_>,
    root: &TrustedRoot,
) -> anyhow::Result<Verified> {
    ensure!(
        bundle_json.len() <= MAX_BUNDLE_LEN,
        "the bundle is larger than {MAX_BUNDLE_LEN} bytes"
    );
    let json = std::str::from_utf8(bundle_json).context("the bundle is not UTF-8")?;
    let bundle = Bundle::from_json(json).context("parse the bundle")?;
    ensure!(
        matches!(bundle.content, SignatureContent::MessageSignature(_)),
        "the bundle carries an attestation, and a signature of the file is required"
    );
    let policy = VerificationPolicy::new(IdentityMatcher::Uri(signer.san()), signer.issuer);
    let first = sigstore_verify::verify(blob, &bundle, &policy, root)
        .context("verify the cosign bundle")?;
    let times = signed_times(&first);
    ensure!(!times.is_empty(), "the bundle carries no signed time");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("read the system clock")?
        .as_secs();
    let now = i64::try_from(now).context("the system clock exceeds i64 seconds")?;
    check_not_future(&times, now)?;
    let result = sigstore_verify::verify(blob, &bundle, &policy, &root_valid_at(root, &times))
        .context("verify the cosign bundle with the keys valid at its signed time")?;
    ensure!(
        signed_times(&result) == times,
        "the signed times changed between the passes"
    );
    ensure!(
        result.certificate_verified()
            && result.sct_verified()
            && result.tlog_verified()
            && result.identity_policy_checked(),
        "the bundle check skipped a step"
    );
    let cert = result
        .certificate()
        .context("the bundle has no signing certificate")?;
    check_claims(&cert.ci_claims, signer)?;
    Ok(Verified {
        signed_time: times[0],
    })
}

/// Checks the Fulcio CI claims: runner `.1.11`, ref `.1.14`, repository ID `.1.15`, trigger `.1.20`.
pub fn check_claims(claims: &FulcioCiClaims, signer: &Signer<'_>) -> anyhow::Result<()> {
    let git_ref = format!("refs/tags/{}", signer.tag);
    for (name, have, want) in [
        (
            "runner environment",
            &claims.runner_environment,
            "github-hosted",
        ),
        (
            "source repository ref",
            &claims.source_repository_ref,
            git_ref.as_str(),
        ),
        (
            "source repository ID",
            &claims.source_repository_identifier,
            signer.repository_id,
        ),
        ("build trigger", &claims.build_trigger, "push"),
    ] {
        ensure!(
            have.as_deref() == Some(want),
            "the signing certificate names the {name} {have:?}, not {want:?}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use sha2::{Digest as _, Sha256};

    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    /// goreleaser's v2.20.5 release: a cosign keyless bundle from a GitHub Actions tag push.
    const BLOB: &[u8] = include_bytes!("../testdata/goreleaser-checksums.txt");
    const BUNDLE: &[u8] = include_bytes!("../testdata/goreleaser-checksums.txt.sigstore.json");
    const SIGNER: Signer<'static> = Signer {
        repository: "goreleaser/goreleaser",
        repository_id: "77071454",
        workflow: "release.yml",
        tag: "v2.20.5",
        issuer: GITHUB_ACTIONS_ISSUER,
    };
    const ENTRY: &str = "/verificationMaterial/tlogEntries/0";

    fn check(blob: &[u8], bundle: &[u8], signer: &Signer<'_>) -> anyhow::Result<Verified> {
        verify_blob(blob, bundle, signer, &trusted_root().unwrap())
    }

    fn edited(path: &str, f: impl Fn(&str) -> serde_json::Value) -> Vec<u8> {
        let mut v: serde_json::Value = serde_json::from_slice(BUNDLE).unwrap();
        let slot = v.pointer_mut(path).unwrap();
        *slot = f(slot.as_str().unwrap_or_default());
        serde_json::to_vec(&v).unwrap()
    }

    fn plus_one(s: &str) -> serde_json::Value {
        (s.parse::<u64>().unwrap() + 1).to_string().into()
    }

    #[test]
    fn a_real_github_actions_bundle_verifies() {
        check(BLOB, BUNDLE, &SIGNER).unwrap();
    }

    #[test]
    fn an_attestation_about_the_file_is_no_signature_of_it() {
        // An in-toto statement that names the SHA-256 of the file, in place of the signature.
        let statement = format!(
            r#"{{"_type":"https://in-toto.io/Statement/v1","subject":[{{"name":"checksums.txt","digest":{{"sha256":"{}"}}}}],"predicateType":"p","predicate":{{}}}}"#,
            hex::encode(Sha256::digest(BLOB))
        );
        let mut v: serde_json::Value = serde_json::from_slice(BUNDLE).unwrap();
        let signature = v["messageSignature"]["signature"].clone();
        v.as_object_mut().unwrap().remove("messageSignature");
        v["dsseEnvelope"] = serde_json::json!({
            "payload": STANDARD.encode(statement),
            "payloadType": "application/vnd.in-toto+json",
            "signatures": [{"sig": signature}],
        });
        let err = check(BLOB, &serde_json::to_vec(&v).unwrap(), &SIGNER).unwrap_err();
        assert_eq!(
            err.to_string(),
            "the bundle carries an attestation, and a signature of the file is required"
        );
    }

    #[test]
    fn another_file_fails() {
        let mut blob = BLOB.to_vec();
        blob[0] ^= 1;
        assert!(check(&blob, BUNDLE, &SIGNER).is_err());
    }

    #[test]
    fn another_signer_fails() {
        for signer in [
            Signer {
                tag: "v2.20.4",
                ..SIGNER
            },
            Signer {
                workflow: "kbs-release.yml",
                ..SIGNER
            },
            Signer {
                repository: "rpcpool/triton",
                ..SIGNER
            },
            Signer {
                issuer: "https://accounts.google.com",
                ..SIGNER
            },
        ] {
            assert!(check(BLOB, BUNDLE, &signer).is_err(), "{}", signer.san());
        }
        let other_id = Signer {
            repository_id: "1482033464",
            ..SIGNER
        };
        let err = check(BLOB, BUNDLE, &other_id).unwrap_err();
        assert!(
            format!("{err:#}").contains("source repository ID"),
            "{err:#}"
        );
    }

    #[test]
    fn each_ci_claim_is_checked() {
        let good = || {
            let mut c = FulcioCiClaims::default();
            c.runner_environment = Some("github-hosted".into());
            c.source_repository_ref = Some("refs/tags/v2.20.5".into());
            c.source_repository_identifier = Some("77071454".into());
            c.build_trigger = Some("push".into());
            c
        };
        check_claims(&good(), &SIGNER).unwrap();
        let mut c = good();
        c.runner_environment = Some("self-hosted".into());
        assert!(check_claims(&c, &SIGNER).is_err());
        let mut c = good();
        c.source_repository_ref = Some("refs/heads/main".into());
        assert!(check_claims(&c, &SIGNER).is_err());
        let mut c = good();
        c.build_trigger = Some("workflow_dispatch".into());
        assert!(check_claims(&c, &SIGNER).is_err());
        let mut c = good();
        c.source_repository_identifier = None;
        assert!(check_claims(&c, &SIGNER).is_err());
    }

    #[test]
    fn tampered_bundles_fail() {
        let flip = |s: &str| {
            let mut raw = STANDARD.decode(s).unwrap();
            let i = raw.len() / 2;
            raw[i] ^= 1;
            serde_json::Value::from(STANDARD.encode(raw))
        };
        let log_id = "/verificationMaterial/tlogEntries/0/logId/keyId";
        let cases = [
            ("signature", edited("/messageSignature/signature", flip)),
            (
                "digest",
                edited("/messageSignature/messageDigest/digest", flip),
            ),
            (
                "rekor body",
                edited(&format!("{ENTRY}/canonicalizedBody"), flip),
            ),
            (
                "signed entry timestamp",
                edited(
                    &format!("{ENTRY}/inclusionPromise/signedEntryTimestamp"),
                    flip,
                ),
            ),
            (
                "integrated time",
                edited(&format!("{ENTRY}/integratedTime"), plus_one),
            ),
            ("log index", edited(&format!("{ENTRY}/logIndex"), plus_one)),
            ("log ID", edited(log_id, flip)),
            (
                "inclusion proof",
                edited(&format!("{ENTRY}/inclusionProof/rootHash"), flip),
            ),
            (
                "no log entry",
                edited("/verificationMaterial/tlogEntries", |_| {
                    serde_json::json!([])
                }),
            ),
        ];
        for (name, bundle) in cases {
            assert!(
                check(BLOB, &bundle, &SIGNER).is_err(),
                "a bad {name} was accepted"
            );
        }
        assert!(check(BLOB, &vec![b' '; MAX_BUNDLE_LEN + 1], &SIGNER).is_err());
    }

    /// The published KBS release kbs-v0.2.2. It signs with ECDSA P-384 and SHA-384.
    const KBS_SUMS: &[u8] = include_bytes!("../testdata/kbs-v0.2.2/SHA256SUMS");
    const KBS_SUMS_BUNDLE: &[u8] =
        include_bytes!("../testdata/kbs-v0.2.2/SHA256SUMS.sigstore.json");
    const KBS_CHECKSUMS: &[u8] = include_bytes!("../testdata/kbs-v0.2.2/triton-kbs-checksums.txt");
    const KBS_CHECKSUMS_BUNDLE: &[u8] =
        include_bytes!("../testdata/kbs-v0.2.2/triton-kbs-checksums.txt.sigstore.json");
    const KBS_SIGNER: Signer<'static> = Signer {
        repository: "rpcpool/triton",
        repository_id: "1482033464",
        workflow: "kbs-release.yml",
        tag: "kbs-v0.2.2",
        issuer: GITHUB_ACTIONS_ISSUER,
    };

    #[test]
    fn the_p384_sha384_kbs_release_verifies() {
        for (blob, bundle) in [
            (KBS_SUMS, KBS_SUMS_BUNDLE),
            (KBS_CHECKSUMS, KBS_CHECKSUMS_BUNDLE),
        ] {
            let v: serde_json::Value = serde_json::from_slice(bundle).unwrap();
            assert_eq!(
                v["messageSignature"]["messageDigest"]["algorithm"],
                "SHA2_384"
            );
            check(blob, bundle, &KBS_SIGNER).unwrap();
        }
    }

    fn kbs_error(blob: &[u8], bundle: &[u8], signer: &Signer<'_>) -> String {
        format!("{:#}", check(blob, bundle, signer).unwrap_err())
    }

    #[test]
    fn a_tampered_kbs_release_file_fails() {
        let mut sums = KBS_SUMS.to_vec();
        sums[0] ^= 1;
        let err = kbs_error(&sums, KBS_SUMS_BUNDLE, &KBS_SIGNER);
        assert!(
            err.contains("does not match the bundle's message digest"),
            "{err}"
        );
    }

    #[test]
    fn a_kbs_bundle_of_another_file_fails() {
        let err = kbs_error(KBS_SUMS, KBS_CHECKSUMS_BUNDLE, &KBS_SIGNER);
        assert!(
            err.contains("does not match the bundle's message digest"),
            "{err}"
        );
        // The SHA256SUMS bundle with the digest of the other file: its signature fails.
        let mut v: serde_json::Value = serde_json::from_slice(KBS_SUMS_BUNDLE).unwrap();
        let other: serde_json::Value = serde_json::from_slice(KBS_CHECKSUMS_BUNDLE).unwrap();
        v["messageSignature"]["messageDigest"] = other["messageSignature"]["messageDigest"].clone();
        let err = kbs_error(KBS_CHECKSUMS, &serde_json::to_vec(&v).unwrap(), &KBS_SIGNER);
        assert!(err.contains("ECDSA_P384_SHA384 signature invalid"), "{err}");
        let mut v = other;
        v["messageSignature"]["messageDigest"]["algorithm"] = "SHA2_256".into();
        let err = kbs_error(KBS_CHECKSUMS, &serde_json::to_vec(&v).unwrap(), &KBS_SIGNER);
        assert!(err.contains("message digest"), "{err}");
    }

    #[test]
    fn another_kbs_release_signer_fails() {
        for signer in [
            Signer {
                tag: "kbs-v0.2.1",
                ..KBS_SIGNER
            },
            Signer {
                workflow: "kbs.yml",
                ..KBS_SIGNER
            },
            Signer {
                repository: "rpcpool/triton-fork",
                ..KBS_SIGNER
            },
        ] {
            let err = kbs_error(KBS_SUMS, KBS_SUMS_BUNDLE, &signer);
            assert!(
                err.contains(&format!("identity mismatch: expected URI {}", signer.san())),
                "{err}"
            );
        }
        let err = kbs_error(
            KBS_SUMS,
            KBS_SUMS_BUNDLE,
            &Signer {
                issuer: "https://accounts.google.com",
                ..KBS_SIGNER
            },
        );
        assert!(err.contains("issuer"), "{err}");
    }

    #[test]
    fn future_signed_times_are_refused() {
        check_not_future(&[100, 200], 200).unwrap();
        let err = check_not_future(&[100, 201], 200).unwrap_err().to_string();
        assert!(err.contains("in the future"), "{err}");
    }
}
