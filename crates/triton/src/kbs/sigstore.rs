//! Offline check of a cosign keyless bundle (`*.sigstore.json`) made by a GitHub Actions release
//! workflow. `sigstore-verify` checks the bundle against the pinned trusted root in
//! `sigstore/trusted_root.json`; this module adds the workflow identity and Fulcio CI claims.

use anyhow::{Context as _, ensure};
use sigstore_verify::crypto::FulcioCiClaims;
use sigstore_verify::trust_root::TrustedRoot;
use sigstore_verify::types::Bundle;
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

/// Verifies that `bundle_json` signs `blob` for `signer`: the Fulcio chain, SCT, transparency
/// log entry and timestamps through `sigstore-verify`, then the SAN, issuer and CI claims.
pub fn verify_blob(
    blob: &[u8],
    bundle_json: &[u8],
    signer: &Signer<'_>,
    root: &TrustedRoot,
) -> anyhow::Result<()> {
    ensure!(
        bundle_json.len() <= MAX_BUNDLE_LEN,
        "the bundle is larger than {MAX_BUNDLE_LEN} bytes"
    );
    let json = std::str::from_utf8(bundle_json).context("the bundle is not UTF-8")?;
    let bundle = Bundle::from_json(json).context("parse the bundle")?;
    let policy = VerificationPolicy::new(IdentityMatcher::Uri(signer.san()), signer.issuer);
    let result = sigstore_verify::verify(blob, &bundle, &policy, root)
        .context("verify the cosign bundle")?;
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
    check_claims(&cert.ci_claims, signer)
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
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    /// goreleaser's v2.20.5 release: a cosign keyless bundle from a GitHub Actions tag push.
    const BLOB: &[u8] = include_bytes!("testdata/sigstore/goreleaser-checksums.txt");
    const BUNDLE: &[u8] =
        include_bytes!("testdata/sigstore/goreleaser-checksums.txt.sigstore.json");
    const SIGNER: Signer<'static> = Signer {
        repository: "goreleaser/goreleaser",
        repository_id: "77071454",
        workflow: "release.yml",
        tag: "v2.20.5",
        issuer: GITHUB_ACTIONS_ISSUER,
    };
    const ENTRY: &str = "/verificationMaterial/tlogEntries/0";

    fn check(blob: &[u8], bundle: &[u8], signer: &Signer<'_>) -> anyhow::Result<()> {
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
}
