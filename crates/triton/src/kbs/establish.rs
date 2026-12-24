//! The order of a KBS verification: which network reads run, and what each one may depend on.
//! The accepted releases come from the genesis record and the handoff chain of the KBS.
//! Nothing is trusted or stored before the genesis pin matches.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context as _, bail};
use triton_attest::authority::Descriptor;
use triton_attest::handoff::chain::Chain;
use triton_attest::{Allowlist, GenesisRecord, Product, Roots, Tcb};
use triton_release::sigstore::TrustedRoot;

use super::release::{self, Loaded};
use super::verify::{self, Checked, Policy, Session, Stage, TrustArgs};
use super::{domain, series, trust};
use crate::machine::config;

/// The network reads of a verification.
pub(super) trait Net {
    /// The body of the trust document at `url`.
    async fn trust_document(&self, url: &str) -> anyhow::Result<Vec<u8>>;
    /// The genesis record, the evidence, the chain and the leaves of the KBS at `url`.
    async fn session(&self, url: &str) -> anyhow::Result<Session>;
    /// The signed files of the release `tag`, verified.
    async fn release(&self, tag: &str) -> anyhow::Result<Loaded>;
    /// The VCEK of `report` from AMD KDS.
    async fn kds_vcek(&self, report: &[u8]) -> anyhow::Result<Vec<u8>>;
}

/// The real network, with the release cache folder and the pinned Sigstore root.
pub(super) struct Live {
    dir: PathBuf,
    root: TrustedRoot,
    /// Where the KBS answers, in place of its DNS address.
    at: Option<SocketAddr>,
}

impl Live {
    pub fn new(dir: PathBuf, at: Option<SocketAddr>) -> anyhow::Result<Self> {
        Ok(Self {
            dir,
            at,
            root: triton_release::sigstore::trusted_root()?,
        })
    }
}

impl Net for Live {
    async fn trust_document(&self, url: &str) -> anyhow::Result<Vec<u8>> {
        series::trust_document(url).await
    }

    async fn session(&self, url: &str) -> anyhow::Result<Session> {
        verify::fetch(url, self.at).await
    }

    async fn release(&self, tag: &str) -> anyhow::Result<Loaded> {
        // A saved copy that is whole and still verifies needs no download.
        if release::complete(&self.dir.join(tag))
            && let Ok(saved) = release::load(&self.dir, tag, &self.root)
        {
            return Ok(saved);
        }
        eprintln!(
            "triton: fetching KBS release {tag} into {}",
            self.dir.display()
        );
        release::fetch(&self.dir, tag).await?;
        release::load(&self.dir, tag, &self.root)
    }

    async fn kds_vcek(&self, report: &[u8]) -> anyhow::Result<Vec<u8>> {
        verify::fetch_kds_vcek(report).await
    }
}

/// What a verification stands on besides the flags: the compiled defaults and the config file.
pub(super) struct Ground {
    pub roots: Roots,
    pub floor: fn(Product) -> Tcb,
    /// The URL and the key of the trust document, and the time.
    pub trust_url: String,
    pub trust_key: Option<trust::Key>,
    /// The handoff authorities that this build knows.
    pub authorities: Vec<Descriptor>,
    pub now: u64,
    pub config: PathBuf,
}

impl Ground {
    pub fn compiled() -> anyhow::Result<Self> {
        Ok(Self {
            roots: Roots::pinned()?,
            floor: triton_attest::tcb::floor,
            trust_url: domain::OFFICIAL.trust_url()?,
            trust_key: domain::OFFICIAL.key()?,
            authorities: triton_attest::authority::known()?,
            now: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs(),
            config: config::path()?,
        })
    }
}

/// The message of a build that names no approval key.
pub(super) const NO_KEY: &str = "this triton build names no approval key, so it reads no signed \
    trust document and cannot verify a KBS: only the signed trust document pins a KBS genesis";

/// The message of a release whose signed files do not verify. The cause follows it.
fn release_failure(tag: &str) -> String {
    format!(
        "cannot verify the signed files of KBS release {tag}, which this KBS names as a release \
         of its series. They come from https://github.com/{}/releases/tag/{tag}. Check that the \
         release exists and that this computer reaches github.com, then run the command again",
        release::REPOSITORY
    )
}

/// The release tags that the KBS names: the genesis release, then each successor in its chain.
/// The approval of every successor verifies first, so a server cannot make up tags to read.
fn named_releases(
    genesis: &GenesisRecord,
    handoffs: &[u8],
    authorities: &[Descriptor],
) -> anyhow::Result<Vec<String>> {
    let chain = Chain::from_json(handoffs).context("parse the handoff chain")?;
    let mut tags = vec![genesis.doc.release.clone()];
    for release in chain
        .approved_releases(&genesis.doc, authorities)
        .context("check the approvals in the handoff chain")?
    {
        let tag = release.to_string();
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    Ok(tags)
}

/// The releases that this run accepts: the ones the KBS names, each with verified signed files.
/// `only` is `--release`. When it lists tags, a named release outside it stops the run.
/// The last value is the hash of the `SHA256SUMS` of the genesis release.
async fn accepted(
    session: &mut Session,
    only: &[String],
    authorities: &[Descriptor],
    net: &impl Net,
    advance: &mut impl FnMut(Stage),
) -> anyhow::Result<(Allowlist, GenesisRecord, [u8; 32])> {
    advance(Stage::ReleaseNames);
    let record = GenesisRecord::from_json(&session.genesis).context("parse the genesis record")?;
    let tags = named_releases(&record, &session.handoffs, authorities)?;
    if let Some(tag) = tags.iter().find(|t| !only.is_empty() && !only.contains(t)) {
        bail!(
            "this KBS names the release {tag}, and --release accepts only {}",
            only.join(", ")
        );
    }
    advance(Stage::ReleaseAssets);
    let mut loaded = Vec::new();
    for tag in tags {
        let one = net
            .release(&tag)
            .await
            .with_context(|| release_failure(&tag))?;
        session.signed.insert(tag.clone(), one.measurements.clone());
        loaded.push((tag, one));
    }
    // The genesis release is the first that the KBS names.
    let genesis_sums = loaded[0].1.sums_sha256;
    Ok((release::allowlist(&loaded), record, genesis_sums))
}

/// A verified KBS, with the session that the checks read.
pub(super) struct Established {
    pub checked: Checked,
    pub session: Session,
    /// The releases that the KBS names, with verified signed files.
    pub releases: Allowlist,
    /// The TCB minimums of the signed trust document, and its checkpoint of this series.
    pub minimums: Vec<(Product, Tcb)>,
    pub checkpoint: Option<trust::Checkpoint>,
}

/// Runs every check against the KBS of the resolved series, then the pin of that series.
pub(super) async fn run(
    args: &TrustArgs,
    net: &impl Net,
    ground: &Ground,
    advance: &mut impl FnMut(Stage),
) -> anyhow::Result<Checked> {
    Ok(run_session(args, net, ground, advance).await?.checked)
}

/// [`run`], with the session.
pub(super) async fn run_session(
    args: &TrustArgs,
    net: &impl Net,
    ground: &Ground,
    advance: &mut impl FnMut(Stage),
) -> anyhow::Result<Established> {
    let mut args = args.clone();
    // An empty flag or environment value is an unset one.
    args.url = args.url.filter(|u| !u.is_empty());
    args.releases.retain(|tag| !tag.is_empty());
    let args = &args;
    if let Some(url) = &args.url {
        verify::check_url(url)?;
    }
    for tag in &args.releases {
        triton_attest::allowlist::check_release_tag(tag).context("--release")?;
    }
    // Only the signed trust document pins a genesis, so a build without its key stops here.
    let Some(key) = &ground.trust_key else {
        bail!("{NO_KEY}");
    };
    let file = config::load(&ground.config)?;
    let local = series::local(
        args.series.as_deref(),
        args.url.as_deref(),
        file.kbs_series.as_deref(),
    )?;
    advance(Stage::TrustDocument);
    let trust_url = ground.trust_url.as_str();
    let fetched = net.trust_document(trust_url).await;
    let (signed, hint) = trust::read(fetched, key, trust_url, ground.now)?;
    advance(Stage::KbsTarget);
    let target = match local {
        Some(target) => target,
        None => {
            let label = hint.with_context(|| series::NO_SERIES)?;
            series::hinted(label, trust_url)?
        }
    };
    verify_target(args, &target, &signed, &key.id, net, ground, advance).await
}

/// Verifies the live KBS of `series` as a client does that reads `signed` as the trust document.
/// The document tool runs it before the key holder signs. `key_id` names the approval key.
pub(super) async fn run_unsigned(
    series: &str,
    signed: &trust::Signed,
    key_id: &str,
    net: &impl Net,
    ground: &Ground,
) -> anyhow::Result<Established> {
    let args = TrustArgs {
        series: Some(series.to_owned()),
        url: None,
        releases: Vec::new(),
        measurements: None,
    };
    let target = series::local(Some(series), None, None)?.context("the series has no URL")?;
    verify_target(&args, &target, signed, key_id, net, ground, &mut |_| {}).await
}

/// Runs every check against the KBS at `target` under the signed data `signed`.
async fn verify_target(
    args: &TrustArgs,
    target: &series::Target,
    signed: &trust::Signed,
    key_id: &str,
    net: &impl Net,
    ground: &Ground,
    advance: &mut impl FnMut(Stage),
) -> anyhow::Result<Established> {
    let trust_url = ground.trust_url.as_str();
    let url = target.url.clone();
    advance(Stage::KbsSession);
    let mut session = net.session(&url).await?;
    advance(Stage::TlsHostname);
    verify::check_host(&url, &session.leaves)?;
    let (releases, record, genesis_sums) = accepted(
        &mut session,
        &args.releases,
        &ground.authorities,
        net,
        advance,
    )
    .await?;
    let kds = match record.vcek {
        Some(_) => None,
        None => {
            advance(Stage::AmdVcek);
            Some(net.kds_vcek(&record.report).await?)
        }
    };
    let minimums = signed.minimums()?;
    let policy = Policy {
        releases: &releases,
        floor: ground.floor,
        signed: &minimums,
        // The pin below binds this label to the genesis that the document names for it.
        checkpoint: signed
            .series
            .get(&record.doc.series)
            .and_then(|series| series.checkpoint.as_ref()),
    };
    let mut checked = verify::check(
        &session,
        kds.as_deref(),
        &policy,
        &ground.roots,
        &ground.authorities,
        advance,
    )?;
    advance(Stage::SignedPolicy);
    checked.url = url.clone();
    series::check_target(target, &checked.series)?;
    let pinned = signed.series.get(&checked.series);
    let pin = pinned
        .map(|series| triton_attest::genesis::parse_pin(&series.genesis))
        .transpose()?;
    verify::check_pin(&checked.series, &checked.genesis, pin.as_ref(), trust_url)?;
    if let Some(series) = pinned {
        let named = &series.genesis_release_sums;
        let tag = &checked.genesis_release;
        let have = hex::encode(genesis_sums);
        anyhow::ensure!(
            have == *named,
            "the signed trust document names the SHA256SUMS hash {named} for {tag}, the \
             genesis release of KBS series {}, and the verified SHA256SUMS of {tag} has the \
             hash {have}: the release files are not the ones that the approval key holder named",
            checked.series
        );
        let min = series.min_generation;
        anyhow::ensure!(
            checked.generation >= min,
            "the KBS of series {} is at generation {}, below the minimum generation {min} of \
             the trust document",
            checked.series,
            checked.generation
        );
    }
    checked.approval_key = key_id.to_owned();
    checked.pin = "matched".into();
    let checkpoint = checked.checkpoint.clone();
    Ok(Established {
        checked,
        session,
        releases,
        minimums,
        checkpoint,
    })
}

#[cfg(test)]
pub(super) mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::path::Path;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use p384::ecdsa::signature::Signer as _;
    use p384::pkcs8::EncodePublicKey as _;
    use triton_attest::authority::{self, Descriptor};
    use triton_attest::handoff::chain::{Chain, Link};
    use triton_attest::handoff::{Record, RecordFrom, RecordTo, ReleaseTag, SuccessorEntry};
    use triton_attest::release::Measurements;
    use triton_attest::{BindingDoc, GuestPolicy, RaTlsEvidence, Verified, testing};

    use super::*;
    use crate::kbs::verify::tests::{CA, GENESIS, LEAF, NONCE, evidence_of, session};

    const NOW: u64 = 1_800_000_000;
    const V1: &str = "kbs-v0.1.0";
    const V2: &str = "kbs-v0.2.0";
    const KBS_A: &str = "https://kbs-a.ontriton.io";
    const POLICY: GuestPolicy = GuestPolicy(0x30000);

    /// The verified files of a release with the MEASUREMENT of `byte`.
    pub(crate) fn loaded(byte: u8) -> Loaded {
        Loaded {
            measurements: Measurements {
                measurements: vec![[byte; 48]],
                policy: POLICY,
            },
            sums_sha256: [byte; 32],
            json: Vec::new(),
        }
    }

    /// A network that serves one session and the given releases, and records every read.
    pub(crate) struct Fake {
        pub(crate) session: Session,
        pub(crate) releases: BTreeMap<String, Loaded>,
        /// The body of the trust document. None: the read fails.
        document: RefCell<Option<Vec<u8>>>,
        calls: RefCell<Vec<String>>,
        /// The KBS answers no more.
        pub(crate) down: Cell<bool>,
    }

    impl Fake {
        /// The fixture KBS of series a at generation 0, with the signed files of its release.
        pub(crate) fn fixture() -> Self {
            Self::with(session(GENESIS, &[LEAF]), &[(V1, 0x11)])
        }

        fn with(session: Session, releases: &[(&str, u8)]) -> Self {
            Self {
                session,
                releases: releases
                    .iter()
                    .map(|(tag, byte)| ((*tag).to_owned(), loaded(*byte)))
                    .collect(),
                document: RefCell::new(Some(trust::tests::body(&signed_pin(1)))),
                calls: RefCell::new(Vec::new()),
                down: Cell::new(false),
            }
        }

        /// Serves `signed` as the trust document.
        pub(crate) fn serve(&self, signed: &trust::Signed) {
            *self.document.borrow_mut() = Some(trust::tests::body(signed));
        }

        pub(crate) fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl Net for Fake {
        async fn trust_document(&self, url: &str) -> anyhow::Result<Vec<u8>> {
            assert_eq!(url, domain::OFFICIAL.trust_url().unwrap());
            self.calls.borrow_mut().push("trust document".into());
            self.document.borrow().clone().context("connection refused")
        }

        async fn session(&self, url: &str) -> anyhow::Result<Session> {
            self.calls.borrow_mut().push(format!("session {url}"));
            anyhow::ensure!(!self.down.get(), "connection refused");
            Ok(self.session.clone())
        }

        async fn release(&self, tag: &str) -> anyhow::Result<Loaded> {
            self.calls.borrow_mut().push(format!("release {tag}"));
            self.releases
                .get(tag)
                .cloned()
                .with_context(|| format!("GET the assets of {tag}: 404 Not Found"))
        }

        async fn kds_vcek(&self, _: &[u8]) -> anyhow::Result<Vec<u8>> {
            self.calls.borrow_mut().push("kds".into());
            Ok(testing::VCEK_DER.to_vec())
        }
    }

    /// The test AMD chain and its TCB, the test approval key, and the config file in `dir`.
    pub(crate) fn ground(dir: &Path) -> Ground {
        Ground {
            roots: testing::roots(),
            floor: |_| testing::TCB,
            trust_url: domain::OFFICIAL.trust_url().unwrap(),
            trust_key: Some(trust::tests::key()),
            authorities: authority::known().unwrap(),
            now: NOW,
            config: dir.join("config.toml"),
        }
    }

    /// Whether the folder of the config file holds nothing beside that file.
    fn no_state(ground: &Ground) -> bool {
        let dir = ground.config.parent().unwrap();
        std::fs::read_dir(dir)
            .unwrap()
            .all(|e| e.unwrap().path() == ground.config)
    }

    /// The genesis hash of the fixture record.
    pub(crate) fn fixture_genesis() -> String {
        hex::encode(GenesisRecord::from_json(GENESIS).unwrap().hash().unwrap())
    }

    /// Writes `text` as the config file.
    fn write_config(ground: &Ground, text: &str) {
        std::fs::write(&ground.config, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&ground.config, mode).unwrap();
        }
    }

    /// The flags of a run that names series a and nothing else.
    pub(crate) fn series_a() -> TrustArgs {
        TrustArgs {
            series: Some("a".into()),
            url: None,
            releases: Vec::new(),
            measurements: None,
        }
    }

    async fn run_fixture(args: &TrustArgs, net: &Fake, ground: &Ground) -> anyhow::Result<Checked> {
        run(args, net, ground, &mut |_| {}).await
    }

    async fn accepted_fixture(
        session: &mut Session,
        only: &[String],
        net: &Fake,
    ) -> anyhow::Result<Allowlist> {
        accepted(session, only, &known_with_approval(), net, &mut |_| {})
            .await
            .map(|(releases, ..)| releases)
    }

    #[tokio::test]
    async fn tracks_the_stages_reached_by_production_verification() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        let args = series_a();
        let mut stages = Vec::new();
        let mut net = Fake::fixture();
        let checked = run(&args, &net, &ground, &mut |stage| stages.push(stage))
            .await
            .unwrap();
        assert_eq!(checked.pin, "matched");
        assert_eq!(
            stages,
            [
                Stage::TrustDocument,
                Stage::KbsTarget,
                Stage::KbsSession,
                Stage::TlsHostname,
                Stage::ReleaseNames,
                Stage::ReleaseAssets,
                Stage::Genesis,
                Stage::HandoffChain,
                Stage::LiveRaTls,
                Stage::FreshEvidence,
                Stage::GenesisCa,
                Stage::SignedPolicy,
            ]
        );

        stages.clear();
        net.session.evidence.clear();
        let err = run(&args, &net, &ground, &mut |stage| stages.push(stage))
            .await
            .unwrap_err();
        assert_eq!(stages.last(), Some(&Stage::FreshEvidence));
        assert!(format!("{err:#}").contains("parse the evidence answer"));

        stages.clear();
        net.releases.clear();
        let err = run(&args, &net, &ground, &mut |stage| stages.push(stage))
            .await
            .unwrap_err();
        assert_eq!(stages.last(), Some(&Stage::ReleaseAssets));
        assert!(format!("{err:#}").contains("404 Not Found"));

        stages.clear();
        net.session.genesis.clear();
        let err = run(&args, &net, &ground, &mut |stage| stages.push(stage))
            .await
            .unwrap_err();
        assert_eq!(stages.last(), Some(&Stage::ReleaseNames));
        assert!(format!("{err:#}").contains("parse the genesis record"));

        stages.clear();
        net.document.replace(None);
        let err = run(&args, &net, &ground, &mut |stage| stages.push(stage))
            .await
            .unwrap_err();
        assert_eq!(stages, [Stage::TrustDocument]);
        assert!(format!("{err:#}").contains("connection refused"));
    }

    #[tokio::test]
    async fn a_pinned_genesis_needs_no_release_flag() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        let net = Fake::fixture();
        let checked = run_fixture(&series_a(), &net, &ground).await.unwrap();
        assert_eq!(checked.pin, "matched");
        assert_eq!(
            (checked.genesis_release.as_str(), checked.generation),
            (V1, 0)
        );
        assert_eq!(checked.live[0].release, V1);
        // The trust document, then the KBS, whose genesis record named the one release to read.
        assert_eq!(
            net.calls(),
            [
                "trust document".to_owned(),
                format!("session {KBS_A}"),
                format!("release {V1}")
            ]
        );
        assert!(no_state(&ground));
        // Without a series flag the trust document is the first read.
        let net = Fake::fixture();
        let mut args = series_a();
        args.series = None;
        run_fixture(&args, &net, &ground).await.unwrap();
        assert_eq!(net.calls()[0], "trust document");
    }

    #[tokio::test]
    async fn a_release_without_verified_signed_files_stops_the_run() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        // The KBS names a release whose signed files this computer cannot get.
        let net = Fake::with(session(GENESIS, &[LEAF]), &[]);
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        let text = format!("{err:#}");
        assert!(
            text.starts_with(
                "cannot verify the signed files of KBS release kbs-v0.1.0, which this KBS names \
                 as a release of its series. They come from \
                 https://github.com/rpcpool/triton/releases/tag/kbs-v0.1.0. Check that the \
                 release exists and that this computer reaches github.com, then run the command \
                 again: "
            ),
            "{text}"
        );
        assert!(text.ends_with("404 Not Found"), "{text}");
        assert!(no_state(&ground));
        // Signed files with another MEASUREMENT than the one that the KBS runs.
        let net = Fake::with(session(GENESIS, &[LEAF]), &[(V1, 0x22)]);
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("not in the allowlist"),
            "{err:#}"
        );
        assert!(no_state(&ground));
    }

    #[tokio::test]
    async fn the_release_flag_only_narrows() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        let mut args = series_a();
        // A list that holds the release of the KBS passes. A tag beside it is never read.
        args.releases = vec![V2.into(), V1.into()];
        let net = Fake::fixture();
        run_fixture(&args, &net, &ground).await.unwrap();
        assert_eq!(net.calls()[2..], [format!("release {V1}")]);
        // A list without it stops the run before any release is read.
        args.releases = vec![V2.into()];
        let net = Fake::with(session(GENESIS, &[LEAF]), &[(V1, 0x11), (V2, 0x11)]);
        let err = run_fixture(&args, &net, &ground).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "this KBS names the release kbs-v0.1.0, and --release accepts only kbs-v0.2.0"
        );
        assert_eq!(
            net.calls(),
            ["trust document".to_owned(), format!("session {KBS_A}")]
        );
    }

    /// A genesis hash that no fixture has.
    const OTHER: &str = "0707070707070707070707070707070707070707070707070707070707070707\
                         0707070707070707070707070707070707070707070707070707070707070707";

    #[tokio::test]
    async fn a_signed_pin_of_another_genesis_stops_the_run() {
        let dir = tempfile::tempdir().unwrap();
        let signed = trust::tests::signed(1, "a", OTHER);
        let (ground, net) = with_trust(dir.path(), &signed);
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        assert!(
            err.to_string().contains("is not the pinned genesis 0707"),
            "{err}"
        );
        assert!(no_state(&ground));
    }

    #[tokio::test]
    async fn a_config_file_with_a_genesis_pin_stops_before_any_read() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        for text in [
            format!("[kbs_genesis]\na = \"{}\"\n", fixture_genesis()),
            format!("kbs_genesis = \"{OTHER}\"\n"),
        ] {
            write_config(&ground, &text);
            let net = Fake::fixture();
            let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
            assert!(
                err.to_string()
                    .ends_with("Remove kbs_genesis from the file"),
                "{err}"
            );
            assert!(net.calls().is_empty(), "{:?}", net.calls());
        }
    }

    #[tokio::test]
    async fn the_pin_of_another_series_never_stands_in() {
        let dir = tempfile::tempdir().unwrap();
        let signed = trust::tests::signed(1, "b", &fixture_genesis());
        let (ground, net) = with_trust(dir.path(), &signed);
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        assert!(
            err.to_string().contains("pins no genesis for KBS series a"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_series_without_a_signed_pin_stores_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (ground, net) = with_trust(dir.path(), &trust::tests::signed(1, "b", OTHER));
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "the signed trust document {} pins no genesis for KBS series a, so this triton \
                 build cannot verify that KBS: only the signed trust document pins a KBS genesis. \
                 The verified genesis of the KBS is {}",
                ground.trust_url,
                fixture_genesis()
            )
        );
        // The hash it prints is verified, so the release was read. Nothing was written.
        assert_eq!(
            net.calls(),
            [
                "trust document".to_owned(),
                format!("session {KBS_A}"),
                format!("release {V1}")
            ]
        );
        assert!(!ground.config.exists() && no_state(&ground));
    }

    #[tokio::test]
    async fn a_bad_flag_stops_before_any_network_read() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        type Edit = fn(&mut TrustArgs);
        let cases: [(&str, Edit); 3] = [
            ("https://", |a| {
                a.url = Some("http://kbs-a.ontriton.io".into())
            }),
            ("--release", |a| a.releases = vec!["v0.1.0".into()]),
            ("--series", |a| a.series = Some("A".into())),
        ];
        for (want, edit) in cases {
            let mut args = series_a();
            edit(&mut args);
            let net = Fake::fixture();
            let err = run_fixture(&args, &net, &ground).await.unwrap_err();
            assert!(format!("{err:#}").contains(want), "{want}: {err:#}");
            assert!(net.calls().is_empty(), "{want}: {:?}", net.calls());
        }
    }

    #[tokio::test]
    async fn an_empty_flag_or_environment_value_is_unset() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        let mut args = series_a();
        args.url = Some(String::new());
        args.releases = vec![String::new()];
        let net = Fake::fixture();
        let checked = run_fixture(&args, &net, &ground).await.unwrap();
        // The run reaches the KBS of the series and reads the release that the KBS names.
        assert_eq!(checked.url, KBS_A);
        assert_eq!(
            net.calls(),
            [
                "trust document".to_owned(),
                format!("session {KBS_A}"),
                format!("release {V1}")
            ]
        );
        // An empty tag beside a real one leaves the real one.
        args.releases = vec![String::new(), V2.into()];
        let err = run_fixture(&args, &net, &ground).await.unwrap_err();
        let want = "--release accepts only kbs-v0.2.0";
        assert!(format!("{err:#}").contains(want), "{err:#}");
    }

    #[tokio::test]
    async fn a_kbs_at_another_host_gets_no_release_read() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        // The leaf of the fixture names the host of series a, and the run selects series b.
        let mut args = series_a();
        args.series = Some("b".into());
        let net = Fake::fixture();
        let err = run_fixture(&args, &net, &ground).await.unwrap_err();
        assert!(format!("{err:#}").contains("does not name"), "{err:#}");
        assert_eq!(
            net.calls(),
            ["trust document", "session https://kbs-b.ontriton.io"]
        );
        assert!(no_state(&ground));
    }

    #[tokio::test]
    async fn a_record_without_a_vcek_reads_kds_after_the_releases() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        let mut record: serde_json::Value = serde_json::from_slice(GENESIS).unwrap();
        record.as_object_mut().unwrap().remove("vcek");
        let record = serde_json::to_vec(&record).unwrap();
        let net = Fake::with(session(&record, &[LEAF]), &[(V1, 0x11)]);
        run_fixture(&series_a(), &net, &ground).await.unwrap();
        let want = [
            "trust document".to_owned(),
            format!("session {KBS_A}"),
            format!("release {V1}"),
            "kds".into(),
        ];
        assert_eq!(net.calls(), want);
    }

    /// A test-only approval key, and the descriptor that requires it after the pipeline.
    pub(crate) fn approval() -> (p384::ecdsa::SigningKey, Descriptor) {
        let key = p384::ecdsa::SigningKey::from_slice(&[7; 48]).unwrap();
        let der = key.verifying_key().to_public_key_der().unwrap();
        let public = URL_SAFE_NO_PAD.encode(der.as_bytes());
        (
            key,
            authority::descriptor_with(Some(("test-only:v1", &public))),
        )
    }

    /// A series whose genesis ran kbs-v0.1.0 under the authority of [`approval`], and that
    /// approved handoffs moved to later releases on the same chip.
    struct Upgraded {
        session: Session,
        record: GenesisRecord,
        genesis: Verified,
    }

    /// One handoff to kbs-v0.2.0.
    fn upgraded() -> Upgraded {
        upgraded_times(1)
    }

    /// The tag and the MEASUREMENT byte of successor `i`, from 0.
    fn successor(i: u8) -> (String, u8) {
        (format!("kbs-v0.2.{i}"), 0x22 + i)
    }

    /// `count` handoffs, each to the next [`successor`].
    fn upgraded_times(count: u8) -> Upgraded {
        history("a", count, |_| None)
    }

    /// One report of a series. The number is the generation of the record that carries it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum At {
        Genesis,
        Sender(u8),
        Receiver(u8),
        Leaf,
        Evidence,
    }

    /// A TCB below the minimum [`testing::TCB`].
    pub(crate) const LOW: Tcb = Tcb {
        snp: testing::TCB.snp - 1,
        ..testing::TCB
    };

    /// The key of the genesis CA of [`history`].
    fn ca_key() -> p384::ecdsa::SigningKey {
        p384::ecdsa::SigningKey::from_slice(&[5; 48]).unwrap()
    }

    /// [`upgraded_times`] of `series`, where `launch` gives the launch TCB of each report.
    fn history(series: &str, count: u8, launch: impl Fn(At) -> Option<Tcb>) -> Upgraded {
        let (key, descriptor) = approval();
        let authority = hex::encode(descriptor.hash().unwrap());
        let mut doc = GenesisRecord::from_json(GENESIS).unwrap().doc;
        doc.series = series.to_owned();
        doc.handoff_authority = authority.clone();
        let ca = ca_key().verifying_key().to_public_key_der().unwrap();
        doc.ca_pub = URL_SAFE_NO_PAD.encode(ca.as_bytes());
        let genesis_hash = doc.hash().unwrap();
        let report = |at, report_data, byte| {
            testing::signed_report(&testing::ReportFields {
                report_data,
                measurement: [byte; 48],
                launch_tcb: launch(at),
                ..Default::default()
            })
        };
        let record = GenesisRecord {
            doc: doc.clone(),
            report: report(At::Genesis, genesis_hash, 0x11),
            vcek: Some(testing::VCEK_DER.to_vec()),
        };
        let chip = testing::chip_id();
        let mut chain = Chain {
            genesis: genesis_hash,
            records: Vec::new(),
        };
        let (mut from, mut head) = ((V1.to_owned(), 0x11), genesis_hash);
        for i in 0..count {
            let to = successor(i);
            let entry = SuccessorEntry {
                genesis_id: doc.genesis_id.clone(),
                release: ReleaseTag::parse(&to.0).unwrap(),
                measurement: [to.1; 48],
                policy: POLICY,
            };
            let signature: p384::ecdsa::Signature = key.sign(&entry.approval_message().unwrap());
            let handoff = Record {
                ca_epoch: 0,
                data: "00".repeat(48),
                entry: hex::encode(entry.hash().unwrap()),
                from: RecordFrom {
                    chip_id: hex::encode(chip),
                    measurement: hex::encode([from.1; 48]),
                    release: from.0,
                },
                generation: u64::from(i) + 1,
                genesis: hex::encode(genesis_hash),
                grants: u64::from(i) + 1,
                parent: hex::encode(head),
                to: RecordTo {
                    chip_id: hex::encode(chip),
                    handoff_authority: authority.clone(),
                    hpke_pub: "AAECAwQF".into(),
                    measurement: hex::encode([to.1; 48]),
                    release: to.0.clone(),
                },
                v: 1,
            };
            chain.records.push(Link {
                accept_report: report(
                    At::Receiver(i + 1),
                    handoff.accept_report_data().unwrap(),
                    to.1,
                ),
                accept_vcek: testing::VCEK_DER.to_vec(),
                approval: signature.normalize_s().to_bytes().to_vec(),
                entry: entry.canonical_json().unwrap(),
                record: handoff.canonical_json().unwrap(),
                report: report(
                    At::Sender(i + 1),
                    handoff.grant_report_data().unwrap(),
                    from.1,
                ),
                vcek: testing::VCEK_DER.to_vec(),
            });
            (from, head) = (to, handoff.hash().unwrap());
        }
        let mut session = session(&record.to_json().unwrap(), &[]);
        session.handoffs = chain.to_json().unwrap();
        let genesis = Verified {
            product: Product::Milan,
            cpu: None,
            release: V1.into(),
            measurement: [0x11; 48],
            policy: POLICY,
            tcb: testing::TCB,
            chip_id: chip.to_vec(),
        };
        Upgraded {
            session,
            record,
            genesis,
        }
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        // DER takes the shortest form of a length only.
        let [high, low] = u16::try_from(body.len()).unwrap().to_be_bytes();
        let len = match (high, low) {
            (0, 0..=127) => vec![low],
            (0, _) => vec![0x81, low],
            _ => vec![0x82, high, low],
        };
        [&[tag], &len[..], body].concat()
    }

    /// `cert` signed again by [`ca_key`], with `spki` as its key or `cmw` as its evidence.
    fn reissue(cert: &[u8], spki: Option<&[u8]>, cmw: Option<&str>) -> Vec<u8> {
        use x509_cert::der::{Decode as _, Encode as _};
        let cert = x509_cert::Certificate::from_der(cert).unwrap();
        let tbs = cert.tbs_certificate();
        let mut extensions = Vec::new();
        for ext in tbs.extensions().into_iter().flatten() {
            let evidence = ext.extn_id == triton_attest::ratls::OID_CMW;
            extensions.extend(match cmw.filter(|_| evidence) {
                Some(cmw) => {
                    let value = tlv(0x04, &tlv(0x0c, cmw.as_bytes()));
                    tlv(0x30, &[ext.extn_id.to_der().unwrap(), value].concat())
                }
                None => ext.to_der().unwrap(),
            });
        }
        let algorithm = tbs.signature().to_der().unwrap();
        let key = tbs.subject_public_key_info().to_der().unwrap();
        let fields = [
            vec![0xa0, 3, 2, 1, 2],
            tbs.serial_number().to_der().unwrap(),
            algorithm.clone(),
            tbs.issuer().to_der().unwrap(),
            tbs.validity().to_der().unwrap(),
            tbs.subject().to_der().unwrap(),
            spki.map_or(key, <[u8]>::to_vec),
            tlv(0xa3, &tlv(0x30, &extensions)),
        ];
        let tbs = tlv(0x30, &fields.concat());
        let signature: p384::ecdsa::Signature = ca_key().sign(&tbs);
        let bits = tlv(0x03, &[&[0], signature.to_der().as_bytes()].concat());
        tlv(0x30, &[tbs, algorithm, bits].concat())
    }

    /// A live KBS after `count` upgrades.
    pub(crate) struct LiveKbs {
        pub net: Fake,
        pub genesis: String,
        /// The chain head of each generation, from 0.
        pub heads: Vec<String>,
    }

    impl LiveKbs {
        /// `launch` gives the launch TCB of each report. None is the minimum.
        pub fn new(count: u8, launch: impl Fn(At) -> Option<Tcb>) -> Self {
            Self::of("a", count, launch)
        }

        /// [`Self::new`] for the series `label`, which has one letter as in the fixture leaf.
        pub fn of(label: &str, count: u8, launch: impl Fn(At) -> Option<Tcb>) -> Self {
            let u = history(label, count, &launch);
            let mut session = u.session;
            let chain = Chain::from_json(&session.handoffs).unwrap();
            let mut heads = vec![hex::encode(chain.genesis)];
            for link in &chain.records {
                heads.push(hex::encode(link.record().unwrap().hash().unwrap()));
            }
            let mut releases = vec![(V1.to_owned(), 0x11)];
            releases.extend((0..count).map(successor));
            let (release, byte) = releases.last().unwrap().clone();

            let old = RaTlsEvidence::from_certificate(LEAF).unwrap();
            let mut binding = BindingDoc::from_canonical_json(&old.binding).unwrap();
            binding.ca_pub = u.record.doc.ca_pub.clone();
            binding.chain_head = heads.last().unwrap().clone();
            binding.generation = u64::from(count);
            binding.grants = u64::from(count);
            binding.handoff_authority = u.record.doc.handoff_authority.clone();
            binding.release = release;
            let fields = |at, report_data| testing::ReportFields {
                report_data,
                measurement: [byte; 48],
                launch_tcb: launch(at),
                ..Default::default()
            };
            let evidence = RaTlsEvidence {
                report: testing::signed_report(&fields(At::Leaf, binding.report_data().unwrap())),
                binding: binding.canonical_json().unwrap(),
                ..old
            };
            let ca = ca_key().verifying_key().to_public_key_der().unwrap();
            session.chain = vec![reissue(CA, Some(ca.as_bytes()), None)];
            let mut leaf = LEAF.to_vec();
            for at in 0..leaf.len() - 6 {
                if leaf[at..].starts_with(b"kbs-a.") {
                    leaf[at + 4] = label.as_bytes()[0];
                }
            }
            session.leaves = vec![reissue(&leaf, None, Some(&evidence.to_cmw_json()))];
            session.evidence = evidence_of(&binding, NONCE, fields(At::Evidence, [0; 64]));
            let served: Vec<_> = releases.iter().map(|(t, b)| (t.as_str(), *b)).collect();
            Self {
                net: Fake::with(session, &served),
                genesis: heads[0].clone(),
                heads,
            }
        }

        /// A signed part that pins this series, with a checkpoint at `generation`.
        pub fn signed(&self, generation: Option<usize>) -> trust::Signed {
            let mut signed = trust::tests::signed(1, "a", &self.genesis);
            signed.a().checkpoint = generation.map(|n| self.checkpoint(n));
            signed
        }

        pub fn checkpoint(&self, generation: usize) -> trust::Checkpoint {
            trust::Checkpoint {
                chain_head: self.heads[generation].clone(),
                generation: generation as u64,
            }
        }

        /// Runs `triton kbs verify` under `signed`.
        async fn verify(
            &self,
            signed: &trust::Signed,
            args: &TrustArgs,
            edit: impl FnOnce(&mut Ground),
        ) -> anyhow::Result<Checked> {
            let dir = tempfile::tempdir().unwrap();
            let mut ground = live_ground(dir.path());
            edit(&mut ground);
            self.net.serve(signed);
            run(args, &self.net, &ground, &mut |_| {}).await
        }

        async fn accepts(&self, signed: &trust::Signed) -> Checked {
            self.verify(signed, &series_a(), |_| {}).await.unwrap()
        }

        async fn refuses(&self, signed: &trust::Signed, want: &str) {
            let err = self.verify(signed, &series_a(), |_| {}).await.unwrap_err();
            assert!(format!("{err:#}").contains(want), "{want}: {err:#}");
        }
    }

    /// [`ground`] of a build that knows the authority of [`LiveKbs`].
    pub(crate) fn live_ground(dir: &Path) -> Ground {
        Ground {
            authorities: known_with_approval(),
            ..ground(dir)
        }
    }

    const BELOW: &str = "is below the minimum";

    #[tokio::test]
    async fn without_a_checkpoint_the_minimum_holds_for_the_whole_history() {
        let kbs = LiveKbs::new(2, |_| None);
        let checked = kbs.accepts(&kbs.signed(None)).await;
        assert_eq!(checked.generation, 2);
        assert!(checked.checkpoint.is_none() && checked.history.is_empty());
        for low in [
            At::Genesis,
            At::Sender(1),
            At::Receiver(1),
            At::Sender(2),
            At::Receiver(2),
            At::Leaf,
            At::Evidence,
        ] {
            let kbs = LiveKbs::new(2, |at| (at == low).then_some(LOW));
            kbs.refuses(&kbs.signed(None), BELOW).await;
        }
    }

    #[tokio::test]
    async fn a_checkpoint_covers_the_reports_up_to_it_and_no_later_one() {
        // Every report is at the minimum, except one. The checkpoint is at generation 2 of 3.
        let covered = [
            At::Genesis,
            At::Sender(1),
            At::Receiver(1),
            At::Sender(2),
            At::Receiver(2),
        ];
        for (i, low) in covered.into_iter().enumerate() {
            let kbs = LiveKbs::new(3, |at| (at == low).then_some(LOW));
            let checked = kbs.accepts(&kbs.signed(Some(2))).await;
            let below: Vec<_> = checked.history.iter().map(|p| p.below_minimum).collect();
            assert_eq!(below, [0, 1, 2, 3, 4].map(|n| n == i), "{low:?}");
        }
        // The VM of generation 2 makes a new report when it hands over, after the checkpoint.
        for low in [At::Sender(3), At::Receiver(3), At::Leaf, At::Evidence] {
            let kbs = LiveKbs::new(3, |at| (at == low).then_some(LOW));
            kbs.refuses(&kbs.signed(Some(2)), BELOW).await;
        }
        // The live VM meets the minimum under a checkpoint at its own generation too.
        for low in [At::Leaf, At::Evidence] {
            for n in [0, 3] {
                let kbs = LiveKbs::new(n, |at| (at == low).then_some(LOW));
                kbs.refuses(&kbs.signed(Some(n.into())), BELOW).await;
            }
        }
    }

    #[tokio::test]
    async fn a_verification_shows_the_reports_that_the_checkpoint_excuses() {
        let kbs = LiveKbs::new(2, |at| {
            [At::Genesis, At::Sender(2)].contains(&at).then_some(LOW)
        });
        let checked = kbs.accepts(&kbs.signed(Some(2))).await;
        let seen: Vec<_> = checked
            .history
            .iter()
            .map(|p| (p.generation, p.role, p.release.as_str(), p.below_minimum))
            .collect();
        let want = [
            (0, "genesis", V1, true),
            (0, "sender", V1, false),
            (1, "receiver", V2, false),
            (1, "sender", V2, true),
            (2, "receiver", "kbs-v0.2.1", false),
        ];
        assert_eq!(seen, want);
        let text = verify::render(&checked);
        let head = &kbs.heads[2];
        assert!(text.contains(&format!("checkpoint   generation 2 chain head {head}: ")));
        let shown: Vec<_> = text.lines().filter(|l| l.starts_with("excused")).collect();
        let (low, min) = (LOW, testing::TCB);
        assert_eq!(
            shown,
            [
                format!(
                    "excused      generation 0 as genesis: {V1} on Milan tcb {low}, BELOW the \
                     minimum {min}"
                ),
                format!(
                    "excused      generation 1 as sender: {V2} on Milan tcb {low}, BELOW the \
                     minimum {min}"
                ),
            ]
        );
        let json = serde_json::to_value(&checked).unwrap();
        assert_eq!(json["checkpoint"]["generation"], 2);
        assert_eq!(json["history"][0]["below_minimum"], true);
    }

    #[tokio::test]
    async fn the_chain_must_hold_the_checkpoint() {
        let kbs = LiveKbs::new(2, |_| None);
        // Another history at that generation: a fork before the checkpoint.
        let mut signed = kbs.signed(Some(1));
        signed.a().checkpoint.as_mut().unwrap().chain_head = OTHER.into();
        kbs.refuses(&signed, "this KBS has another history").await;
        // A record of the chain at another generation.
        signed.a().checkpoint.as_mut().unwrap().chain_head = kbs.heads[2].clone();
        kbs.refuses(&signed, "this KBS has another history").await;
        // A KBS that is behind the checkpoint.
        let mut signed = kbs.signed(Some(2));
        signed.a().checkpoint.as_mut().unwrap().generation = 3;
        kbs.refuses(&signed, "ends at generation 2").await;
        // The checkpoint of another series covers nothing here.
        let low = LiveKbs::new(1, |at| (at == At::Genesis).then_some(LOW));
        let mut signed = low.signed(None);
        let mut other = trust::tests::block(&low.genesis);
        other.checkpoint = Some(low.checkpoint(1));
        signed.series.insert("b".into(), other);
        low.refuses(&signed, BELOW).await;
    }

    #[tokio::test]
    async fn a_checkpoint_excuses_the_history_from_nothing_else() {
        type Edit = fn(&mut Link);
        let edits: [(&str, Edit); 4] = [
            ("approval signature", |l| l.approval[95] ^= 1),
            ("record 0", |l| l.report[0x2a0] ^= 1),
            ("record 0", |l| l.accept_report[0x90] ^= 1),
            ("record 0", |l| l.accept_vcek = Vec::new()),
        ];
        for (want, edit) in edits {
            let mut kbs = LiveKbs::new(2, |_| None);
            let mut chain = Chain::from_json(&kbs.net.session.handoffs).unwrap();
            edit(&mut chain.records[0]);
            kbs.net.session.handoffs = chain.to_json().unwrap();
            kbs.refuses(&kbs.signed(Some(2)), want).await;
        }
        // The signed release files of a covered successor still count.
        let mut kbs = LiveKbs::new(2, |_| None);
        kbs.net.releases.insert(V2.into(), loaded(0x77));
        kbs.refuses(&kbs.signed(Some(2)), "the MEASUREMENT of the release")
            .await;
        kbs.net.releases.remove(V2);
        kbs.refuses(&kbs.signed(Some(2)), "404 Not Found").await;
    }

    #[tokio::test]
    async fn a_raised_minimum_from_any_source_does_not_end_a_series_with_a_checkpoint() {
        let old = |at: At| (at == At::Genesis || at == At::Receiver(1)).then_some(LOW);
        let kbs = LiveKbs::new(1, old);
        let low_floor = |g: &mut Ground| g.floor = |_| LOW;
        let min = trust::Min {
            bl: 0,
            fmc: None,
            snp: testing::TCB.snp,
            tee: 0,
            ucode: 0,
        };
        for checkpoint in [None, Some(1)] {
            let plain = kbs.signed(checkpoint);
            let mut raised = plain.clone();
            raised.min_tcb.insert("milan".into(), min);
            // The history meets the old floor, with or without a checkpoint.
            let before = kbs.verify(&plain, &series_a(), low_floor).await.unwrap();
            assert_eq!(before.excused().count(), 0);
            // Then the signed minimum or the compiled floor goes up.
            let runs = [
                kbs.verify(&raised, &series_a(), low_floor).await,
                kbs.verify(&plain, &series_a(), |_| {}).await,
            ];
            for run in runs {
                match checkpoint {
                    Some(_) => assert_eq!(run.unwrap().excused().count(), 2),
                    None => {
                        let err = format!("{:#}", run.unwrap_err());
                        assert!(err.contains(BELOW), "{err}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn an_old_document_covers_no_more_history_than_the_new_one() {
        let kbs = LiveKbs::new(2, |at| (at == At::Receiver(2)).then_some(LOW));
        kbs.accepts(&kbs.signed(Some(2))).await;
        for replayed in [None, Some(0), Some(1)] {
            kbs.refuses(&kbs.signed(replayed), BELOW).await;
        }
    }

    /// Walks the chain of `u` with the releases in `releases` and the descriptors in `known`.
    fn walk_upgraded(
        u: &Upgraded,
        releases: &Allowlist,
        known: &[Descriptor],
    ) -> anyhow::Result<triton_attest::handoff::chain::End> {
        let policy = Policy {
            releases,
            signed: &[],
            floor: |_| testing::TCB,
            checkpoint: None,
        };
        let roots = testing::roots();
        verify::walk(
            &u.session,
            &u.record.doc,
            &u.genesis,
            known,
            &policy,
            &roots,
        )
        .map(|(end, _)| end)
    }

    /// The descriptors that a build knows when its list of earlier ones holds [`approval`]'s.
    fn known_with_approval() -> Vec<Descriptor> {
        let json = String::from_utf8(approval().1.canonical_json().unwrap()).unwrap();
        authority::known_with(&[&json]).unwrap()
    }

    #[tokio::test]
    async fn an_upgrade_under_an_earlier_listed_descriptor_verifies() {
        let mut u = upgraded();
        let net = Fake::with(u.session.clone(), &[(V1, 0x11), (V2, 0x22)]);
        let releases = accepted_fixture(&mut u.session, &[], &net).await.unwrap();
        let known = known_with_approval();
        assert_ne!(
            known[0], known[1],
            "the approval descriptor is not this build's own"
        );
        let end = walk_upgraded(&u, &releases, &known).unwrap();
        assert_eq!((end.release.as_str(), end.generation), (V2, 1));
        assert!(end.steps[0].upgrade);
        // A build that knows only its own descriptor refuses the same upgrade.
        let err = walk_upgraded(&u, &releases, &authority::known().unwrap()).unwrap_err();
        assert!(
            format!("{err:#}").contains("unknown to this verifier"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn a_chain_with_an_upgrade_needs_no_release_flag() {
        let mut u = upgraded();
        let net = Fake::with(u.session.clone(), &[(V1, 0x11), (V2, 0x22)]);
        let releases = accepted_fixture(&mut u.session, &[], &net).await.unwrap();
        // The genesis release, then the successor that the chain names.
        assert_eq!(
            net.calls(),
            [format!("release {V1}"), format!("release {V2}")]
        );
        let live = releases.lookup(&[0x22; 48]).unwrap();
        assert_eq!(live.release, V2);
        let end = walk_upgraded(&u, &releases, &known_with_approval()).unwrap();
        assert_eq!(end.measurement, "22".repeat(48));
        // The successor must have published the MEASUREMENT that the approved entry names.
        let mut other = upgraded();
        let net = Fake::with(other.session.clone(), &[(V1, 0x11), (V2, 0x33)]);
        let releases = accepted_fixture(&mut other.session, &[], &net)
            .await
            .unwrap();
        let err = walk_upgraded(&other, &releases, &known_with_approval()).unwrap_err();
        assert!(
            format!("{err:#}").contains("the MEASUREMENT of the release"),
            "{err:#}"
        );
        // A successor without signed files stops the run with the release message.
        let mut missing = upgraded();
        let net = Fake::with(missing.session.clone(), &[(V1, 0x11)]);
        let err = accepted_fixture(&mut missing.session, &[], &net)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("KBS release kbs-v0.2.0"), "{err}");
    }

    #[tokio::test]
    async fn a_chain_may_name_any_number_of_approved_releases() {
        const COUNT: u8 = 40;
        let mut u = upgraded_times(COUNT);
        let named: Vec<_> = std::iter::once((V1.to_owned(), 0x11))
            .chain((0..COUNT).map(successor))
            .collect();
        let served: Vec<_> = named.iter().map(|(tag, m)| (tag.as_str(), *m)).collect();
        let net = Fake::with(u.session.clone(), &served);
        let releases = accepted_fixture(&mut u.session, &[], &net).await.unwrap();
        let read: Vec<_> = named.iter().map(|(t, _)| format!("release {t}")).collect();
        assert_eq!(net.calls(), read);
        let end = walk_upgraded(&u, &releases, &known_with_approval()).unwrap();
        assert_eq!(end.generation, u64::from(COUNT));
        assert_eq!(end.release, successor(COUNT - 1).0);
    }

    /// The refusal of the chain of `u` after `edit`, which must come before any release read.
    async fn refused_unread(mut u: Upgraded, edit: impl FnOnce(&mut Chain)) -> String {
        let mut chain = Chain::from_json(&u.session.handoffs).unwrap();
        edit(&mut chain);
        u.session.handoffs = chain.to_json().unwrap();
        let net = Fake::with(u.session.clone(), &[(V1, 0x11), (V2, 0x22)]);
        let err = accepted_fixture(&mut u.session, &[], &net)
            .await
            .unwrap_err();
        assert!(net.calls().is_empty(), "{:?}", net.calls());
        format!("{err:#}")
    }

    /// Changes the entry of the first link and points its record at the new entry.
    fn edit_entry(chain: &mut Chain, edit: impl FnOnce(&mut SuccessorEntry)) {
        let link = &mut chain.records[0];
        let mut entry = SuccessorEntry::from_canonical_json(&link.entry).unwrap();
        edit(&mut entry);
        let mut record = link.record().unwrap();
        record.entry = hex::encode(entry.hash().unwrap());
        link.entry = entry.canonical_json().unwrap();
        link.record = record.canonical_json().unwrap();
    }

    #[tokio::test]
    async fn a_release_without_a_valid_approval_is_never_read() {
        // A server names a release that the approval key did not sign for.
        let err = refused_unread(upgraded(), |c| {
            edit_entry(c, |e| e.release = ReleaseTag::parse("kbs-v9.9.9").unwrap());
        })
        .await;
        assert!(err.contains("approval signature does not verify"), "{err}");
        // It takes the approved entry of another identity.
        let err = refused_unread(upgraded(), |c| {
            edit_entry(c, |e| e.genesis_id = "ab".repeat(16));
        })
        .await;
        assert!(err.contains("the entry names another identity"), "{err}");
        // It names a sender authority that this build does not know.
        let err = refused_unread(upgraded_times(2), |c| {
            let mut first = c.records[0].record().unwrap();
            first.to.handoff_authority = "ab".repeat(64);
            c.records[0].record = first.canonical_json().unwrap();
            let mut second = c.records[1].record().unwrap();
            second.parent = hex::encode(first.hash().unwrap());
            c.records[1].record = second.canonical_json().unwrap();
        })
        .await;
        assert!(
            err.contains("record 1: the sender's handoff authority is unknown"),
            "{err}"
        );
        // It serves the chain of another genesis.
        let err = refused_unread(upgraded(), |c| c.genesis = [7; 64]).await;
        assert!(err.contains("the chain starts at another genesis"), "{err}");
        // It joins links that do not follow each other.
        let err = refused_unread(upgraded_times(2), |c| c.records.swap(0, 1)).await;
        assert!(err.contains("record 0 has generation 2"), "{err}");
    }

    #[test]
    fn the_chain_fixes_the_last_grant_count() {
        let u = upgraded();
        let marks = verify::Marks::of(&u.session.handoffs).unwrap();
        let chain = Chain::from_json(&u.session.handoffs).unwrap();
        let record = chain.records[0].record().unwrap();
        assert_eq!(marks.grants, record.grants);
    }

    #[tokio::test]
    async fn a_chain_release_outside_the_release_flag_fails() {
        let both = [(V1, 0x11), (V2, 0x22)];
        let mut u = upgraded();
        let net = Fake::with(u.session.clone(), &both);
        let err = accepted_fixture(&mut u.session, &[V1.into()], &net)
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "this KBS names the release kbs-v0.2.0, and --release accepts only kbs-v0.1.0"
        );
        assert!(net.calls().is_empty());
        // The live release alone is not enough either: every holder must be in the list.
        let err = accepted_fixture(&mut u.session, &[V2.into()], &net)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("names the release kbs-v0.1.0"),
            "{err}"
        );
        let only = [V1.to_owned(), V2.to_owned()];
        let releases = accepted_fixture(&mut u.session, &only, &net).await.unwrap();
        walk_upgraded(&u, &releases, &known_with_approval()).unwrap();
    }
    /// A ground whose build names the test key, and a network that serves `signed`.
    fn with_trust(dir: &Path, signed: &trust::Signed) -> (Ground, Fake) {
        let mut ground = ground(dir);
        ground.trust_key = Some(trust::tests::key());
        let net = Fake::fixture();
        *net.document.borrow_mut() = Some(trust::tests::body(signed));
        (ground, net)
    }

    fn signed_pin(seq: u64) -> trust::Signed {
        trust::tests::signed(seq, "a", &fixture_genesis())
    }

    #[tokio::test]
    async fn a_signed_pin_needs_no_flag_and_no_config() {
        let dir = tempfile::tempdir().unwrap();
        let (ground, net) = with_trust(dir.path(), &signed_pin(1));
        let no_flags = TrustArgs {
            series: None,
            ..series_a()
        };
        let checked = run_fixture(&no_flags, &net, &ground).await.unwrap();
        assert_eq!(checked.pin, "matched");
        assert_eq!(checked.approval_key, "test-only:v1");
        // One read of the document gives the signed part and the hint.
        assert_eq!(
            net.calls(),
            [
                "trust document".to_owned(),
                format!("session {KBS_A}"),
                format!("release {V1}")
            ]
        );
        assert!(!ground.config.exists() && no_state(&ground));
        // The series from the config file reads the same signed pin.
        write_config(&ground, "kbs_series = \"a\"\n");
        let checked = run_fixture(&no_flags, &net, &ground).await.unwrap();
        assert_eq!(checked.pin, "matched");
    }

    #[tokio::test]
    async fn a_build_with_a_key_reads_the_document_before_any_kbs() {
        let dir = tempfile::tempdir().unwrap();
        let (ground, net) = with_trust(dir.path(), &signed_pin(1));
        // A new client without the network: the first thing it sees is the document message.
        for document in [None, Some(br#"{"series":"a"}"#.to_vec())] {
            *net.document.borrow_mut() = document;
            net.calls.borrow_mut().clear();
            let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
            assert!(
                err.to_string().starts_with(
                    "cannot read the trust document https://kbs.ontriton.io/.well-known/triton-kbs/v1.json"
                ),
                "{err}"
            );
            assert_eq!(net.calls(), ["trust document"]);
            assert!(no_state(&ground));
        }
        // A document with a bad signature stops there too.
        let mut body = trust::tests::body(&signed_pin(1));
        let at = body.len() / 2;
        body[at] ^= 1;
        *net.document.borrow_mut() = Some(body);
        net.calls.borrow_mut().clear();
        assert!(run_fixture(&series_a(), &net, &ground).await.is_err());
        assert_eq!(net.calls(), ["trust document"]);
    }

    #[tokio::test]
    async fn a_build_with_a_key_stops_when_the_document_is_gone_after_a_good_run() {
        let dir = tempfile::tempdir().unwrap();
        let (ground, net) = with_trust(dir.path(), &signed_pin(1));
        let no_flags = TrustArgs {
            series: None,
            ..series_a()
        };
        run_fixture(&no_flags, &net, &ground).await.unwrap();
        // A series flag does not stand in for the document either.
        let with_series = series_a();
        for document in [None, Some(b"<html>".to_vec())] {
            *net.document.borrow_mut() = document;
            for args in [&no_flags, &with_series] {
                net.calls.borrow_mut().clear();
                let err = run_fixture(args, &net, &ground).await.unwrap_err();
                assert!(
                    err.to_string().starts_with(&format!(
                        "cannot read the trust document {}: ",
                        ground.trust_url
                    )),
                    "{err}"
                );
                assert_eq!(net.calls(), ["trust document"]);
            }
        }
    }

    #[tokio::test]
    async fn each_run_stands_on_the_document_it_reads_and_keeps_none() {
        let dir = tempfile::tempdir().unwrap();
        let (ground, net) = with_trust(dir.path(), &signed_pin(2));
        run_fixture(&series_a(), &net, &ground).await.unwrap();
        run_fixture(&series_a(), &net, &ground).await.unwrap();
        assert!(no_state(&ground) && !ground.config.exists());
        // A lower sequence after a higher one is accepted: the client records no sequence.
        *net.document.borrow_mut() = Some(trust::tests::body(&signed_pin(1)));
        run_fixture(&series_a(), &net, &ground).await.unwrap();
        // A newer document without the minimum of an older one no longer applies it.
        let mut strict = signed_pin(3);
        strict.a().min_generation = 1;
        *net.document.borrow_mut() = Some(trust::tests::body(&strict));
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        assert!(
            err.to_string().contains("below the minimum generation 1"),
            "{err}"
        );
        *net.document.borrow_mut() = Some(trust::tests::body(&signed_pin(4)));
        run_fixture(&series_a(), &net, &ground).await.unwrap();
        // An expired document stops the run.
        let mut dated = signed_pin(5);
        dated.not_after = NOW - 1;
        *net.document.borrow_mut() = Some(trust::tests::body(&dated));
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        assert!(err.to_string().contains("the document expired on"), "{err}");
        assert!(no_state(&ground));
    }

    #[tokio::test]
    async fn a_build_without_a_key_cannot_verify_a_kbs() {
        let dir = tempfile::tempdir().unwrap();
        let (mut ground, net) = with_trust(dir.path(), &signed_pin(1));
        ground.trust_key = None;
        let no_flags = TrustArgs {
            series: None,
            ..series_a()
        };
        // It stops before any read, with or without a series, and a signed pin does not help.
        for args in [&no_flags, &series_a()] {
            let err = run_fixture(args, &net, &ground).await.unwrap_err();
            assert_eq!(
                err.to_string(),
                "this triton build names no approval key, so it reads no signed trust document \
                 and cannot verify a KBS: only the signed trust document pins a KBS genesis"
            );
            assert!(net.calls().is_empty(), "{:?}", net.calls());
        }
        assert!(no_state(&ground));
    }

    #[tokio::test]
    async fn the_signed_data_only_tightens_a_run() {
        let dir = tempfile::tempdir().unwrap();
        let fails = async |edit: fn(&mut trust::Signed), want: &str| {
            let dir = tempfile::tempdir().unwrap();
            let mut signed = signed_pin(1);
            edit(&mut signed);
            let (ground, net) = with_trust(dir.path(), &signed);
            let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
            assert!(format!("{err:#}").contains(want), "{want}: {err:#}");
            assert!(no_state(&ground), "{want}");
        };
        fails(
            |s| s.a().min_generation = 1,
            "the KBS of series a is at generation 0, below the minimum generation 1 of the trust document",
        )
        .await;
        fails(
            |s| {
                let min = trust::Min {
                    bl: 0,
                    fmc: None,
                    snp: 0,
                    tee: 0,
                    ucode: testing::TCB.microcode + 1,
                };
                _ = s.min_tcb.insert("milan".into(), min);
            },
            "is below the minimum",
        )
        .await;
        // Values at or below what the KBS presents, and values for others, change nothing.
        let mut signed = signed_pin(1);
        let mut other = trust::tests::block(OTHER);
        other.min_generation = 9;
        signed.series.insert("b".into(), other);
        let low = trust::Min {
            bl: 0,
            fmc: None,
            snp: 0,
            tee: 0,
            ucode: 1,
        };
        signed.min_tcb.insert("milan".into(), low);
        let (ground, net) = with_trust(dir.path(), &signed);
        run_fixture(&series_a(), &net, &ground).await.unwrap();
    }

    #[tokio::test]
    async fn a_signed_hash_of_the_genesis_release_files_binds_the_release() {
        // The fixture release kbs-v0.1.0 has the SHA256SUMS hash 11..11.
        let dir = tempfile::tempdir().unwrap();
        let signed = signed_pin(1);
        let (ground, net) = with_trust(dir.path(), &signed);
        let checked = run_fixture(&series_a(), &net, &ground).await.unwrap();
        assert_eq!(checked.pin, "matched");
        // Other signed files under the same tag stop the run before the pin is accepted.
        let dir = tempfile::tempdir().unwrap();
        let (ground, mut net) = with_trust(dir.path(), &signed);
        net.releases.insert(V1.into(), {
            let mut other = loaded(0x11);
            other.sums_sha256 = [0x33; 32];
            other
        });
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "the signed trust document names the SHA256SUMS hash {} for kbs-v0.1.0, the \
                 genesis release of KBS series a, and the verified SHA256SUMS of kbs-v0.1.0 has \
                 the hash {}: the release files are not the ones that the approval key holder \
                 named",
                "11".repeat(32),
                "33".repeat(32)
            )
        );
        assert!(no_state(&ground));
        // A hash for another series changes nothing for this one.
        let dir = tempfile::tempdir().unwrap();
        let mut signed = signed_pin(1);
        let mut other = trust::tests::block(OTHER);
        other.genesis_release_sums = "44".repeat(32);
        signed.series.insert("b".into(), other);
        let (ground, net) = with_trust(dir.path(), &signed);
        run_fixture(&series_a(), &net, &ground).await.unwrap();
    }

    #[tokio::test]
    async fn a_series_without_a_signed_pin_cannot_be_verified() {
        let dir = tempfile::tempdir().unwrap();
        let (ground, net) = with_trust(dir.path(), &trust::tests::signed(1, "b", OTHER));
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        assert!(
            err.to_string().starts_with(&format!(
                "the signed trust document {} pins no genesis for KBS series a, so this triton \
                 build cannot verify that KBS",
                ground.trust_url
            )),
            "{err}"
        );
        assert!(no_state(&ground));
        // A config file pin does not fill the gap: the file is refused.
        write_config(
            &ground,
            &format!("[kbs_genesis]\na = \"{}\"\n", fixture_genesis()),
        );
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        assert!(
            err.to_string()
                .ends_with("Remove kbs_genesis from the file"),
            "{err}"
        );
    }
}
