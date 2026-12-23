//! The order of a KBS verification: which network reads run, and what each one may depend on.
//! The accepted releases come from the genesis record and the handoff chain of the KBS.
//! Nothing is trusted or stored before the genesis pin matches.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context as _, bail};
use triton_attest::authority::Descriptor;
use triton_attest::handoff::ReleaseTag;
use triton_attest::{GenesisRecord, Product, Roots, Tcb};
use triton_release::sigstore::TrustedRoot;

use super::release::{self, Loaded, Releases};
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

/// The most releases that one series may name. Each one costs reads before any signature check.
const MAX_RELEASES: usize = 16;

/// The release tags that the KBS names: the genesis release, each successor in its chain, then
/// `next`. More than [`MAX_RELEASES`] are an error.
pub(super) fn releases_with(
    genesis: &GenesisRecord,
    handoffs: &[u8],
    next: Option<&ReleaseTag>,
) -> anyhow::Result<Vec<String>> {
    let mut tags = vec![genesis.doc.release.clone()];
    let successors = verify::entry_releases(handoffs)?;
    for tag in successors.into_iter().chain(next.map(ToString::to_string)) {
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    anyhow::ensure!(
        tags.len() <= MAX_RELEASES,
        "{} releases in the genesis record and the handoff chain of this KBS, and this triton \
         reads at most {MAX_RELEASES}",
        tags.len()
    );
    Ok(tags)
}

/// The releases that this run accepts: the ones the KBS names, each with verified signed files.
/// `only` is `--release`. When it lists tags, a named release outside it stops the run.
async fn accepted(
    session: &mut Session,
    only: &[String],
    net: &impl Net,
    advance: &mut impl FnMut(Stage),
) -> anyhow::Result<(Releases, GenesisRecord)> {
    advance(Stage::ReleaseNames);
    let record = GenesisRecord::from_json(&session.genesis).context("parse the genesis record")?;
    let tags = releases_with(&record, &session.handoffs, None)?;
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
        session.signed.insert(tag.clone(), one.signed.clone());
        loaded.push((tag, one));
    }
    Ok((Releases::of(&loaded), record))
}

/// A verified KBS, with the session that the checks read.
pub(super) struct Established {
    pub checked: Checked,
    pub session: Session,
    /// The releases that the KBS names, with verified signed files.
    pub releases: Releases,
    /// The TCB minimums of the signed trust document.
    pub minimums: Vec<(Product, Tcb)>,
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
    let url = target.url.clone();
    advance(Stage::KbsSession);
    let mut session = net.session(&url).await?;
    advance(Stage::TlsHostname);
    verify::check_host(&url, &session.leaves)?;
    let (releases, record) = accepted(&mut session, &args.releases, net, advance).await?;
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
        raise: args.min_tcb.unwrap_or_default(),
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
    series::check_target(&target, &checked.series)?;
    if let Some(named) = signed.genesis_release_sums.get(&checked.series) {
        let tag = &checked.genesis_release;
        let have = session.signed.get(tag).map(|s| hex::encode(s.sums_sha256));
        anyhow::ensure!(
            have.as_ref() == Some(named),
            "the signed trust document names the SHA256SUMS hash {named} for {tag}, the \
             genesis release of KBS series {}, and the verified SHA256SUMS of {tag} has the \
             hash {}: the release files are not the ones that the approval key holder named",
            checked.series,
            have.as_deref().unwrap_or("none")
        );
    }
    let pin = match signed.genesis.get(&checked.series) {
        Some(hash) => Some(triton_attest::genesis::parse_pin(hash)?),
        None => None,
    };
    verify::check_pin(&checked.series, &checked.genesis, pin.as_ref(), trust_url)?;
    if let Some(min) = signed.min_generation.get(&checked.series) {
        anyhow::ensure!(
            checked.generation >= *min,
            "the KBS of series {} is at generation {}, below the minimum generation {min} of \
             the trust document",
            checked.series,
            checked.generation
        );
    }
    checked.approval_key = key.id.clone();
    checked.pin = "matched".into();
    Ok(Established {
        checked,
        session,
        releases,
        minimums,
    })
}

#[cfg(test)]
pub(super) mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::path::Path;

    use p384::ecdsa::signature::Signer as _;
    use p384::pkcs8::EncodePublicKey as _;
    use triton_attest::authority::{self, Descriptor};
    use triton_attest::handoff::chain::{Chain, Link, SignedRelease};
    use triton_attest::handoff::{ProductEntry, Record, RecordFrom, RecordTo, SuccessorEntry};
    use triton_attest::release::Measurements;
    use triton_attest::{GuestPolicy, Verified, testing};

    use super::*;
    use crate::kbs::verify::tests::{GENESIS, LEAF, session};

    const NOW: u64 = 1_800_000_000;
    const V1: &str = "kbs-v0.1.0";
    const V2: &str = "kbs-v0.2.0";
    const KBS_A: &str = "https://kbs-a.ontriton.io";
    const POLICY: GuestPolicy = GuestPolicy(0x30000);

    /// The verified files of a release with one Milan MEASUREMENT of `byte`.
    pub(crate) fn loaded(tag: &str, byte: u8) -> Loaded {
        let measured = release::Measured {
            release: tag.to_owned(),
            product: Product::Milan,
            measurement: [byte; 48],
        };
        Loaded {
            measured: vec![(measured, POLICY)],
            signed: SignedRelease {
                sums_sha256: [byte; 32],
                measurements: Measurements {
                    products: vec![(Product::Milan, [byte; 48])],
                    policy: POLICY,
                },
            },
            files: Default::default(),
        }
    }

    /// A network that serves one session and the given releases, and records every read.
    pub(crate) struct Fake {
        session: Session,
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
                    .map(|(tag, byte)| ((*tag).to_owned(), loaded(tag, *byte)))
                    .collect(),
                document: RefCell::new(Some(trust::tests::body(&signed_pin(1)))),
                calls: RefCell::new(Vec::new()),
                down: Cell::new(false),
            }
        }

        fn calls(&self) -> Vec<String> {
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
            min_tcb: None,
        }
    }

    async fn run_fixture(args: &TrustArgs, net: &Fake, ground: &Ground) -> anyhow::Result<Checked> {
        run(args, net, ground, &mut |_| {}).await
    }

    async fn accepted_fixture(
        session: &mut Session,
        only: &[String],
        net: &Fake,
    ) -> anyhow::Result<Releases> {
        accepted(session, only, net, &mut |_| {})
            .await
            .map(|(releases, _)| releases)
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
        let mut signed = trust::tests::signed(1);
        signed.genesis.insert("a".into(), OTHER.into());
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
        let mut signed = trust::tests::signed(1);
        signed.genesis.insert("b".into(), fixture_genesis());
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
        let (ground, net) = with_trust(dir.path(), &trust::tests::signed(1));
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
        use base64::Engine as _;
        let key = p384::ecdsa::SigningKey::from_slice(&[7; 48]).unwrap();
        let der = key.verifying_key().to_public_key_der().unwrap();
        let public = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(der.as_bytes());
        (
            key,
            authority::descriptor_with(Some(("test-only:v1", &public))),
        )
    }

    /// A series whose genesis ran kbs-v0.1.0 under the authority of [`approval`], and that one
    /// approved handoff moved to kbs-v0.2.0 on the same chip.
    struct Upgraded {
        session: Session,
        record: GenesisRecord,
        genesis: Verified,
    }

    fn upgraded() -> Upgraded {
        let (key, descriptor) = approval();
        let authority = hex::encode(descriptor.hash().unwrap());
        let mut doc = GenesisRecord::from_json(GENESIS).unwrap().doc;
        doc.handoff_authority = authority.clone();
        let genesis_hash = doc.hash().unwrap();
        let report = |report_data, byte| {
            testing::signed_report(&testing::ReportFields {
                report_data,
                measurement: [byte; 48],
                ..Default::default()
            })
        };
        let record = GenesisRecord {
            doc: doc.clone(),
            report: report(genesis_hash, 0x11),
            vcek: Some(testing::VCEK_DER.to_vec()),
        };
        let chip = testing::chip_id();
        let entry = SuccessorEntry {
            genesis_id: doc.genesis_id.clone(),
            release: ReleaseTag::parse(V2).unwrap(),
            products: vec![ProductEntry {
                product: Product::Milan,
                measurement: [0x22; 48],
                chips: vec![chip],
                min_tcb: Some(testing::TCB),
            }],
            policy: POLICY,
            sums_sha256: [0x22; 32],
        };
        let signature: p384::ecdsa::Signature = key.sign(&entry.approval_message().unwrap());
        let handoff = Record {
            ca_epoch: 0,
            entry: hex::encode(entry.hash().unwrap()),
            from: RecordFrom {
                chip_id: hex::encode(chip),
                measurement: "11".repeat(48),
                release: V1.into(),
            },
            generation: 1,
            genesis: hex::encode(genesis_hash),
            grants: 1,
            parent: hex::encode(genesis_hash),
            to: RecordTo {
                chip_id: hex::encode(chip),
                handoff_authority: authority,
                hpke_pub: "AAECAwQF".into(),
                measurement: "22".repeat(48),
                release: V2.into(),
            },
            v: 1,
        };
        let link = Link {
            accept_report: report(handoff.accept_report_data().unwrap(), 0x22),
            accept_vcek: testing::VCEK_DER.to_vec(),
            approval: signature.normalize_s().to_bytes().to_vec(),
            entry: entry.canonical_json().unwrap(),
            record: handoff.canonical_json().unwrap(),
            report: report(handoff.grant_report_data().unwrap(), 0x11),
            vcek: testing::VCEK_DER.to_vec(),
        };
        let chain = Chain {
            genesis: genesis_hash,
            records: vec![link],
        };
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

    /// Walks the chain of `u` with the releases in `releases` and the descriptors in `known`.
    fn walk_upgraded(
        u: &Upgraded,
        releases: &Releases,
        known: &[Descriptor],
    ) -> anyhow::Result<triton_attest::handoff::chain::End> {
        let policy = Policy {
            releases,
            signed: &[],
            floor: |_| testing::TCB,
            raise: Default::default(),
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
        let live = releases.allowlist.lookup(&[0x22; 48]).unwrap();
        assert_eq!(live.release, V2);
        releases
            .check_product(V2, &[0x22; 48], Product::Milan)
            .unwrap();
        let end = walk_upgraded(&u, &releases, &known_with_approval()).unwrap();
        assert_eq!(end.measurement, "22".repeat(48));
        // The signed files of the successor must be the ones that the approved entry names.
        let mut other = upgraded();
        let net = Fake::with(other.session.clone(), &[(V1, 0x11), (V2, 0x33)]);
        let releases = accepted_fixture(&mut other.session, &[], &net)
            .await
            .unwrap();
        let err = walk_upgraded(&other, &releases, &known_with_approval()).unwrap_err();
        assert!(format!("{err:#}").contains("another SHA256SUMS"), "{err:#}");
        // A successor without signed files stops the run with the release message.
        let mut missing = upgraded();
        let net = Fake::with(missing.session.clone(), &[(V1, 0x11)]);
        let err = accepted_fixture(&mut missing.session, &[], &net)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("KBS release kbs-v0.2.0"), "{err}");
    }

    /// The session of [`upgraded`] with a chain whose entries name `count` successor releases.
    pub(in crate::kbs) fn naming(count: usize) -> Session {
        let mut session = upgraded().session;
        let mut chain = Chain::from_json(&session.handoffs).unwrap();
        let link = chain.records[0].clone();
        let entry = SuccessorEntry::from_canonical_json(&link.entry).unwrap();
        chain.records = (0..count)
            .map(|i| {
                let mut entry = entry.clone();
                entry.release = ReleaseTag::parse(&format!("kbs-v0.2.{i}")).unwrap();
                Link {
                    entry: entry.canonical_json().unwrap(),
                    ..link.clone()
                }
            })
            .collect();
        session.handoffs = chain.to_json().unwrap();
        session
    }

    #[tokio::test]
    async fn a_chain_that_names_too_many_releases_gets_no_release_read() {
        // The genesis release and 15 successors are read.
        let mut session = naming(MAX_RELEASES - 1);
        let net = Fake::with(session.clone(), &[(V1, 0x11)]);
        let err = accepted_fixture(&mut session, &[], &net).await.unwrap_err();
        assert!(err.to_string().contains("KBS release kbs-v0.2.0"), "{err}");
        assert_eq!(
            net.calls(),
            [format!("release {V1}"), "release kbs-v0.2.0".to_owned()]
        );
        // One more stops the run before any read.
        let mut session = naming(MAX_RELEASES);
        let net = Fake::with(session.clone(), &[(V1, 0x11)]);
        let err = accepted_fixture(&mut session, &[], &net).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "17 releases in the genesis record and the handoff chain of this KBS, and this \
             triton reads at most 16"
        );
        assert!(net.calls().is_empty());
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
        let mut signed = trust::tests::signed(seq);
        signed.genesis.insert("a".into(), fixture_genesis());
        signed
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
        strict.min_generation.insert("a".into(), 1);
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
            |s| _ = s.min_generation.insert("a".into(), 1),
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
        signed.min_generation.insert("a".into(), 0);
        signed.min_generation.insert("b".into(), 9);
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
        let mut signed = signed_pin(1);
        signed
            .genesis_release_sums
            .insert("a".into(), "11".repeat(32));
        let (ground, net) = with_trust(dir.path(), &signed);
        let checked = run_fixture(&series_a(), &net, &ground).await.unwrap();
        assert_eq!(checked.pin, "matched");
        // Other signed files under the same tag stop the run before the pin is accepted.
        let dir = tempfile::tempdir().unwrap();
        let (ground, mut net) = with_trust(dir.path(), &signed);
        net.releases.insert(V1.into(), {
            let mut other = loaded(V1, 0x11);
            other.signed.sums_sha256 = [0x33; 32];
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
        signed.genesis.insert("b".into(), OTHER.into());
        signed
            .genesis_release_sums
            .insert("b".into(), "44".repeat(32));
        let (ground, net) = with_trust(dir.path(), &signed);
        run_fixture(&series_a(), &net, &ground).await.unwrap();
    }

    #[tokio::test]
    async fn a_series_without_a_signed_pin_cannot_be_verified() {
        let dir = tempfile::tempdir().unwrap();
        let (ground, net) = with_trust(dir.path(), &trust::tests::signed(1));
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
