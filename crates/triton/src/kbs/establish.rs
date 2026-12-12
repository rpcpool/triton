//! The order of a KBS verification: which network reads run, and what each one may depend on.
//! The accepted releases come from the genesis record and the handoff chain of the KBS.
//! Nothing is trusted or stored before the genesis pin matches.

use std::path::PathBuf;

use anyhow::{Context as _, bail};
use triton_attest::{GenesisRecord, Product, Revocations, Roots, Tcb};
use triton_release::sigstore::TrustedRoot;

use super::release::{self, Loaded, Releases};
use super::verify::{self, Checked, Policy, Session, Target, TrustArgs};
use super::{domain, floor, series, trust};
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
}

impl Live {
    pub fn new(dir: PathBuf) -> anyhow::Result<Self> {
        Ok(Self {
            dir,
            root: triton_release::sigstore::trusted_root()?,
        })
    }
}

impl Net for Live {
    async fn trust_document(&self, url: &str) -> anyhow::Result<Vec<u8>> {
        series::trust_document(url).await
    }

    async fn session(&self, url: &str) -> anyhow::Result<Session> {
        verify::fetch(url).await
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

/// What a verification stands on besides the flags: the compiled defaults and the local files.
pub(super) struct Ground {
    pub roots: Roots,
    pub floor: fn(Product) -> Tcb,
    /// Genesis pins beside the signed ones, as (series, genesis hash). Tests set them.
    pub pins: &'static [(&'static str, &'static str)],
    /// The revoked release tags of this build.
    pub revoked: &'static [&'static str],
    /// The key of the trust document, the folder of its verified copies, and the time.
    pub trust_url: String,
    pub trust_key: Option<trust::Key>,
    pub trust: PathBuf,
    pub now: u64,
    /// The config file, and the folder of the generation floors.
    pub config: PathBuf,
    pub floors: PathBuf,
}

impl Ground {
    pub fn compiled() -> anyhow::Result<Self> {
        Ok(Self {
            roots: Roots::pinned()?,
            floor: triton_attest::tcb::floor,
            pins: &[],
            revoked: triton_attest::allowlist::REVOKED,
            trust_url: domain::OFFICIAL.trust_url()?,
            trust_key: domain::OFFICIAL.key()?,
            trust: trust::root()?,
            now: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs(),
            config: config::path()?,
            floors: floor::root()?,
        })
    }
}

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
fn named_releases(session: &Session) -> anyhow::Result<Vec<String>> {
    let record = GenesisRecord::from_json(&session.genesis).context("parse the genesis record")?;
    let mut tags = vec![record.doc.release];
    for tag in verify::entry_releases(&session.handoffs)? {
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    Ok(tags)
}

/// The most releases that one series may name. Each one costs reads before any signature check.
const MAX_RELEASES: usize = 16;

/// The releases that this run accepts: the ones the KBS names, each with verified signed files.
/// `only` is `--release`. When it lists tags, a named release outside it stops the run.
async fn accepted(
    session: &mut Session,
    only: &[String],
    net: &impl Net,
) -> anyhow::Result<Releases> {
    let tags = named_releases(session)?;
    if let Some(tag) = tags.iter().find(|t| !only.is_empty() && !only.contains(t)) {
        bail!(
            "this KBS names the release {tag}, and --release accepts only {}",
            only.join(", ")
        );
    }
    anyhow::ensure!(
        tags.len() <= MAX_RELEASES,
        "this KBS names {} releases in its genesis record and handoff chain, and this triton \
         reads at most {MAX_RELEASES}. Nothing was fetched",
        tags.len()
    );
    let mut loaded = Vec::new();
    for tag in tags {
        let one = net
            .release(&tag)
            .await
            .with_context(|| release_failure(&tag))?;
        session.signed.insert(tag.clone(), one.signed.clone());
        loaded.push((tag, one));
    }
    Ok(Releases::of(&loaded))
}

/// Runs every check against the KBS in `wanted`, then the pin of its series. Only after the
/// pin matches does it store the generation floor.
pub(super) async fn run(
    args: &TrustArgs,
    wanted: &Target,
    net: &impl Net,
    ground: &Ground,
) -> anyhow::Result<Checked> {
    let mut args = wanted.flags(args)?;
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
    if let Some(pin) = args.genesis.as_deref().filter(|g| !g.is_empty()) {
        triton_attest::genesis::parse_pin(pin).context("--genesis")?;
    }
    let compiled = Revocations::of(ground.revoked)?;
    let file = config::load(&ground.config)?;
    // A build with a key reads the signed part first. A build without one reads only the hint.
    let trust_url = ground.trust_url.as_str();
    let (held, stored_hint) = match &ground.trust_key {
        Some(key) => {
            let fetched = net.trust_document(trust_url).await;
            trust::settle(fetched, key, trust_url, &ground.trust, ground.now)?
        }
        None => (trust::Held::default(), None),
    };
    let local = series::local(
        args.series.as_deref(),
        args.url.as_deref(),
        file.kbs_series.as_deref(),
    )?;
    let target = match local {
        Some(target) => target,
        None => {
            let label = match (&ground.trust_key, stored_hint) {
                (Some(_), Some(label)) => label,
                (Some(_), None) => bail!("{}", series::NO_SERIES),
                (None, _) => {
                    let body = net.trust_document(trust_url).await;
                    series::hint_of(&body.context(series::NO_SERIES)?).context(series::NO_SERIES)?
                }
            };
            series::hinted(label, trust_url)?
        }
    };
    let url = target.url.clone();
    let mut session = net.session(&url).await?;
    verify::check_host(&url, &session.leaves)?;
    let releases = accepted(&mut session, &args.releases, net).await?;
    let record = GenesisRecord::from_json(&session.genesis).context("parse the genesis record")?;
    let kds = match record.vcek {
        Some(_) => None,
        None => Some(net.kds_vcek(&record.report).await?),
    };
    // Every rule that reads the signed data, with no network read.
    let judge = |held: &trust::Held| -> anyhow::Result<Checked> {
        let mut revocations = compiled.clone();
        let tags: Vec<&str> = held.revoked.iter().map(String::as_str).collect();
        revocations.add(&Revocations::of(&tags)?);
        let minimums = held.minimums()?;
        let policy = Policy {
            releases: &releases,
            revocations: &revocations,
            floor: ground.floor,
            signed: &minimums,
            raise: args.min_tcb.unwrap_or_default(),
        };
        let mut checked = verify::check(&session, kds.as_deref(), &policy, &ground.roots)?;
        checked.url = url.clone();
        series::check_target(&target, &checked.series)?;
        if let Some(named) = held.genesis_release_sums.get(&checked.series) {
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
        let pin = series::resolve_pin(
            args.genesis.as_deref(),
            file.kbs_genesis.as_ref(),
            &ground.config,
            &checked.series,
            &[ground.pins, &held.pins()].concat(),
        )?;
        verify::check_pin(
            &checked.series,
            &checked.genesis,
            pin.as_ref(),
            &ground.config,
        )?;
        if let Some(min) = held.min_generation.get(&checked.series) {
            anyhow::ensure!(
                checked.generation >= *min,
                "the KBS of series {} is at generation {}, below the minimum generation {min} of \
                 the trust document",
                checked.series,
                checked.generation
            );
        }
        Ok(checked)
    };
    let mut checked = judge(&held)?;
    // Another run may have stored a newer document since this run read its own.
    if let Some(key) = &ground.trust_key {
        let now = trust::reread(key, trust_url, &ground.trust, &held)?;
        if now != held {
            checked = judge(&now)?;
        }
    }
    checked.approval_key = ground.trust_key.as_ref().map(|key| key.id.clone());
    verify::commit(&mut checked, &ground.floors, wanted)?;
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::path::Path;

    use p384::ecdsa::signature::Signer as _;
    use p384::pkcs8::EncodePublicKey as _;
    use triton_attest::authority::{self, Descriptor};
    use triton_attest::handoff::chain::{Chain, Link, SignedRelease};
    use triton_attest::handoff::{
        ProductEntry, Record, RecordFrom, RecordTo, ReleaseTag, SuccessorEntry,
    };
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
    fn loaded(tag: &str, byte: u8) -> Loaded {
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
        }
    }

    /// A network that serves one session and the given releases, and records every read.
    struct Fake {
        session: Session,
        releases: BTreeMap<String, Loaded>,
        /// The body of the trust document. None: the read fails.
        document: RefCell<Option<Vec<u8>>>,
        calls: RefCell<Vec<String>>,
        /// What another process does while this run talks to the KBS.
        meanwhile: RefCell<Option<Box<dyn FnOnce()>>>,
    }

    impl Fake {
        /// The fixture KBS of series a at generation 0, with the signed files of its release.
        fn fixture() -> Self {
            Self::with(session(GENESIS, &[LEAF]), &[(V1, 0x11)])
        }

        fn with(session: Session, releases: &[(&str, u8)]) -> Self {
            Self {
                session,
                releases: releases
                    .iter()
                    .map(|(tag, byte)| ((*tag).to_owned(), loaded(tag, *byte)))
                    .collect(),
                document: RefCell::new(Some(br#"{"series":"a"}"#.to_vec())),
                calls: RefCell::new(Vec::new()),
                meanwhile: RefCell::new(None),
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
            if let Some(act) = self.meanwhile.borrow_mut().take() {
                act();
            }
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

    /// The test AMD chain and its TCB, with the config file and the floors in `dir`.
    fn ground(dir: &Path) -> Ground {
        Ground {
            roots: testing::roots(),
            floor: |_| testing::TCB,
            pins: &[],
            revoked: &[],
            trust_url: domain::OFFICIAL.trust_url().unwrap(),
            trust_key: None,
            trust: dir.join("trust"),
            now: NOW,
            config: dir.join("config.toml"),
            floors: dir.join("floors"),
        }
    }

    /// The genesis hash of the fixture record.
    fn fixture_genesis() -> String {
        hex::encode(GenesisRecord::from_json(GENESIS).unwrap().hash().unwrap())
    }

    /// Writes a config file that pins `genesis` for series a.
    fn pin_in_config(ground: &Ground, genesis: &str) {
        std::fs::write(&ground.config, series::pin_lines("a", genesis)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&ground.config, mode).unwrap();
        }
    }

    /// The flags of a run that names series a and nothing else.
    fn series_a() -> TrustArgs {
        TrustArgs {
            series: Some("a".into()),
            url: None,
            releases: Vec::new(),
            measurements: None,
            min_tcb: None,
            genesis: None,
        }
    }

    async fn run_fixture(args: &TrustArgs, net: &Fake, ground: &Ground) -> anyhow::Result<Checked> {
        run(args, &Target::Resolved, net, ground).await
    }

    #[tokio::test]
    async fn a_pinned_genesis_needs_no_release_flag() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        pin_in_config(&ground, &fixture_genesis());
        let net = Fake::fixture();
        let checked = run_fixture(&series_a(), &net, &ground).await.unwrap();
        assert_eq!(checked.pin, "matched");
        assert_eq!(
            (checked.genesis_release.as_str(), checked.generation),
            (V1, 0)
        );
        assert_eq!(checked.live[0].release, V1);
        // The KBS answered first, and its genesis record named the one release to read.
        assert_eq!(
            net.calls(),
            [format!("session {KBS_A}"), format!("release {V1}")]
        );
        assert!(ground.floors.join(&checked.genesis).exists());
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
        pin_in_config(&ground, &fixture_genesis());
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
        assert!(!ground.floors.exists());
        // Signed files with another MEASUREMENT than the one that the KBS runs.
        let net = Fake::with(session(GENESIS, &[LEAF]), &[(V1, 0x22)]);
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("not in the allowlist"),
            "{err:#}"
        );
        assert!(!ground.floors.exists());
    }

    #[tokio::test]
    async fn the_release_flag_only_narrows() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        pin_in_config(&ground, &fixture_genesis());
        let mut args = series_a();
        // A list that holds the release of the KBS passes. A tag beside it is never read.
        args.releases = vec![V2.into(), V1.into()];
        let net = Fake::fixture();
        run_fixture(&args, &net, &ground).await.unwrap();
        assert_eq!(net.calls()[1..], [format!("release {V1}")]);
        // A list without it stops the run before any release is read.
        args.releases = vec![V2.into()];
        let net = Fake::with(session(GENESIS, &[LEAF]), &[(V1, 0x11), (V2, 0x11)]);
        let err = run_fixture(&args, &net, &ground).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "this KBS names the release kbs-v0.1.0, and --release accepts only kbs-v0.2.0"
        );
        assert_eq!(net.calls(), [format!("session {KBS_A}")]);
    }

    /// A genesis hash that no fixture has.
    const OTHER: &str = "0707070707070707070707070707070707070707070707070707070707070707\
                         0707070707070707070707070707070707070707070707070707070707070707";
    /// Test-only compiled pins: `genesis` for `series`. No real series is in the list.
    fn pins(series: &'static str, genesis: &str) -> &'static [(&'static str, &'static str)] {
        let genesis: &'static str = genesis.to_owned().leak();
        vec![(series, genesis)].leak()
    }

    #[tokio::test]
    async fn the_compiled_revocations_always_apply() {
        let dir = tempfile::tempdir().unwrap();
        let mut ground = ground(dir.path());
        pin_in_config(&ground, &fixture_genesis());
        ground.revoked = &[V1];
        let err = run_fixture(&series_a(), &Fake::fixture(), &ground).await;
        let err = format!("{:#}", err.unwrap_err());
        assert!(err.contains("kbs-v0.1.0 is revoked"), "{err}");
        assert!(!ground.floors.exists());
        // A list that names another release leaves this KBS accepted.
        ground.revoked = &[V2];
        run_fixture(&series_a(), &Fake::fixture(), &ground)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_user_pin_must_agree_with_the_compiled_pin() {
        let dir = tempfile::tempdir().unwrap();
        let mut ground = ground(dir.path());
        ground.pins = pins("a", &fixture_genesis());
        // The compiled pin alone is the default path: no flag, no config file.
        let checked = run_fixture(&series_a(), &Fake::fixture(), &ground)
            .await
            .unwrap();
        assert_eq!(checked.pin, "matched");
        assert!(!ground.config.exists());
        // A flag pin and a config pin that agree with it change nothing.
        let mut same = series_a();
        same.genesis = Some(fixture_genesis());
        pin_in_config(&ground, &fixture_genesis());
        run_fixture(&same, &Fake::fixture(), &ground).await.unwrap();
        // Another pin from the flag stops the command, and so does one from the config file.
        let mut flag = series_a();
        flag.genesis = Some(OTHER.into());
        let err = run_fixture(&flag, &Fake::fixture(), &ground)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .starts_with("--genesis or TRITON_KBS_GENESIS pins the genesis 0707"),
            "{err}"
        );
        pin_in_config(&ground, OTHER);
        let err = run_fixture(&series_a(), &Fake::fixture(), &ground)
            .await
            .unwrap_err();
        assert!(err.to_string().starts_with("kbs_genesis in "), "{err}");
        assert!(
            err.to_string().contains("the signed trust document pins"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_user_pin_never_replaces_a_compiled_pin_of_another_genesis() {
        let dir = tempfile::tempdir().unwrap();
        let mut ground = ground(dir.path());
        // The build pins another genesis for series a than the one that this KBS presents.
        ground.pins = pins("a", OTHER);
        let err = run_fixture(&series_a(), &Fake::fixture(), &ground)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("is not the pinned genesis 0707"),
            "{err}"
        );
        // A flag or a config pin for the presented genesis does not make it the series.
        let mut flag = series_a();
        flag.genesis = Some(fixture_genesis());
        let err = run_fixture(&flag, &Fake::fixture(), &ground)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("the signed trust document pins 0707"),
            "{err}"
        );
        pin_in_config(&ground, &fixture_genesis());
        let err = run_fixture(&series_a(), &Fake::fixture(), &ground)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("the signed trust document pins 0707"),
            "{err}"
        );
        assert!(!ground.floors.exists());
    }

    #[tokio::test]
    async fn a_series_without_a_compiled_pin_takes_the_pin_of_the_user() {
        let dir = tempfile::tempdir().unwrap();
        let mut ground = ground(dir.path());
        // The build pins series b alone. Series a takes the config pin, then the flag.
        ground.pins = pins("b", OTHER);
        pin_in_config(&ground, &fixture_genesis());
        run_fixture(&series_a(), &Fake::fixture(), &ground)
            .await
            .unwrap();
        std::fs::remove_file(&ground.config).unwrap();
        let mut flag = series_a();
        flag.genesis = Some(fixture_genesis());
        run_fixture(&flag, &Fake::fixture(), &ground).await.unwrap();
        flag.genesis = Some(OTHER.into());
        let err = run_fixture(&flag, &Fake::fixture(), &ground)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("is not the pinned genesis"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_series_without_any_pin_stores_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        let net = Fake::fixture();
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        let text = err.to_string();
        assert!(
            text.starts_with("no genesis pin for KBS series a: "),
            "{text}"
        );
        let lines = format!("\n[kbs_genesis]\na = \"{}\"", fixture_genesis());
        assert!(text.ends_with(&lines), "{text}");
        // The hash it prints is verified, so the release was read. Nothing was written.
        assert_eq!(
            net.calls(),
            [format!("session {KBS_A}"), format!("release {V1}")]
        );
        assert!(!ground.config.exists() && !ground.floors.exists());
    }

    #[tokio::test]
    async fn a_bad_flag_stops_before_any_network_read() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        pin_in_config(&ground, &fixture_genesis());
        type Edit = fn(&mut TrustArgs);
        let cases: [(&str, Edit); 4] = [
            ("https://", |a| {
                a.url = Some("http://kbs-a.ontriton.io".into())
            }),
            ("--release", |a| a.releases = vec!["v0.1.0".into()]),
            ("--series", |a| a.series = Some("A".into())),
            ("--genesis", |a| a.genesis = Some("short".into())),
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
        pin_in_config(&ground, &fixture_genesis());
        let mut args = series_a();
        args.url = Some(String::new());
        args.releases = vec![String::new()];
        args.genesis = Some(String::new());
        let net = Fake::fixture();
        let checked = run_fixture(&args, &net, &ground).await.unwrap();
        // The run reaches the KBS of the series and reads the release that the KBS names.
        assert_eq!(checked.url, KBS_A);
        assert_eq!(
            net.calls(),
            [format!("session {KBS_A}"), format!("release {V1}")]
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
        pin_in_config(&ground, &fixture_genesis());
        // The leaf of the fixture names the host of series a, and the run selects series b.
        let mut args = series_a();
        args.series = Some("b".into());
        let net = Fake::fixture();
        let err = run_fixture(&args, &net, &ground).await.unwrap_err();
        assert!(format!("{err:#}").contains("does not name"), "{err:#}");
        assert_eq!(net.calls(), ["session https://kbs-b.ontriton.io"]);
        assert!(!ground.floors.exists());
    }

    #[tokio::test]
    async fn a_record_without_a_vcek_reads_kds_after_the_releases() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        pin_in_config(&ground, &fixture_genesis());
        let mut record: serde_json::Value = serde_json::from_slice(GENESIS).unwrap();
        record.as_object_mut().unwrap().remove("vcek");
        let record = serde_json::to_vec(&record).unwrap();
        let net = Fake::with(session(&record, &[LEAF]), &[(V1, 0x11)]);
        run_fixture(&series_a(), &net, &ground).await.unwrap();
        let want = [
            format!("session {KBS_A}"),
            format!("release {V1}"),
            "kds".into(),
        ];
        assert_eq!(net.calls(), want);
    }

    /// A test-only approval key, and the descriptor that requires it after the pipeline.
    fn approval() -> (p384::ecdsa::SigningKey, Descriptor) {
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
        let none = Revocations::default();
        let policy = Policy {
            releases,
            revocations: &none,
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
        let releases = accepted(&mut u.session, &[], &net).await.unwrap();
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
        let releases = accepted(&mut u.session, &[], &net).await.unwrap();
        // The genesis release, then the successor that the chain names.
        assert_eq!(
            net.calls(),
            [format!("release {V1}"), format!("release {V2}")]
        );
        let none = Revocations::default();
        let live = releases.allowlist.lookup(&[0x22; 48], &none).unwrap();
        assert_eq!(live.release, V2);
        releases
            .check_product(V2, &[0x22; 48], Product::Milan)
            .unwrap();
        let end = walk_upgraded(&u, &releases, &known_with_approval()).unwrap();
        assert_eq!(end.measurement, "22".repeat(48));
        // The signed files of the successor must be the ones that the approved entry names.
        let mut other = upgraded();
        let net = Fake::with(other.session.clone(), &[(V1, 0x11), (V2, 0x33)]);
        let releases = accepted(&mut other.session, &[], &net).await.unwrap();
        let err = walk_upgraded(&other, &releases, &known_with_approval()).unwrap_err();
        assert!(format!("{err:#}").contains("another SHA256SUMS"), "{err:#}");
        // A successor without signed files stops the run with the release message.
        let mut missing = upgraded();
        let net = Fake::with(missing.session.clone(), &[(V1, 0x11)]);
        let err = accepted(&mut missing.session, &[], &net).await.unwrap_err();
        assert!(err.to_string().contains("KBS release kbs-v0.2.0"), "{err}");
    }

    /// The session of [`upgraded`] with a chain whose entries name `count` successor releases.
    fn naming(count: usize) -> Session {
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
        let err = accepted(&mut session, &[], &net).await.unwrap_err();
        assert!(err.to_string().contains("KBS release kbs-v0.2.0"), "{err}");
        assert_eq!(
            net.calls(),
            [format!("release {V1}"), "release kbs-v0.2.0".to_owned()]
        );
        // One more stops the run before any read.
        let mut session = naming(MAX_RELEASES);
        let net = Fake::with(session.clone(), &[(V1, 0x11)]);
        let err = accepted(&mut session, &[], &net).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "this KBS names 17 releases in its genesis record and handoff chain, and this \
             triton reads at most 16. Nothing was fetched"
        );
        assert!(net.calls().is_empty());
    }

    #[test]
    fn the_chain_fixes_a_head_for_each_generation_and_the_last_grant_count() {
        let u = upgraded();
        let marks = verify::Marks::of(&u.session.handoffs).unwrap();
        let chain = Chain::from_json(&u.session.handoffs).unwrap();
        let record = chain.records[0].record().unwrap();
        assert_eq!(
            marks.heads,
            [
                hex::encode(chain.genesis),
                hex::encode(record.hash().unwrap())
            ]
        );
        assert_eq!(marks.grants, record.grants);
    }

    #[tokio::test]
    async fn a_verified_chain_must_hold_the_head_that_this_client_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        pin_in_config(&ground, &fixture_genesis());
        let net = Fake::fixture();
        let checked = run_fixture(&series_a(), &net, &ground).await.unwrap();
        // The floor holds the generation and the chain head: the genesis hash at generation 0.
        let file = ground.floors.join(&checked.genesis).join("generation.json");
        let genesis = fixture_genesis();
        let stored = format!(r#"{{"generation":0,"chain_head":"{genesis}"}}"#);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), stored);
        run_fixture(&series_a(), &net, &ground).await.unwrap();
        // A client that recorded another head at this generation saw another branch.
        let other = stored.replace(&genesis, OTHER);
        std::fs::write(&file, &other).unwrap();
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        assert!(
            err.to_string().contains("another branch of the state"),
            "{err}"
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap(), other);
        // A floor of an earlier triton holds the generation alone, and gains the head once.
        std::fs::write(&file, r#"{"generation":0}"#).unwrap();
        run_fixture(&series_a(), &net, &ground).await.unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), stored);
    }

    #[tokio::test]
    async fn a_chain_release_outside_the_release_flag_fails() {
        let both = [(V1, 0x11), (V2, 0x22)];
        let mut u = upgraded();
        let net = Fake::with(u.session.clone(), &both);
        let err = accepted(&mut u.session, &[V1.into()], &net)
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "this KBS names the release kbs-v0.2.0, and --release accepts only kbs-v0.1.0"
        );
        assert!(net.calls().is_empty());
        // The live release alone is not enough either: every holder must be in the list.
        let err = accepted(&mut u.session, &[V2.into()], &net)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("names the release kbs-v0.1.0"),
            "{err}"
        );
        let only = [V1.to_owned(), V2.to_owned()];
        let releases = accepted(&mut u.session, &only, &net).await.unwrap();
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
        assert_eq!(checked.approval_key.as_deref(), Some("test-only:v1"));
        // One read of the document gives the signed part and the hint.
        assert_eq!(
            net.calls(),
            [
                "trust document".to_owned(),
                format!("session {KBS_A}"),
                format!("release {V1}")
            ]
        );
        assert!(!ground.config.exists() && ground.floors.exists());
        // A user pin for the same series must agree with the signed pin.
        let mut flag = series_a();
        flag.genesis = Some(OTHER.into());
        let err = run_fixture(&flag, &net, &ground).await.unwrap_err();
        assert!(
            err.to_string().contains("the signed trust document pins"),
            "{err}"
        );
        pin_in_config(&ground, OTHER);
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        assert!(err.to_string().starts_with("kbs_genesis in "), "{err}");
    }

    #[tokio::test]
    async fn a_build_with_a_key_reads_the_document_before_any_kbs() {
        let dir = tempfile::tempdir().unwrap();
        let (ground, net) = with_trust(dir.path(), &signed_pin(1));
        pin_in_config(&ground, &fixture_genesis());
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
            assert!(!ground.floors.exists() && !ground.trust.join("x").exists());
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
    async fn a_run_without_flags_survives_an_outage_on_a_verified_copy() {
        let dir = tempfile::tempdir().unwrap();
        let (ground, net) = with_trust(dir.path(), &signed_pin(1));
        let no_flags = TrustArgs {
            series: None,
            ..series_a()
        };
        run_fixture(&no_flags, &net, &ground).await.unwrap();
        // The document is gone, or it is no JSON: the copy and its hint stand in.
        for document in [None, Some(b"<html>".to_vec())] {
            *net.document.borrow_mut() = document;
            let checked = run_fixture(&no_flags, &net, &ground).await.unwrap();
            assert_eq!(
                (checked.series.as_str(), checked.pin.as_str()),
                ("a", "matched")
            );
        }
        // A stored hint for another series still meets the host and pin checks.
        *net.document.borrow_mut() = Some(br#"{"series":"b"}"#.to_vec());
        let err = run_fixture(&no_flags, &net, &ground).await.unwrap_err();
        assert!(err.to_string().contains("kbs-b.ontriton.io"), "{err}");
        // A client without a copy and without the document still stops at the document.
        let fresh = tempfile::tempdir().unwrap();
        let (ground, net) = with_trust(fresh.path(), &signed_pin(1));
        *net.document.borrow_mut() = None;
        let err = run_fixture(&no_flags, &net, &ground).await.unwrap_err();
        assert!(
            err.to_string()
                .starts_with("cannot read the trust document"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_build_without_a_key_never_reads_the_signed_part() {
        let dir = tempfile::tempdir().unwrap();
        let (mut ground, net) = with_trust(dir.path(), &signed_pin(1));
        ground.trust_key = None;
        // The signed pin is no pin for this build: the run stops at the missing pin.
        let no_flags = TrustArgs {
            series: None,
            ..series_a()
        };
        let err = run_fixture(&no_flags, &net, &ground).await.unwrap_err();
        assert!(err.to_string().starts_with("no genesis pin"), "{err}");
        assert!(!ground.trust.exists() && !ground.floors.exists());
        // With a series flag it never reads the document, and a config pin still works.
        pin_in_config(&ground, &fixture_genesis());
        net.calls.borrow_mut().clear();
        let checked = run_fixture(&series_a(), &net, &ground).await.unwrap();
        assert_eq!(checked.approval_key, None);
        assert!(!net.calls().contains(&"trust document".to_owned()));
        assert!(!ground.trust.exists());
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
            assert!(!ground.floors.exists(), "{want}");
        };
        fails(|s| s.revoked = vec![V1.into()], "kbs-v0.1.0 is revoked").await;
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
        signed.revoked = vec![V2.into()];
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

    /// Another process stores `signed` as a newer trust document during the next run.
    fn store_meanwhile(net: &Fake, ground: &Ground, signed: &trust::Signed) {
        let (body, root) = (trust::tests::body(signed), ground.trust.clone());
        let url = ground.trust_url.clone();
        *net.meanwhile.borrow_mut() = Some(Box::new(move || {
            trust::settle(Ok(body), &trust::tests::key(), &url, &root, NOW).unwrap();
        }));
    }

    #[tokio::test]
    async fn a_document_that_another_run_stores_meanwhile_binds_this_run() {
        let stops = async |edit: fn(&mut trust::Signed), want: &str| {
            let dir = tempfile::tempdir().unwrap();
            let (ground, net) = with_trust(dir.path(), &signed_pin(1));
            let mut newer = signed_pin(2);
            edit(&mut newer);
            store_meanwhile(&net, &ground, &newer);
            let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
            assert!(format!("{err:#}").contains(want), "{want}: {err:#}");
            // Nothing is committed, and the run makes no call after its verification.
            assert!(!ground.floors.exists(), "{want}");
            assert_eq!(net.calls().last().unwrap(), &format!("release {V1}"));
        };
        stops(|s| s.revoked = vec![V1.into()], "kbs-v0.1.0 is revoked").await;
        stops(
            |s| _ = s.min_generation.insert("a".into(), 1),
            "the KBS of series a is at generation 0, below the minimum generation 1 of the trust document",
        )
        .await;
        stops(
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
        // A signed pin of another genesis arrives while the run stands on the config pin.
        let dir = tempfile::tempdir().unwrap();
        let (ground, net) = with_trust(dir.path(), &trust::tests::signed(1));
        pin_in_config(&ground, &fixture_genesis());
        let mut newer = trust::tests::signed(2);
        newer.genesis.insert("a".into(), OTHER.into());
        store_meanwhile(&net, &ground, &newer);
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        assert!(
            err.to_string().contains("the signed trust document pins"),
            "{err}"
        );
        assert!(!ground.floors.exists());
        // The same document, and a newer one that forbids nothing here, change nothing.
        let dir = tempfile::tempdir().unwrap();
        let (ground, net) = with_trust(dir.path(), &signed_pin(1));
        store_meanwhile(&net, &ground, &signed_pin(1));
        run_fixture(&series_a(), &net, &ground).await.unwrap();
        let mut newer = signed_pin(2);
        newer.revoked = vec![V2.into()];
        newer.min_generation.insert("b".into(), 9);
        store_meanwhile(&net, &ground, &newer);
        run_fixture(&series_a(), &net, &ground).await.unwrap();
        assert!(ground.floors.exists());
    }

    /// The copy of the one trust root under `root`.
    fn copy_in(root: &Path) -> std::path::PathBuf {
        let folder = std::fs::read_dir(root).unwrap().next().unwrap();
        folder.unwrap().path().join("trust.json")
    }

    #[tokio::test]
    async fn a_copy_that_is_gone_or_damaged_at_the_end_stops_the_run() {
        type Damage = fn(&Path);
        let damages: [(&str, Damage); 3] = [
            ("removed", |path| std::fs::remove_file(path).unwrap()),
            ("cut", |path| std::fs::write(path, b"{").unwrap()),
            // Another signed part under the signature of the stored one.
            ("unsigned", |path| {
                let text = std::fs::read_to_string(path).unwrap();
                let mut state: serde_json::Value = serde_json::from_str(&text).unwrap();
                let other = trust::tests::body(&trust::tests::signed(9));
                let other: serde_json::Value = serde_json::from_slice(&other).unwrap();
                state["signed"] = other["signed"].clone();
                std::fs::write(path, serde_json::to_vec(&state).unwrap()).unwrap();
            }),
        ];
        for (name, damage) in damages {
            let dir = tempfile::tempdir().unwrap();
            let (ground, net) = with_trust(dir.path(), &signed_pin(1));
            let root = ground.trust.clone();
            *net.meanwhile.borrow_mut() = Some(Box::new(move || damage(&copy_in(&root))));
            let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
            let want = format!("cannot read {} again", copy_in(&ground.trust).display());
            assert!(err.to_string().starts_with(&want), "{name}: {err:#}");
            assert!(!ground.floors.exists(), "{name}");
        }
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
        assert!(!ground.floors.exists());
        // A hash for another series changes nothing for this one.
        let dir = tempfile::tempdir().unwrap();
        let mut signed = signed_pin(1);
        signed.genesis.insert("b".into(), OTHER.into());
        signed
            .genesis_release_sums
            .insert("b".into(), "44".repeat(32));
        let (ground, net) = with_trust(dir.path(), &signed);
        run_fixture(&series_a(), &net, &ground).await.unwrap();
        // A hash that another run stores meanwhile binds this run too.
        let dir = tempfile::tempdir().unwrap();
        let (ground, net) = with_trust(dir.path(), &signed_pin(1));
        let mut newer = signed_pin(2);
        newer
            .genesis_release_sums
            .insert("a".into(), "33".repeat(32));
        store_meanwhile(&net, &ground, &newer);
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        assert!(
            err.to_string().contains("names the SHA256SUMS hash"),
            "{err}"
        );
        assert!(!ground.floors.exists());
    }

    #[tokio::test]
    async fn a_series_without_a_signed_pin_still_needs_a_pin() {
        let dir = tempfile::tempdir().unwrap();
        let (ground, net) = with_trust(dir.path(), &trust::tests::signed(1));
        let err = run_fixture(&series_a(), &net, &ground).await.unwrap_err();
        let lines = series::pin_lines("a", &fixture_genesis());
        assert!(
            err.to_string().starts_with(
                "no genesis pin for KBS series a: neither the signed trust document nor "
            ) && err.to_string().ends_with(&lines),
            "{err}"
        );
        assert!(!ground.floors.exists());
        pin_in_config(&ground, &fixture_genesis());
        run_fixture(&series_a(), &net, &ground).await.unwrap();
    }
}
