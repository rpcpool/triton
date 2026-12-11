//! The order of a KBS verification: which network reads run, and what each one may depend on.
//! The accepted releases come from the genesis record and the handoff chain of the KBS.
//! Nothing is trusted or stored before the genesis pin matches.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use triton_attest::{GenesisRecord, Product, Revocations, Roots, Tcb};
use triton_release::sigstore::TrustedRoot;

use super::release::{self, Loaded, Releases};
use super::verify::{self, Checked, Policy, Session, Target, TrustArgs};
use super::{floor, series};
use crate::machine::config;

/// The network reads of a verification.
pub(super) trait Net {
    /// The series that the hint of the trust document selects.
    async fn hint(&self) -> anyhow::Result<series::Target>;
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
    async fn hint(&self) -> anyhow::Result<series::Target> {
        series::from_trust_document().await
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
    /// The genesis pins of this build, as (series, genesis hash), and its revoked release tags.
    pub pins: &'static [(&'static str, &'static str)],
    pub revoked: &'static [&'static str],
    /// The config file, and the folder of the generation floors.
    pub config: PathBuf,
    pub floors: PathBuf,
}

impl Ground {
    pub fn compiled() -> anyhow::Result<Self> {
        Ok(Self {
            roots: Roots::pinned()?,
            floor: triton_attest::tcb::floor,
            pins: series::DEFAULT_PINS,
            revoked: triton_attest::allowlist::REVOKED,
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

/// The revocations of a run: the compiled tags, and the tags of the `--revocations` file.
fn revocations(compiled: &[&str], more: Option<&Path>) -> anyhow::Result<Revocations> {
    let mut revoked = Revocations::of(compiled)?;
    if let Some(p) = more {
        let raw = std::fs::read(p).with_context(|| format!("read {}", p.display()))?;
        let list =
            Revocations::from_json(&raw).with_context(|| format!("parse {}", p.display()))?;
        revoked.add(&list);
    }
    Ok(revoked)
}

/// Runs every check against the KBS in `wanted`, then the pin of its series. Only after the
/// pin matches does it store the generation floor.
pub(super) async fn run(
    args: &TrustArgs,
    wanted: &Target,
    net: &impl Net,
    ground: &Ground,
) -> anyhow::Result<Checked> {
    let args = &wanted.flags(args)?;
    if let Some(url) = &args.url {
        verify::check_url(url)?;
    }
    for tag in &args.releases {
        triton_attest::allowlist::check_release_tag(tag).context("--release")?;
    }
    if let Some(pin) = args.genesis.as_deref().filter(|g| !g.is_empty()) {
        triton_attest::genesis::parse_pin(pin).context("--genesis")?;
    }
    let revocations = revocations(ground.revoked, args.revocations.as_deref())?;
    let file = config::load(&ground.config)?;
    let local = series::local(
        args.series.as_deref(),
        args.url.as_deref(),
        file.kbs_series.as_deref(),
    )?;
    let target = match local {
        Some(target) => target,
        None => net.hint().await?,
    };
    let url = target.url.clone();
    let mut session = net.session(&url).await?;
    verify::check_host(&url, &session.leaves)?;
    let releases = accepted(&mut session, &args.releases, net).await?;
    let policy = Policy {
        releases: &releases,
        revocations: &revocations,
        floor: ground.floor,
        raise: args.min_tcb.unwrap_or_default(),
    };
    let record = GenesisRecord::from_json(&session.genesis).context("parse the genesis record")?;
    let kds = match record.vcek {
        Some(_) => None,
        None => Some(net.kds_vcek(&record.report).await?),
    };
    let mut checked = verify::check(&session, kds.as_deref(), &policy, &ground.roots)?;
    checked.url = url;
    series::check_target(&target, &checked.series)?;
    let pin = series::resolve_pin(
        args.genesis.as_deref(),
        file.kbs_genesis.as_ref(),
        &ground.config,
        &checked.series,
        ground.pins,
    )?;
    verify::check_pin(
        &checked.series,
        &checked.genesis,
        pin.as_ref(),
        &ground.config,
    )?;
    verify::commit(&mut checked, &ground.floors, wanted)?;
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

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
        calls: RefCell<Vec<String>>,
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
                calls: RefCell::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl Net for Fake {
        async fn hint(&self) -> anyhow::Result<series::Target> {
            self.calls.borrow_mut().push("trust document".into());
            Ok(series::Target {
                url: KBS_A.into(),
                series: Some(("a".into(), series::Source::TrustDocument)),
            })
        }

        async fn session(&self, url: &str) -> anyhow::Result<Session> {
            self.calls.borrow_mut().push(format!("session {url}"));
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
            revocations: None,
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
    async fn the_compiled_revocations_always_apply_and_a_file_only_adds() {
        let dir = tempfile::tempdir().unwrap();
        let mut ground = ground(dir.path());
        pin_in_config(&ground, &fixture_genesis());
        let file = |tags: &str| {
            let path = dir.path().join("revocations.json");
            std::fs::write(&path, format!(r#"{{"version":1,"revoked":[{tags}]}}"#)).unwrap();
            Some(path)
        };
        let revoked = |err: anyhow::Error| format!("{err:#}").contains("kbs-v0.1.0 is revoked");
        // With no file the compiled list applies.
        ground.revoked = &[V1];
        let err = run_fixture(&series_a(), &Fake::fixture(), &ground).await;
        assert!(revoked(err.unwrap_err()));
        // A file with other tags, or with none, takes nothing off the compiled list.
        let mut args = series_a();
        for tags in ["", r#""kbs-v0.2.0""#] {
            args.revocations = file(tags);
            let err = run_fixture(&args, &Fake::fixture(), &ground).await;
            assert!(revoked(err.unwrap_err()), "{tags}");
        }
        assert!(!ground.floors.exists());
        // A file adds its tags to a compiled list that does not hold them.
        ground.revoked = &[];
        args.revocations = file(r#""kbs-v0.1.0""#);
        let err = run_fixture(&args, &Fake::fixture(), &ground).await;
        assert!(revoked(err.unwrap_err()));
        args.revocations = file(r#""kbs-v0.2.0""#);
        run_fixture(&args, &Fake::fixture(), &ground).await.unwrap();
        // The default: no file, and a release that no list revokes.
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
        assert!(err.to_string().contains("this triton build pins"), "{err}");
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
            err.to_string().contains("this triton build pins 0707"),
            "{err}"
        );
        pin_in_config(&ground, &fixture_genesis());
        let err = run_fixture(&series_a(), &Fake::fixture(), &ground)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("this triton build pins 0707"),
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
    async fn a_bad_flag_or_file_stops_before_any_network_read() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        pin_in_config(&ground, &fixture_genesis());
        type Edit = fn(&mut TrustArgs);
        let cases: [(&str, Edit); 5] = [
            ("https://", |a| {
                a.url = Some("http://kbs-a.ontriton.io".into())
            }),
            ("--release", |a| a.releases = vec!["v0.1.0".into()]),
            ("read ", |a| {
                a.revocations = Some("/nonexistent/revocations.json".into())
            }),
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
        // A revocations file that does not parse stops the run too.
        let bad = dir.path().join("revocations.json");
        std::fs::write(&bad, r#"{"version":1,"revoked":["v1"]}"#).unwrap();
        let mut args = series_a();
        args.revocations = Some(bad);
        let net = Fake::fixture();
        assert!(run_fixture(&args, &net, &ground).await.is_err());
        assert!(net.calls().is_empty());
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
            approval: signature.to_bytes().to_vec(),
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
}
