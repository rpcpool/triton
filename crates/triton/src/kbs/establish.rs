//! The order of a KBS verification: which network reads run, and what each one may depend on.
//! The signed trust document approves the releases and pins the genesis. Nothing is stored.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context as _, ensure};
use triton_attest::release::Measurements;
use triton_attest::trust::{ApprovalKey, Signed};
use triton_attest::{Cpu, GenesisDoc, Product, Roots, Tcb};
use triton_release::sigstore::TrustedRoot;

use super::trust::Trusted;
use super::verify::{self, Checked, Policy, Session, Stage, TrustArgs};
use super::{domain, release, series, trust};
use crate::machine::config;

/// The network reads of a verification.
pub(super) trait Net {
    /// The body of the trust document at `url`.
    async fn trust_document(&self, url: &str) -> anyhow::Result<Vec<u8>>;
    /// The genesis doc, the evidence and the leaves of the KBS at `url`.
    async fn session(&self, url: &str) -> anyhow::Result<Session>;
    /// The signed files of the release `tag`, verified.
    async fn release(&self, tag: &str) -> anyhow::Result<Measurements>;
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

    async fn release(&self, tag: &str) -> anyhow::Result<Measurements> {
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
}

/// What a verification stands on besides the flags: the compiled defaults and the config file.
pub(super) struct Ground {
    pub roots: Roots,
    pub floor: fn(Product, Option<Cpu>) -> Tcb,
    /// The URL and the key of the trust document, and the time.
    pub trust_url: String,
    pub trust_key: ApprovalKey,
    pub now: u64,
    pub config: PathBuf,
}

impl Ground {
    pub fn compiled() -> anyhow::Result<Self> {
        Ok(Self {
            roots: Roots::pinned()?,
            floor: triton_attest::tcb::floor,
            trust_url: domain::OFFICIAL.trust_url()?,
            trust_key: ApprovalKey::compiled()?,
            now: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs(),
            config: config::path()?,
        })
    }
}

/// Runs every check against the KBS of the resolved series.
pub(super) async fn run(
    args: &TrustArgs,
    net: &impl Net,
    ground: &Ground,
    advance: &mut impl FnMut(Stage),
) -> anyhow::Result<Checked> {
    Ok(run_trusted(args, net, ground, advance).await?.0)
}

/// [`run`], with the trust document that it read.
pub(super) async fn run_trusted(
    args: &TrustArgs,
    net: &impl Net,
    ground: &Ground,
    advance: &mut impl FnMut(Stage),
) -> anyhow::Result<(Checked, Trusted)> {
    // An empty flag or environment value is an unset one.
    let url = args.url.as_deref().filter(|u| !u.is_empty());
    if let Some(url) = url {
        verify::check_url(url)?;
    }
    let file = config::load(&ground.config)?;
    let local = series::local(args.series.as_deref(), url, file.kbs_series.as_deref())?;
    advance(Stage::TrustDocument);
    let trust_url = ground.trust_url.as_str();
    let fetched = net.trust_document(trust_url).await;
    let trusted = trust::read(fetched, &ground.trust_key, trust_url, ground.now)?;
    advance(Stage::KbsTarget);
    let target = match local {
        Some(target) => target,
        None => {
            let label = trusted.hint.clone().with_context(|| series::NO_SERIES)?;
            series::hinted(label, trust_url)?
        }
    };
    let checked = verify_target(&target, &trusted.signed, net, ground, advance).await?;
    Ok((checked, trusted))
}

/// Verifies the live KBS of `series` as a client does that reads `signed` as the trust document.
/// The document tool runs it before the key holder signs.
pub(super) async fn run_unsigned(
    series: &str,
    signed: &Signed,
    net: &impl Net,
    ground: &Ground,
) -> anyhow::Result<Checked> {
    let target = series::local(Some(series), None, None)?.context("the series has no URL")?;
    verify_target(&target, signed, net, ground, &mut |_| {}).await
}

/// Runs every check against the KBS at `target` under the signed data `signed`.
async fn verify_target(
    target: &series::Target,
    signed: &Signed,
    net: &impl Net,
    ground: &Ground,
    advance: &mut impl FnMut(Stage),
) -> anyhow::Result<Checked> {
    advance(Stage::KbsSession);
    let session = net.session(&target.url).await?;
    advance(Stage::TlsHostname);
    verify::check_host(&target.url, &session.leaves)?;
    advance(Stage::Genesis);
    let doc = GenesisDoc::from_canonical_json(&session.genesis).context("parse the genesis doc")?;
    series::check_target(target, &doc.series)?;
    let genesis = hex::encode(doc.hash()?);
    let pin = signed.series.get(&doc.series);
    verify::check_pin(&doc.series, &genesis, pin, &ground.trust_url)?;
    let policy = Policy::of(signed, ground.floor, ground.now);
    let mut checked = verify::check(&session, &doc, &policy, &ground.roots, advance)?;
    advance(Stage::ReleaseAssets);
    for live in checked.live.iter().chain([&checked.evidence]) {
        check_release(live, net).await?;
    }
    checked.url = target.url.clone();
    checked.approval_key = ground.trust_key.id.clone();
    Ok(checked)
}

/// Checks that the release workflow signed files for the release that names this MEASUREMENT.
pub(super) async fn check_release(live: &verify::Live, net: &impl Net) -> anyhow::Result<()> {
    let tag = &live.release;
    let published = net.release(tag).await.with_context(|| {
        format!(
            "cannot verify the signed files of KBS release {tag}, which this KBS runs. They come \
             from https://github.com/{}/releases/tag/{tag}. Check that this computer reaches \
             github.com, then run the command again",
            release::REPOSITORY
        )
    })?;
    ensure!(
        published.measurements.contains(&live.build.measurement)
            && published.policy == live.build.policy,
        "the signed files of {tag} have another MEASUREMENT or policy than the trust document"
    );
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::path::Path;

    use triton_attest::{GuestPolicy, testing};

    use super::*;
    use crate::kbs::trust::tests::{NOW, URL, body, key, signed};
    use crate::kbs::verify::tests::{GENESIS, LEAF, session};

    pub(crate) const V1: &str = "kbs-v0.1.0";
    const KBS_A: &str = "https://kbs-a.ontriton.io";
    /// A genesis hash that no fixture has.
    const OTHER: &str = "0707070707070707070707070707070707070707070707070707070707070707\
                         0707070707070707070707070707070707070707070707070707070707070707";

    /// The verified files of a release with the MEASUREMENT of `byte`.
    pub(crate) fn published(byte: u8) -> Measurements {
        Measurements {
            measurements: vec![[byte; 48]],
            policy: GuestPolicy(0x30000),
        }
    }

    /// A network that serves one session and the given releases, and records every read.
    pub(crate) struct Fake {
        pub(crate) session: Session,
        pub(crate) releases: BTreeMap<String, Measurements>,
        /// The body of the trust document. None: the read fails.
        document: RefCell<Option<Vec<u8>>>,
        calls: RefCell<Vec<String>>,
        /// The KBS answers no more.
        pub(crate) down: Cell<bool>,
    }

    impl Fake {
        /// The fixture KBS of series a, its release and a trust document that names both.
        pub(crate) fn fixture() -> Self {
            Self {
                session: session(GENESIS, &[LEAF]),
                releases: BTreeMap::from([(V1.to_owned(), published(0x11))]),
                document: RefCell::new(Some(body(&good()))),
                calls: RefCell::default(),
                down: Cell::new(false),
            }
        }

        pub(crate) fn serve(&self, signed: &Signed) {
            self.document.replace(Some(body(signed)));
        }

        pub(crate) fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl Net for Fake {
        async fn trust_document(&self, url: &str) -> anyhow::Result<Vec<u8>> {
            assert_eq!(url, URL);
            self.calls.borrow_mut().push("trust document".into());
            self.document.borrow().clone().context("connection refused")
        }

        async fn session(&self, url: &str) -> anyhow::Result<Session> {
            self.calls.borrow_mut().push(format!("session {url}"));
            ensure!(!self.down.get(), "connection refused");
            Ok(self.session.clone())
        }

        async fn release(&self, tag: &str) -> anyhow::Result<Measurements> {
            self.calls.borrow_mut().push(format!("release {tag}"));
            self.releases.get(tag).cloned().context("404 Not Found")
        }
    }

    /// The test AMD chain and its TCB, the test approval key, and the config file in `dir`.
    pub(crate) fn ground(dir: &Path) -> Ground {
        Ground {
            roots: testing::roots(),
            floor: |_, _| testing::TCB,
            trust_url: URL.into(),
            trust_key: key(),
            now: NOW,
            config: dir.join("config.toml"),
        }
    }

    pub(crate) fn fixture_genesis() -> String {
        let doc = GenesisDoc::from_canonical_json(GENESIS).unwrap();
        hex::encode(doc.hash().unwrap())
    }

    /// The signed data that approves the fixture release and pins the fixture genesis.
    pub(crate) fn good() -> Signed {
        signed(&[(V1, 0x11)], "a", &fixture_genesis())
    }

    /// The flags of a run that names series a and nothing else.
    pub(crate) fn series_a() -> TrustArgs {
        TrustArgs {
            series: Some("a".into()),
            url: None,
            measurements: None,
        }
    }

    fn write_config(ground: &Ground, text: &str) {
        std::fs::write(&ground.config, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&ground.config, mode).unwrap();
        }
    }

    /// Runs `args` on `net`, and checks that the run left no file.
    async fn verify(args: &TrustArgs, net: &Fake) -> anyhow::Result<Checked> {
        let dir = tempfile::tempdir().unwrap();
        let checked = run(args, net, &ground(dir.path()), &mut |_| {}).await;
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        checked
    }

    async fn fails(args: &TrustArgs, net: &Fake, want: &str) {
        let err = format!("{:#}", verify(args, net).await.unwrap_err());
        assert!(err.contains(want), "{want}: {err}");
    }

    #[tokio::test]
    async fn the_stages_name_where_a_run_stops() {
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        let args = series_a();
        let mut net = Fake::fixture();
        let mut stages = Vec::new();
        run(&args, &net, &ground, &mut |s| stages.push(s))
            .await
            .unwrap();
        assert_eq!(
            stages,
            [
                Stage::TrustDocument,
                Stage::KbsTarget,
                Stage::KbsSession,
                Stage::TlsHostname,
                Stage::Genesis,
                Stage::LiveRaTls,
                Stage::FreshEvidence,
                Stage::GenesisCa,
                Stage::ReleaseAssets,
            ]
        );
        stages.clear();
        net.session.evidence.clear();
        assert!(
            run(&args, &net, &ground, &mut |s| stages.push(s))
                .await
                .is_err()
        );
        assert_eq!(stages.last(), Some(&Stage::FreshEvidence));
    }

    #[tokio::test]
    async fn the_signed_document_is_all_that_a_run_needs() {
        for args in [
            series_a(),
            // Empty flags or environment values count as unset, and the hint names the series.
            TrustArgs {
                series: None,
                url: Some(String::new()),
                measurements: None,
            },
        ] {
            let net = Fake::fixture();
            let checked = verify(&args, &net).await.unwrap();
            assert_eq!(
                (checked.url.as_str(), checked.series.as_str()),
                (KBS_A, "a")
            );
            assert_eq!(checked.approval_key, "test-only:v1");
            let calls = net.calls();
            assert_eq!(
                calls[..2],
                ["trust document".to_owned(), format!("session {KBS_A}")]
            );
            assert!(calls[2..].iter().all(|c| *c == format!("release {V1}")));
        }
    }

    #[tokio::test]
    async fn a_live_vm_runs_an_approved_release_with_the_same_signed_files() {
        let mut net = Fake::fixture();
        net.serve(&signed(&[("kbs-v0.2.0", 0x22)], "a", &fixture_genesis()));
        fails(&series_a(), &net, "not in the allowlist").await;
        net.serve(&good());
        net.releases.insert(V1.into(), published(0x22));
        fails(&series_a(), &net, "another MEASUREMENT or policy").await;
        net.releases.clear();
        fails(
            &series_a(),
            &net,
            "cannot verify the signed files of KBS release kbs-v0.1.0",
        )
        .await;
    }

    #[tokio::test]
    async fn the_genesis_is_the_pinned_one_of_the_selected_series() {
        let net = Fake::fixture();
        net.serve(&signed(&[(V1, 0x11)], "a", OTHER));
        fails(&series_a(), &net, "is not the pinned genesis 0707").await;
        net.serve(&signed(&[(V1, 0x11)], "b", &fixture_genesis()));
        fails(&series_a(), &net, "pins no genesis for KBS series a").await;
        // The leaf of the fixture names the host of series a.
        let mut args = series_a();
        args.series = Some("b".into());
        fails(&args, &net, "does not name").await;
    }

    #[tokio::test]
    async fn a_run_without_a_good_document_reads_no_kbs() {
        let mut expired = good();
        expired.not_after = NOW - 1;
        let mut forged = body(&good());
        let at = forged.len() / 2;
        forged[at] ^= 1;
        for (document, want) in [
            (None, "cannot read the trust document"),
            (Some(body(&expired)), "the document expired on"),
            (Some(forged), ""),
        ] {
            let net = Fake::fixture();
            net.document.replace(document);
            fails(&series_a(), &net, want).await;
            assert_eq!(net.calls(), ["trust document"]);
        }
    }

    #[tokio::test]
    async fn a_bad_flag_or_config_stops_before_any_network_read() {
        let mut http = series_a();
        http.url = Some("http://kbs-a.ontriton.io".into());
        let mut upper = series_a();
        upper.series = Some("A".into());
        let net = Fake::fixture();
        fails(&http, &net, "https://").await;
        fails(&upper, &net, "--series").await;
        let dir = tempfile::tempdir().unwrap();
        let ground = ground(dir.path());
        write_config(&ground, &format!("[kbs_genesis]\na = \"{OTHER}\"\n"));
        let err = run(&series_a(), &net, &ground, &mut |_| {}).await;
        let err = err.unwrap_err().to_string();
        assert!(err.ends_with("Remove kbs_genesis from the file"), "{err}");
        assert!(net.calls().is_empty());
        // The series can come from the config file.
        write_config(&ground, "kbs_series = \"a\"\n");
        let args = TrustArgs {
            series: None,
            ..series_a()
        };
        run(&args, &net, &ground, &mut |_| {}).await.unwrap();
    }

    #[tokio::test]
    async fn multi_series_document_requires_signed_default_or_explicit_series() {
        let mut multi = good();
        multi.series.insert("b".into(), OTHER.into());
        let net = Fake::fixture();
        net.serve(&multi);
        let no_series = TrustArgs {
            series: None,
            url: None,
            measurements: None,
        };
        fails(&no_series, &net, "no KBS series").await;

        // With signed default_series = "a", it succeeds without --series.
        net.serve(&multi.with_default_series("a".into()));
        let checked = verify(&no_series, &net).await.unwrap();
        assert_eq!(checked.series, "a");
    }
}
