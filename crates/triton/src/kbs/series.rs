//! Which KBS series a command talks to. The label comes from `--series`, then `kbs_series` in
//! the config file, then the pointer page. It only selects a host name of the compiled template:
//! the label is bound in the genesis record, and the trust is the pin on the genesis hash.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use serde::Deserialize;
use triton_attest::genesis::parse_pin;
use triton_attest::series::{HOST_TEMPLATE, check_host, check_label, host_name};

/// The pointer page: plain WebPKI HTTPS, no KBS. It answers `{"series":"<label>"}`.
pub const POINTER_URL: &str = "https://kbs.ontriton.io/.well-known/triton-kbs/series";
const MAX_POINTER_LEN: usize = 1024;
const POINTER_TIMEOUT: Duration = Duration::from_secs(10);
/// The series that a single `kbs_genesis = "<hash>"` line in the config file pins.
const SINGLE_PIN_SERIES: &str = "a";
/// The compiled-in pins, as (series, genesis hash). Empty until a production genesis runs.
pub const DEFAULT_PINS: &[(&str, &str)] = &[];

/// Where the series label of a command came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Flag,
    Config,
    Pointer,
}

/// The KBS that a command talks to: the URL, and the series label if one was selected.
/// With an explicit URL and no label the series is the one in the verified genesis record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub url: String,
    pub series: Option<(String, Source)>,
}

/// `https://kbs-<label>.ontriton.io` from the compiled template.
pub fn url_of(label: &str) -> anyhow::Result<String> {
    Ok(format!("https://{}", host_name(HOST_TEMPLATE, label)?))
}

/// The target without the pointer: `Some` when the flags or the config file settle it.
/// An explicit URL wins over `kbs_series` of the config file and skips the pointer.
pub fn local(
    series: Option<&str>,
    url: Option<&str>,
    config: Option<&str>,
) -> anyhow::Result<Option<Target>> {
    let flag = series.filter(|s| !s.is_empty());
    if let Some(label) = flag {
        check_label(label).context("--series")?;
    }
    if let Some(url) = url.filter(|u| !u.is_empty()) {
        let url = super::verify::check_url(url)?;
        let series = flag.map(|l| (l.to_owned(), Source::Flag));
        return Ok(Some(Target { url, series }));
    }
    let picked = match (flag, config) {
        (Some(label), _) => (label, Source::Flag),
        (None, Some(label)) => {
            check_label(label).context("kbs_series in the config file")?;
            (label, Source::Config)
        }
        (None, None) => return Ok(None),
    };
    Ok(Some(Target {
        url: url_of(picked.0)?,
        series: Some((picked.0.to_owned(), picked.1)),
    }))
}

/// The target that the pointer page selects. The page gives a label and nothing else.
pub async fn from_pointer() -> anyhow::Result<Target> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .timeout(POINTER_TIMEOUT)
        .build()?;
    let label = pointer(&client, POINTER_URL).await.with_context(|| {
        format!("no KBS series: pass --series, or set kbs_series in the config file. The pointer {POINTER_URL} gave none")
    })?;
    eprintln!("triton: the pointer {POINTER_URL} selects KBS series {label}");
    Ok(Target {
        url: url_of(&label)?,
        series: Some((label, Source::Pointer)),
    })
}

/// The pointer answer. Other fields are ignored, so a URL in it has no effect.
#[derive(Deserialize)]
struct Pointer {
    series: String,
}

/// GETs the pointer page once and returns its label. It follows no redirect and reads at
/// most [`MAX_POINTER_LEN`] bytes of an `application/json` answer.
async fn pointer(client: &reqwest::Client, url: &str) -> anyhow::Result<String> {
    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let status = response.status();
    ensure!(status == reqwest::StatusCode::OK, "GET {url}: {status}");
    let kind = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_ascii_lowercase());
    ensure!(
        kind.as_deref() == Some("application/json"),
        "GET {url}: the answer is not application/json"
    );
    let body = super::http::read_bounded(response, MAX_POINTER_LEN)
        .await
        .with_context(|| format!("GET {url}"))?;
    let answer: Pointer =
        serde_json::from_slice(&body).with_context(|| format!("GET {url}: parse the answer"))?;
    check_label(&answer.series).with_context(|| format!("GET {url}"))?;
    Ok(answer.series)
}

/// Checks the verified genesis record against the target: the record names the selected
/// series, and the host of the URL is the host of the record's series.
pub fn check_target(target: &Target, record_series: &str) -> anyhow::Result<()> {
    if let Some((label, _)) = &target.series {
        ensure!(
            label == record_series,
            "the KBS at {} holds series {record_series}, not the selected series {label}",
            target.url
        );
    }
    let parsed =
        reqwest::Url::parse(&target.url).with_context(|| format!("parse {}", target.url))?;
    let host = parsed.host_str().unwrap_or_default();
    check_host(HOST_TEMPLATE, record_series, host).with_context(|| {
        format!(
            "the KBS at {} holds series {record_series}, which this host does not serve",
            target.url
        )
    })
}

/// `kbs_genesis` in the config file: a table of genesis hashes by series label, or one hash,
/// which pins series `a`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum Pins {
    One(String),
    BySeries(BTreeMap<String, String>),
}

impl Pins {
    /// The pinned hash of `series`, as written in the file.
    pub fn get(&self, series: &str) -> Option<&str> {
        match self {
            Self::One(hash) if series == SINGLE_PIN_SERIES => Some(hash),
            Self::One(_) => None,
            Self::BySeries(pins) => pins.get(series).map(String::as_str),
        }
    }
}

/// The pin of `series`: the flag or `TRITON_KBS_GENESIS`, then the config file, then the
/// compiled-in pin. The flag pins the series of this command.
pub fn resolve_pin(
    flag: Option<&str>,
    file: Option<&Pins>,
    path: &Path,
    series: &str,
) -> anyhow::Result<Option<[u8; 64]>> {
    if let Some(p) = flag.filter(|g| !g.is_empty()) {
        return Ok(Some(parse_pin(p).context("--genesis")?));
    }
    if let Some(p) = file.and_then(|f| f.get(series)) {
        return Ok(Some(parse_pin(p).with_context(|| {
            format!("kbs_genesis of series {series} in {}", path.display())
        })?));
    }
    match DEFAULT_PINS.iter().find(|(label, _)| *label == series) {
        Some((_, pin)) => Ok(Some(parse_pin(pin)?)),
        None => Ok(None),
    }
}

/// The lines that pin `genesis` for `series` in the config file.
pub fn pin_lines(series: &str, genesis: &str) -> String {
    format!("[kbs_genesis]\n{series} = \"{genesis}\"")
}

/// Adds the pin of `series` to the config file and creates the file with mode 0600 if needed.
/// It holds an exclusive lock and re-reads the pins first, so concurrent first runs never write
/// two pins of one series. Another pinned genesis is an error; the same one is left as it is.
pub fn save_pin(path: &Path, series: &str, genesis: &str) -> anyhow::Result<()> {
    use std::io::Write as _;
    check_label(series)?;
    parse_pin(genesis)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    file.lock()
        .with_context(|| format!("lock {}", path.display()))?;
    let pins = crate::machine::config::load(path)?.kbs_genesis;
    match pins.as_ref().and_then(|p| p.get(series)) {
        Some(p) if p == genesis => return Ok(()),
        Some(p) => bail!(
            "{} already pins the genesis {p} for KBS series {series}, not {genesis}: this KBS \
             is another series",
            path.display()
        ),
        None => {}
    }
    // The pins table is the only table of the file, so a line at the end joins it.
    let addition = match pins {
        None => format!("\n{}\n", pin_lines(series, genesis)),
        Some(_) => format!("\n{series} = \"{genesis}\"\n"),
    };
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let saved = toml::from_str::<crate::machine::config::File>(&format!("{text}{addition}"))
        .ok()
        .and_then(|f| f.kbs_genesis)
        .is_some_and(|p| p.get(series) == Some(genesis));
    ensure!(
        saved,
        "cannot add the pin to kbs_genesis in {} as it is written. Add these lines by hand:\n{}",
        path.display(),
        pin_lines(series, genesis)
    );
    file.write_all(addition.as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| format!("write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::config;
    use axum::http::{StatusCode, header};
    use axum::routing::get;

    const JSON: [(header::HeaderName, &str); 1] = [(header::CONTENT_TYPE, "application/json")];

    async fn serve(router: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{addr}")
    }

    fn client() -> reqwest::Client {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(POINTER_TIMEOUT)
            .build()
            .unwrap()
    }

    fn target(label: &str, source: Source) -> Option<Target> {
        Some(Target {
            url: format!("https://kbs-{label}.ontriton.io"),
            series: Some((label.to_owned(), source)),
        })
    }

    #[test]
    fn the_series_comes_from_the_flag_then_the_config_then_the_pointer() {
        assert_eq!(
            local(Some("b"), None, Some("a")).unwrap(),
            target("b", Source::Flag)
        );
        assert_eq!(
            local(None, None, Some("a")).unwrap(),
            target("a", Source::Config)
        );
        assert_eq!(
            local(Some(""), None, Some("c3")).unwrap(),
            target("c3", Source::Config)
        );
        // Neither names a series: the caller asks the pointer. No label is compiled in.
        assert_eq!(local(None, None, None).unwrap(), None);
        assert_eq!(local(Some(""), Some(""), None).unwrap(), None);
        for bad in ["A", "kbs-a", "a.example.org", "a23456789", "a/b"] {
            assert!(local(Some(bad), None, None).is_err(), "{bad}");
            assert!(local(None, None, Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_explicit_url_skips_the_config_series_and_the_pointer() {
        let got = local(None, Some("https://kbs-b.ontriton.io:8443/"), Some("a")).unwrap();
        let want = Target {
            url: "https://kbs-b.ontriton.io:8443".into(),
            series: None,
        };
        assert_eq!(got, Some(want));
        let got = local(Some("b"), Some("https://kbs-b.ontriton.io"), None).unwrap();
        assert_eq!(got.unwrap().series, Some(("b".into(), Source::Flag)));
        assert!(local(None, Some("http://kbs-a.ontriton.io"), None).is_err());
    }

    #[tokio::test]
    async fn the_pointer_gives_a_label_and_nothing_else() {
        let router = axum::Router::new()
            .route("/a", get(|| async { (JSON, r#"{"series":"a"}"#) }))
            .route(
                "/url",
                get(|| async {
                    let body =
                        r#"{"series":"b2","url":"https://evil.example","host":"evil.example"}"#;
                    (
                        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
                        body,
                    )
                }),
            );
        let base = serve(router).await;
        let c = client();
        assert_eq!(pointer(&c, &format!("{base}/a")).await.unwrap(), "a");
        // Extra fields are ignored. The URL is always the compiled template with the label.
        let label = pointer(&c, &format!("{base}/url")).await.unwrap();
        assert_eq!(label, "b2");
        assert_eq!(url_of(&label).unwrap(), "https://kbs-b2.ontriton.io");
    }

    #[tokio::test]
    async fn a_bad_pointer_answer_is_refused() {
        let big = format!(
            r#"{{"series":"a","pad":"{}"}}"#,
            "x".repeat(MAX_POINTER_LEN)
        );
        let router = axum::Router::new()
            .route("/html", get(|| async { (JSON, "<html>a</html>") }))
            .route("/type", get(|| async { r#"{"series":"a"}"# }))
            .route("/big", get(move || async move { (JSON, big) }))
            .route("/none", get(|| async { (JSON, r#"{"label":"a"}"#) }))
            .route("/number", get(|| async { (JSON, r#"{"series":1}"#) }))
            .route("/upper", get(|| async { (JSON, r#"{"series":"A"}"#) }))
            .route(
                "/host",
                get(|| async { (JSON, r#"{"series":"a.evil.example"}"#) }),
            )
            .route("/path", get(|| async { (JSON, r#"{"series":"a/../b"}"#) }))
            .route(
                "/long",
                get(|| async { (JSON, r#"{"series":"a23456789"}"#) }),
            )
            .route(
                "/error",
                get(|| async { (StatusCode::NOT_FOUND, JSON, r#"{"series":"a"}"#) }),
            )
            .route("/good", get(|| async { (JSON, r#"{"series":"a"}"#) }))
            .route(
                "/redirect",
                get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/good")]) }),
            );
        let base = serve(router).await;
        let c = client();
        pointer(&c, &format!("{base}/good")).await.unwrap();
        for path in [
            "/html",
            "/type",
            "/big",
            "/none",
            "/number",
            "/upper",
            "/host",
            "/path",
            "/long",
            "/error",
            "/redirect",
            "/missing",
        ] {
            let got = pointer(&c, &format!("{base}{path}")).await;
            assert!(got.is_err(), "{path}: {got:?}");
        }
        let err = pointer(&c, &format!("{base}/redirect")).await.unwrap_err();
        assert!(format!("{err:#}").contains("302"), "{err:#}");
        let err = pointer(&c, &format!("{base}/big")).await.unwrap_err();
        assert!(format!("{err:#}").contains("more than 1024"), "{err:#}");
    }

    #[test]
    fn each_series_has_its_own_pin() {
        let p = Path::new("/x");
        let (a, b) = (hex::encode([0xaa; 64]), hex::encode([0xbb; 64]));
        let file: config::File =
            toml::from_str(&format!("[kbs_genesis]\na = \"{a}\"\nb = \"{b}\"\n")).unwrap();
        let pins = file.kbs_genesis.as_ref();
        assert_eq!(resolve_pin(None, pins, p, "a").unwrap(), Some([0xaa; 64]));
        assert_eq!(resolve_pin(None, pins, p, "b").unwrap(), Some([0xbb; 64]));
        // A series without a pin has none: the pin of another series never stands in.
        assert_eq!(resolve_pin(None, pins, p, "c").unwrap(), None);
        assert_eq!(resolve_pin(None, None, p, "a").unwrap(), None);
        // The flag pins the series of the command.
        assert_eq!(
            resolve_pin(Some(&b), pins, p, "a").unwrap(),
            Some([0xbb; 64])
        );
        assert_eq!(
            resolve_pin(Some(""), pins, p, "a").unwrap(),
            Some([0xaa; 64])
        );
        assert!(resolve_pin(Some("short"), None, p, "a").is_err());
        let bad: config::File = toml::from_str("[kbs_genesis]\na = \"short\"\n").unwrap();
        assert!(resolve_pin(None, bad.kbs_genesis.as_ref(), p, "a").is_err());
    }

    #[test]
    fn a_single_pin_line_pins_series_a() {
        let a = hex::encode([0xaa; 64]);
        let file: config::File = toml::from_str(&format!("kbs_genesis = \"{a}\"\n")).unwrap();
        let pins = file.kbs_genesis.as_ref();
        let p = Path::new("/x");
        assert_eq!(resolve_pin(None, pins, p, "a").unwrap(), Some([0xaa; 64]));
        assert_eq!(resolve_pin(None, pins, p, "b").unwrap(), None);
    }

    #[test]
    fn a_saved_pin_loads_for_its_series_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("triton").join("config.toml");
        let (a, b) = (hex::encode([0xab; 64]), hex::encode([0xcd; 64]));
        save_pin(&path, "a", &a).unwrap();
        let pins = config::load(&path).unwrap().kbs_genesis.unwrap();
        assert_eq!((pins.get("a"), pins.get("b")), (Some(a.as_str()), None));
        assert!(save_pin(&path, "a", "short").is_err());
        assert!(save_pin(&path, "A", &a).is_err());
        // The same pin again writes nothing; another pin of the series fails.
        let before = std::fs::read(&path).unwrap();
        save_pin(&path, "a", &a).unwrap();
        let err = save_pin(&path, "a", &b).unwrap_err();
        assert!(err.to_string().contains("another series"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        // Another series gets its own pin beside the first.
        save_pin(&path, "b", &b).unwrap();
        let pins = config::load(&path).unwrap().kbs_genesis.unwrap();
        assert_eq!(
            (pins.get("a"), pins.get("b")),
            (Some(a.as_str()), Some(b.as_str()))
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
    }

    #[test]
    fn a_single_pin_line_takes_no_second_series() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let (a, b) = (hex::encode([0xab; 64]), hex::encode([0xcd; 64]));
        let text = format!("token = \"t\"\nkbs_genesis = \"{a}\"\n");
        std::fs::write(&path, &text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        save_pin(&path, "a", &a).unwrap();
        assert!(save_pin(&path, "a", &b).is_err());
        let err = save_pin(&path, "b", &b).unwrap_err();
        assert!(err.to_string().contains("by hand"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    #[test]
    fn concurrent_first_runs_write_one_pin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("triton").join("config.toml");
        let pins: Vec<String> = (0..8u8)
            .map(|i| hex::encode([if i % 2 == 0 { 0xab } else { 0xcd }; 64]))
            .collect();
        let results: Vec<bool> = std::thread::scope(|scope| {
            let handles: Vec<_> = pins
                .iter()
                .map(|pin| scope.spawn(|| save_pin(&path, "a", pin).is_ok()))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let saved = config::load(&path).unwrap().kbs_genesis.unwrap();
        let saved = saved.get("a").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches("kbs_genesis").count(), 1, "{text}");
        // Only the runs with the saved pin succeed.
        for (pin, ok) in pins.iter().zip(results) {
            assert_eq!(ok, pin == saved, "{pin}");
        }
    }
}
