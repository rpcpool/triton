//! Which KBS series a command talks to. The label comes from `--series`, then `kbs_series` in
//! the config file, then the trust document. It only selects a host name of the compiled template:
//! the label is bound in the genesis record, and the trust is the pin on the genesis hash.

use std::time::Duration;

use anyhow::{Context as _, ensure};
use serde::Deserialize;
use triton_attest::series::{check_host, check_label, host_name};

use super::domain::OFFICIAL;

/// The largest trust document that the CLI reads.
pub(super) const MAX_TRUST_LEN: usize = 64 * 1024;
const TRUST_TIMEOUT: Duration = Duration::from_secs(10);

/// Where the series label of a command came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Flag,
    Config,
    TrustDocument,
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
    Ok(format!(
        "https://{}",
        host_name(OFFICIAL.host_template, label)?
    ))
}

/// The target without the trust document: `Some` when the flags or the config file settle it.
/// An explicit URL wins over `kbs_series` of the config file and skips the trust document.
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

/// The target of the label that the trust document hints at. The label only selects a host.
pub fn hinted(label: String, url: &str) -> anyhow::Result<Target> {
    eprintln!("triton: the trust document {url} selects KBS series {label}");
    Ok(Target {
        url: url_of(&label)?,
        series: Some((label, Source::TrustDocument)),
    })
}

/// The message of a run that no flag, config file or hint gives a series.
pub const NO_SERIES: &str = "no KBS series: pass --series, or set kbs_series in the config file. The trust document gave none";

/// The body of the trust document at `url`, read once. It is plain WebPKI HTTPS, no KBS.
pub async fn trust_document(url: &str) -> anyhow::Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .timeout(TRUST_TIMEOUT)
        .build()?;
    body(&client, url, MAX_TRUST_LEN).await
}

/// The body of the pod template file at `url`, at most `limit` bytes. The caller checks its hash.
pub async fn pod_template(url: &str, limit: usize) -> anyhow::Result<Vec<u8>> {
    ensure!(url.starts_with("https://"), "{url} is not an https:// URL");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .timeout(TRUST_TIMEOUT)
        .build()?;
    body(&client, url, limit).await
}

/// The hint of the trust document. Other fields are ignored, so a URL in it has no effect.
#[derive(Deserialize)]
struct Hint {
    series: String,
}

/// The label of the hint in a trust document body.
pub fn hint_of(body: &[u8]) -> anyhow::Result<String> {
    let answer: Hint = serde_json::from_slice(body).context("parse the trust document")?;
    check_label(&answer.series).context("the series of the trust document")?;
    Ok(answer.series)
}

/// GETs `url` once. It follows no redirect and reads at most `limit` bytes of an
/// `application/json` answer.
async fn body(client: &reqwest::Client, url: &str, limit: usize) -> anyhow::Result<Vec<u8>> {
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
    super::http::read_bounded(response, limit)
        .await
        .with_context(|| format!("GET {url}"))
}

#[cfg(test)]
async fn hint(client: &reqwest::Client, url: &str) -> anyhow::Result<String> {
    hint_of(&body(client, url, MAX_TRUST_LEN).await?).with_context(|| format!("GET {url}"))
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
    check_host(OFFICIAL.host_template, record_series, host).with_context(|| {
        format!(
            "the KBS at {} holds series {record_series}, which this host does not serve",
            target.url
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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
            .timeout(TRUST_TIMEOUT)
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
    fn the_series_comes_from_the_flag_then_the_config_then_the_trust_document() {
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
        // Neither names a series: the caller reads the trust document. No label is compiled in.
        assert_eq!(local(None, None, None).unwrap(), None);
        assert_eq!(local(Some(""), Some(""), None).unwrap(), None);
        for bad in ["A", "kbs-a", "a.example.org", "a23456789", "a/b"] {
            assert!(local(Some(bad), None, None).is_err(), "{bad}");
            assert!(local(None, None, Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_explicit_url_skips_the_config_series_and_the_trust_document() {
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
    async fn the_trust_document_hint_gives_a_label_and_nothing_else() {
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
        assert_eq!(hint(&c, &format!("{base}/a")).await.unwrap(), "a");
        // Extra fields are ignored. The URL is always the compiled template with the label.
        let label = hint(&c, &format!("{base}/url")).await.unwrap();
        assert_eq!(label, "b2");
        assert_eq!(url_of(&label).unwrap(), "https://kbs-b2.ontriton.io");
        // The document is not a KBS: its host is no host of the series template.
        assert!(check_host(OFFICIAL.host_template, "a", OFFICIAL.name).is_err());
    }

    #[tokio::test]
    async fn the_trust_document_may_hold_more_than_the_hint() {
        // Fields beside the hint, of any JSON type, and a document near the size limit.
        let pad = "x".repeat(MAX_TRUST_LEN - 200);
        let body = format!(
            r#"{{"signed":{{"seq":7,"pins":{{"a":"00"}}}},"signature":["{pad}"],"series":"c3","v":null}}"#
        );
        assert!(body.len() > 60 * 1024 && body.len() <= MAX_TRUST_LEN);
        let router = axum::Router::new().route("/doc", get(move || async move { (JSON, body) }));
        let base = serve(router).await;
        assert_eq!(hint(&client(), &format!("{base}/doc")).await.unwrap(), "c3");
    }

    #[tokio::test]
    async fn a_bad_trust_document_is_refused() {
        let big = format!(r#"{{"series":"a","pad":"{}"}}"#, "x".repeat(MAX_TRUST_LEN));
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
        hint(&c, &format!("{base}/good")).await.unwrap();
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
            let got = hint(&c, &format!("{base}{path}")).await;
            assert!(got.is_err(), "{path}: {got:?}");
        }
        let err = hint(&c, &format!("{base}/redirect")).await.unwrap_err();
        assert!(format!("{err:#}").contains("302"), "{err:#}");
        let err = hint(&c, &format!("{base}/big")).await.unwrap_err();
        assert!(format!("{err:#}").contains("more than 65536"), "{err:#}");
    }
}
