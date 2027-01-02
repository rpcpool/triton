//! AMD KDS: the VCEK and `cert_chain` URLs and a small HTTPS client. The client speaks HTTPS
//! only, never follows a redirect, bounds the body and retries with backoff, honouring 429 and
//! `Retry-After`.

use std::time::{Duration, SystemTime};

use reqwest::StatusCode;
use reqwest::header::{LOCATION, RETRY_AFTER};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject as _;
use triton_attest::{Product, Tcb};

use crate::{Error, Result, err, log};

/// The AMD Key Distribution Service.
pub const KDS: &str = "https://kdsintf.amd.com";

/// The largest response body the client reads. A VCEK or `cert_chain` is a few KiB.
pub const MAX_BODY: usize = 64 * 1024;
/// The time for one request: connect, TLS, headers and body.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The KDS VCEK URL.
pub fn vcek_url(base: &str, product: Product, hw_id: &[u8], tcb: &Tcb) -> String {
    let mut url = format!(
        "{base}/vcek/v1/{product}/{}?blSPL={:02}&teeSPL={:02}&snpSPL={:02}&ucodeSPL={:02}",
        hex::encode(hw_id),
        tcb.bootloader,
        tcb.tee,
        tcb.snp,
        tcb.microcode
    );
    if let Some(fmc) = tcb.fmc {
        url.push_str(&format!("&fmcSPL={fmc:02}"));
    }
    url
}

pub fn chain_url(base: &str, product: Product) -> String {
    format!("{base}/vcek/v1/{product}/cert_chain")
}

/// Validates an `https://` URL with a host and no credentials.
pub fn check_https_url(url: &str) -> Result<reqwest::Url> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| err!("{url}: only https URLs are allowed"))?;
    if rest.starts_with('/') {
        return Err(err!("{url}: empty host"));
    }
    let parsed = reqwest::Url::parse(url).map_err(|e| err!("{url}: {e}"))?;
    if parsed.scheme() != "https"
        || parsed.host().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(err!("{url}: bad host or credentials"));
    }
    Ok(parsed)
}

/// What one request gave.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Body(Vec<u8>),
    /// A transient failure. `after` is the server's `Retry-After`.
    Retry {
        why: String,
        after: Option<Duration>,
    },
    Fail(String),
}

fn retry(why: String, after: Option<Duration>) -> Outcome {
    Outcome::Retry { why, after }
}

/// `Retry-After` as delta-seconds or an HTTP-date (RFC 9110).
/// A date in the past gives zero. Other forms give `None`.
pub fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if let Ok(secs) = value.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let at = httpdate::parse_http_date(value).ok()?;
    Some(at.duration_since(now).unwrap_or(Duration::ZERO))
}

/// Retry timing: `attempts` requests in all, exponential from `base` and at most `max`. A
/// server-directed wait is honoured in full up to `max_server`; a longer one fails the fetch.
#[derive(Debug, Clone, Copy)]
pub struct Backoff {
    pub attempts: u32,
    pub base: Duration,
    pub max: Duration,
    pub max_server: Duration,
}

impl Backoff {
    pub const KDS: Backoff = Backoff {
        attempts: 4,
        base: Duration::from_secs(2),
        max: Duration::from_secs(120),
        max_server: Duration::from_secs(900),
    };

    /// The wait after failed attempt `n` (from 1). `Retry-After` replaces the exponential wait.
    /// `Err` carries a server-directed wait longer than `max_server`.
    pub fn delay(&self, n: u32, after: Option<Duration>) -> Result<Duration, Duration> {
        match after {
            Some(wait) if wait > self.max_server => Err(wait),
            Some(wait) => Ok(wait),
            None => Ok(self
                .base
                .saturating_mul(1 << n.saturating_sub(1).min(16))
                .min(self.max)),
        }
    }
}

/// Runs `once` until it gives a body, a permanent failure, or `backoff.attempts` runs out.
pub async fn retrying<F, Fut>(what: &str, backoff: Backoff, mut once: F) -> Result<Vec<u8>>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Outcome>,
{
    for n in 1..=backoff.attempts {
        match once().await {
            Outcome::Body(body) => return Ok(body),
            Outcome::Fail(why) => return Err(err!("GET {what}: {why}")),
            Outcome::Retry { why, after } => {
                if n == backoff.attempts {
                    return Err(err!("GET {what}: {why}, after {n} attempts"));
                }
                let wait = backoff.delay(n, after).map_err(|w| {
                    err!(
                        "GET {what}: {why}; the server asks to wait {}s, more than {}s",
                        w.as_secs(),
                        backoff.max_server.as_secs()
                    )
                })?;
                log(format!(
                    "GET {what}: {why}; retry in {}s",
                    wait.as_secs_f32()
                ));
                tokio::time::sleep(wait).await;
            }
        }
    }
    Err(err!("GET {what}: no attempts"))
}

/// Fetches URLs for the certificate cache.
pub trait Fetch {
    fn get(&self, url: &str) -> impl Future<Output = Result<Vec<u8>>> + Send;
}

/// The HTTPS client: rustls with system roots (or `$SSL_CERT_FILE`), HTTP/1.1, no redirects.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    backoff: Backoff,
}

impl Client {
    /// A client that trusts `$SSL_CERT_FILE` if set, or the system CA bundle.
    pub fn new() -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent("triton-kbs-launch");
        if let Some(path) = std::env::var_os("SSL_CERT_FILE") {
            let pem = std::fs::read(&path)
                .map_err(|e| err!("CA bundle {}: {e}", std::path::Path::new(&path).display()))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|e| err!("CA bundle {}: {e}", std::path::Path::new(&path).display()))?;
            if certs.is_empty() {
                return Err(err!(
                    "CA bundle {} holds no certificate",
                    std::path::Path::new(&path).display()
                ));
            }
            builder = builder.tls_built_in_root_certs(false);
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        let http = builder.build().map_err(|e| err!("HTTP client: {e}"))?;
        Ok(Self {
            http,
            backoff: Backoff::KDS,
        })
    }

    async fn once(&self, url: &str, limit: usize) -> Outcome {
        let mut response = match self.http.get(url).send().await {
            Ok(r) => r,
            Err(e) => return retry(format!("request: {e}"), None),
        };
        let status = response.status();
        let headers = response.headers();
        let after = headers
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| parse_retry_after(v, SystemTime::now()));
        if status.is_redirection() {
            let to = headers
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("nowhere");
            return Outcome::Fail(format!("HTTP {status} redirect to {to} refused"));
        }
        if matches!(
            status,
            StatusCode::TOO_MANY_REQUESTS
                | StatusCode::INTERNAL_SERVER_ERROR
                | StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT
        ) {
            return retry(format!("HTTP {status}"), after);
        }
        if status != StatusCode::OK {
            return Outcome::Fail(format!("HTTP {status}"));
        }
        if let Some(n) = response.content_length()
            && n > limit as u64
        {
            return Outcome::Fail(format!("body of {n} bytes is over {limit}"));
        }
        let mut out = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if out.len() + chunk.len() > limit {
                        return Outcome::Fail(format!("body is over {limit} bytes"));
                    }
                    out.extend_from_slice(&chunk);
                }
                Ok(None) => return Outcome::Body(out),
                Err(e) => return retry(format!("body: {e}"), None),
            }
        }
    }
}

impl Fetch for Client {
    async fn get(&self, url: &str) -> Result<Vec<u8>> {
        let _ = check_https_url(url)?;
        retrying(url, self.backoff, || self.once(url, MAX_BODY)).await
    }
}

/// The DER of each certificate in a PEM text, in order.
pub fn pem_certs(pem: &[u8]) -> Result<Vec<Vec<u8>>> {
    CertificateDer::pem_slice_iter(pem)
        .map(|c| c.map(|c| c.to_vec()).map_err(|e| err!("PEM: {e}")))
        .collect()
}

impl From<Error> for Outcome {
    fn from(e: Error) -> Self {
        Outcome::Fail(e.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    const CHIP: [u8; 64] = {
        let mut c = [0u8; 64];
        let mut i = 0;
        while i < 64 {
            c[i] = i as u8 + 1;
            i += 1;
        }
        c
    };
    const MILAN_TCB: Tcb = Tcb {
        bootloader: 3,
        tee: 0,
        snp: 8,
        microcode: 115,
        fmc: None,
    };
    const TURIN_TCB: Tcb = Tcb {
        bootloader: 2,
        tee: 0,
        snp: 5,
        microcode: 9,
        fmc: Some(1),
    };

    #[test]
    fn milan_url() {
        assert_eq!(
            vcek_url(KDS, Product::Milan, &CHIP, &MILAN_TCB),
            format!(
                "https://kdsintf.amd.com/vcek/v1/Milan/{}?blSPL=03&teeSPL=00&snpSPL=08&ucodeSPL=115",
                hex::encode(CHIP)
            )
        );
        assert_eq!(
            chain_url(KDS, Product::Genoa),
            "https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain"
        );
    }

    #[test]
    fn turin_url_uses_eight_bytes_and_fmc() {
        assert_eq!(
            vcek_url(KDS, Product::Turin, &CHIP[..8], &TURIN_TCB),
            "https://kdsintf.amd.com/vcek/v1/Turin/0102030405060708?blSPL=02&teeSPL=00&snpSPL=05&ucodeSPL=09&fmcSPL=01"
        );
    }

    #[test]
    fn only_https_urls_parse() {
        let u = check_https_url("https://kdsintf.amd.com/vcek/v1/Milan/cert_chain").unwrap();
        assert_eq!(u.host_str(), Some("kdsintf.amd.com"));
        assert_eq!(u.path(), "/vcek/v1/Milan/cert_chain");
        assert_eq!(
            check_https_url("https://h:8443").unwrap().port(),
            Some(8443)
        );
        for bad in [
            "http://kdsintf.amd.com/x",
            "HTTPS://kdsintf.amd.com/x",
            "ftp://h/x",
            "https:///x",
            "https://h x/y",
            "https://user@h/x",
        ] {
            assert!(check_https_url(bad).is_err(), "{bad}");
        }
    }

    /// Serves one canned HTTP answer over loopback and returns what the client got.
    async fn serve(answer: &'static [u8], limit: usize) -> Outcome {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut server, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let mut got = Vec::new();
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = server.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            server.write_all(answer).await.unwrap();
            let _ = server.shutdown().await;
            String::from_utf8(got).unwrap()
        });
        let client = Client {
            http: reqwest::Client::builder()
                .http1_only()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(REQUEST_TIMEOUT)
                .user_agent("triton-kbs-launch")
                .build()
                .unwrap(),
            backoff: Backoff::KDS,
        };
        let url = format!("http://{addr}/vcek/v1/Milan/cert_chain");
        let out = client.once(&url, limit).await;
        let request = task.await.unwrap();
        assert!(
            request.starts_with("GET /vcek/v1/Milan/cert_chain HTTP/1.1\r\n"),
            "{request}"
        );
        out
    }

    #[tokio::test]
    async fn a_body_is_read() {
        let out = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", 64).await;
        assert_eq!(out, Outcome::Body(b"hello".to_vec()));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(serve(chunked, 64).await, Outcome::Body(b"abcde".to_vec()));
    }

    #[tokio::test]
    async fn redirects_are_refused() {
        for answer in [
            &b"HTTP/1.1 302 Found\r\nLocation: http://evil.example/x\r\nContent-Length: 0\r\n\r\n"[..],
            b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://kdsintf.amd.com/y\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /z\r\nContent-Length: 0\r\n\r\n",
        ] {
            match serve(answer, 64).await {
                Outcome::Fail(why) => assert!(why.contains("refused"), "{why}"),
                other => panic!("{other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn oversized_bodies_fail() {
        let declared = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", 10).await;
        assert!(
            matches!(declared, Outcome::Fail(ref w) if w.contains("over 10")),
            "{declared:?}"
        );
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n12345678\r\n8\r\n12345678\r\n0\r\n\r\n";
        let streamed = serve(chunked, 10).await;
        assert!(
            matches!(streamed, Outcome::Fail(ref w) if w.contains("over 10")),
            "{streamed:?}"
        );
    }

    #[tokio::test]
    async fn rate_limits_and_server_errors_retry() {
        let limited = serve(
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7\r\nContent-Length: 0\r\n\r\n",
            64,
        )
        .await;
        assert_eq!(
            limited,
            Outcome::Retry {
                why: "HTTP 429 Too Many Requests".into(),
                after: Some(Duration::from_secs(7))
            }
        );
        let busy = serve(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
            64,
        )
        .await;
        assert!(
            matches!(busy, Outcome::Retry { after: None, .. }),
            "{busy:?}"
        );
        let missing = serve(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", 64).await;
        assert_eq!(missing, Outcome::Fail("HTTP 404 Not Found".into()));
    }

    #[test]
    fn backoff_honours_retry_after_and_caps() {
        let b = Backoff {
            attempts: 4,
            base: Duration::from_secs(2),
            max: Duration::from_secs(60),
            max_server: Duration::from_secs(600),
        };
        let s = Duration::from_secs;
        assert_eq!(b.delay(0, None), Ok(s(2)));
        assert_eq!(b.delay(1, None), Ok(s(2)));
        assert_eq!(b.delay(3, None), Ok(s(8)));
        assert_eq!(b.delay(40, None), Ok(s(60)));
        // A server-directed wait is not capped to the local maximum.
        assert_eq!(b.delay(1, Some(s(30))), Ok(s(30)));
        assert_eq!(b.delay(1, Some(s(300))), Ok(s(300)));
        assert_eq!(b.delay(1, Some(s(3600))), Err(s(3600)));
    }

    #[test]
    fn retry_after_takes_seconds_and_dates() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_445_412_480); // Wed, 21 Oct 2015 07:28:00 GMT
        let s = Duration::from_secs;
        assert_eq!(parse_retry_after(" 12 ", now), Some(s(12)));
        assert_eq!(
            parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT", now),
            Some(s(0))
        );
        assert_eq!(
            parse_retry_after("Wed, 21 Oct 2015 07:30:30 GMT", now),
            Some(s(150))
        );
        assert_eq!(
            parse_retry_after("Thu, 22 Oct 2015 07:28:00 GMT", now),
            Some(s(86_400))
        );
        assert_eq!(
            parse_retry_after("Tue, 20 Oct 2015 07:28:00 GMT", now),
            Some(s(0))
        );
        assert_eq!(
            parse_retry_after("Sun, 29 Feb 2032 00:00:00 GMT", SystemTime::UNIX_EPOCH),
            Some(s(1_961_625_600))
        );
        for bad in [
            "soon",
            "Wed, 21 Oct 2015 07:28:00 UTC",
            "Wed, 21 Foo 2015 07:28:00 GMT",
            "-5",
        ] {
            assert_eq!(parse_retry_after(bad, now), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn a_long_server_wait_fails_instead_of_retrying_early() {
        let b = Backoff {
            attempts: 3,
            base: Duration::from_millis(1),
            max: Duration::from_millis(5),
            max_server: Duration::from_secs(1),
        };
        let calls = Mutex::new(0);
        let e = retrying("x", b, || async {
            *calls.lock().unwrap() += 1;
            retry("HTTP 429".into(), Some(Duration::from_secs(3600)))
        })
        .await
        .unwrap_err();
        assert!(e.0.contains("asks to wait 3600s"), "{e}");
        assert_eq!(*calls.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn retrying_stops_on_a_body_or_a_permanent_failure() {
        let b = Backoff {
            attempts: 3,
            base: Duration::from_millis(1),
            max: Duration::from_millis(5),
            max_server: Duration::from_secs(1),
        };
        let calls = Mutex::new(0);
        let body = retrying("x", b, || async {
            let mut n = calls.lock().unwrap();
            *n += 1;
            if *n < 3 {
                retry("busy".into(), Some(Duration::from_millis(1)))
            } else {
                Outcome::Body(vec![1])
            }
        })
        .await;
        assert_eq!(body.unwrap(), vec![1]);
        assert_eq!(*calls.lock().unwrap(), 3);

        *calls.lock().unwrap() = 0;
        let e = retrying("x", b, || async {
            *calls.lock().unwrap() += 1;
            retry("busy".into(), None)
        })
        .await
        .unwrap_err();
        assert!(e.0.contains("after 3 attempts"), "{e}");
        assert_eq!(*calls.lock().unwrap(), 3);

        *calls.lock().unwrap() = 0;
        let e = retrying("x", b, || async {
            *calls.lock().unwrap() += 1;
            Outcome::Fail("HTTP 302 redirect to x refused".into())
        })
        .await
        .unwrap_err();
        assert!(e.0.contains("refused"));
        assert_eq!(*calls.lock().unwrap(), 1);
    }

    #[test]
    fn pem_parsing() {
        let data =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/triton-attest/tests/data");
        let ask = std::fs::read(data.join("test-ask.pem")).unwrap();
        let ark = std::fs::read(data.join("test-ark.pem")).unwrap();
        let both = [ask.clone(), ark].concat();
        assert_eq!(pem_certs(&both).unwrap().len(), 2);
        assert_eq!(pem_certs(&ask).unwrap().len(), 1);
        assert!(pem_certs(b"-----BEGIN CERTIFICATE-----\nAAAA\n").is_err());
    }
}

#[cfg(test)]
mod live {
    use super::*;

    #[tokio::test]
    #[ignore = "needs HTTPS access to AMD KDS"]
    async fn the_kds_chains_are_the_pinned_roots() {
        let client = Client::new().unwrap();
        let roots = triton_attest::Roots::pinned().unwrap();
        for product in Product::ALL {
            let chain = pem_certs(&client.get(&chain_url(KDS, product)).await.unwrap()).unwrap();
            let (ark, ask) = roots.chain_der(product).unwrap();
            assert_eq!(chain, vec![ask, ark], "{product}");
        }
    }
}
