//! AMD KDS: the VCEK and `cert_chain` URLs and a small HTTPS client. The client speaks HTTPS
//! only, never follows a redirect, bounds the body and retries with backoff, honouring 429 and
//! `Retry-After`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty};
use hyper::StatusCode;
use hyper::header::{CONTENT_LENGTH, HOST, LOCATION, RETRY_AFTER, USER_AGENT};
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use triton_attest::{Product, Tcb};

use crate::{Error, Result, err, log};

pub use triton_attest::genesis::KDS;

/// The largest response body the client reads. A VCEK or `cert_chain` is a few KiB.
pub const MAX_BODY: usize = 64 * 1024;
/// The time for one request: connect, TLS, headers and body.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The KDS VCEK URL, in the same form as `triton_attest::genesis::kds_vcek_urls`.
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

/// An `https://host[:port]/path` URL. Any other scheme fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Url {
    pub fn parse(url: &str) -> Result<Self> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| err!("{url}: only https URLs are allowed"))?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().map_err(|_| err!("{url}: bad port"))?),
            None => (authority, 443),
        };
        let host_ok = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        let path_ok = path.bytes().all(|b| b.is_ascii_graphic());
        if !host_ok || !path_ok {
            return Err(err!("{url}: bad host or path"));
        }
        Ok(Self {
            host: host.into(),
            port,
            path: path.into(),
        })
    }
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

/// Sends one GET over `io` and reads at most `limit` body bytes.
pub async fn get_on<IO>(io: IO, url: &Url, limit: usize) -> Outcome
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = match hyper::client::conn::http1::handshake(TokioIo::new(io)).await {
        Ok(pair) => pair,
        Err(e) => return retry(format!("HTTP handshake: {e}"), None),
    };
    let conn = tokio::spawn(conn);
    let host = if url.port == 443 {
        url.host.clone()
    } else {
        format!("{}:{}", url.host, url.port)
    };
    let request = hyper::Request::get(&url.path)
        .header(HOST, host)
        .header(USER_AGENT, "triton-kbs-launch")
        .body(Empty::<Bytes>::new())
        .expect("a valid request");
    let outcome = async {
        let response = match sender.send_request(request).await {
            Ok(r) => r,
            Err(e) => return retry(format!("request: {e}"), None),
        };
        let status = response.status();
        let headers = response.headers();
        let after = headers
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| parse_retry_after(v, std::time::SystemTime::now()));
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
        let declared = headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared.is_some_and(|n| n > limit as u64) {
            return Outcome::Fail(format!(
                "body of {} bytes is over {limit}",
                declared.unwrap()
            ));
        }
        let mut body = response.into_body();
        let mut out = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = match frame {
                Ok(f) => f,
                Err(e) => return retry(format!("body: {e}"), None),
            };
            if let Some(data) = frame.data_ref() {
                if out.len() + data.len() > limit {
                    return Outcome::Fail(format!("body is over {limit} bytes"));
                }
                out.extend_from_slice(data);
            }
        }
        Outcome::Body(out)
    }
    .await;
    conn.abort();
    outcome
}

fn retry(why: String, after: Option<Duration>) -> Outcome {
    Outcome::Retry { why, after }
}

/// `Retry-After` as delta-seconds or as an IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`).
/// A date in the past gives zero. Other forms give `None`.
pub fn parse_retry_after(value: &str, now: std::time::SystemTime) -> Option<Duration> {
    let value = value.trim();
    if let Ok(secs) = value.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let at = http_date(value)?;
    let now = now.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    Some(Duration::from_secs(at.saturating_sub(now)))
}

/// Seconds since the epoch for an IMF-fixdate.
fn http_date(s: &str) -> Option<u64> {
    let w: Vec<&str> = s.split(' ').collect();
    if w.len() != 6 || !w[0].ends_with(',') || w[5] != "GMT" {
        return None;
    }
    let day: u64 = w[1].parse().ok()?;
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = months.iter().position(|m| *m == w[2])? as u64 + 1;
    let year: u64 = w[3].parse().ok()?;
    let t: Vec<u64> = w[4]
        .split(':')
        .map(|p| p.parse().ok())
        .collect::<Option<_>>()?;
    if t.len() != 3
        || !(1..=31).contains(&day)
        || year < 1970
        || t[0] > 23
        || t[1] > 59
        || t[2] > 60
    {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm), March-based years.
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + t[0] * 3600 + t[1] * 60 + t[2])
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
            None => Ok(self.base.saturating_mul(1 << (n - 1).min(16)).min(self.max)),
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

/// The HTTPS client: rustls with the CA bundle, HTTP/1.1, no redirects.
#[derive(Clone)]
pub struct Client {
    tls: tokio_rustls::TlsConnector,
    backoff: Backoff,
}

impl Client {
    /// A client that trusts the CA bundle at `$SSL_CERT_FILE` or a common system path.
    pub fn new() -> Result<Self> {
        let path = ca_bundle()?;
        let mut roots = rustls::RootCertStore::empty();
        let certs = CertificateDer::pem_file_iter(&path)
            .map_err(|e| err!("CA bundle {}: {e}", path.display()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| err!("CA bundle {}: {e}", path.display()))?;
        let (added, _) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err(err!("CA bundle {} holds no certificate", path.display()));
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| err!("TLS config: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            tls: Arc::new(config).into(),
            backoff: Backoff::KDS,
        })
    }

    async fn once(&self, url: &Url) -> Outcome {
        let work = async {
            let tcp = match tokio::net::TcpStream::connect((url.host.as_str(), url.port)).await {
                Ok(s) => s,
                Err(e) => return retry(format!("connect: {e}"), None),
            };
            let name = match ServerName::try_from(url.host.clone()) {
                Ok(n) => n,
                Err(e) => return Outcome::Fail(format!("server name: {e}")),
            };
            let tls = match self.tls.connect(name, tcp).await {
                Ok(s) => s,
                Err(e) => return retry(format!("TLS: {e}"), None),
            };
            get_on(tls, url, MAX_BODY).await
        };
        tokio::time::timeout(REQUEST_TIMEOUT, work)
            .await
            .unwrap_or_else(|_| retry(format!("no answer in {REQUEST_TIMEOUT:?}"), None))
    }
}

impl Fetch for Client {
    async fn get(&self, url: &str) -> Result<Vec<u8>> {
        let parsed = Url::parse(url)?;
        retrying(url, self.backoff, || self.once(&parsed)).await
    }
}

fn ca_bundle() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("SSL_CERT_FILE") {
        return Ok(path.into());
    }
    [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/certs/ca-bundle.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ]
    .into_iter()
    .map(Path::new)
    .find(|p| p.exists())
    .map(Path::to_owned)
    .ok_or_else(|| err!("no CA bundle: set SSL_CERT_FILE"))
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
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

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
        let u = Url::parse("https://kdsintf.amd.com/vcek/v1/Milan/cert_chain").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("kdsintf.amd.com", 443));
        assert_eq!(u.path, "/vcek/v1/Milan/cert_chain");
        assert_eq!(Url::parse("https://h:8443").unwrap().port, 8443);
        for bad in [
            "http://kdsintf.amd.com/x",
            "HTTPS://kdsintf.amd.com/x",
            "ftp://h/x",
            "https:///x",
            "https://h x/y",
            "https://h/a b",
            "https://user@h/x",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad}");
        }
    }

    /// Serves one canned HTTP answer on an in-memory stream and returns what the client got.
    async fn serve(answer: &'static [u8], limit: usize) -> Outcome {
        let (client, mut server) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(async move {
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
            server.shutdown().await.unwrap();
            String::from_utf8(got).unwrap()
        });
        let url = Url::parse("https://kdsintf.amd.com/vcek/v1/Milan/cert_chain").unwrap();
        let out = get_on(client, &url, limit).await;
        let request = task.await.unwrap();
        assert!(
            request.starts_with("GET /vcek/v1/Milan/cert_chain HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(request.to_lowercase().contains("host: kdsintf.amd.com\r\n"));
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
        let now = std::time::UNIX_EPOCH + Duration::from_secs(1_445_412_480); // Wed, 21 Oct 2015 07:28:00 GMT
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
            parse_retry_after("Sun, 29 Feb 2032 00:00:00 GMT", std::time::UNIX_EPOCH),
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
