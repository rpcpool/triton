//! Bounded HTTP GETs with retries on transient errors.

use std::time::Duration;

use anyhow::{Context as _, bail, ensure};

const TRIES: u32 = 3;

fn transient(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

/// Sends a GET and retries connect errors, timeouts, 429 and 5xx answers. Other answers return.
pub async fn send_retry(client: &reqwest::Client, url: &str) -> anyhow::Result<reqwest::Response> {
    for attempt in 1..=TRIES {
        let err = match client.get(url).send().await {
            Ok(r) if transient(r.status()) => anyhow::anyhow!("GET {url}: {}", r.status()),
            Ok(r) => return Ok(r),
            Err(e) if e.is_timeout() || e.is_connect() || e.is_request() => {
                anyhow::Error::new(e).context(format!("GET {url}"))
            }
            Err(e) => return Err(e).with_context(|| format!("GET {url}")),
        };
        if attempt == TRIES {
            return Err(err);
        }
        let unit = if cfg!(test) { 10 } else { 1000 };
        tokio::time::sleep(Duration::from_millis(unit * 2u64.pow(attempt))).await;
    }
    unreachable!("the loop returns on its last try")
}

/// GETs `url` and reads at most `max` bytes of a successful answer.
pub async fn get_bounded(
    client: &reqwest::Client,
    url: &str,
    max: usize,
) -> anyhow::Result<Vec<u8>> {
    let response = send_retry(client, url).await?;
    if !response.status().is_success() {
        bail!("GET {url}: {}", response.status());
    }
    read_bounded(response, max)
        .await
        .with_context(|| format!("GET {url}"))
}

/// [`get_bounded`], with `None` for HTTP 404: the server has no such route.
pub async fn get_bounded_if_found(
    client: &reqwest::Client,
    url: &str,
    max: usize,
) -> anyhow::Result<Option<Vec<u8>>> {
    let response = send_retry(client, url).await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        bail!("GET {url}: {}", response.status());
    }
    let body = read_bounded(response, max).await;
    body.map(Some).with_context(|| format!("GET {url}"))
}

/// Reads a body of at most `max` bytes. It checks Content-Length first, then counts.
pub async fn read_bounded(mut response: reqwest::Response, max: usize) -> anyhow::Result<Vec<u8>> {
    if let Some(len) = response.content_length() {
        ensure!(
            len <= max as u64,
            "the answer is {len} bytes, more than {max}"
        );
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            body.len() + chunk.len() <= max,
            "the answer is more than {max} bytes"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    async fn serve(router: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn bodies_are_capped() {
        use axum::routing::get;
        let router = axum::Router::new()
            .route("/small", get(|| async { vec![1u8; 10] }))
            .route("/big", get(|| async { vec![1u8; 100] }))
            .route(
                "/stream",
                get(|| async {
                    let chunks = (0..10).map(|_| Ok::<_, std::io::Error>(vec![1u8; 10]));
                    axum::body::Body::from_stream(futures_util::stream::iter(chunks))
                }),
            );
        let base = serve(router).await;
        let c = reqwest::Client::new();
        assert_eq!(
            get_bounded(&c, &format!("{base}/small"), 50)
                .await
                .unwrap()
                .len(),
            10
        );
        let e = get_bounded(&c, &format!("{base}/big"), 50)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("100 bytes"), "{e:#}");
        let e = get_bounded(&c, &format!("{base}/stream"), 50)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("more than 50"), "{e:#}");
    }

    #[tokio::test]
    async fn server_errors_are_retried() {
        use axum::http::StatusCode;
        use axum::routing::get;
        let hits = Arc::new(AtomicU32::new(0));
        let h = hits.clone();
        let router = axum::Router::new().route(
            "/flaky",
            get(move || {
                let h = h.clone();
                async move {
                    if h.fetch_add(1, Ordering::SeqCst) < 2 {
                        StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        StatusCode::OK
                    }
                }
            }),
        );
        let base = serve(router).await;
        let c = reqwest::Client::new();
        get_bounded(&c, &format!("{base}/flaky"), 10).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 3);
        let e = get_bounded(&c, &format!("{base}/missing"), 10)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("404"), "{e:#}");
    }

    #[tokio::test]
    async fn only_a_404_is_a_missing_route() {
        use axum::http::StatusCode;
        use axum::routing::get;
        let router = axum::Router::new()
            .route("/small", get(|| async { vec![1u8; 10] }))
            .route("/refused", get(|| async { StatusCode::FORBIDDEN }));
        let base = serve(router).await;
        let c = reqwest::Client::new();
        let get = |path: &'static str| {
            let (c, url) = (c.clone(), format!("{base}{path}"));
            async move { get_bounded_if_found(&c, &url, 50).await }
        };
        assert_eq!(get("/small").await.unwrap(), Some(vec![1u8; 10]));
        assert_eq!(get("/missing").await.unwrap(), None);
        let e = get("/refused").await.unwrap_err();
        assert!(format!("{e:#}").contains("403"), "{e:#}");
    }
}
