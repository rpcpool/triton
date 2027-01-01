//! `triton shreds status`: reads `/status` from a running receiver.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Context as _;
use triton_shreds::status::Status;

const STATUS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_STATUS_BYTES: usize = 64 * 1024;

#[derive(clap::Args)]
pub struct Args {
    /// Metrics and status address of the running `triton shreds receive`.
    #[arg(long, env = "TRITON_STATUS_ADDR", default_value = "127.0.0.1:9101", value_parser = parse_status_addr)]
    addr: String,
}

fn parse_status_addr(addr: &str) -> Result<String, String> {
    status_url(addr).map(|_| addr.to_owned())
}

fn status_url(addr: &str) -> Result<reqwest::Url, String> {
    if addr.is_empty() || addr.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err(format!(
            "invalid status address {addr:?}: expected host:port"
        ));
    }
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return reqwest::Url::parse(&format!("http://{sock}/status"))
            .map_err(|e| format!("invalid status address {addr:?}: {e}"));
    }
    let Some((host, port)) = addr.rsplit_once(':') else {
        return Err(format!(
            "invalid status address {addr:?}: expected host:port"
        ));
    };
    let Ok(port) = port.parse::<u16>() else {
        return Err(format!("invalid status address {addr:?}: invalid port"));
    };
    if host.is_empty() || host.contains(['/', '?', '#', '@', '\\']) {
        return Err(format!(
            "invalid status address {addr:?}: expected host:port"
        ));
    }
    let url = reqwest::Url::parse(&format!("http://{host}:{port}/status"))
        .map_err(|_| format!("invalid status address {addr:?}: expected host:port"))?;
    if !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/status"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(format!(
            "invalid status address {addr:?}: expected host:port"
        ));
    }
    Ok(url)
}

async fn fetch(addr: &str) -> anyhow::Result<Status> {
    let url = status_url(addr).map_err(anyhow::Error::msg)?;
    let client = reqwest::Client::builder()
        .timeout(STATUS_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("no triton shreds receive answered on {addr}"))?
        .error_for_status()?;
    let body = crate::kbs::http::read_bounded_as(resp, MAX_STATUS_BYTES, "shreds status").await?;
    serde_json::from_slice(&body).context("decode status")
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let status = fetch(&args.addr).await?;
    print!("{}", status.render());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;

    #[test]
    fn validates_status_addr() {
        for ok in [
            "127.0.0.1:9101",
            "[::1]:9101",
            "localhost:9101",
            "localhost:80",
        ] {
            assert!(status_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "127.0.0.1",
            "127.0.0.1:9101/evil",
            "127.0.0.1:9101?x=1",
            "127.0.0.1:9101#frag",
            "user:pass@127.0.0.1:9101",
            "http://127.0.0.1:9101",
            "evil.com/a:80",
            "evil.com?x=:80",
            "evil.com#x:80",
        ] {
            assert!(status_url(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn bounds_status_body_and_refuses_redirects() {
        let oversized = axum::Router::new().route(
            "/status",
            get(|| async { vec![b'a'; MAX_STATUS_BYTES + 1] }),
        );
        let addr = crate::test_support::serve_host(oversized).await;
        let err = fetch(&addr).await.unwrap_err().to_string();
        assert!(err.contains("larger than"), "{err}");

        let redirect = axum::Router::new().route(
            "/status",
            get(|| async { axum::response::Redirect::temporary("http://127.0.0.1:1/other") }),
        );
        let addr = crate::test_support::serve_host(redirect).await;
        assert!(fetch(&addr).await.is_err());
    }
}
