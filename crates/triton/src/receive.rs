//! `triton shreds receive`: runs the shreds receive loop in the foreground
//! until SIGINT or SIGTERM, with metrics and status on one HTTP listener.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use axum::Router;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::routing::get;
use tokio::signal::unix::{SignalKind, signal};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::Layer as _;
use tracing_subscriber::filter::{EnvFilter, LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use triton_shreds::aegis::HttpAegis;
use triton_shreds::receive::{POLL_INTERVAL, Receiver, Shared};
use triton_shreds::status::Status;
use triton_shreds::xdp::XdpMonitor;
use triton_shreds::{DEFAULT_PORT, JOURNAL_TARGET, ipdetect, metrics, monitor::Monitor as _};

#[derive(clap::Args)]
pub struct Args {
    /// Subscriber ID to register with Aegis.
    #[arg(long, env = "SHREDS_SUBSCRIBER_ID")]
    subscriber_id: String,
    /// Aegis base URL.
    #[arg(long, env = "SHREDS_SERVER")]
    server: String,
    /// IP to register. Defaults to the address of the default route.
    #[arg(long, env = "SHREDS_IP")]
    ip: Option<IpAddr>,
    /// Interface to attach the XDP health check to. Defaults to the one that owns the IP.
    #[arg(long, env = "SHREDS_IFACE")]
    iface: Option<String>,
    /// UDP port shreds arrive on.
    #[arg(long, env = "SHREDS_PORT", default_value_t = DEFAULT_PORT)]
    port: u16,
    /// Aegis heartbeat interval.
    #[arg(long, env = "SHREDS_INTERVAL", default_value = "15s", value_parser = humantime::parse_duration)]
    interval: Duration,
    /// How often to prove the receive path with an Aegis-echoed nonce.
    #[arg(long, env = "SHREDS_VERIFY_INTERVAL", default_value = "5m", value_parser = humantime::parse_duration)]
    verify_interval: Duration,
    /// Address for /metrics and /status. A bare ":port" listens on all interfaces.
    #[arg(long, env = "METRICS_ADDR", default_value = ":9101", value_parser = parse_listen_addr)]
    metrics_addr: SocketAddr,
    /// Serve /metrics and /status.
    #[arg(long, env = "METRICS_ENABLED", default_value_t = true, action = clap::ArgAction::Set)]
    metrics_enabled: bool,
}

fn parse_listen_addr(s: &str) -> Result<SocketAddr, String> {
    let full = if s.starts_with(':') {
        format!("0.0.0.0{s}")
    } else {
        s.to_owned()
    };
    full.parse().map_err(|e| format!("{s:?}: {e}"))
}

fn init_logging() {
    let stdout = tracing_subscriber::fmt::layer().json().with_filter(
        EnvFilter::builder()
            .with_default_directive(LevelFilter::INFO.into())
            .from_env_lossy(),
    );
    let journal = tracing_journald::layer()
        .ok()
        .map(|l| l.with_filter(Targets::new().with_target(JOURNAL_TARGET, LevelFilter::WARN)));
    tracing_subscriber::registry()
        .with(stdout)
        .with(journal)
        .init();
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    init_logging();
    let ip = match args.ip {
        Some(ip) => ip,
        None => ipdetect::detect()?,
    };
    let iface = match args.iface {
        Some(iface) => iface,
        None => ipdetect::interface_for(ip)?,
    };
    let monitor = Arc::new(XdpMonitor::attach(&iface, args.port)?);
    let aegis = Arc::new(HttpAegis::new(
        &args.server,
        &args.subscriber_id,
        args.port,
    )?);
    let shared = Arc::new(Shared::new(Status {
        subscriber_id: args.subscriber_id.clone(),
        ip: ip.to_string(),
        server: args.server.clone(),
        port: args.port,
        iface: iface.clone(),
        xdp_mode: monitor.mode().to_owned(),
        since: Some(chrono::Utc::now()),
        ..Default::default()
    }));

    let shutdown = CancellationToken::new();
    tokio::spawn(forward_signals(shutdown.clone()));

    let server = if args.metrics_enabled {
        let listener = tokio::net::TcpListener::bind(args.metrics_addr)
            .await
            .with_context(|| format!("listen on {}", args.metrics_addr))?;
        tracing::info!(addr = %args.metrics_addr, "serving /metrics and /status");
        let app = Router::new()
            .route("/metrics", get(serve_metrics))
            .route("/status", get(serve_status))
            .with_state(shared.clone());
        let stop = shutdown.clone();
        Some(tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(stop.cancelled_owned())
                .await
        }))
    } else {
        None
    };

    let receiver = Receiver {
        monitor,
        aegis,
        shared,
        ip: ip.to_string(),
        heartbeat_interval: args.interval,
        verify_interval: args.verify_interval,
        poll_interval: POLL_INTERVAL,
    };
    let result = receiver.run(shutdown.clone()).await;
    shutdown.cancel();
    if let Some(server) = server {
        server
            .await
            .context("metrics server task")?
            .context("metrics server")?;
    }
    result
}

async fn forward_signals(shutdown: CancellationToken) {
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        tracing::error!("cannot install signal handlers");
        return;
    };
    tokio::select! {
        _ = term.recv() => tracing::info!("SIGTERM, shutting down"),
        _ = int.recv() => tracing::info!("SIGINT, shutting down"),
    }
    shutdown.cancel();
}

async fn serve_metrics(
    State(shared): State<Arc<Shared>>,
) -> ([(axum::http::HeaderName, &'static str); 1], String) {
    (
        [(CONTENT_TYPE, metrics::CONTENT_TYPE)],
        shared.metrics.encode(),
    )
}

async fn serve_status(State(shared): State<Arc<Shared>>) -> axum::Json<Status> {
    axum::Json(shared.status())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_port_listens_on_all_interfaces() {
        assert_eq!(
            parse_listen_addr(":9101").unwrap(),
            "0.0.0.0:9101".parse().unwrap()
        );
        assert_eq!(
            parse_listen_addr("127.0.0.1:9101").unwrap(),
            "127.0.0.1:9101".parse().unwrap()
        );
        assert!(parse_listen_addr("nope").is_err());
    }
}
