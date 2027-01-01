//! The TLS 1.3 server: the RA-TLS leaf and the KBS CA, served with rustls and hyper (HTTP/1.1).

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use triton_kbs_sandbox::console;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use p384::pkcs8::EncodePrivateKey as _;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::{Error, Result};

/// The only certificate and handshake signature in the KBS: ECDSA P-384 with SHA-384.
pub static SIGNATURES: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::ring::ECDSA_P384_SHA384],
    mapping: &[(
        SignatureScheme::ECDSA_NISTP384_SHA384,
        &[webpki::ring::ECDSA_P384_SHA384],
    )],
};

/// The rustls provider for every TLS context in the KBS. It verifies [`SIGNATURES`] only and
/// agrees keys on secp384r1 only.
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::CryptoProvider {
        signature_verification_algorithms: SIGNATURES,
        kx_groups: vec![rustls::crypto::ring::kx_group::SECP384R1],
        ..rustls::crypto::ring::default_provider()
    })
}

/// The TLS leaf key of this process. It is made here and never leaves the front.
pub struct LeafKey(p384::SecretKey);

impl LeafKey {
    /// A fresh random P-384 key from the system RNG.
    pub fn generate() -> Result<Self> {
        use p384::elliptic_curve::Generate as _;
        p384::SecretKey::try_generate()
            .map(Self)
            .map_err(|e| Error::Key(e.to_string()))
    }

    /// The public key as the uncompressed SEC1 point that the key holder takes.
    pub fn public_sec1(&self) -> Result<[u8; triton_kbs_ipc::PUBLIC_KEY_LEN]> {
        use p384::elliptic_curve::sec1::ToSec1Point as _;
        self.0
            .public_key()
            .to_sec1_point(false)
            .as_bytes()
            .try_into()
            .map_err(|_| Error::Key("the public key is not an uncompressed point".into()))
    }
}

/// A TLS 1.3 server config that presents the leaf and the CA. The handshake signature is
/// `ecdsa_secp384r1_sha384`, the one scheme of a P-384 key.
pub fn server_config(key: &LeafKey, leaf_der: &[u8], ca_der: &[u8]) -> Result<ServerConfig> {
    let key = key
        .0
        .to_pkcs8_der()
        .map_err(|e| Error::Tls(e.to_string()))?;
    let der = p384::elliptic_curve::zeroize::Zeroizing::new(key.as_bytes().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.as_slice()).clone_key());
    let provider = provider();
    let signer = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| Error::Tls(e.to_string()))?;
    if signer
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
        .is_none()
    {
        return Err(Error::Tls("the leaf key does not sign ES384".into()));
    }
    let chain = vec![
        CertificateDer::from(leaf_der.to_vec()),
        CertificateDer::from(ca_der.to_vec()),
    ];
    let certified = rustls::sign::CertifiedKey::new(chain, signer);
    certified
        .keys_match()
        .map_err(|e| Error::Tls(e.to_string()))?;
    Ok(ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified))))
}

/// Bounds on the clients of the public listener. Every client reaches the guest through the
/// host's user-mode NAT with one source address, so there is no per-address cap.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Open connections. The listener stops accepting while all are in use.
    pub max_connections: usize,
    /// Time from accept to a finished TLS handshake.
    pub handshake_timeout: Duration,
    /// Time to receive a full request head. It also ends an idle keep-alive connection.
    pub header_timeout: Duration,
    /// The largest request head and read buffer. A guest sends its token in a header, and the
    /// token holds the policy data of its Machine. Trustee's server stops at 128 KiB.
    pub max_head: usize,
    /// Lifetime of a connection after the handshake.
    pub connection_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            handshake_timeout: Duration::from_secs(30),
            header_timeout: Duration::from_secs(30),
            max_head: 256 * 1024,
            connection_timeout: Duration::from_secs(300),
        }
    }
}

/// The HTTP/1.1 settings for one connection: bounded heads and a head and idle timeout.
fn http(limits: &Limits) -> http1::Builder {
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout)
        .max_buf_size(limits.max_head)
        .max_headers(32);
    builder
}

/// A source of accepted connections: a [`TcpListener`] in production, a fake in tests.
pub trait Incoming: Send {
    type Io: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    fn accept(&mut self) -> impl Future<Output = io::Result<Self::Io>> + Send;
}

impl Incoming for TcpListener {
    type Io = TcpStream;

    async fn accept(&mut self) -> io::Result<TcpStream> {
        TcpListener::accept(self).await.map(|(tcp, _)| tcp)
    }
}

/// The delay after a failed `accept`. It doubles up to [`AcceptBackoff::MAX`] and resets on success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptBackoff {
    next: Duration,
}

impl AcceptBackoff {
    pub const MIN: Duration = Duration::from_millis(10);
    pub const MAX: Duration = Duration::from_secs(1);

    pub fn new() -> Self {
        Self { next: Self::MIN }
    }

    /// The delay before the next attempt after a failure.
    pub fn fail(&mut self) -> Duration {
        let delay = self.next;
        self.next = (self.next * 2).min(Self::MAX);
        delay
    }

    pub fn reset(&mut self) {
        self.next = Self::MIN;
    }
}

impl Default for AcceptBackoff {
    fn default() -> Self {
        Self::new()
    }
}

/// Serves `router` over TLS on `incoming` until the task is dropped. A failed `accept`
/// (EMFILE, ENFILE, ECONNABORTED and others) is logged and retried after a bounded backoff.
pub async fn serve<I: Incoming>(
    mut incoming: I,
    config: ServerConfig,
    router: Router,
    limits: Limits,
) -> Result<()> {
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let mut backoff = AcceptBackoff::new();
    loop {
        let slot = slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::Tls("connection limiter closed".into()))?;
        let tcp = match incoming.accept().await {
            Ok(tcp) => {
                backoff.reset();
                tcp
            }
            Err(e) => {
                let delay = backoff.fail();
                console!("triton-kbs-front: accept: {e}; retrying in {delay:?}");
                drop(slot);
                tokio::time::sleep(delay).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let http = http(&limits);
        let service = TowerToHyperService::new(router.clone());
        tokio::spawn(async move {
            // A failed or slow handshake or connection affects only that client.
            let _slot = slot;
            let Ok(Ok(tls)) = timeout(limits.handshake_timeout, acceptor.accept(tcp)).await else {
                return;
            };
            let conn = http.serve_connection(TokioIo::new(tls), service);
            if let Ok(Err(e)) = timeout(limits.connection_timeout, conn).await
                && e.is_parse_too_large()
            {
                console!("triton-kbs-front: request head refused: {e}");
            }
        });
    }
}
