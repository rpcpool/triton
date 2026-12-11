//! One HTTPS GET to the release VM through its forwarded port on loopback. It trusts no CA: it
//! returns the leaf that the server presented, and the verdict checks that leaf against the evidence.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, Stream};

/// The largest answer that the check keeps.
const LIMIT: usize = 16 << 20;

/// An HTTP answer and the DER leaf of the server that gave it.
pub struct Answer {
    pub status: u16,
    pub body: Vec<u8>,
    pub leaf: Vec<u8>,
}

/// Accepts every certificate. The handshake signature must still verify with the leaf's key.
#[derive(Debug)]
struct AnyLeaf(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyLeaf {
    fn verify_server_cert(
        &self,
        _leaf: &CertificateDer<'_>,
        _chain: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then_some(v.trim())
    })
}

/// The body of a chunked answer, once its last chunk is in `raw`.
fn dechunk(mut raw: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = raw.windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(&raw[..line]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        raw = &raw[line + 2..];
        if size == 0 {
            return Some(body);
        }
        body.extend_from_slice(raw.get(..size)?);
        raw = raw.get(size + 2..)?;
    }
}

/// The status and body in `raw`, or `None` while the answer is incomplete. `eof` ends an answer
/// that has no length.
fn parse(raw: &[u8], eof: bool) -> Option<(u16, Vec<u8>)> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..end]).ok()?;
    let status = head.split(' ').nth(1)?.parse().ok()?;
    let rest = &raw[end + 4..];
    let chunked =
        header(head, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
    let body = if chunked {
        dechunk(rest)?
    } else if let Some(length) = header(head, "content-length") {
        rest.get(..length.parse().ok()?)?.to_vec()
    } else if eof {
        rest.to_vec()
    } else {
        return None;
    };
    Some((status, body))
}

/// GETs `https://host:port/path` from 127.0.0.1 within `max`, with `host` as the SNI name.
pub fn get(host: &str, port: u16, path: &str, max: Duration) -> Result<Answer, String> {
    let deadline = Instant::now() + max;
    let left = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or("timed out")
    };
    let provider = triton_kbs_front::tls::provider();
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyLeaf(provider)))
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut tcp = TcpStream::connect_timeout(&addr, left()?).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let answer = {
        let mut tls = Stream::new(&mut conn, &mut tcp);
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        tls.sock
            .set_write_timeout(Some(left()?))
            .map_err(|e| e.to_string())?;
        tls.sock
            .set_read_timeout(Some(left()?))
            .map_err(|e| e.to_string())?;
        tls.write_all(request.as_bytes())
            .map_err(|e| e.to_string())?;
        let mut chunk = [0u8; 16384];
        loop {
            if let Some(answer) = parse(&raw, false) {
                break answer;
            }
            tls.sock
                .set_read_timeout(Some(left()?))
                .map_err(|e| e.to_string())?;
            match tls.read(&mut chunk) {
                // A server may close without a TLS close_notify.
                Ok(0) => break parse(&raw, true).ok_or("incomplete answer")?,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    break parse(&raw, true).ok_or("incomplete answer")?;
                }
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(e.to_string()),
            }
            if raw.len() > LIMIT {
                return Err("the answer is too large".into());
            }
        }
    };
    let leaf = conn
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or("the server sent no certificate")?
        .to_vec();
    Ok(Answer {
        status: answer.0,
        body: answer.1,
        leaf,
    })
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use triton_kbs_front::tls;
    use triton_kbs_keyd::ratls::{ServerNames, Unattested};

    use super::*;

    const HOST: &str = "kbs.ontriton.io";

    /// Serves one TLS connection with `answer` and returns the port and the leaf.
    fn serve(answer: &'static [u8]) -> (u16, Vec<u8>) {
        let key = tls::LeafKey::generate().unwrap();
        let public = p384::PublicKey::from_sec1_bytes(&key.public_sec1().unwrap()).unwrap();
        let signer = Unattested::new(&ServerNames::parse(HOST).unwrap()).unwrap();
        let (leaf, ca) = signer.issue(&public).unwrap();
        let config = Arc::new(tls::server_config(&key, &leaf, &ca).unwrap());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(config).unwrap();
            let mut tls = Stream::new(&mut conn, &mut tcp);
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") && tls.read(&mut byte).unwrap_or(0) == 1 {
                request.push(byte[0]);
            }
            assert!(request.starts_with(b"GET /.well-known/triton-kbs/genesis HTTP/1.1\r\n"));
            let _ = tls.write_all(answer);
            conn.send_close_notify();
            let _ = conn.complete_io(&mut tcp);
        });
        (port, leaf)
    }

    #[test]
    fn a_get_returns_the_body_and_the_served_leaf() {
        let (port, leaf) = serve(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello");
        let answer = get(
            HOST,
            port,
            "/.well-known/triton-kbs/genesis",
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(
            (answer.status, answer.body.as_slice()),
            (200, &b"hello"[..])
        );
        assert_eq!(answer.leaf, leaf);
    }

    #[test]
    fn a_chunked_answer_and_an_error_status_parse() {
        let (port, _) = serve(
            b"HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
        );
        let answer = get(
            HOST,
            port,
            "/.well-known/triton-kbs/genesis",
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(
            (answer.status, answer.body.as_slice()),
            (503, &b"abcde"[..])
        );
    }

    #[test]
    fn framing() {
        assert_eq!(
            parse(b"HTTP/1.1 200 OK\r\n\r\nto the end", true),
            Some((200, b"to the end".to_vec()))
        );
        assert_eq!(parse(b"HTTP/1.1 200 OK\r\n\r\nto the end", false), None);
        assert_eq!(
            parse(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort", true),
            None
        );
        assert_eq!(
            parse(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
                true
            ),
            None
        );
    }

    #[test]
    fn a_closed_port_fails() {
        let port = {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.local_addr().unwrap().port()
        };
        assert!(get(HOST, port, "/", Duration::from_secs(2)).is_err());
    }
}
