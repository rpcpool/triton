//! The key holder's side of the channel to `triton-kbs-front`. It answers five typed requests
//! and nothing else: one leaf per channel for the front's public key, reports over a nonce and
//! the binding doc of that leaf, the genesis record, a handoff nonce, and a handoff grant.
//! It offers no call that signs or reports over bytes of the front's choice.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use triton_kbs_sandbox::console;

use triton_attest::{Roots, evidence_report_data};
use triton_kbs_ipc::{Channel, DecodeError, Refusal, Request, Response, frame_id};
use x509_cert::der::{Decode as _, EncodePem as _, pem::LineEnding};

use crate::ratls::Issuer;
use crate::snp::ReportSource;

/// The rate bounds on the requests that reach the firmware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Evidence requests that may come in one burst.
    pub evidence_burst: u32,
    /// Evidence requests per second after the burst.
    pub evidence_per_second: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            evidence_burst: 32,
            evidence_per_second: 8,
        }
    }
}

/// A token bucket: `burst` requests at once, then `per_second`.
#[derive(Debug)]
pub struct Bucket {
    /// The most tokens, in thousandths.
    full: u64,
    per_second: u64,
    /// Tokens in thousandths: one millisecond earns `per_second` of them.
    tokens: u64,
    /// The time up to which refills are counted.
    filled_at: Instant,
}

impl Bucket {
    pub fn new(burst: u32, per_second: u32, now: Instant) -> Self {
        let full = u64::from(burst) * 1000;
        Self {
            full,
            per_second: u64::from(per_second),
            tokens: full,
            filled_at: now,
        }
    }

    /// Takes one token at `now`. False when the bucket is empty.
    pub fn take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.filled_at);
        let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        if ms > 0 {
            let earned = ms.saturating_mul(self.per_second);
            self.tokens = self.tokens.saturating_add(earned).min(self.full);
            // Whole milliseconds only, so the rest of the current one still counts later.
            self.filled_at += Duration::from_millis(ms);
        }
        if self.tokens < 1000 {
            return false;
        }
        self.tokens -= 1000;
        true
    }
}

/// Test boots only: sees each evidence nonce.
#[cfg(feature = "insecure-test-boot")]
pub type NonceHook = Box<dyn Fn(&[u8; 32]) + Send + Sync>;

/// What every channel shares: the issuer, the report source and the evidence budget.
pub struct Context {
    pub issuer: Issuer,
    pub reports: Arc<dyn ReportSource>,
    pub roots: Roots,
    /// The stored genesis record, as the front serves it.
    pub genesis_json: Vec<u8>,
    evidence: Mutex<Bucket>,
    /// The handoff sender. Without one, the key holder refuses both handoff requests.
    pub handoff: Option<Arc<crate::handoff::Sender>>,
    /// The handoff chain of this instance: the genesis hash and one JSON record per generation.
    pub chain_genesis: [u8; 64],
    pub chain: Vec<Vec<u8>>,
    /// Test boots only: called with each evidence nonce.
    #[cfg(feature = "insecure-test-boot")]
    pub on_evidence: Option<NonceHook>,
}

impl Context {
    pub fn new(
        issuer: Issuer,
        reports: Arc<dyn ReportSource>,
        roots: Roots,
        genesis_json: Vec<u8>,
        limits: Limits,
    ) -> Self {
        // Generation 0 has the empty chain from this genesis.
        let chain_genesis = triton_attest::GenesisRecord::from_json(&genesis_json)
            .and_then(|record| record.hash())
            .unwrap_or([0; 64]);
        Self {
            issuer,
            reports,
            roots,
            genesis_json,
            evidence: Mutex::new(Bucket::new(
                limits.evidence_burst,
                limits.evidence_per_second,
                Instant::now(),
            )),
            handoff: None,
            chain_genesis,
            chain: Vec::new(),
            #[cfg(feature = "insecure-test-boot")]
            on_evidence: None,
        }
    }

    /// The same context with a handoff sender.
    pub fn with_handoff(mut self, sender: Arc<crate::handoff::Sender>) -> Self {
        self.handoff = Some(sender);
        self
    }

    /// The same context with the handoff chain of this instance.
    pub fn with_chain(
        mut self,
        chain: &triton_attest::handoff::chain::Chain,
    ) -> crate::Result<Self> {
        self.chain_genesis = chain.genesis;
        self.chain = chain
            .records
            .iter()
            .map(|link| link.to_json())
            .collect::<triton_attest::Result<_>>()?;
        Ok(self)
    }
}

/// What a VM in receive mode shares with each channel: the receiver and the leaf signer.
pub struct Reception {
    pub station: Arc<crate::handoff::receive::Station>,
    pub tls: crate::ratls::Unattested,
}

/// What the key holder serves on its channels: an identity, or the receiver of one.
#[derive(Clone)]
pub enum Served {
    Identity(Arc<Context>),
    Receive(Arc<Reception>),
}

impl From<Arc<Context>> for Served {
    fn from(context: Arc<Context>) -> Self {
        Self::Identity(context)
    }
}

impl Reception {
    /// Answers one frame of a front in receive mode: one leaf, offers and one accept.
    fn handle(&self, frame: &[u8], issued: &mut bool, now: Instant) -> Step {
        let (id, response, close) = match Request::decode(frame) {
            Ok((id, request)) => (id, self.answer(request, issued, now), None),
            Err(e) => (
                frame_id(frame),
                Response::Refused(Refusal::Malformed),
                Some(e),
            ),
        };
        let answer = response
            .encode(id)
            .or_else(|| Response::Refused(Refusal::Failed).encode(id))
            .unwrap_or_default();
        Step { answer, close }
    }

    fn answer(&self, request: Request, issued: &mut bool, now: Instant) -> Response {
        match request {
            Request::IssueLeaf { public_key } => {
                if *issued {
                    return Response::Refused(Refusal::AlreadyIssued);
                }
                let Ok(leaf) = p384::PublicKey::from_sec1_bytes(&public_key) else {
                    return Response::Refused(Refusal::BadKey);
                };
                match self.tls.issue(&leaf) {
                    Ok((leaf, ca)) => {
                        *issued = true;
                        Response::Leaf {
                            leaf,
                            ca,
                            binding: Vec::new(),
                        }
                    }
                    Err(e) => {
                        console!("triton-kbs-keyd: front: no leaf: {e}");
                        Response::Refused(Refusal::Failed)
                    }
                }
            }
            Request::Offer { genesis_id, nonce } => {
                match self.station.offer(&genesis_id, &nonce, now) {
                    Ok(offered) => Response::Offer {
                        offer: offered.offer,
                        report: offered.report,
                        vcek: offered.vcek,
                    },
                    Err(why) => {
                        console!("triton-kbs-keyd: handoff: no offer: {why}");
                        Response::Refused(refusal(&why))
                    }
                }
            }
            Request::Accept(request) => match self.station.accept(&request) {
                Ok(accepted) => {
                    console!(
                        "triton-kbs-keyd: handoff: accepted {}",
                        String::from_utf8_lossy(&request.record)
                    );
                    Response::Accepted {
                        seal: accepted.seal,
                        report: accepted.report,
                        vcek: accepted.vcek,
                    }
                }
                Err(why) => {
                    console!("triton-kbs-keyd: handoff: not accepted: {why}");
                    Response::Refused(refusal(&why))
                }
            },
            _ => Response::Refused(Refusal::Unsupported),
        }
    }
}

/// The answer to one frame, and whether the channel stays open after it.
#[derive(Debug, PartialEq, Eq)]
pub struct Step {
    pub answer: Vec<u8>,
    pub close: Option<DecodeError>,
}

/// One channel: one front process. It gets one leaf, and evidence only for that leaf.
pub struct Session {
    context: Arc<Context>,
    /// The binding doc hash of the leaf issued on this channel.
    binding_hash: Option<[u8; 64]>,
    /// Set by a grant: the leaf names the grant count before it, so it gets no more evidence.
    spent: bool,
    /// The grant count that the leaf of this channel names.
    leaf_grants: Option<u64>,
}

impl Session {
    pub fn new(context: Arc<Context>) -> Self {
        Self {
            context,
            binding_hash: None,
            spent: false,
            leaf_grants: None,
        }
    }

    /// Answers one frame at `now`. A frame that does not decode gets `Malformed` and closes the
    /// channel.
    pub fn handle(&mut self, frame: &[u8], now: Instant) -> Step {
        let (id, response, close) = match Request::decode(frame) {
            Ok((id, request)) => (id, self.answer(request, now), None),
            Err(e) => (
                frame_id(frame),
                Response::Refused(Refusal::Malformed),
                Some(e),
            ),
        };
        // An answer over its bounds is a key holder fault. The front gets `Failed`.
        let answer = response
            .encode(id)
            .or_else(|| Response::Refused(Refusal::Failed).encode(id))
            .unwrap_or_default();
        Step { answer, close }
    }

    fn answer(&mut self, request: Request, now: Instant) -> Response {
        let context = &self.context;
        match request {
            Request::IssueLeaf { public_key } => {
                if self.binding_hash.is_some() {
                    return Response::Refused(Refusal::AlreadyIssued);
                }
                // Only a point on the curve becomes a certificate subject.
                let Ok(leaf) = p384::PublicKey::from_sec1_bytes(&public_key) else {
                    return Response::Refused(Refusal::BadKey);
                };
                match context
                    .issuer
                    .issue(&leaf, context.reports.as_ref(), &context.roots)
                {
                    Ok(issued) => {
                        self.binding_hash = Some(issued.binding_hash);
                        self.leaf_grants = Some(issued.binding.grants);
                        console!(
                            "triton-kbs-keyd: binding {}",
                            String::from_utf8_lossy(&issued.binding_json)
                        );
                        Response::Leaf {
                            leaf: issued.leaf_der,
                            ca: issued.ca_der,
                            binding: issued.binding_json,
                        }
                    }
                    Err(e) => {
                        console!("triton-kbs-keyd: front: no leaf: {e}");
                        Response::Refused(Refusal::Failed)
                    }
                }
            }
            Request::Evidence { nonce } => {
                let Some(binding_hash) = &self.binding_hash else {
                    return Response::Refused(Refusal::NoLeaf);
                };
                // A grant on any channel spends this leaf: it names the count before the grant.
                if self.leaf_grants != Some(context.issuer.grants()) {
                    self.spent = true;
                }
                if self.spent {
                    return Response::Refused(Refusal::Spent);
                }
                let allowed = context.evidence.lock().is_ok_and(|mut b| b.take(now));
                if !allowed {
                    return Response::Refused(Refusal::Busy);
                }
                #[cfg(feature = "insecure-test-boot")]
                if let Some(seen) = &context.on_evidence {
                    seen(&nonce);
                }
                let report_data = evidence_report_data(&nonce, binding_hash);
                let pem = |vcek: &[u8]| {
                    x509_cert::Certificate::from_der(vcek).and_then(|c| c.to_pem(LineEnding::LF))
                };
                let report = context.reports.report(&report_data);
                // A grant may finish while the report is made. The count only rises.
                if self.leaf_grants != Some(context.issuer.grants()) {
                    self.spent = true;
                    return Response::Refused(Refusal::Spent);
                }
                match report {
                    Ok(evidence) => match pem(&evidence.vcek) {
                        Ok(vcek_pem) => Response::Evidence {
                            report: evidence.report,
                            vcek_pem: vcek_pem.into_bytes(),
                        },
                        Err(_) => Response::Refused(Refusal::Failed),
                    },
                    Err(_) => Response::Refused(Refusal::Failed),
                }
            }
            Request::Documents => Response::Documents {
                genesis: context.genesis_json.clone(),
            },
            Request::HandoffNonce => {
                let Some(sender) = &context.handoff else {
                    return Response::Refused(Refusal::Unsupported);
                };
                match sender.nonce(now) {
                    Ok(nonce) => Response::HandoffNonce { nonce },
                    Err(why) => Response::Refused(refusal(&why)),
                }
            }
            Request::Grant(request) => {
                let Some(sender) = &context.handoff else {
                    return Response::Refused(Refusal::Unsupported);
                };
                let before = sender.grants();
                let answer = sender.grant(&request, now);
                // The leaf names the count before this request. Once the count moves, the
                // leaf is spent, also when the grant then fails.
                let moved = sender.grants() != before;
                if moved {
                    self.spent = true;
                }
                match answer {
                    Ok(granted) => {
                        self.spent = true;
                        console!(
                            "triton-kbs-keyd: handoff: granted {}",
                            String::from_utf8_lossy(&granted.record)
                        );
                        Response::Grant {
                            record: granted.record,
                            report: granted.report,
                            vcek: granted.vcek,
                            sealed: granted.sealed,
                        }
                    }
                    Err(why) => {
                        console!("triton-kbs-keyd: handoff: no grant: {why}");
                        if moved {
                            return Response::Refused(Refusal::Spent);
                        }
                        Response::Refused(refusal(&why))
                    }
                }
            }
            Request::ChainLink { index } => Response::ChainLink {
                genesis: context.chain_genesis,
                count: u32::try_from(context.chain.len()).unwrap_or(u32::MAX),
                link: context
                    .chain
                    .get(index as usize)
                    .cloned()
                    .unwrap_or_default(),
            },
            // Only a VM in receive mode makes an offer or accepts a grant.
            Request::Offer { .. } | Request::Accept(_) => Response::Refused(Refusal::Unsupported),
        }
    }
}

fn refusal(why: &crate::handoff::Refused) -> Refusal {
    use crate::handoff::Refused;
    match why {
        Refused::Busy => Refusal::Busy,
        Refused::Denied(_) => Refusal::Denied,
        Refused::Failed(_) => Refusal::Failed,
    }
}

/// How long one answer may wait for the front to read it.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Serves one channel until the front closes it or sends a frame that does not decode.
pub fn serve(channel: &Channel, served: impl Into<Served>) {
    let served = served.into();
    if channel.set_timeouts(None, Some(SEND_TIMEOUT)).is_err() {
        return;
    }
    let mut session = match &served {
        Served::Identity(context) => Some(Session::new(context.clone())),
        Served::Receive(_) => None,
    };
    let mut issued = false;
    while let Ok(Some(frame)) = channel.recv() {
        let now = Instant::now();
        let step = match (&served, &mut session) {
            (Served::Receive(reception), _) => reception.handle(&frame, &mut issued, now),
            (Served::Identity(_), Some(session)) => session.handle(&frame, now),
            (Served::Identity(_), None) => return,
        };
        let sent = channel.send(&step.answer);
        if let Some(why) = step.close {
            console!("triton-kbs-keyd: front: {why}; channel closed");
            return;
        }
        if sent.is_err() {
            return;
        }
    }
}

#[cfg(target_os = "linux")]
pub use link::{Link, inherit, pair};

#[cfg(test)]
mod tests;

#[cfg(target_os = "linux")]
mod link {
    use std::io;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
    use std::sync::Arc;

    use triton_kbs_ipc::Channel;

    use super::{Context, Served};
    use crate::{Error, Result};

    /// What the key holder gives each front process: the bound listeners, which it never accepts
    /// on itself, and a new channel.
    pub struct Link {
        /// The public listener, then the handoff listener. A receiver has the second alone.
        listeners: Vec<std::net::TcpListener>,
        served: Served,
    }

    /// The front's end of a new channel until the front has started, and the key holder's end.
    pub struct Attached {
        theirs: OwnedFd,
        ours: Channel,
        served: Served,
    }

    /// A new `SOCK_SEQPACKET` pair. Both ends close on exec until [`inherit`] clears one.
    pub fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds: [RawFd; 2] = [-1; 2];
        let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
        // SAFETY: socketpair writes two descriptors into the live array.
        if unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both descriptors are new and owned by nothing else.
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }

    /// Lets `fd` pass exec. It runs between fork and exec, so only the child keeps the flag.
    pub fn inherit(fd: RawFd) -> io::Result<()> {
        // SAFETY: fcntl with F_SETFD takes one integer flag argument.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn listen(address: &str) -> Result<std::net::TcpListener> {
        std::net::TcpListener::bind(address).map_err(|e| Error::Io(address.to_owned(), e))
    }

    impl Link {
        /// Binds the public and the handoff listener of an identity. Only root binds these
        /// ports, so no service can take one.
        pub fn bind(public: &str, handoff: &str, context: Arc<Context>) -> Result<Self> {
            Ok(Self {
                listeners: vec![listen(public)?, listen(handoff)?],
                served: Served::Identity(context),
            })
        }

        /// Binds the handoff listener of a receiver. A receiver has no public listener.
        pub fn receiver(handoff: &str, reception: Arc<super::Reception>) -> Result<Self> {
            Ok(Self {
                listeners: vec![listen(handoff)?],
                served: Served::Receive(reception),
            })
        }

        /// Whether the fronts of this link start in receive mode.
        pub fn receives(&self) -> bool {
            matches!(self.served, Served::Receive(_))
        }

        /// The same listeners with another context, for the test boot's probe child.
        #[cfg(feature = "insecure-test-boot")]
        pub fn with_context(&self, context: Arc<Context>) -> Result<Self> {
            let listeners = self.listeners.iter().map(|l| l.try_clone()).collect();
            Ok(Self {
                listeners: io::Result::map_err(listeners, |e| Error::Io("listener".into(), e))?,
                served: Served::Identity(context),
            })
        }

        /// The addresses of the listeners, in the order of the front's arguments.
        pub fn local_addrs(&self) -> io::Result<Vec<std::net::SocketAddr>> {
            self.listeners.iter().map(|l| l.local_addr()).collect()
        }

        /// Makes a new channel and adds its front end and the listeners to `command`, as its
        /// last arguments. Every other descriptor of the key holder closes at exec.
        pub fn attach(&self, command: &mut tokio::process::Command) -> io::Result<Attached> {
            let (ours, theirs) = pair()?;
            let mut fds = vec![theirs.as_raw_fd()];
            fds.extend(self.listeners.iter().map(|l| l.as_raw_fd()));
            command.args(fds.iter().map(ToString::to_string));
            if self.receives() {
                command.arg(triton_kbs_ipc::RECEIVE_ARG);
            }
            // SAFETY: the closure makes fcntl calls alone and allocates nothing.
            unsafe {
                command.pre_exec(move || fds.iter().try_for_each(|fd| inherit(*fd)));
            }
            Ok(Attached {
                theirs,
                ours: Channel::new(ours),
                served: self.served.clone(),
            })
        }
    }

    impl Attached {
        /// Call after the front has started: closes the front's end here and serves the channel
        /// on its own thread until the front exits.
        pub fn serve(self) -> io::Result<()> {
            let Attached {
                theirs,
                ours,
                served,
            } = self;
            drop(theirs);
            std::thread::Builder::new()
                .name("front-channel".into())
                .spawn(move || super::serve(&ours, served))
                .map(drop)
        }
    }
}
