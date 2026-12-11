//! The front's side of the channel to the key holder: five typed calls, one at a time. Any
//! answer that is not the typed answer to the call breaks the channel, and the front stops.

use std::sync::Mutex;
use std::time::Duration;

use triton_kbs_ipc::{
    Accept, Channel, GENESIS_ID_LEN, Grant, NONCE_LEN, PUBLIC_KEY_LEN, Refusal, Request, Response,
};

use crate::{Error, Result};

/// How long the front waits for one answer. A report takes milliseconds.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// The leaf that the key holder issued for this front's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaf {
    pub leaf: Vec<u8>,
    pub ca: Vec<u8>,
    /// The canonical binding doc that the report in the leaf binds.
    pub binding: Vec<u8>,
}

/// A fresh report and the PEM VCEK that signs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub report: Vec<u8>,
    pub vcek_pem: String,
}

/// The key holder gave no evidence: it is over its rate limit or the firmware failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

/// A handoff grant as the key holder made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granted {
    pub record: Vec<u8>,
    pub report: Vec<u8>,
    pub vcek: Vec<u8>,
    pub sealed: Vec<u8>,
}

/// A receiver's offer with the report that binds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offered {
    pub offer: Vec<u8>,
    pub report: Vec<u8>,
    pub vcek: Vec<u8>,
}

/// A receiver's acceptance: the transfer seal and the acceptance report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    pub seal: Vec<u8>,
    pub report: Vec<u8>,
    pub vcek: Vec<u8>,
}

/// The handoff chain of an instance: the genesis hash and each record as JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainParts {
    pub genesis: [u8; 64],
    pub links: Vec<Vec<u8>>,
}

/// Why the key holder gave no nonce or no grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoGrant {
    /// The request fails a rule of the sender.
    Denied,
    /// Over the rate limit, or another handoff runs.
    Busy,
    /// This key holder has no sender.
    Unsupported,
    /// The firmware, the disk or the release verifier failed.
    Failed,
    /// The grant failed after the count rose. The leaf is spent, and the front must stop.
    Spent,
}

/// The key holder as the endpoints see it: the channel in production, a fake in tests.
pub trait Keyd: Send + Sync + 'static {
    fn evidence(&self, nonce: &[u8; NONCE_LEN]) -> std::result::Result<Evidence, Unavailable>;

    /// A nonce for one handoff offer.
    fn handoff_nonce(&self) -> std::result::Result<[u8; NONCE_LEN], NoGrant> {
        Err(NoGrant::Unsupported)
    }

    /// One handoff request. The key holder checks it and decides.
    fn grant(&self, _request: Grant) -> std::result::Result<Granted, NoGrant> {
        Err(NoGrant::Unsupported)
    }

    /// A receiver's offer for an identity and a sender's nonce.
    fn offer(
        &self,
        _genesis_id: &[u8; GENESIS_ID_LEN],
        _nonce: &[u8; NONCE_LEN],
    ) -> std::result::Result<Offered, NoGrant> {
        Err(NoGrant::Unsupported)
    }

    /// One grant for the receiver to check and open.
    fn accept(&self, _request: Accept) -> std::result::Result<Accepted, NoGrant> {
        Err(NoGrant::Unsupported)
    }
}

/// The channel and the id of the next request.
struct Link {
    channel: Channel,
    next_id: u32,
}

/// The client of the key holder. Calls are serial: one request, then its answer.
pub struct Client {
    link: Mutex<Link>,
    /// Called when the channel breaks during an evidence call. The binary stops the process.
    on_broken: fn(&Error),
    /// Called when the key holder says that the leaf is spent. The binary retires the process.
    on_spent: fn(),
}

impl Client {
    /// Wraps the channel that the key holder passed in.
    pub fn new(channel: Channel, on_broken: fn(&Error)) -> Result<Self> {
        channel
            .set_timeouts(Some(ANSWER_TIMEOUT), Some(SEND_TIMEOUT))
            .map_err(|e| Error::Io("channel timeouts".into(), e))?;
        Ok(Self {
            link: Mutex::new(Link {
                channel,
                next_id: 1,
            }),
            on_broken,
            on_spent: || {},
        })
    }

    /// Sets what runs when an evidence answer says that the leaf of this channel is spent.
    pub fn on_spent(mut self, on_spent: fn()) -> Self {
        self.on_spent = on_spent;
        self
    }

    /// Sends one request and returns the answer that carries its id.
    fn call(&self, request: &Request) -> Result<Response> {
        let mut link = self
            .link
            .lock()
            .map_err(|_| Error::Keyd("the channel lock is poisoned".into()))?;
        let id = link.next_id;
        link.next_id = link.next_id.wrapping_add(1);
        let io = |e| Error::Io("channel".into(), e);
        link.channel.send(&request.encode(id)).map_err(io)?;
        let frame = link
            .channel
            .recv()
            .map_err(io)?
            .ok_or_else(|| Error::Keyd("the key holder closed the channel".into()))?;
        let (got, response) =
            Response::decode(&frame).map_err(|e| Error::Keyd(format!("answer: {e}")))?;
        if got != id {
            return Err(Error::Keyd(format!("answer to request {got}, want {id}")));
        }
        Ok(response)
    }

    /// Asks for the leaf of `public_key`, an uncompressed SEC1 P-384 point. One per channel.
    pub fn issue_leaf(&self, public_key: &[u8; PUBLIC_KEY_LEN]) -> Result<Leaf> {
        let request = Request::IssueLeaf {
            public_key: *public_key,
        };
        match self.call(&request)? {
            Response::Leaf { leaf, ca, binding } => Ok(Leaf { leaf, ca, binding }),
            Response::Refused(why) => Err(Error::Keyd(format!("leaf refused: {why:?}"))),
            _ => Err(Error::Keyd("leaf: another answer".into())),
        }
    }

    /// Asks for the genesis record.
    pub fn documents(&self) -> Result<Vec<u8>> {
        match self.call(&Request::Documents)? {
            Response::Documents { genesis } => Ok(genesis),
            Response::Refused(why) => Err(Error::Keyd(format!("documents refused: {why:?}"))),
            _ => Err(Error::Keyd("documents: another answer".into())),
        }
    }

    /// Asks for a report over `nonce`. `Ok(None)` when the key holder refuses for now.
    pub fn fresh_evidence(&self, nonce: &[u8; NONCE_LEN]) -> Result<Option<Evidence>> {
        match self.call(&Request::Evidence { nonce: *nonce })? {
            Response::Evidence { report, vcek_pem } => {
                let vcek_pem = String::from_utf8(vcek_pem)
                    .map_err(|_| Error::Keyd("evidence: the VCEK is not PEM text".into()))?;
                Ok(Some(Evidence { report, vcek_pem }))
            }
            // The leaf names a grant count that a grant has passed: this front must retire.
            Response::Refused(Refusal::Spent) => {
                (self.on_spent)();
                Ok(None)
            }
            Response::Refused(Refusal::Busy | Refusal::Failed) => Ok(None),
            Response::Refused(why) => Err(Error::Keyd(format!("evidence refused: {why:?}"))),
            _ => Err(Error::Keyd("evidence: another answer".into())),
        }
    }
}

/// The refusals that a handoff call gets while the channel stays in step.
fn no_grant(why: Refusal) -> Option<NoGrant> {
    match why {
        Refusal::Denied => Some(NoGrant::Denied),
        Refusal::Busy => Some(NoGrant::Busy),
        Refusal::Unsupported => Some(NoGrant::Unsupported),
        Refusal::Failed => Some(NoGrant::Failed),
        Refusal::Spent => Some(NoGrant::Spent),
        _ => None,
    }
}

impl Client {
    /// Asks for a handoff nonce. The inner error is the key holder's refusal.
    pub fn fresh_handoff_nonce(&self) -> Result<std::result::Result<[u8; NONCE_LEN], NoGrant>> {
        match self.call(&Request::HandoffNonce)? {
            Response::HandoffNonce { nonce } => Ok(Ok(nonce)),
            Response::Refused(why) => no_grant(why)
                .map(Err)
                .ok_or_else(|| Error::Keyd(format!("handoff nonce refused: {why:?}"))),
            _ => Err(Error::Keyd("handoff nonce: another answer".into())),
        }
    }

    /// Passes one handoff request. The inner error is the key holder's refusal.
    pub fn ask_grant(&self, request: Grant) -> Result<std::result::Result<Granted, NoGrant>> {
        if !request.fits() {
            return Ok(Err(NoGrant::Denied));
        }
        match self.call(&Request::Grant(Box::new(request)))? {
            Response::Grant {
                record,
                report,
                vcek,
                sealed,
            } => Ok(Ok(Granted {
                record,
                report,
                vcek,
                sealed,
            })),
            Response::Refused(why) => no_grant(why)
                .map(Err)
                .ok_or_else(|| Error::Keyd(format!("grant refused: {why:?}"))),
            _ => Err(Error::Keyd("grant: another answer".into())),
        }
    }

    /// Asks a receiver for an offer. The inner error is the key holder's refusal.
    pub fn ask_offer(
        &self,
        genesis_id: &[u8; GENESIS_ID_LEN],
        nonce: &[u8; NONCE_LEN],
    ) -> Result<std::result::Result<Offered, NoGrant>> {
        let request = Request::Offer {
            genesis_id: *genesis_id,
            nonce: *nonce,
        };
        match self.call(&request)? {
            Response::Offer {
                offer,
                report,
                vcek,
            } => Ok(Ok(Offered {
                offer,
                report,
                vcek,
            })),
            Response::Refused(why) => no_grant(why)
                .map(Err)
                .ok_or_else(|| Error::Keyd(format!("offer refused: {why:?}"))),
            _ => Err(Error::Keyd("offer: another answer".into())),
        }
    }

    /// Passes one grant to a receiver. The inner error is the key holder's refusal.
    pub fn ask_accept(&self, request: Accept) -> Result<std::result::Result<Accepted, NoGrant>> {
        if !request.fits() {
            return Ok(Err(NoGrant::Denied));
        }
        match self.call(&Request::Accept(Box::new(request)))? {
            Response::Accepted { seal, report, vcek } => Ok(Ok(Accepted { seal, report, vcek })),
            Response::Refused(why) => no_grant(why)
                .map(Err)
                .ok_or_else(|| Error::Keyd(format!("accept refused: {why:?}"))),
            _ => Err(Error::Keyd("accept: another answer".into())),
        }
    }

    /// Reads the handoff chain of this instance, one record per call.
    pub fn chain(&self) -> Result<ChainParts> {
        let mut parts = ChainParts {
            genesis: [0; 64],
            links: Vec::new(),
        };
        loop {
            let index = u32::try_from(parts.links.len())
                .map_err(|_| Error::Keyd("chain: too many records".into()))?;
            match self.call(&Request::ChainLink { index })? {
                Response::ChainLink {
                    genesis,
                    count,
                    link,
                } => {
                    parts.genesis = genesis;
                    if index >= count {
                        return Ok(parts);
                    }
                    if link.is_empty() || count as usize > crate::chain::MAX_RECORDS {
                        return Err(Error::Keyd("chain: a record is missing".into()));
                    }
                    parts.links.push(link);
                }
                Response::Refused(why) => {
                    return Err(Error::Keyd(format!("chain refused: {why:?}")));
                }
                _ => return Err(Error::Keyd("chain: another answer".into())),
            }
        }
    }

    /// A broken channel may be out of step. A new process gets a new channel.
    fn or_broken<T>(
        &self,
        answer: Result<std::result::Result<T, NoGrant>>,
    ) -> std::result::Result<T, NoGrant> {
        answer.unwrap_or_else(|e| {
            (self.on_broken)(&e);
            Err(NoGrant::Failed)
        })
    }
}

impl Keyd for Client {
    fn handoff_nonce(&self) -> std::result::Result<[u8; NONCE_LEN], NoGrant> {
        self.or_broken(self.fresh_handoff_nonce())
    }

    fn grant(&self, request: Grant) -> std::result::Result<Granted, NoGrant> {
        self.or_broken(self.ask_grant(request))
    }

    fn offer(
        &self,
        genesis_id: &[u8; GENESIS_ID_LEN],
        nonce: &[u8; NONCE_LEN],
    ) -> std::result::Result<Offered, NoGrant> {
        self.or_broken(self.ask_offer(genesis_id, nonce))
    }

    fn accept(&self, request: Accept) -> std::result::Result<Accepted, NoGrant> {
        self.or_broken(self.ask_accept(request))
    }

    fn evidence(&self, nonce: &[u8; NONCE_LEN]) -> std::result::Result<Evidence, Unavailable> {
        match self.fresh_evidence(nonce) {
            Ok(Some(evidence)) => Ok(evidence),
            Ok(None) => Err(Unavailable),
            Err(e) => {
                // Request and answer may be out of step. A new process gets a new channel.
                (self.on_broken)(&e);
                Err(Unavailable)
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn pair() -> (Channel, Channel) {
        use std::os::fd::{FromRawFd as _, OwnedFd};
        let mut fds = [0; 2];
        let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
        // SAFETY: socketpair writes two descriptors into the live array.
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) },
            0
        );
        // SAFETY: both descriptors are new and owned here.
        let [a, b] = fds.map(|fd| Channel::new(unsafe { OwnedFd::from_raw_fd(fd) }));
        (a, b)
    }

    static BROKEN: AtomicUsize = AtomicUsize::new(0);

    fn count_broken(_: &Error) {
        BROKEN.fetch_add(1, Ordering::SeqCst);
    }

    /// A key holder that answers each request with the next scripted frame, made from the
    /// request's id.
    fn scripted(answers: Vec<Box<dyn Fn(u32) -> Vec<u8> + Send>>) -> Client {
        let (ours, theirs) = pair();
        std::thread::spawn(move || {
            for answer in answers {
                let Ok(Some(frame)) = theirs.recv() else {
                    return;
                };
                let id = triton_kbs_ipc::frame_id(&frame);
                if theirs.send(&answer(id)).is_err() {
                    return;
                }
            }
        });
        Client::new(ours, count_broken).unwrap()
    }

    fn reply(response: Response) -> Box<dyn Fn(u32) -> Vec<u8> + Send> {
        Box::new(move |id| response.encode(id).unwrap())
    }

    static SPENT: AtomicUsize = AtomicUsize::new(0);

    #[test]
    fn a_spent_leaf_on_an_evidence_call_retires_the_front() {
        let client = scripted(vec![
            reply(Response::Refused(Refusal::Busy)),
            reply(Response::Refused(Refusal::Spent)),
        ])
        .on_spent(|| {
            SPENT.fetch_add(1, Ordering::SeqCst);
        });
        assert!(client.fresh_evidence(&[1; NONCE_LEN]).unwrap().is_none());
        assert_eq!(SPENT.load(Ordering::SeqCst), 0);
        assert!(client.fresh_evidence(&[1; NONCE_LEN]).unwrap().is_none());
        assert_eq!(SPENT.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_typed_answers_are_accepted() {
        let evidence = Response::Evidence {
            report: vec![7; 1184],
            vcek_pem: b"pem".to_vec(),
        };
        let leaf = Response::Leaf {
            leaf: vec![1],
            ca: vec![2],
            binding: vec![3],
        };
        let client = scripted(vec![
            reply(leaf),
            reply(Response::Documents {
                genesis: b"{}".to_vec(),
            }),
            reply(evidence),
            reply(Response::Refused(Refusal::Busy)),
            reply(Response::Refused(Refusal::Failed)),
        ]);
        let issued = client.issue_leaf(&[4; PUBLIC_KEY_LEN]).unwrap();
        assert_eq!(
            (issued.leaf, issued.ca, issued.binding),
            (vec![1], vec![2], vec![3])
        );
        assert_eq!(client.documents().unwrap(), b"{}");
        let got = client.fresh_evidence(&[0; 32]).unwrap().unwrap();
        assert_eq!((got.report.len(), got.vcek_pem.as_str()), (1184, "pem"));
        // Busy and a firmware failure leave the channel in step.
        assert_eq!(client.fresh_evidence(&[0; 32]).unwrap(), None);
        assert_eq!(client.evidence(&[0; 32]), Err(Unavailable));
    }

    #[test]
    fn any_other_answer_breaks_the_channel() {
        let documents = || Response::Documents { genesis: vec![] };
        let cases: Vec<Box<dyn Fn(u32) -> Vec<u8> + Send>> = vec![
            // Another request's id.
            Box::new(move |id| documents().encode(id.wrapping_add(1)).unwrap()),
            // Another message kind.
            reply(documents()),
            // A refusal that evidence never gets.
            reply(Response::Refused(Refusal::NoLeaf)),
            // Bytes outside the protocol.
            Box::new(|_| vec![triton_kbs_ipc::VERSION, 0x7f, 0, 0, 0, 0]),
            Box::new(|id| {
                let mut frame = Response::Refused(Refusal::Busy).encode(id).unwrap();
                frame.push(0);
                frame
            }),
            // A VCEK that is not text.
            reply(Response::Evidence {
                report: vec![],
                vcek_pem: vec![0xff, 0xfe],
            }),
        ];
        let before = BROKEN.load(Ordering::SeqCst);
        let count = cases.len();
        let client = scripted(cases);
        for _ in 0..count {
            assert_eq!(client.evidence(&[0; 32]), Err(Unavailable));
        }
        // The key holder is gone after its script: a closed channel breaks too.
        assert!(client.fresh_evidence(&[0; 32]).is_err());
        assert!(client.issue_leaf(&[4; PUBLIC_KEY_LEN]).is_err());
        assert!(client.documents().is_err());
        assert_eq!(BROKEN.load(Ordering::SeqCst), before + count);
    }
}
