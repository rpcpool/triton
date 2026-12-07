//! The REPORTED_TCB watch. On a change it fetches, verifies and caches the VCEK for the new TCB
//! while QEMU still runs, and only then asks the supervisor to stop QEMU with exit code 75.

use std::path::PathBuf;
use std::time::Duration;

use triton_attest::Roots;

use crate::cache::{self, Want};
use crate::kds::Fetch;
use crate::platform::{Platform, parse_tcb, tcb_prefix};
use crate::supervise::{Check, EXIT_TCB_CHANGED, Monitor};
use crate::{Result, err, log};

/// Reads the raw REPORTED_TCB.
pub trait ReadTcb: Send + Sync + 'static {
    fn read(&self) -> Result<[u8; 8]>;
}

/// `/dev/sev`, opened read-only for each read.
pub struct Device(pub PathBuf);

impl ReadTcb for Device {
    fn read(&self) -> Result<[u8; 8]> {
        Platform::open(&self.0)?.reported_tcb()
    }
}

pub struct TcbWatch<R, F> {
    pub reader: R,
    pub fetch: F,
    /// The raw TCB that QEMU started with.
    pub initial: [u8; 8],
    /// The chip and TCB of the running VM's certificate table.
    pub want: Want,
    pub cache: PathBuf,
    pub roots: Roots,
    pub kds: String,
    /// Reads per check before a read failure stops QEMU.
    pub reads: u32,
    pub read_wait: Duration,
}

impl<R: ReadTcb, F: Fetch + Send + Sync + 'static> TcbWatch<R, F> {
    async fn read(&self) -> Result<[u8; 8]> {
        let mut last = err!("no TCB read");
        for n in 1..=self.reads {
            match self.reader.read() {
                Ok(raw) => return Ok(raw),
                Err(e) => {
                    log(format!(
                        "REPORTED_TCB read {n} of {} failed: {e}",
                        self.reads
                    ));
                    last = e;
                }
            }
            if n < self.reads {
                tokio::time::sleep(self.read_wait * n).await;
            }
        }
        Err(err!("REPORTED_TCB: {last}"))
    }
}

impl<R: ReadTcb, F: Fetch + Send + Sync + 'static> Monitor for TcbWatch<R, F> {
    async fn check(&mut self) -> Result<Check> {
        let now = self.read().await?;
        if now == self.initial {
            return Ok(Check::Continue);
        }
        let tcb = parse_tcb(now, self.want.product)?;
        log(format!(
            "reported TCB changed from {} to {}; fetching its VCEK before QEMU stops",
            hex::encode(self.initial),
            hex::encode(now)
        ));
        let want = Want {
            tcb,
            ..self.want.clone()
        };
        match cache::certificates(&self.cache, &self.roots, &want, &self.kds, &self.fetch).await {
            Ok(path) => {
                log(format!(
                    "the VCEK for TCB {} is verified in {}; stopping QEMU",
                    tcb_prefix(&tcb),
                    path.display()
                ));
                Ok(Check::Stop(EXIT_TCB_CHANGED))
            }
            Err(e) => {
                log(format!(
                    "no verified VCEK for the new TCB yet: {e}; QEMU keeps running, next try at the next check"
                ));
                Ok(Check::Continue)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use triton_attest::{Product, Tcb, testing};

    struct Reads(Mutex<VecDeque<Result<[u8; 8]>>>);

    impl ReadTcb for Reads {
        fn read(&self) -> Result<[u8; 8]> {
            self.0
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Err(err!("no more reads")))
        }
    }

    struct Fake {
        calls: Mutex<u32>,
        fail: bool,
    }

    impl Fetch for Fake {
        async fn get(&self, url: &str) -> Result<Vec<u8>> {
            *self.calls.lock().unwrap() += 1;
            if self.fail {
                return Err(err!("GET {url}: HTTP 503"));
            }
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../crates/triton-attest/tests/data");
            Ok(if url.ends_with("/cert_chain") {
                [
                    std::fs::read(dir.join("test-ask.pem")).unwrap(),
                    std::fs::read(dir.join("test-ark.pem")).unwrap(),
                ]
                .concat()
            } else {
                testing::VCEK_DER.to_vec()
            })
        }
    }

    /// The VM started at an older TCB; the test VCEK is for `testing::TCB`.
    const OLD: Tcb = Tcb {
        snp: 7,
        ..testing::TCB
    };

    fn watch(reads: Vec<Result<[u8; 8]>>, fail: bool, tag: &str) -> TcbWatch<Reads, Fake> {
        let cache = std::env::temp_dir().join(format!(
            "triton-kbs-launch-watch-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&cache);
        TcbWatch {
            reader: Reads(Mutex::new(reads.into())),
            fetch: Fake {
                calls: Mutex::new(0),
                fail,
            },
            initial: OLD.to_raw(),
            want: Want {
                product: Product::Milan,
                hw_id: testing::chip_id().to_vec(),
                tcb: OLD,
            },
            cache,
            roots: testing::roots(),
            kds: crate::kds::KDS.into(),
            reads: 3,
            read_wait: Duration::from_millis(1),
        }
    }

    #[tokio::test]
    async fn an_unchanged_tcb_continues() {
        let mut w = watch(vec![Ok(OLD.to_raw())], false, "same");
        assert_eq!(w.check().await.unwrap(), Check::Continue);
        assert_eq!(*w.fetch.calls.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn a_changed_tcb_caches_the_new_vcek_before_the_stop() {
        let mut w = watch(vec![Ok(testing::TCB.to_raw())], false, "changed");
        assert_eq!(w.check().await.unwrap(), Check::Stop(EXIT_TCB_CHANGED));
        let want = Want {
            tcb: testing::TCB,
            ..w.want.clone()
        };
        assert!(
            cache::read_cached(&want.folder(&w.cache).join(cache::TABLE), &w.roots, &want)
                .is_some()
        );
        std::fs::remove_dir_all(&w.cache).unwrap();
    }

    #[tokio::test]
    async fn a_failed_fetch_keeps_qemu_running() {
        let mut w = watch(vec![Ok(testing::TCB.to_raw())], true, "fetch");
        assert_eq!(w.check().await.unwrap(), Check::Continue);
        assert!(*w.fetch.calls.lock().unwrap() >= 1);
        // A VCEK that does not match the new TCB is not accepted either.
        let mut w = watch(
            vec![Ok(Tcb {
                snp: 9,
                ..testing::TCB
            }
            .to_raw())],
            false,
            "mismatch",
        );
        assert_eq!(w.check().await.unwrap(), Check::Continue);
        let _ = std::fs::remove_dir_all(&w.cache);
    }

    #[tokio::test]
    async fn tcb_reads_retry_before_they_fail() {
        let mut w = watch(
            vec![Err(err!("EIO")), Err(err!("EIO")), Ok(OLD.to_raw())],
            false,
            "retry",
        );
        assert_eq!(w.check().await.unwrap(), Check::Continue);
        let mut w = watch(
            vec![Err(err!("EIO")), Err(err!("EIO")), Err(err!("EIO"))],
            false,
            "fail",
        );
        let e = w.check().await.unwrap_err();
        assert!(e.0.contains("EIO"), "{e}");
    }
}
