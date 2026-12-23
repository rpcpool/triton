//! The launcher commands.

use std::path::{Path, PathBuf};
use std::time::Duration;

use triton_attest::{CertTable, Product, Roots};

use crate::args::{Command, Common, Run};
use crate::cache::{self, Want};
use crate::kds::{self, Client};
use crate::platform::{self, Platform};
use crate::qemu::{self, Launch, Options, Role};
use crate::supervise::{self, GRACE};
use crate::watch::{Device, TcbWatch};
use crate::{Result, err, log, shell_join};

pub async fn run(cmd: Command) -> Result<u8> {
    match cmd {
        Command::Blob {
            vcek,
            ask,
            ark,
            output,
        } => {
            let read = |p: &Path| {
                std::fs::read(p)
                    .map_err(|e| err!("read {}: {e}", p.display()))
                    .and_then(|d| cache::der(&d))
            };
            let table = CertTable {
                vcek: read(&vcek)?,
                ask: read(&ask)?,
                ark: read(&ark)?,
            };
            let bytes = table.to_bytes();
            CertTable::parse(&bytes).map_err(|e| err!("{e}"))?;
            cache::write_atomic(&output, &bytes)?;
            Ok(0)
        }
        Command::Certs(common) => {
            let (_, _, path) = platform_certs(&common).await?;
            println!("{}", path.display());
            Ok(0)
        }
        Command::Run(run) => launch(run).await,
    }
}

/// Verifies the image folder and reads its `launch.json`.
pub fn image(dir: &Path) -> Result<Launch> {
    qemu::check_path("image", dir)?;
    let sums = crate::image::verify(dir)?;
    log(format!("image {} matches SHA256SUMS {sums}", dir.display()));
    Launch::read(dir)
}

/// Checks the adoption of a role before QEMU starts, and says what a receiver is for.
pub fn check_role(role: &Role) -> Result<()> {
    match role {
        Role::Hold {
            disk,
            adopt: Some(adopt),
        } => qemu::check_adopt(adopt, disk),
        Role::Hold { .. } => Ok(()),
        Role::Receive => {
            log("handoff receiver: no data disk; it powers off after it accepted an identity");
            Ok(())
        }
    }
}

/// Reads the chip and TCB and returns them with a verified certificate table.
async fn platform_certs(common: &Common) -> Result<(Want, [u8; 8], PathBuf)> {
    let product: Product = match common.product {
        Some(p) => p,
        None => platform::detect_product()?,
    };
    let chip_id = Platform::open(&common.device)?.chip_id()?;
    let hw_id = platform::hw_id(product, &chip_id)?;
    let roots = Roots::pinned().map_err(|e| err!("{e}"))?;
    let client = Client::new()?;
    let want_for = |raw: [u8; 8]| -> Result<Want> {
        Ok(Want {
            product,
            hw_id: hw_id.clone(),
            tcb: platform::parse_tcb(raw, product)?,
        })
    };
    let (raw, path) = stable_certs(
        || Platform::open(&common.device)?.reported_tcb(),
        |raw| {
            let want = want_for(raw);
            let (roots, client) = (&roots, &client);
            async move {
                let want = want?;
                log(format!(
                    "{product} chip {} reported TCB {}",
                    hex::encode(&want.hw_id),
                    platform::tcb_prefix(&want.tcb)
                ));
                cache::certificates(&common.cache, roots, &want, kds::KDS, client).await
            }
        },
        TCB_SETTLE_TRIES,
    )
    .await?;
    Ok((want_for(raw)?, raw, path))
}

/// Certificate fetches per start when REPORTED_TCB moves during a fetch.
pub const TCB_SETTLE_TRIES: u32 = 3;

/// Acquires a table for the current REPORTED_TCB and reads the TCB again afterwards. A fetch
/// with retries can take minutes; if the TCB moved meanwhile, it acquires again for the new one.
pub async fn stable_certs<R, A, Fut>(
    mut read: R,
    mut acquire: A,
    tries: u32,
) -> Result<([u8; 8], PathBuf)>
where
    R: FnMut() -> Result<[u8; 8]>,
    A: FnMut([u8; 8]) -> Fut,
    Fut: Future<Output = Result<PathBuf>>,
{
    let mut raw = read()?;
    for _ in 0..tries {
        let path = acquire(raw).await?;
        let now = read()?;
        if now == raw {
            return Ok((raw, path));
        }
        log(format!(
            "reported TCB changed from {} to {} during the certificate fetch; fetching again",
            hex::encode(raw),
            hex::encode(now)
        ));
        raw = now;
    }
    Err(err!(
        "REPORTED_TCB changed during each of {tries} certificate fetches"
    ))
}

async fn launch(run: Run) -> Result<u8> {
    let launch = image(&run.image)?;
    check_role(&run.role)?;
    // Guest fetches can take minutes, so they run before the host TCB settles in `platform_certs`.
    let guest_vceks = cache::guest_vceks(
        &run.common.cache,
        &Roots::pinned().map_err(|e| err!("{e}"))?,
        &run.guest_chips,
        kds::KDS,
        &Client::new()?,
    )
    .await?;
    let (want, raw, certs) = platform_certs(&run.common).await?;
    let opts = Options {
        memory: run.memory,
        host_port: run.host_port,
        handoff_port: run.handoff_port,
        bind: run.bind,
        qemu: run.qemu.clone(),
        guest_vceks,
        series: run.series.clone(),
    };
    let argv = qemu::argv(&launch, &run.image, want.product, &certs, &run.role, &opts)?;
    if run.dry_run {
        println!("{}", shell_join(&argv));
        return Ok(0);
    }
    log(format!("qemu {}", shell_join(&argv)));
    let watch = TcbWatch {
        reader: Device(run.common.device.clone()),
        fetch: Client::new()?,
        initial: raw,
        want,
        cache: run.common.cache.clone(),
        roots: Roots::pinned().map_err(|e| err!("{e}"))?,
        kds: kds::KDS.into(),
        reads: 4,
        read_wait: Duration::from_secs(2),
    };
    supervise::supervise(&argv, Some((run.tcb_interval, watch)), GRACE).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    type Outcome = (Result<([u8; 8], PathBuf)>, Vec<[u8; 8]>);

    fn run(reads: &[[u8; 8]], tries: u32) -> Outcome {
        let reads = RefCell::new(reads.iter().copied().collect::<VecDeque<_>>());
        let fetched = RefCell::new(Vec::new());
        let out = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(stable_certs(
                || {
                    reads
                        .borrow_mut()
                        .pop_front()
                        .ok_or_else(|| err!("no read"))
                },
                |raw| {
                    fetched.borrow_mut().push(raw);
                    async move { Ok(PathBuf::from(hex::encode(raw))) }
                },
                tries,
            ));
        (out, fetched.into_inner())
    }

    #[test]
    fn a_stable_tcb_fetches_once() {
        let (out, fetched) = run(&[[1; 8], [1; 8]], 3);
        assert_eq!(out.unwrap(), ([1; 8], PathBuf::from(hex::encode([1u8; 8]))));
        assert_eq!(fetched, vec![[1; 8]]);
    }

    #[test]
    fn a_tcb_that_moves_during_the_fetch_is_fetched_again() {
        let (out, fetched) = run(&[[1; 8], [2; 8], [2; 8]], 3);
        assert_eq!(out.unwrap().0, [2; 8]);
        assert_eq!(fetched, vec![[1; 8], [2; 8]]);
        let (out, fetched) = run(&[[1; 8], [2; 8], [3; 8], [4; 8]], 3);
        assert!(out.unwrap_err().0.contains("each of 3"));
        assert_eq!(fetched.len(), 3);
        // A failed read after the fetch fails the start.
        assert!(run(&[[1; 8]], 3).0.is_err());
    }
}
