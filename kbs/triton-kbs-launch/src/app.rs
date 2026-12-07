//! The launcher commands.

use std::path::{Path, PathBuf};
use std::time::Duration;

use triton_attest::{CertTable, Product, Roots};

use crate::args::{Command, Common, Run};
use crate::cache::{self, Want};
use crate::kds::{self, Client};
use crate::platform::{self, Platform};
use crate::qemu::{self, Launch, Options};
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

/// Reads the chip and TCB and returns them with a verified certificate table.
async fn platform_certs(common: &Common) -> Result<(Want, [u8; 8], PathBuf)> {
    let product: Product = match common.product {
        Some(p) => p,
        None => platform::detect_product()?,
    };
    let dev = Platform::open(&common.device)?;
    let chip_id = dev.chip_id()?;
    let raw = dev.reported_tcb()?;
    drop(dev);
    let want = Want {
        product,
        hw_id: platform::hw_id(product, &chip_id)?,
        tcb: platform::parse_tcb(raw, product)?,
    };
    log(format!(
        "{product} chip {} reported TCB {}",
        hex::encode(&want.hw_id),
        platform::tcb_prefix(&want.tcb)
    ));
    let roots = Roots::pinned().map_err(|e| err!("{e}"))?;
    let client = Client::new()?;
    let path = cache::certificates(&common.cache, &roots, &want, kds::KDS, &client).await?;
    Ok((want, raw, path))
}

async fn launch(run: Run) -> Result<u8> {
    let disk = run
        .disk
        .clone()
        .ok_or_else(|| err!("no data disk: pass --disk or set TRITON_KBS_DISK"))?;
    let launch = image(&run.image)?;
    let (want, raw, certs) = platform_certs(&run.common).await?;
    let opts = Options {
        memory: run.memory,
        host_port: run.host_port,
        bind: run.bind,
        qemu: run.qemu.clone(),
    };
    let argv = qemu::argv(&launch, &run.image, want.product, &certs, &disk, &opts)?;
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
