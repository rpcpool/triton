//! The certificate cache: one verified GHCB certificate table per product, chip and TCB under
//! `<cache>/<product>/<hwid>/<tcb>/`. Every table is verified before it is written and again
//! when it is read, so the cache never hands QEMU a table that the guest would reject.

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest as _, Sha256};
use triton_attest::certtable::{MAX_CERT_LEN, MAX_TABLE_LEN};
use triton_attest::guestvceks::{self, Entry};
use triton_attest::{CertTable, Product, Roots, Tcb, Vcek};

use crate::kds::{self, Fetch};
use crate::platform::tcb_prefix;
use crate::{Result, err, log};

/// The table file name in each cache folder.
pub const TABLE: &str = "snp-certs.bin";

/// The chip and TCB that a table must name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Want {
    pub product: Product,
    pub hw_id: Vec<u8>,
    pub tcb: Tcb,
}

impl Want {
    pub fn folder(&self, cache: &Path) -> PathBuf {
        cache
            .join(self.product.to_string())
            .join(hex::encode(&self.hw_id))
            .join(tcb_prefix(&self.tcb))
    }
}

/// Checks a table for `want`: the VCEK chains to the pinned ASK of the product, the ASK and ARK
/// are the pinned ones, and the VCEK names the chip and the TCB.
pub fn check(table: &CertTable, roots: &Roots, want: &Want) -> Result<()> {
    let vcek = Vcek::from_der(&table.vcek).map_err(|e| err!("{e}"))?;
    let product = vcek.chain_to(roots).map_err(|e| err!("{e}"))?;
    if product != want.product {
        return Err(err!("the VCEK is a {product} VCEK, not {}", want.product));
    }
    let (ark, ask) = roots.chain_der(product).map_err(|e| err!("{e}"))?;
    if table.ask != ask {
        return Err(err!("the ASK is not the pinned {product} ASK"));
    }
    if table.ark != ark {
        return Err(err!("the ARK is not the pinned {product} ARK"));
    }
    if vcek.tcb() != want.tcb {
        return Err(err!("the VCEK is for TCB {}, not {}", vcek.tcb(), want.tcb));
    }
    if vcek.hw_id() != want.hw_id.as_slice() {
        return Err(err!(
            "the VCEK hwID {} is not the chip {}",
            hex::encode(vcek.hw_id()),
            hex::encode(&want.hw_id)
        ));
    }
    Ok(())
}

/// Reads and verifies a cached table. A missing file gives `None`; an invalid one logs why.
pub fn read_cached(path: &Path, roots: &Roots, want: &Want) -> Option<CertTable> {
    // Bounded: an oversized file reaches the parser's length check without a large allocation.
    let mut raw = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_TABLE_LEN as u64 + 1)
        .read_to_end(&mut raw)
        .ok()?;
    let checked = CertTable::parse(&raw)
        .map_err(|e| err!("{e}"))
        .and_then(|t| check(&t, roots, want).map(|()| t));
    match checked {
        Ok(t) => Some(t),
        Err(e) => {
            log(format!(
                "cached table {} rejected: {e}; fetching again",
                path.display()
            ));
            None
        }
    }
}

/// Returns the path of a verified table for `want`, from the cache or from KDS.
pub async fn certificates(
    cache: &Path,
    roots: &Roots,
    want: &Want,
    kds_base: &str,
    fetch: &impl Fetch,
) -> Result<PathBuf> {
    let folder = want.folder(cache);
    let path = folder.join(TABLE);
    if read_cached(&path, roots, want).is_some() {
        log(format!("certificates from the cache {}", folder.display()));
        return Ok(path);
    }
    let vcek = fetch
        .get(&kds::vcek_url(
            kds_base,
            want.product,
            &want.hw_id,
            &want.tcb,
        ))
        .await?;
    check_der(&vcek)?;
    let chain = kds::pem_certs(&fetch.get(&kds::chain_url(kds_base, want.product)).await?)?;
    let [ask, ark]: [Vec<u8>; 2] = chain.try_into().map_err(|c: Vec<_>| {
        err!(
            "the KDS cert_chain holds {} certificates, not ASK and ARK",
            c.len()
        )
    })?;
    let table = CertTable { vcek, ask, ark };
    check(&table, roots, want).map_err(|e| err!("AMD KDS answer rejected: {e}"))?;
    fs::create_dir_all(&folder).map_err(|e| err!("create {}: {e}", folder.display()))?;
    write_atomic(&folder.join("vcek.der"), &table.vcek)?;
    write_atomic(&path, &table.to_bytes())?;
    if read_cached(&path, roots, want).is_none() {
        return Err(err!("{} does not read back", path.display()));
    }
    log(format!(
        "certificates from AMD KDS into {}",
        folder.display()
    ));
    Ok(path)
}

/// The cache folder of guest VCEK lists. Each file is named by the SHA-256 of its bytes.
pub const GUEST_DIR: &str = "guest-vceks";

/// Writes the guest VCEK list for `chips`, each VCEK from the cache or from KDS, and returns
/// its path. No chips gives `None`.
pub async fn guest_vceks(
    cache: &Path,
    roots: &Roots,
    chips: &[Want],
    kds_base: &str,
    fetch: &impl Fetch,
) -> Result<Option<PathBuf>> {
    if chips.is_empty() {
        return Ok(None);
    }
    let mut entries = Vec::with_capacity(chips.len());
    for want in chips {
        log(format!(
            "guest chip {} {} TCB {}",
            want.product,
            hex::encode(&want.hw_id),
            tcb_prefix(&want.tcb)
        ));
        let path = certificates(cache, roots, want, kds_base, fetch).await?;
        let table = read_cached(&path, roots, want)
            .ok_or_else(|| err!("{} does not read back", path.display()))?;
        entries.push(Entry {
            product: want.product,
            der: table.vcek,
        });
    }
    let raw = guestvceks::encode(&entries).map_err(|e| err!("{e}"))?;
    // The same check that the init runs, so the guest never powers off on a list from here.
    guestvceks::parse_and_verify(&raw, roots).map_err(|e| err!("{e}"))?;
    let folder = cache.join(GUEST_DIR);
    fs::create_dir_all(&folder).map_err(|e| err!("create {}: {e}", folder.display()))?;
    let path = folder.join(format!("{}.bin", hex::encode(Sha256::digest(&raw))));
    write_atomic(&path, &raw)?;
    log(format!(
        "{} guest VCEKs in {}",
        entries.len(),
        path.display()
    ));
    Ok(Some(path))
}

/// Accepts one DER certificate of at most `MAX_CERT_LEN` bytes.
pub fn check_der(der: &[u8]) -> Result<()> {
    if der.first() != Some(&0x30) || der.len() > MAX_CERT_LEN {
        return Err(err!(
            "not a DER certificate of at most {MAX_CERT_LEN} bytes"
        ));
    }
    Ok(())
}

/// One DER certificate from a DER or PEM file body.
pub fn der(data: &[u8]) -> Result<Vec<u8>> {
    let der = if data.trim_ascii_start().starts_with(b"-----BEGIN") {
        let mut certs = kds::pem_certs(data)?;
        if certs.len() != 1 {
            return Err(err!("expected one PEM certificate, found {}", certs.len()));
        }
        certs.remove(0)
    } else {
        data.to_vec()
    };
    check_der(&der)?;
    Ok(der)
}

/// Writes `data` to `path` through a new temporary file in the same folder, fsyncs the file,
/// renames it over `path` and fsyncs the folder. Each write creates its own temporary file with
/// `O_EXCL`, so launchers that share a cache volume never touch each other's files.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let name = path
        .file_name()
        .ok_or_else(|| err!("{}: no file name", path.display()))?;
    let io = |e: std::io::Error| err!("write {}: {e}", path.display());
    let (tmp, mut f) = loop {
        let mut nonce = [0u8; 8];
        getrandom(&mut nonce);
        let mut tmp_name = name.to_owned();
        tmp_name.push(format!(
            ".tmp.{}.{}.{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            hex::encode(nonce)
        ));
        let tmp = dir.join(tmp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp)
        {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io(e)),
        }
    };
    let result = (|| {
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        // Only this write's own temporary file, never another writer's.
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(io)
}

/// Fills `buf` from the kernel's random source; the time is the fallback.
fn getrandom(buf: &mut [u8]) {
    // SAFETY: `buf` is valid for `buf.len()` bytes.
    let n = unsafe { libc::getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
    if n != buf.len() as isize {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        for (b, x) in buf.iter_mut().zip(t.to_le_bytes()) {
            *b = x;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use triton_attest::testing;

    fn data(name: &str) -> Vec<u8> {
        let dir =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/triton-attest/tests/data");
        fs::read(dir.join(name)).unwrap()
    }

    struct Fake {
        calls: Mutex<Vec<String>>,
        vcek: Vec<u8>,
        chain: Vec<u8>,
    }

    impl Fake {
        fn test_chain() -> Self {
            Self {
                calls: Mutex::default(),
                vcek: testing::VCEK_DER.to_vec(),
                chain: [data("test-ask.pem"), data("test-ark.pem")].concat(),
            }
        }
        fn calls(&self) -> usize {
            self.calls.lock().unwrap().len()
        }
    }

    impl Fetch for Fake {
        async fn get(&self, url: &str) -> Result<Vec<u8>> {
            self.calls.lock().unwrap().push(url.into());
            Ok(if url.ends_with("/cert_chain") {
                self.chain.clone()
            } else {
                self.vcek.clone()
            })
        }
    }

    fn want() -> Want {
        Want {
            product: Product::Milan,
            hw_id: testing::chip_id().to_vec(),
            tcb: testing::TCB,
        }
    }

    fn tmp() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "triton-kbs-launch-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_blob_matches_the_golden_table() {
        let table = CertTable {
            vcek: der(&data("test-vcek.der")).unwrap(),
            ask: der(&data("test-ask.pem")).unwrap(),
            ark: der(&data("test-ark.pem")).unwrap(),
        };
        assert_eq!(table.to_bytes(), data("test-cert-table.bin"));
        let two = [data("test-ask.pem"), data("test-ark.pem")].concat();
        assert!(der(&two).is_err());
        for bad in [&b""[..], b"\x31abc", &[0x30; MAX_CERT_LEN + 1]] {
            assert!(der(bad).is_err());
        }
    }

    #[tokio::test]
    async fn the_cache_fetches_once_and_verifies_on_read() {
        let cache = tmp();
        let roots = testing::roots();
        let fake = Fake::test_chain();
        let first = certificates(&cache, &roots, &want(), kds::KDS, &fake)
            .await
            .unwrap();
        let again = certificates(&cache, &roots, &want(), kds::KDS, &fake)
            .await
            .unwrap();
        assert_eq!(first, again);
        assert_eq!(fake.calls(), 2);
        assert_eq!(fs::read(&first).unwrap(), data("test-cert-table.bin"));
        assert!(first.ends_with(
            "Milan/".to_owned()
                + &hex::encode(testing::chip_id())
                + "/bl03_tee00_snp08_ucode115/snp-certs.bin"
        ));

        // An oversized cached file is rejected and replaced.
        fs::write(&first, vec![0u8; 1 << 20]).unwrap();
        certificates(&cache, &roots, &want(), kds::KDS, &fake)
            .await
            .unwrap();
        assert_eq!(fake.calls(), 4);
        assert_eq!(fs::read(&first).unwrap(), data("test-cert-table.bin"));

        // A tampered cached table is fetched again and replaced.
        let mut raw = fs::read(&first).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        fs::write(&first, &raw).unwrap();
        certificates(&cache, &roots, &want(), kds::KDS, &fake)
            .await
            .unwrap();
        assert_eq!(fake.calls(), 6);
        assert_eq!(fs::read(&first).unwrap(), data("test-cert-table.bin"));
        let leftovers: Vec<_> = fs::read_dir(first.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        fs::remove_dir_all(cache).unwrap();
    }

    #[tokio::test]
    async fn a_kds_answer_for_another_chip_or_tcb_is_not_cached() {
        let roots = testing::roots();
        let fake = Fake::test_chain();
        let mut other_tcb = want();
        other_tcb.tcb.snp += 1;
        let mut other_chip = want();
        other_chip.hw_id[0] ^= 1;
        let mut other_product = want();
        other_product.product = Product::Genoa;
        for (w, why) in [
            (other_tcb, "TCB"),
            (other_chip, "hwID"),
            (other_product, "not Genoa"),
        ] {
            let cache = tmp();
            let e = certificates(&cache, &roots, &w, kds::KDS, &fake)
                .await
                .unwrap_err();
            assert!(
                e.0.contains("AMD KDS answer rejected") && e.0.contains(why),
                "{e}"
            );
            assert!(!w.folder(&cache).join(TABLE).exists());
            fs::remove_dir_all(cache).unwrap();
        }
    }

    #[tokio::test]
    async fn a_foreign_ask_or_a_short_chain_fails() {
        let roots = testing::roots();
        let cache = tmp();
        let mut fake = Fake::test_chain();
        // The pinned AMD roots do not hold the test chain.
        let pinned = Roots::pinned().unwrap();
        let e = certificates(&cache, &pinned, &want(), kds::KDS, &fake)
            .await
            .unwrap_err();
        assert!(e.0.contains("rejected"), "{e}");
        fake.chain = data("test-ask.pem");
        let e = certificates(&cache, &roots, &want(), kds::KDS, &fake)
            .await
            .unwrap_err();
        assert!(e.0.contains("holds 1 certificates"), "{e}");
        fake.chain = [data("test-ark.pem"), data("test-ask.pem")].concat();
        let e = certificates(&cache, &roots, &want(), kds::KDS, &fake)
            .await
            .unwrap_err();
        assert!(e.0.contains("pinned"), "{e}");
        fs::remove_dir_all(cache).unwrap();
    }

    #[tokio::test]
    async fn guest_vceks_come_from_the_cache_and_match_the_golden_list() {
        let cache = tmp();
        let roots = testing::roots();
        let fake = Fake::test_chain();
        assert_eq!(
            guest_vceks(&cache, &roots, &[], kds::KDS, &fake)
                .await
                .unwrap(),
            None
        );
        let path = guest_vceks(&cache, &roots, &[want()], kds::KDS, &fake)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fs::read(&path).unwrap(), data("test-guest-vceks.bin"));
        assert!(path.starts_with(cache.join(GUEST_DIR)));
        // The second start reads the VCEK from the cache.
        guest_vceks(&cache, &roots, &[want()], kds::KDS, &fake)
            .await
            .unwrap();
        assert_eq!(fake.calls(), 2);
        // A chip whose VCEK KDS does not give fails the start.
        let mut other = want();
        other.hw_id[0] ^= 1;
        assert!(
            guest_vceks(&cache, &roots, &[want(), other], kds::KDS, &fake)
                .await
                .is_err()
        );
        fs::remove_dir_all(cache).unwrap();
    }

    #[test]
    fn a_real_milan_vcek_verifies_against_the_pinned_roots() {
        let vcek = data("vcek_milan.der");
        let parsed = Vcek::from_der(&vcek).unwrap();
        let roots = Roots::pinned().unwrap();
        let (ark, ask) = roots.chain_der(Product::Milan).unwrap();
        let table = CertTable { vcek, ask, ark };
        let want = Want {
            product: Product::Milan,
            hw_id: parsed.hw_id().to_vec(),
            tcb: parsed.tcb(),
        };
        check(&table, &roots, &want).unwrap();
        let mut turin = want.clone();
        turin.product = Product::Turin;
        assert!(check(&table, &roots, &turin).is_err());
    }

    #[test]
    fn atomic_writes_replace_the_file() {
        let dir = tmp();
        let path = dir.join("f");
        write_atomic(&path, b"one").unwrap();
        write_atomic(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        assert!(write_atomic(&dir.join("missing/f"), b"x").is_err());
        // Concurrent writers each use their own temporary file, and one complete copy wins.
        let threads: Vec<_> = (0..8u8)
            .map(|i| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for _ in 0..50 {
                        write_atomic(&path, &[i; 4096]).unwrap();
                    }
                })
            })
            .collect();
        threads.into_iter().for_each(|t| t.join().unwrap());
        let got = fs::read(&path).unwrap();
        assert_eq!(got.len(), 4096);
        assert!(got.iter().all(|&b| b == got[0]));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
