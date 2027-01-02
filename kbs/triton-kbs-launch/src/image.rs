//! The image folder check: every file in `SHA256SUMS` matches, and the files QEMU reads are listed.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use sha2::{Digest as _, Sha256};

use crate::{Result, err};

/// The image files that QEMU reads. `SHA256SUMS` must list each of them.
pub const IMAGE_FILES: [&str; 5] = [
    "OVMF.fd",
    "bzImage",
    "initrd.cpio",
    "cmdline",
    "launch.json",
];

pub fn sha256_file(path: &Path) -> Result<String> {
    let io = |e: std::io::Error| err!("read {}: {e}", path.display());
    let mut f = File::open(path).map_err(io)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(io)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Checks every file in the image's `SHA256SUMS` and returns the sha256 of `SHA256SUMS`.
pub fn verify(image: &Path) -> Result<String> {
    let sums = image.join("SHA256SUMS");
    let text = std::fs::read_to_string(&sums).map_err(|e| err!("read {}: {e}", sums.display()))?;
    let mut listed = BTreeMap::new();
    for (n, line) in text.lines().enumerate().map(|(i, l)| (i + 1, l)) {
        let (digest, name) = line
            .split_once("  ")
            .ok_or_else(|| err!("SHA256SUMS line {n} is not '<sha256>  <name>'"))?;
        let hex_ok = digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !hex_ok {
            return Err(err!("SHA256SUMS line {n} is not '<sha256>  <name>'"));
        }
        if name.is_empty()
            || name.contains('/')
            || name == "."
            || name == ".."
            || listed.contains_key(name)
        {
            return Err(err!("SHA256SUMS line {n} names {name:?}"));
        }
        listed.insert(name, digest);
    }
    let missing: Vec<_> = IMAGE_FILES
        .iter()
        .filter(|n| !listed.contains_key(*n))
        .copied()
        .collect();
    if !missing.is_empty() {
        return Err(err!("SHA256SUMS does not list {}", missing.join(" ")));
    }
    for (name, digest) in &listed {
        if sha256_file(&image.join(name))? != *digest {
            return Err(err!("{name} does not match SHA256SUMS"));
        }
    }
    Ok(hex::encode(Sha256::digest(text.as_bytes())))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    pub fn folder(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "triton-kbs-launch-image-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Writes `files` and a SHA256SUMS over `listed`, plus `extra` lines.
    pub fn write_image(dir: &Path, files: &[(&str, &str)], listed: &[&str], extra: &str) {
        for (name, body) in files {
            fs::write(dir.join(name), body).unwrap();
        }
        write_sums(dir, listed, extra);
    }

    pub fn write_sums(dir: &Path, listed: &[&str], extra: &str) {
        let mut sums = String::new();
        for name in listed {
            sums.push_str(&format!(
                "{}  {name}\n",
                sha256_file(&dir.join(name)).unwrap()
            ));
        }
        sums.push_str(extra);
        fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    }

    fn all() -> Vec<&'static str> {
        IMAGE_FILES
            .iter()
            .copied()
            .chain(["measurements.json"])
            .collect()
    }

    fn image(tag: &str) -> PathBuf {
        let dir = folder(tag);
        let names = all();
        let files: Vec<_> = names.iter().map(|n| (*n, *n)).collect();
        write_image(&dir, &files, &names, "");
        dir
    }

    #[test]
    fn a_matching_image_passes() {
        let dir = image("ok");
        assert_eq!(verify(&dir).unwrap().len(), 64);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_changed_file_fails() {
        let dir = image("changed");
        for name in ["initrd.cpio", "measurements.json"] {
            let mut body = fs::read(dir.join(name)).unwrap();
            body.push(b'x');
            fs::write(dir.join(name), body).unwrap();
            let e = verify(&dir).unwrap_err();
            assert_eq!(e.0, format!("{name} does not match SHA256SUMS"));
            write_sums(&dir, &all(), "");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_unlisted_launch_file_fails() {
        let dir = image("unlisted");
        let listed: Vec<_> = IMAGE_FILES
            .iter()
            .copied()
            .filter(|n| *n != "bzImage")
            .collect();
        write_sums(&dir, &listed, "");
        assert_eq!(
            verify(&dir).unwrap_err().0,
            "SHA256SUMS does not list bzImage"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn malformed_lines_fail() {
        let dir = image("malformed");
        let good = sha256_file(&dir.join("cmdline")).unwrap();
        for extra in [
            format!("{good} cmdline\n"),
            format!("{good}  ../cmdline\n"),
            format!("{}  cmdline2\n", good.to_uppercase()),
            format!("{good}  cmdline\n"),
        ] {
            write_sums(&dir, &IMAGE_FILES, &extra);
            assert!(verify(&dir).is_err(), "{extra}");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
