//! The per-boot admin key for Trustee's loopback admin API. Trustee reads the public PEM and
//! the writer reads the private key. Both live on tmpfs and never persist.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use p384::SecretKey;
use p384::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _, LineEnding};
use rand_core::{OsRng, RngCore as _};

use crate::{Error, Result};

/// The public key file, `public_key_uri` in `kbs.toml`.
pub fn public_path(dir: &Path) -> PathBuf {
    dir.join("admin.pub")
}

/// The private key file that `triton-kbs-writer` reads.
pub fn private_path(dir: &Path) -> PathBuf {
    dir.join("writer.key")
}

/// Makes a new ES384 (P-384) key pair and writes the public PEM (0444) and the private PKCS#8
/// PEM for root and group `gid` (0440).
pub fn prepare(dir: &Path, gid: u32) -> Result<()> {
    let key = loop {
        let mut scalar = zeroize::Zeroizing::new([0u8; 48]);
        OsRng
            .try_fill_bytes(scalar.as_mut())
            .map_err(|e| Error::Config(format!("admin key: {e}")))?;
        // Bytes outside the scalar range are not a key. Draw again.
        if let Ok(key) = SecretKey::from_slice(scalar.as_ref()) {
            break key;
        }
    };
    let public = key
        .public_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| Error::Config(format!("admin key: {e}")))?;
    let private = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| Error::Config(format!("admin key: {e}")))?;
    let io = |p: &Path| {
        let p = p.display().to_string();
        move |e| Error::Io(p, e)
    };
    fs::create_dir_all(dir).map_err(io(dir))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).map_err(io(dir))?;
    for (path, text, mode) in [
        (private_path(dir), private.as_bytes(), 0o440),
        (public_path(dir), public.as_bytes(), 0o444),
    ] {
        let _ = fs::remove_file(&path);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(io(&path))?;
        file.write_all(text).map_err(io(&path))?;
        crate::confine::share_with(&path, gid, mode)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use p384::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};

    use super::*;

    #[test]
    fn each_boot_gets_a_new_matching_pair() {
        let dir = std::env::temp_dir().join(format!("admin-key-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let gid = std::os::unix::fs::MetadataExt::gid(&fs::metadata(&dir).unwrap());
        prepare(&dir, gid).unwrap();
        let read = |p: PathBuf| fs::read_to_string(p).unwrap();
        let secret = SecretKey::from_pkcs8_pem(&read(private_path(&dir))).unwrap();
        let public = p384::PublicKey::from_public_key_pem(&read(public_path(&dir))).unwrap();
        assert_eq!(secret.public_key(), public);
        let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(private_path(&dir)), 0o440);
        assert_eq!(mode(public_path(&dir)), 0o444);
        prepare(&dir, gid).unwrap();
        let again = p384::PublicKey::from_public_key_pem(&read(public_path(&dir))).unwrap();
        assert_ne!(again, public);
        fs::remove_dir_all(&dir).unwrap();
    }
}
