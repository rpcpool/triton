//! Encrypts the layers of an OCI image with the ocicrypt-rs layer cipher that guests decrypt.
//! AES-256-GCM under a KEK wraps each layer's private options into a Confidential Containers
//! key packet. The guest fetches that KEK from the KBS by its `kbs:///` key ID.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[cfg(unix)]
use aes_gcm::aead::{Aead, KeyInit};
#[cfg(unix)]
use aes_gcm::{Aes256Gcm, Nonce};
#[cfg(unix)]
use base64::Engine as _;
#[cfg(unix)]
use base64::engine::general_purpose::STANDARD;
#[cfg(unix)]
use ocicrypt_rs::blockcipher::{
    AES256CTR, EncryptionFinalizer, LayerBlockCipherHandler, LayerBlockCipherOptions,
};
use ring::rand::{SecureRandom, SystemRandom};
#[cfg(unix)]
use serde::Serialize;
use serde_json::{Map, Value};
#[cfg(unix)]
use sha2::{Digest as _, Sha256};
#[cfg(unix)]
use zeroize::Zeroize;
use zeroize::Zeroizing;

use crate::{Digest, DigestError, Verifier};

pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const DOCKER_CONFIG: &str = "application/vnd.docker.container.image.v1+json";

pub const LAYER_TAR_ENCRYPTED: &str = "application/vnd.oci.image.layer.v1.tar+encrypted";
pub const LAYER_TAR_GZIP_ENCRYPTED: &str = "application/vnd.oci.image.layer.v1.tar+gzip+encrypted";

/// The layer annotation that holds the public cipher options, with the HMAC.
pub const ANNOTATION_PUBOPTS: &str = "org.opencontainers.image.enc.pubopts";
/// The layer annotation that holds the wrapped key packet for the guest's key provider.
pub const ANNOTATION_KEY_PACKET: &str =
    "org.opencontainers.image.enc.keys.provider.attestation-agent";
const ANNOTATION_ENC_PREFIX: &str = "org.opencontainers.image.enc.";

#[cfg(unix)]
const WRAP_TYPE: &str = "A256GCM";
const MAX_MANIFEST: u64 = 4 << 20;
const CHUNK: usize = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum EncryptError {
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },
    #[error("the KEK must be exactly 32 bytes, got {0}")]
    KekLength(usize),
    #[error(
        "key ID {0:?} must look like kbs:///<repo>/<type>/<tag>, each part made of letters, digits, '_', '-' and '.', not starting with '.'"
    )]
    KeyId(String),
    #[error("the OS random number generator failed: {0}")]
    Rng(String),
    #[error("layer cipher: {0}")]
    Cipher(String),
    #[error("{} already exists", .0.display())]
    OutputExists(PathBuf),
    #[error("this system has no rename that refuses to replace an existing path")]
    NoAtomicPublish,
    #[error("blob {digest} in the layout does not match its digest: {source}")]
    BlobDigest {
        digest: Digest,
        #[source]
        source: DigestError,
    },
    #[error("blob {digest} has {actual} bytes, the manifest says {expected}")]
    BlobSize {
        digest: Digest,
        expected: u64,
        actual: u64,
    },
    #[error("manifest {0} is larger than {MAX_MANIFEST} bytes")]
    ManifestTooLarge(Digest),
    #[error("malformed manifest: {0}")]
    Manifest(String),
    #[error("{0} is an image index; select one image manifest first")]
    ImageIndex(Digest),
    #[error("{digest} has media type {media_type:?}, not an image manifest")]
    NotAManifest { digest: Digest, media_type: String },
    #[error("the config has media type {0:?}, not an OCI or Docker image config")]
    UnsupportedConfig(String),
    #[error("the image has no layers")]
    NoLayers,
    #[error(
        "layer {digest} is zstd-compressed, and the guest cannot decrypt zstd layers; rebuild or re-save the image with gzip layers"
    )]
    ZstdLayer { digest: String },
    #[error("layer {digest} is already encrypted")]
    AlreadyEncrypted { digest: String },
    #[error("layer {digest} is non-distributable; such layers cannot be encrypted")]
    NonDistributable { digest: String },
    #[error("layer {digest} has unsupported media type {media_type:?}")]
    UnsupportedLayer { digest: String, media_type: String },
    #[error("AES-256-GCM key wrap failed")]
    Wrap,
}

type Result<T, E = EncryptError> = std::result::Result<T, E>;

fn io_err(context: impl fmt::Display) -> impl FnOnce(io::Error) -> EncryptError {
    move |source| EncryptError::Io {
        context: context.to_string(),
        source,
    }
}

#[cfg(unix)]
fn cipher_err(e: impl fmt::Display) -> EncryptError {
    EncryptError::Cipher(e.to_string())
}

fn fill_random(out: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(out)
        .map_err(|e| EncryptError::Rng(e.to_string()))
}

/// A 32-byte key-encryption key. The KBS stores it as raw bytes. It is zeroized on drop.
pub struct Kek(Zeroizing<[u8; 32]>);

impl Kek {
    pub const LEN: usize = 32;

    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let mut key = Zeroizing::new([0u8; 32]);
        if bytes.len() != Self::LEN {
            return Err(EncryptError::KekLength(bytes.len()));
        }
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }

    /// A new random KEK from the OS random number generator.
    pub fn generate() -> Result<Self> {
        let mut key = Zeroizing::new([0u8; 32]);
        fill_random(key.as_mut())?;
        Ok(Self(key))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Kek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Kek(..)")
    }
}

/// A KBS resource URI, `kbs:///<repo>/<type>/<tag>`, that names the KEK.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyId(String);

impl KeyId {
    pub fn new(repo: &str, kind: &str, tag: &str) -> Result<Self> {
        format!("kbs:///{repo}/{kind}/{tag}").parse()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Matches the KBS resource path segment `[a-zA-Z0-9_\-]+[a-zA-Z0-9_\-\.]*`.
fn valid_segment(s: &str) -> bool {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let bytes = s.as_bytes();
    !bytes.is_empty() && ok(bytes[0]) && bytes.iter().all(|&b| ok(b) || b == b'.')
}

impl FromStr for KeyId {
    type Err = EncryptError;

    fn from_str(s: &str) -> Result<Self> {
        let path = s
            .strip_prefix("kbs:///")
            .ok_or_else(|| EncryptError::KeyId(s.to_string()))?;
        let segments: Vec<&str> = path.split('/').collect();
        if segments.len() != 3 || !segments.iter().all(|seg| valid_segment(seg)) {
            return Err(EncryptError::KeyId(s.to_string()));
        }
        Ok(Self(s.to_string()))
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The digest and size of an encrypted blob and the annotations that let the guest open it.
#[derive(Debug)]
struct SealedLayer {
    digest: Digest,
    size: u64,
    annotations: [(&'static str, String); 2],
}

/// The Confidential Containers annotation packet that CDH unwraps with the KEK from the KBS.
#[cfg(unix)]
#[derive(Serialize)]
struct KeyPacket<'a> {
    kid: &'a str,
    wrapped_data: String,
    iv: String,
    wrap_type: &'a str,
}

/// Wraps the private options JSON with AES-256-GCM under the KEK, tag appended and no AAD.
#[cfg(unix)]
fn key_packet(kid: &KeyId, kek: &Kek, iv: &[u8; 12], privopts: &[u8]) -> Result<Vec<u8>> {
    let wrapped = Aes256Gcm::new(kek.as_bytes().into())
        .encrypt(Nonce::from_slice(iv), privopts)
        .map_err(|_| EncryptError::Wrap)?;
    let packet = KeyPacket {
        kid: kid.as_str(),
        wrapped_data: STANDARD.encode(wrapped),
        iv: STANDARD.encode(iv),
        wrap_type: WRAP_TYPE,
    };
    Ok(serde_json::to_vec(&packet).expect("serialize the key packet"))
}

/// Feeds the plaintext to the layer cipher and checks it against the descriptor as it passes.
#[cfg(unix)]
struct Checked<'a, R> {
    inner: R,
    verifier: &'a mut Verifier,
    read: &'a mut u64,
}

#[cfg(unix)]
impl<R: Read> Read for Checked<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.verifier.update(&buf[..n]);
        *self.read += n as u64;
        Ok(n)
    }
}

/// Encrypts one blob as it streams with the ocicrypt-rs `AES_256_CTR_HMAC_SHA256` cipher.
#[cfg(unix)]
fn seal_layer<R: Read, W: Write>(
    src: R,
    mut dst: W,
    expected: Digest,
    size: u64,
    kek: &Kek,
    kid: &KeyId,
) -> Result<SealedLayer> {
    let mut verifier = Verifier::new(expected);
    let mut read = 0u64;
    let mut out_hash = Sha256::new();
    let mut total = 0u64;
    let mut lbco = LayerBlockCipherOptions::default();
    let mut lbch = LayerBlockCipherHandler::default();
    let checked = Checked {
        inner: src,
        verifier: &mut verifier,
        read: &mut read,
    };
    lbch.encrypt(checked, AES256CTR, &mut lbco)
        .map_err(cipher_err)?;
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = match lbch.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_err(format!("encrypt blob {expected}"))(e)),
        };
        out_hash.update(&buf[..n]);
        dst.write_all(&buf[..n])
            .map_err(io_err("write the encrypted layer"))?;
        total += n as u64;
    }
    dst.flush().map_err(io_err("write the encrypted layer"))?;
    lbch.finalized_lbco(&mut lbco).map_err(cipher_err)?;
    drop(lbch);

    let plain = verifier
        .finish()
        .map_err(|source| EncryptError::BlobDigest {
            digest: expected,
            source,
        })?;
    if read != size {
        return Err(EncryptError::BlobSize {
            digest: expected,
            expected: size,
            actual: read,
        });
    }
    lbco.private.digest = plain.to_string();

    // Serialized the way ocicrypt-rs `EncLayerFinalizer::finalize_annotations` does.
    let pubopts = serde_json::to_vec(&lbco.public).expect("serialize the public options");
    let mut privopts = Zeroizing::new(Vec::with_capacity(256));
    serde_json::to_writer(&mut *privopts, &lbco.private).expect("serialize the private options");
    lbco.private.symmetric_key.zeroize();
    let mut iv = [0u8; 12];
    fill_random(&mut iv)?;
    let packet = key_packet(kid, kek, &iv, &privopts)?;
    Ok(SealedLayer {
        digest: Digest(out_hash.finalize().into()),
        size: total,
        annotations: [
            (ANNOTATION_KEY_PACKET, STANDARD.encode(packet)),
            (ANNOTATION_PUBOPTS, STANDARD.encode(pubopts)),
        ],
    })
}

#[cfg(not(unix))]
fn seal_layer<R: Read, W: Write>(
    _src: R,
    _dst: W,
    _expected: Digest,
    _size: u64,
    _kek: &Kek,
    _kid: &KeyId,
) -> Result<SealedLayer> {
    Err(EncryptError::NoAtomicPublish)
}

/// The encrypted image manifest in the output layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptedImage {
    pub digest: Digest,
    pub size: u64,
}

/// What an encrypted layer becomes, decided before any blob is written.
fn encrypted_media_type(layer: &Map<String, Value>) -> Result<&'static str> {
    let digest = layer
        .get("digest")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let media_type = layer.get("mediaType").and_then(Value::as_str).unwrap_or("");
    let annotated = layer
        .get("annotations")
        .and_then(Value::as_object)
        .is_some_and(|a| a.keys().any(|k| k.starts_with(ANNOTATION_ENC_PREFIX)));
    if media_type.ends_with("+encrypted") || annotated {
        return Err(EncryptError::AlreadyEncrypted { digest });
    }
    if media_type.contains("nondistributable")
        || media_type.contains(".foreign.")
        || layer.contains_key("urls")
    {
        return Err(EncryptError::NonDistributable { digest });
    }
    if media_type.contains("zstd") {
        return Err(EncryptError::ZstdLayer { digest });
    }
    match media_type {
        "application/vnd.oci.image.layer.v1.tar"
        | "application/vnd.docker.image.rootfs.diff.tar" => Ok(LAYER_TAR_ENCRYPTED),
        "application/vnd.oci.image.layer.v1.tar+gzip"
        | "application/vnd.docker.image.rootfs.diff.tar.gzip" => Ok(LAYER_TAR_GZIP_ENCRYPTED),
        _ => Err(EncryptError::UnsupportedLayer {
            digest,
            media_type: media_type.to_string(),
        }),
    }
}

fn descriptor_digest(d: &Map<String, Value>) -> Result<(Digest, u64)> {
    let digest = d
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| EncryptError::Manifest("a descriptor has no digest".into()))?;
    let digest: Digest = digest
        .parse()
        .map_err(|_| EncryptError::Manifest(format!("unsupported digest {digest:?}")))?;
    let size = d
        .get("size")
        .and_then(Value::as_u64)
        .ok_or_else(|| EncryptError::Manifest(format!("descriptor {digest} has no size")))?;
    Ok((digest, size))
}

fn blob_path(root: &Path, d: &Digest) -> PathBuf {
    root.join("blobs/sha256").join(hex::encode(d.as_bytes()))
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn open_regular(path: &Path) -> io::Result<File> {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    // NONBLOCK: the open of a FIFO returns at once, and the check below refuses it.
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let file = File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    Ok(file)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn open_regular(path: &Path) -> io::Result<File> {
    if !fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    Ok(file)
}

fn check_real_dir(dir: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(dir)?.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a directory",
        ));
    }
    Ok(())
}

fn open_blob(root: &Path, d: &Digest) -> Result<File> {
    check_real_dir(&root.join("blobs"))
        .and_then(|()| check_real_dir(&root.join("blobs/sha256")))
        .and_then(|()| open_regular(&blob_path(root, d)))
        .map_err(io_err(format!("open blob {d}")))
}

/// Copies a blob into the output layout and checks its digest and size.
fn copy_blob(src: &Path, dst: &Path, d: &Digest, size: u64) -> Result<()> {
    let mut f = open_blob(src, d)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dst.join("blobs/sha256"))
        .map_err(io_err("create a temporary blob"))?;
    let mut v = Verifier::new(*d);
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(io_err(format!("read blob {d}")))?;
        if n == 0 {
            break;
        }
        v.update(&buf[..n]);
        tmp.write_all(&buf[..n])
            .map_err(io_err(format!("copy blob {d}")))?;
        total += n as u64;
    }
    v.finish()
        .map_err(|source| EncryptError::BlobDigest { digest: *d, source })?;
    if total != size {
        return Err(EncryptError::BlobSize {
            digest: *d,
            expected: size,
            actual: total,
        });
    }
    tmp.persist(blob_path(dst, d))
        .map_err(|e| io_err(format!("store blob {d}"))(e.error))?;
    Ok(())
}

fn write_blob(dst: &Path, bytes: &[u8]) -> Result<Digest> {
    let d = Digest::of(bytes);
    fs::write(blob_path(dst, &d), bytes).map_err(io_err(format!("write blob {d}")))?;
    Ok(d)
}

/// Writes `v` with sorted object keys and no whitespace, so equal manifests hash equally.
fn canonical_json(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push(b'{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, k).expect("write to a Vec");
                out.push(b':');
                canonical_json(&m[k], out);
            }
            out.push(b'}');
        }
        Value::Array(a) => {
            out.push(b'[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                canonical_json(item, out);
            }
            out.push(b']');
        }
        scalar => serde_json::to_writer(&mut *out, scalar).expect("write to a Vec"),
    }
}

fn read_manifest(src: &Path, digest: &Digest) -> Result<Map<String, Value>> {
    let f = open_blob(src, digest)?;
    let mut bytes = Vec::new();
    f.take(MAX_MANIFEST + 1)
        .read_to_end(&mut bytes)
        .map_err(io_err(format!("read manifest {digest}")))?;
    if bytes.len() as u64 > MAX_MANIFEST {
        return Err(EncryptError::ManifestTooLarge(*digest));
    }
    let actual = Digest::of(&bytes);
    if actual != *digest {
        return Err(EncryptError::BlobDigest {
            digest: *digest,
            source: DigestError::Mismatch {
                expected: *digest,
                actual,
            },
        });
    }
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|e| EncryptError::Manifest(format!("parse {digest}: {e}")))?;
    let Value::Object(m) = value else {
        return Err(EncryptError::Manifest(format!(
            "{digest} is not a JSON object"
        )));
    };
    let media_type = m.get("mediaType").and_then(Value::as_str).unwrap_or("");
    if media_type == OCI_INDEX || media_type == DOCKER_LIST || m.contains_key("manifests") {
        return Err(EncryptError::ImageIndex(*digest));
    }
    if !media_type.is_empty() && media_type != OCI_MANIFEST && media_type != DOCKER_MANIFEST {
        return Err(EncryptError::NotAManifest {
            digest: *digest,
            media_type: media_type.to_string(),
        });
    }
    Ok(m)
}

/// Encrypts every layer of `manifest` in the OCI layout `src` into a new layout at `dst`.
/// The config stays byte-identical, and `dst` appears only when every blob is written.
pub fn encrypt_image(
    src: &Path,
    manifest: &Digest,
    dst: &Path,
    kek: &Kek,
    kid: &KeyId,
) -> Result<EncryptedImage> {
    if !ATOMIC_PUBLISH {
        return Err(EncryptError::NoAtomicPublish);
    }
    if fs::symlink_metadata(dst).is_ok() {
        return Err(EncryptError::OutputExists(dst.to_path_buf()));
    }
    let mut m = read_manifest(src, manifest)?;

    let config = m
        .get_mut("config")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| EncryptError::Manifest("no config descriptor".into()))?;
    let config_type = config
        .get("mediaType")
        .and_then(Value::as_str)
        .unwrap_or("");
    match config_type {
        OCI_CONFIG => {}
        DOCKER_CONFIG => {
            config.insert("mediaType".into(), OCI_CONFIG.into());
        }
        other => return Err(EncryptError::UnsupportedConfig(other.to_string())),
    }
    let (config_digest, config_size) = descriptor_digest(config)?;

    let layers = m
        .get_mut("layers")
        .and_then(Value::as_array_mut)
        .ok_or(EncryptError::NoLayers)?;
    if layers.is_empty() {
        return Err(EncryptError::NoLayers);
    }
    let mut plan = Vec::with_capacity(layers.len());
    for layer in layers.iter() {
        let layer = layer
            .as_object()
            .ok_or_else(|| EncryptError::Manifest("a layer is not a JSON object".into()))?;
        plan.push((encrypted_media_type(layer)?, descriptor_digest(layer)?));
    }

    let parent = match dst.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let staging = tempfile::Builder::new()
        .prefix(".triton-encrypt-")
        .tempdir_in(parent)
        .map_err(io_err(format!(
            "create a directory in {}",
            parent.display()
        )))?;
    let out = staging.path();
    fs::create_dir_all(out.join("blobs/sha256")).map_err(io_err("create the blob directory"))?;

    copy_blob(src, out, &config_digest, config_size)?;

    for (layer, (media_type, (digest, size))) in layers.iter_mut().zip(plan) {
        let layer = layer.as_object_mut().expect("checked above");
        let source = open_blob(src, &digest)?;
        let mut tmp = tempfile::NamedTempFile::new_in(out.join("blobs/sha256"))
            .map_err(io_err("create a temporary blob"))?;
        let sealed = seal_layer(
            io::BufReader::with_capacity(CHUNK, source),
            io::BufWriter::with_capacity(CHUNK, tmp.as_file_mut()),
            digest,
            size,
            kek,
            kid,
        )?;
        tmp.persist(blob_path(out, &sealed.digest))
            .map_err(|e| io_err(format!("store blob {}", sealed.digest))(e.error))?;

        layer.insert("mediaType".into(), media_type.into());
        layer.insert("digest".into(), sealed.digest.to_string().into());
        layer.insert("size".into(), sealed.size.into());
        // Embedded `data` holds the plaintext blob, so it must not reach the output manifest.
        layer.remove("data");
        let annotations = layer
            .entry("annotations")
            .or_insert_with(|| Value::Object(Map::new()));
        let annotations = annotations
            .as_object_mut()
            .ok_or_else(|| EncryptError::Manifest(format!("layer {digest} annotations")))?;
        for (k, v) in sealed.annotations {
            annotations.insert(k.into(), v.into());
        }
    }

    m.insert("mediaType".into(), OCI_MANIFEST.into());
    let mut bytes = Vec::new();
    canonical_json(&Value::Object(m), &mut bytes);
    let digest = write_blob(out, &bytes)?;
    let size = bytes.len() as u64;

    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": [{"mediaType": OCI_MANIFEST, "digest": digest.to_string(), "size": size}],
    });
    let mut index_bytes = Vec::new();
    canonical_json(&index, &mut index_bytes);
    fs::write(out.join("index.json"), index_bytes).map_err(io_err("write index.json"))?;
    fs::write(out.join("oci-layout"), br#"{"imageLayoutVersion":"1.0.0"}"#)
        .map_err(io_err("write oci-layout"))?;

    publish(&staging.keep(), dst)?;
    Ok(EncryptedImage { digest, size })
}

/// Moves the finished layout from `staging` to `dst`, and removes `staging` if that fails.
fn publish(staging: &Path, dst: &Path) -> Result<()> {
    if let Err(e) = rename_no_replace(staging, dst) {
        let _ = fs::remove_dir_all(staging);
        match e.kind() {
            io::ErrorKind::AlreadyExists => {
                return Err(EncryptError::OutputExists(dst.to_path_buf()));
            }
            io::ErrorKind::Unsupported => return Err(EncryptError::NoAtomicPublish),
            _ => {}
        }
        return Err(io_err(format!("move the layout to {}", dst.display()))(e));
    }
    Ok(())
}

/// Whether this target can publish the layout without replacing an existing path.
pub const ATOMIC_PUBLISH: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple"
));

/// Fails with `AlreadyExists` if anything exists at `to`, also an empty directory.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE).map_err(io::Error::from)
}

/// This target has no atomic no-replace rename, so it refuses to publish.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn rename_no_replace(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(all(test, unix))]
mod tests;
