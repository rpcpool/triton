//! `triton machine image push`: encrypts the layers of a local image with the owner's image key,
//! uploads it to the owner's repository in the machine registry over the OCI distribution API,
//! then checks the manifest digest the registry stores.

use std::collections::BTreeMap;
use std::io::{Read as _, Seek as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use reqwest::header::{ACCEPT, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, LOCATION, RANGE};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use tokio::io::AsyncReadExt as _;
use tokio_util::io::ReaderStream;
use triton_machine_image::encrypt::{ATOMIC_PUBLISH, EncryptError, Kek, KeyId, encrypt_image};
use triton_machine_image::{Digest, Verifier};

use super::api::{Client, MAX_PUSH_TTL_SECONDS, RegistryScope};
use super::apicred::{ApiCredential, same_host};
use super::imagekey::{self, KeyArgs};
use super::registry::{Access, MAX_MANIFEST, Reference, Resolver, challenge_of, read_capped};

/// The Triton Machines registry. The scheduler's `--owner-registry` names the same host.
pub const DEFAULT_REGISTRY: &str = "registry.ontriton.io";

const MAX_CHUNK: u64 = 32 * 1024 * 1024;
/// A blob upload fails when the registry takes no data and sends no answer for this long.
const UPLOAD_IDLE: Duration = Duration::from_secs(300);
/// The longest time for one upload request.
const UPLOAD_LIMIT: Duration = Duration::from_secs(24 * 3600);
/// The time to read a registry error answer. An upload request has no shorter deadline.
const ERROR_READ: Duration = Duration::from_secs(30);
/// A registry error answer is a short JSON list.
const MAX_ERROR: usize = 64 * 1024;
/// The registry's DENIED message for a manifest whose layers are not all encrypted.
const ENCRYPTED_ONLY: &str = "accepts encrypted layers only";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";

#[derive(clap::Args)]
pub struct Args {
    /// Local image: a Docker image name, `docker:<ref>`, or `oci:<path>` for an OCI layout directory or tar.
    source: String,
    /// Repository name under your owner prefix. The default is the source image's name.
    #[arg(long)]
    name: Option<String>,
    /// Tag to set in the registry. The default is the source tag, or `latest`.
    #[arg(long)]
    tag: Option<String>,
    /// Machine registry host.
    #[arg(long, env = "TRITON_REGISTRY", default_value = DEFAULT_REGISTRY)]
    registry: String,
    /// Use plain HTTP. For a local development registry only.
    #[arg(long)]
    plain_http: bool,
    /// Push the layers unencrypted. A development switch for a local registry: the machine
    /// registry accepts encrypted images only.
    #[arg(long, conflicts_with = "protect", verbatim_doc_comment)]
    no_encrypt: bool,
    #[command(flatten)]
    key: KeyArgs,
}

/// The pushed image, pinned by the digest the registry stores.
#[derive(Debug, serde::Serialize)]
pub struct Pushed {
    pub image: String,
    pub digest: String,
    pub tag: String,
    /// The KBS resource of the key that wraps the layer keys. None with `--no-encrypt`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
}

/// Stops an encrypted push on a target that cannot publish it, before any side effect.
fn check_platform(no_encrypt: bool, can_encrypt: bool) -> anyhow::Result<()> {
    if !no_encrypt && !can_encrypt {
        bail!("encrypted image push is not supported on this platform yet");
    }
    Ok(())
}

pub async fn run(args: Args, client: &Client) -> anyhow::Result<Pushed> {
    check_platform(args.no_encrypt, ATOMIC_PUBLISH)?;
    // Images live under <registry>/<owner>/, and the scheduler finds the owner from the token.
    let owner = client.account().await.context("look up your account")?;
    let source = prepare(&args, &owner).await?;
    let key = match args.no_encrypt {
        true => None,
        false => Some(imagekey::resolve(client, &args.key).await?),
    };
    let fallback = if args.plain_http {
        None
    } else {
        registry_creds(client, &args.registry).await
    };
    let wrap = key.as_ref().map(|k| (&k.kek, &k.id));
    let pushed = push(&Resolver::new()?, &args, source, fallback.as_ref(), wrap).await?;
    if let Some(k) = &key {
        k.after_push(client).await.with_context(|| {
            format!(
                "published {}, but could not verify image key {}. Keep your key and retry the push",
                pushed.image, k.id
            )
        })?;
        eprintln!(
            "encrypted the layers with image key {} in KBS series {}",
            k.id, k.series
        );
    }
    Ok(pushed)
}

/// A scheduler-minted push token for `registry`. Docker credentials still win when they exist.
async fn registry_creds(client: &Client, registry: &str) -> Option<ApiCredential> {
    match client
        .registry_token(RegistryScope::Push, Some(MAX_PUSH_TTL_SECONDS))
        .await
    {
        Ok(t) if same_host(&t.registry, registry.trim_end_matches('/')) => {
            let bound = ApiCredential::new(&t.registry, &t.username, &t.token);
            bound
                .inspect_err(|e| {
                    eprintln!("note: the scheduler's registry token is unusable: {e:#}")
                })
                .ok()
        }
        Ok(t) => {
            eprintln!(
                "note: the scheduler issues tokens for {}, not {registry}",
                t.registry
            );
            None
        }
        Err(e) => {
            eprintln!("note: no registry token from the scheduler: {e:#}");
            None
        }
    }
}

/// The image name and tag that the source suggests.
#[derive(Debug, Default, PartialEq, Eq)]
struct Hint {
    name: Option<String>,
    tag: Option<String>,
}

impl Hint {
    fn from_ref(r: &str) -> Self {
        match Reference::parse(r) {
            Ok(r) => Self {
                name: r.repository.rsplit('/').next().map(str::to_owned),
                tag: r.tag,
            },
            Err(_) => Self::default(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Source {
    Docker(String),
    Oci(PathBuf),
}

fn parse_source(s: &str) -> Source {
    if let Some(r) = s.strip_prefix("docker:") {
        return Source::Docker(r.to_owned());
    }
    if let Some(p) = s.strip_prefix("oci:") {
        return Source::Oci(PathBuf::from(p));
    }
    if Path::new(s).exists() {
        return Source::Oci(PathBuf::from(s));
    }
    Source::Docker(s.to_owned())
}

/// The source image, selected and named, before anything is encrypted or sent.
struct Prepared {
    layout: Layout,
    image: Selected,
    dest: Reference,
    tag: String,
}

/// Opens the source and checks the flags and the destination name.
async fn prepare(args: &Args, owner: &str) -> anyhow::Result<Prepared> {
    if args.no_encrypt && in_registry_host(&args.registry, DEFAULT_REGISTRY) {
        bail!(
            "--no-encrypt is for a local development registry: {DEFAULT_REGISTRY} accepts \
             encrypted images only"
        );
    }
    let (layout, mut hint) = match parse_source(&args.source) {
        Source::Docker(r) => {
            let tmp = tempfile::tempdir()?;
            eprintln!("exporting {r} from the Docker daemon");
            docker_save(&r, tmp.path()).await?;
            (
                Layout::open(tmp.path().to_owned(), Some(tmp))?,
                Hint::from_ref(&r),
            )
        }
        Source::Oci(p) if p.is_file() => {
            let tmp = tempfile::tempdir()?;
            let f = std::fs::File::open(&p).with_context(|| format!("open {}", p.display()))?;
            tar::Archive::new(f)
                .unpack(tmp.path())
                .with_context(|| format!("unpack {}", p.display()))?;
            (
                Layout::open(tmp.path().to_owned(), Some(tmp))?,
                Hint::default(),
            )
        }
        Source::Oci(p) => (Layout::open(p, None)?, Hint::default()),
    };
    let mut image = layout.select()?;
    if hint.name.is_none() {
        hint = std::mem::take(&mut image.hint);
    }
    let name = args
        .name
        .clone()
        .or(hint.name)
        .context("the source names no image: pass --name")?;
    let tag = args
        .tag
        .clone()
        .or(hint.tag)
        .unwrap_or_else(|| "latest".into());
    check_name(&name)?;
    check_tag(&tag)?;
    let dest = Reference {
        registry: args.registry.trim_end_matches('/').to_owned(),
        repository: format!("{owner}/{name}"),
        tag: Some(tag.clone()),
        digest: None,
    };
    if !args.no_encrypt
        && let Some(l) = image
            .manifest
            .layers
            .iter()
            .find(|l| l.media_type.contains("zstd"))
    {
        bail!(zstd_refusal(&l.digest.to_string()));
    }
    Ok(Prepared {
        layout,
        image,
        dest,
        tag,
    })
}

/// Encrypts the image when `key` is set, then uploads it and checks the stored manifest.
async fn push(
    resolver: &Resolver,
    args: &Args,
    source: Prepared,
    fallback: Option<&ApiCredential>,
    key: Option<(&Kek, &KeyId)>,
) -> anyhow::Result<Pushed> {
    let Prepared {
        mut layout,
        mut image,
        dest,
        tag,
    } = source;
    let key_id = match key {
        Some((kek, id)) => {
            // Encryption checks every source blob against its digest as it reads it.
            (layout, image) = encrypt(&layout, &image, kek, id).await?;
            Some(id.to_string())
        }
        None => {
            let blobs = std::iter::once(&image.manifest.config).chain(&image.manifest.layers);
            for b in blobs {
                layout.verify_blob(b)?;
            }
            None
        }
    };
    let blobs: Vec<&Descriptor> = std::iter::once(&image.manifest.config)
        .chain(&image.manifest.layers)
        .collect();

    let s = Session::connect(resolver, &dest, args.plain_http, fallback).await?;
    for b in &blobs {
        if s.has_blob(&b.digest).await? {
            eprintln!("exists    {}", b.digest);
        } else {
            eprintln!("uploading {} ({} bytes)", b.digest, b.size);
            s.upload_blob(&layout.blob_path(&b.digest), b).await?;
        }
    }
    let header = s
        .put_manifest(&tag, &image.bytes, &image.media_type)
        .await
        .map_err(|e| match key_id {
            None if refused_plain(&e) => e.context(
                "the registry refused the unencrypted image; push it again without --no-encrypt",
            ),
            _ => e,
        })?;
    if let Some(h) = header
        && h != image.digest
    {
        bail!(
            "the registry stored manifest {h} for {}, but the local manifest is {}",
            dest.repository,
            image.digest
        );
    }
    let stored = s.manifest_digest(&image.digest).await?;
    if stored != image.digest {
        bail!(
            "the registry serves manifest {stored} for {}, but the local manifest is {}",
            dest.repository,
            image.digest
        );
    }
    Ok(Pushed {
        image: dest.pinned(&image.digest),
        digest: image.digest.to_string(),
        tag,
        key_id,
    })
}

/// True when the registry refused a manifest because its layers are not encrypted.
fn refused_plain(e: &anyhow::Error) -> bool {
    let text = e.to_string();
    text.contains("DENIED") && text.contains(ENCRYPTED_ONLY)
}

/// Writes the encrypted copy of `image` to a new temporary layout and selects it there.
async fn encrypt(
    layout: &Layout,
    image: &Selected,
    kek: &Kek,
    id: &KeyId,
) -> anyhow::Result<(Layout, Selected)> {
    let tmp = tempfile::tempdir()?;
    let dst = tmp.path().join("encrypted");
    let (src, manifest, out) = (layout.root.clone(), image.digest, dst.clone());
    let (kek, id) = (Kek::from_slice(kek.as_bytes())?, id.clone());
    eprintln!("encrypting the layers of {manifest}");
    let made = tokio::task::spawn_blocking(move || encrypt_image(&src, &manifest, &out, &kek, &id))
        .await?
        .map_err(encrypt_error)?;
    let encrypted = Layout::open(dst, Some(tmp))?;
    let selected = encrypted.select()?;
    if selected.digest != made.digest {
        bail!(
            "the encrypted layout names manifest {}, not {}",
            selected.digest,
            made.digest
        );
    }
    Ok((encrypted, selected))
}

fn zstd_refusal(digest: &str) -> String {
    format!(
        "layer {digest} is zstd-compressed, and machines cannot decrypt zstd layers. Rebuild the \
         image with gzip layers, for example with `docker buildx build --output \
         type=docker,compression=gzip,force-compression=true .`, and push it again"
    )
}

fn encrypt_error(e: EncryptError) -> anyhow::Error {
    match e {
        EncryptError::ZstdLayer { digest } => anyhow::anyhow!(zstd_refusal(&digest)),
        EncryptError::AlreadyEncrypted { digest } => anyhow::anyhow!(
            "layer {digest} is already encrypted; push takes an unencrypted image and encrypts it"
        ),
        e => anyhow::Error::new(e).context("encrypt the image"),
    }
}

/// Whether `registry` is `host` in any spelling [`same_host`] accepts.
fn in_registry_host(registry: &str, host: &str) -> bool {
    same_host(registry.trim_end_matches('/'), host)
}

/// Repository names under the owner prefix: OCI path components joined by `/`.
fn check_name(name: &str) -> anyhow::Result<()> {
    check_repository(name, 200)
}

pub(super) fn check_repository(name: &str, max: usize) -> anyhow::Result<()> {
    let ok = |c: &str| {
        !c.is_empty()
            && c.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
            && c.as_bytes()[0].is_ascii_alphanumeric()
            && c.as_bytes()[c.len() - 1].is_ascii_alphanumeric()
    };
    if name.len() > max || !name.split('/').all(ok) {
        bail!("image name {name:?} must be lowercase path components such as app or team/app");
    }
    Ok(())
}

pub(super) fn check_tag(tag: &str) -> anyhow::Result<()> {
    let b = tag.as_bytes();
    let ok = (1..=128).contains(&b.len())
        && (b[0].is_ascii_alphanumeric() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(c));
    if !ok {
        bail!("tag {tag:?} is not a valid OCI tag");
    }
    Ok(())
}

/// Whether the image reference `r` is in `registry`, in any spelling [`same_host`] accepts.
pub fn in_registry(r: &Reference, registry: &str) -> bool {
    same_host(&r.registry, registry.trim_end_matches('/'))
}

/// Returns an error when `image` is in the machine registry but outside the owner's prefix.
pub fn check_owner_image(image: &str, owner: &str, registry: &str) -> anyhow::Result<()> {
    let r = Reference::parse(image)?;
    if in_registry(&r, registry) && !r.repository.starts_with(&format!("{owner}/")) {
        bail!(
            "{image} is not one of your images: images in {registry} must be under {registry}/{owner}/"
        );
    }
    Ok(())
}

/// Runs `docker save` and unpacks its tar stream into `dir`. Docker 25 writes an OCI layout.
async fn docker_save(r: &str, dir: &Path) -> anyhow::Result<()> {
    if r.starts_with('-') {
        bail!("image reference {r:?} must not start with -");
    }
    let r = r.to_owned();
    let dir = dir.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut child = std::process::Command::new("docker")
            .args(["save", &r])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .context("run docker save")?;
        let out = child.stdout.take().context("docker save stdout")?;
        let unpacked = tar::Archive::new(out).unpack(&dir);
        let status = child.wait()?;
        if !status.success() {
            bail!("docker save {r} failed with {status}");
        }
        unpacked.context("unpack the docker save output")?;
        if !dir.join("oci-layout").exists() {
            bail!("docker save wrote no OCI layout; Docker 25 or newer is needed");
        }
        Ok(())
    })
    .await?
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    #[serde(default)]
    media_type: String,
    #[serde(deserialize_with = "de_digest")]
    digest: Digest,
    size: u64,
    #[serde(default)]
    platform: Option<Platform>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

fn de_digest<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Digest, D::Error> {
    let s = String::deserialize(d)?;
    s.parse().map_err(serde::de::Error::custom)
}

#[derive(Debug, Clone, Deserialize)]
struct Platform {
    architecture: String,
    os: String,
}

#[derive(Debug, Deserialize)]
struct Index {
    manifests: Vec<Descriptor>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    config: Descriptor,
    #[serde(default)]
    layers: Vec<Descriptor>,
}

/// The one image manifest that push uploads.
struct Selected {
    digest: Digest,
    bytes: Vec<u8>,
    media_type: String,
    manifest: Manifest,
    hint: Hint,
}

/// An OCI image layout on disk. `_tmp` keeps an unpacked copy alive.
struct Layout {
    root: PathBuf,
    _tmp: Option<tempfile::TempDir>,
}

impl Layout {
    fn open(root: PathBuf, tmp: Option<tempfile::TempDir>) -> anyhow::Result<Self> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct L {
            image_layout_version: String,
        }
        let p = root.join("oci-layout");
        let text = std::fs::read(&p)
            .with_context(|| format!("{} is not an OCI image layout", root.display()))?;
        let l: L =
            serde_json::from_slice(&text).with_context(|| format!("parse {}", p.display()))?;
        if l.image_layout_version != "1.0.0" {
            bail!("unsupported OCI layout version {}", l.image_layout_version);
        }
        Ok(Self { root, _tmp: tmp })
    }

    fn blob_path(&self, d: &Digest) -> PathBuf {
        self.root
            .join("blobs/sha256")
            .join(hex::encode(d.as_bytes()))
    }

    /// Reads a small blob and checks its size and digest.
    fn read_small(&self, d: &Descriptor) -> anyhow::Result<Vec<u8>> {
        if d.size > MAX_MANIFEST as u64 {
            bail!("{} is larger than {MAX_MANIFEST} bytes", d.digest);
        }
        let p = self.blob_path(&d.digest);
        let bytes = std::fs::read(&p).with_context(|| format!("read blob {}", d.digest))?;
        if bytes.len() as u64 != d.size || Digest::of(&bytes) != d.digest {
            bail!(
                "blob {} in the layout does not match its digest or size",
                d.digest
            );
        }
        Ok(bytes)
    }

    /// Hashes a blob file and checks it against its descriptor.
    fn verify_blob(&self, d: &Descriptor) -> anyhow::Result<()> {
        let p = self.blob_path(&d.digest);
        let mut f =
            std::fs::File::open(&p).with_context(|| format!("blob {} is missing", d.digest))?;
        let mut v = Verifier::new(d.digest);
        let mut buf = vec![0u8; 1 << 20];
        let mut size = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            size += n as u64;
            v.update(&buf[..n]);
        }
        v.finish().map_err(|e| {
            anyhow::anyhow!(
                "blob {} in the layout does not match its digest: {e}",
                d.digest
            )
        })?;
        if size != d.size {
            bail!(
                "blob {} has {size} bytes, the manifest says {}",
                d.digest,
                d.size
            );
        }
        Ok(())
    }

    /// Picks the image from `index.json`. An image index resolves to its linux/amd64 manifest.
    fn select(&self) -> anyhow::Result<Selected> {
        let p = self.root.join("index.json");
        let text = std::fs::read(&p).with_context(|| format!("read {}", p.display()))?;
        let index: Index =
            serde_json::from_slice(&text).with_context(|| format!("parse {}", p.display()))?;
        let [top] = index.manifests.as_slice() else {
            bail!(
                "the layout holds {} images; push needs exactly one",
                index.manifests.len()
            );
        };
        let hint = top
            .annotations
            .get("io.containerd.image.name")
            .map(|n| Hint::from_ref(n))
            .unwrap_or_default();
        let mut d = top.clone();
        for _ in 0..2 {
            let bytes = self.read_small(&d)?;
            let kind = media_type(&d, &bytes);
            if kind == OCI_INDEX || kind == DOCKER_LIST {
                let idx: Index = serde_json::from_slice(&bytes).context("parse the image index")?;
                d = idx
                    .manifests
                    .into_iter()
                    .find(|m| {
                        m.platform
                            .as_ref()
                            .is_some_and(|p| p.os == "linux" && p.architecture == "amd64")
                            && self.blob_path(&m.digest).exists()
                    })
                    .context("the image has no linux/amd64 manifest in the layout")?;
                continue;
            }
            if kind != OCI_MANIFEST && kind != DOCKER_MANIFEST {
                bail!(
                    "{} has media type {kind:?}, not an image manifest",
                    d.digest
                );
            }
            let manifest: Manifest =
                serde_json::from_slice(&bytes).context("parse the manifest")?;
            return Ok(Selected {
                digest: d.digest,
                bytes,
                media_type: kind,
                manifest,
                hint,
            });
        }
        bail!("the image index nests too deeply")
    }
}

/// The media type from the manifest itself, else from its descriptor.
fn media_type(d: &Descriptor, bytes: &[u8]) -> String {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct M {
        media_type: Option<String>,
    }
    serde_json::from_slice::<M>(bytes)
        .ok()
        .and_then(|m| m.media_type)
        .unwrap_or_else(|| d.media_type.clone())
}

/// One authenticated connection to a repository in the registry.
struct Session<'a> {
    resolver: &'a Resolver,
    base: reqwest::Url,
    repo: String,
    access: Access<'a>,
}

impl<'a> Session<'a> {
    async fn connect(
        resolver: &'a Resolver,
        dest: &Reference,
        plain_http: bool,
        fallback: Option<&'a ApiCredential>,
    ) -> anyhow::Result<Self> {
        let base = reqwest::Url::parse(&dest.url(plain_http))?;
        let ping = base.join("/v2/")?;
        let resp = resolver
            .http
            .get(ping.clone())
            .send()
            .await
            .with_context(|| format!("GET {ping}"))?;
        let access = match resp.status() {
            s if s.is_success() => Access::Shared(None),
            StatusCode::UNAUTHORIZED => {
                let challenge = challenge_of(&resp);
                let scope = format!("repository:{}:pull,push", dest.repository);
                // The API's push token answers only on its own client, inside the registry.
                resolver
                    .access(dest, &base, &challenge, fallback, Some(&scope))
                    .await?
            }
            s => bail!("{}: registry answered {s} for /v2/", dest.registry),
        };
        Ok(Self {
            resolver,
            base,
            repo: dest.repository.clone(),
            access,
        })
    }

    fn req(&self, method: Method, url: reqwest::Url) -> anyhow::Result<reqwest::RequestBuilder> {
        self.resolver.request(&self.access, method, url)
    }

    fn url(&self, path: &str) -> anyhow::Result<reqwest::Url> {
        Ok(self.base.join(&format!("/v2/{}/{path}", self.repo))?)
    }

    async fn has_blob(&self, d: &Digest) -> anyhow::Result<bool> {
        let resp = self
            .req(Method::HEAD, self.url(&format!("blobs/{d}"))?)?
            .send()
            .await?;
        match resp.status() {
            s if s.is_success() => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            s => bail!("HEAD blob {d}: registry answered {s}"),
        }
    }

    fn upload_location(&self, resp: &reqwest::Response) -> anyhow::Result<reqwest::Url> {
        let loc = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .context("the registry sent no upload location")?;
        let url = resp.url().join(loc)?;
        if resp.url().origin() != self.base.origin()
            || url.origin() != self.base.origin()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            bail!(
                "the registry sent an upload location outside the registry: {}",
                url.origin().ascii_serialization()
            );
        }
        Ok(url)
    }

    /// Send small blobs directly. For multipart uploads the final PUT only commits the digest.
    async fn upload_blob(&self, path: &Path, d: &Descriptor) -> anyhow::Result<()> {
        let resp = self
            .req(Method::POST, self.url("blobs/uploads/")?)?
            .send()
            .await?;
        if resp.status() != StatusCode::ACCEPTED {
            bail!("start upload of {}: {}", d.digest, reg_error(resp).await);
        }
        let mut url = self.upload_location(&resp)?;
        let file = tokio::fs::File::open(path).await?;
        if d.size > MAX_CHUNK {
            let chunk = chunk_size(d.size);
            let mut offset = 0;
            while offset < d.size {
                let len = chunk.min(d.size - offset);
                let end = offset + len - 1;
                let req = self
                    .req(Method::PATCH, url)?
                    .header(CONTENT_RANGE, format!("{offset}-{end}"));
                let resp = send_file(req, file.try_clone().await?, len, UPLOAD_IDLE)
                    .await
                    .with_context(|| format!("upload {} at byte {offset}", d.digest))?;
                if resp.status() != StatusCode::ACCEPTED {
                    bail!(
                        "upload {} at byte {offset}: {}",
                        d.digest,
                        reg_error(resp).await
                    );
                }
                check_range(&resp, end)?;
                url = self.upload_location(&resp)?;
                offset += len;
            }
        }
        url.query_pairs_mut()
            .append_pair("digest", &d.digest.to_string());
        let req = self.req(Method::PUT, url)?;
        let resp = if d.size > MAX_CHUNK {
            req.header(CONTENT_LENGTH, 0)
                .timeout(UPLOAD_IDLE)
                .send()
                .await
                .map_err(anyhow::Error::from)
        } else {
            send_file(req, file, d.size, UPLOAD_IDLE).await
        }
        .with_context(|| format!("upload {}", d.digest))?;
        if resp.status() != StatusCode::CREATED {
            bail!("upload {}: {}", d.digest, reg_error(resp).await);
        }
        if let Some(h) = digest_header(&resp)
            && h != d.digest
        {
            bail!(
                "the registry stored blob {h}, but the local blob is {}",
                d.digest
            );
        }
        Ok(())
    }

    async fn put_manifest(
        &self,
        tag: &str,
        bytes: &[u8],
        media_type: &str,
    ) -> anyhow::Result<Option<Digest>> {
        let resp = self
            .req(Method::PUT, self.url(&format!("manifests/{tag}"))?)?
            .header(CONTENT_TYPE, media_type)
            .body(bytes.to_vec())
            .send()
            .await?;
        if resp.status() != StatusCode::CREATED {
            bail!("put manifest {tag}: {}", reg_error(resp).await);
        }
        Ok(digest_header(&resp))
    }

    /// Fetches the manifest back by digest and hashes what the registry serves.
    async fn manifest_digest(&self, d: &Digest) -> anyhow::Result<Digest> {
        let resp = self
            .req(Method::GET, self.url(&format!("manifests/{d}"))?)?
            .header(ACCEPT, format!("{OCI_MANIFEST}, {DOCKER_MANIFEST}"))
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("get manifest {d}: {}", reg_error(resp).await);
        }
        Ok(Digest::of(
            &read_capped(resp, MAX_MANIFEST, "manifest").await?,
        ))
    }
}

// Balance equal-sized parts to avoid a one-byte final range.
fn chunk_size(size: u64) -> u64 {
    size.div_ceil(size.div_ceil(MAX_CHUNK).max(1))
}

fn check_range(resp: &reqwest::Response, end: u64) -> anyhow::Result<()> {
    let range = resp
        .headers()
        .get(RANGE)
        .and_then(|v| v.to_str().ok())
        .context("the registry sent no upload range")?;
    if range.strip_prefix("bytes=").unwrap_or(range) != format!("0-{end}") {
        bail!("expected the registry to acknowledge bytes 0-{end}");
    }
    Ok(())
}

/// Sends `file` as the body of `req`, with [`UPLOAD_LIMIT`] in place of the client's deadline.
/// It fails when the file position stands still for `idle` and no answer comes.
async fn send_file(
    req: reqwest::RequestBuilder,
    file: tokio::fs::File,
    len: u64,
    idle: Duration,
) -> anyhow::Result<reqwest::Response> {
    // The clone shares the file position with the body that reqwest reads.
    let mut probe = file.try_clone().await?.into_std().await;
    let send = req
        .timeout(UPLOAD_LIMIT)
        .header(CONTENT_TYPE, "application/octet-stream")
        .header(CONTENT_LENGTH, len)
        .body(reqwest::Body::wrap_stream(ReaderStream::with_capacity(
            file.take(len),
            64 * 1024,
        )))
        .send();
    tokio::pin!(send);
    let (mut at, mut since) = (probe.stream_position()?, Instant::now());
    loop {
        tokio::select! {
            resp = &mut send => return Ok(resp?),
            () = tokio::time::sleep(idle / 4) => {
                let now = probe.stream_position()?;
                if now != at {
                    (at, since) = (now, Instant::now());
                } else if since.elapsed() >= idle {
                    bail!("the registry took no data and sent no answer for {idle:?}");
                }
            }
        }
    }
}

fn digest_header(resp: &reqwest::Response) -> Option<Digest> {
    resp.headers()
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
}

/// Formats an OCI distribution error answer: the status and the first error code and message.
async fn reg_error(resp: reqwest::Response) -> String {
    reg_error_within(resp, ERROR_READ).await
}

/// [`reg_error`], with the status alone when the body takes longer than `limit`.
async fn reg_error_within(resp: reqwest::Response, limit: Duration) -> String {
    #[derive(Deserialize)]
    struct E {
        errors: Vec<Item>,
    }
    #[derive(Deserialize)]
    struct Item {
        code: String,
        #[serde(default)]
        message: String,
    }
    let status = resp.status();
    let body = read_capped(resp, MAX_ERROR, "the registry error");
    let body = tokio::time::timeout(limit, body).await;
    let body = body.ok().and_then(Result::ok).unwrap_or_default();
    match serde_json::from_slice::<E>(&body) {
        Ok(E { errors }) if !errors.is_empty() => {
            let e = &errors[0];
            let msg: String = e
                .message
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect();
            format!("{status}: {} {msg}", e.code)
        }
        _ => status.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_encrypted_push_needs_a_publishing_platform() {
        let e = check_platform(false, false).err().unwrap().to_string();
        assert_eq!(
            e,
            "encrypted image push is not supported on this platform yet"
        );
        check_platform(true, false).unwrap();
        check_platform(false, true).unwrap();
        #[cfg(target_os = "linux")]
        const {
            assert!(ATOMIC_PUBLISH)
        };
        #[cfg(windows)]
        const {
            assert!(!ATOMIC_PUBLISH)
        };
    }
    use axum::body::Bytes;
    use axum::http::{HeaderMap, HeaderValue, Method as M, StatusCode as S, Uri};
    use axum::response::{IntoResponse, Response};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Store {
        blobs: HashMap<String, Vec<u8>>,
        manifests: HashMap<String, Vec<u8>>,
        uploads: usize,
        parts: Vec<usize>,
        pending: Vec<u8>,
        reject_part: Option<&'static str>,
        commits: usize,
        /// Serve this instead of the stored manifest on GET.
        tampered: Option<Vec<u8>>,
        /// Refuse a manifest with a layer that is not encrypted, as the Triton registry does.
        encrypted_only: bool,
        /// Refuse every manifest PUT with a plain authorization DENIED.
        deny_push: bool,
    }

    type Shared = Arc<Mutex<Store>>;

    /// A file of `len` bytes, open for an upload.
    async fn upload_file(dir: &Path, len: usize) -> tokio::fs::File {
        let path = dir.join("blob");
        std::fs::write(&path, vec![7u8; len]).unwrap();
        tokio::fs::File::open(path).await.unwrap()
    }

    #[tokio::test]
    async fn a_blob_upload_outlives_the_deadline_of_control_requests() {
        // The registry takes the blob after 600 ms. The client's own deadline is 200 ms.
        let app = axum::Router::new().fallback(|body: Bytes| async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            (S::CREATED, body.len().to_string())
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/upload", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = upload_file(dir.path(), 4096).await;
        let resp = send_file(http.put(&url), file, 4096, Duration::from_secs(30)).await;
        assert_eq!(resp.unwrap().text().await.unwrap(), "4096");
        // A control request on the same client still has its deadline.
        assert!(http.put(&url).send().await.unwrap_err().is_timeout());
    }

    #[tokio::test]
    async fn an_error_answer_whose_body_never_comes_shows_the_status() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        // The server sends the head of an error answer, promises a body and sends none.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/upload", l.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut socket, _)) = l.accept().await {
                let mut request = [0u8; 4096];
                let _ = socket.read(&mut request).await;
                let head = "HTTP/1.1 500 Internal Server Error\r\ncontent-length: 10\r\n\r\n";
                socket.write_all(head.as_bytes()).await.unwrap();
                held.push(socket);
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let file = upload_file(dir.path(), 16).await;
        let idle = Duration::from_secs(30);
        let resp = send_file(reqwest::Client::new().put(&url), file, 16, idle).await;
        let shown = reg_error_within(resp.unwrap(), Duration::from_millis(300));
        let shown = tokio::time::timeout(Duration::from_secs(10), shown).await;
        assert_eq!(
            shown.expect("the read must stop"),
            "500 Internal Server Error"
        );
    }

    #[tokio::test]
    async fn a_stalled_blob_upload_fails() {
        // The server accepts the connection, reads nothing and answers nothing.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/upload", l.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = l.accept().await {
                held.push(socket);
            }
        });
        let dir = tempfile::tempdir().unwrap();
        // A blob larger than the socket buffers stalls mid-file; a small one stalls at its end.
        for len in [64 * 1024 * 1024, 1024] {
            let file = upload_file(dir.path(), len).await;
            let req = reqwest::Client::new().put(&url);
            let sent = send_file(req, file, len as u64, Duration::from_millis(400));
            let sent = tokio::time::timeout(Duration::from_secs(20), sent).await;
            let err = sent.expect("the upload must give up").unwrap_err();
            assert!(err.to_string().contains("took no data"), "{len}: {err}");
        }
    }

    /// A registry with Basic auth for `acct:tok` that hashes everything it stores itself.
    async fn registry(store: Shared) -> String {
        let app = axum::Router::new()
            .fallback(move |m: M, uri: Uri, h: HeaderMap, body: Bytes| {
                let store = store.clone();
                async move { handle(&store, m, uri, h, body) }
            })
            .layer(axum::extract::DefaultBodyLimit::max(MAX_CHUNK as usize));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("127.0.0.1:{}", addr.port())
    }

    fn handle(store: &Shared, m: M, uri: Uri, h: HeaderMap, body: Bytes) -> Response {
        let want = format!("Basic {}", STANDARD.encode("acct:tok"));
        if h.get("authorization").and_then(|v| v.to_str().ok()) != Some(&want) {
            let mut r = S::UNAUTHORIZED.into_response();
            r.headers_mut().insert(
                "www-authenticate",
                HeaderValue::from_static(r#"Basic realm="t""#),
            );
            return r;
        }
        let path = uri.path();
        if path == "/v2/" {
            return S::OK.into_response();
        }
        let rest = path
            .strip_prefix("/v2/acct/app/")
            .expect("only acct/app is used");
        let mut s = store.lock().unwrap();
        let with_digest = |code: S, d: &Digest| {
            let mut r = code.into_response();
            r.headers_mut().insert(
                "docker-content-digest",
                HeaderValue::from_str(&d.to_string()).unwrap(),
            );
            r
        };
        match (m, rest.split_once('/')) {
            (M::HEAD, Some(("blobs", d))) => if s.blobs.contains_key(d) {
                S::OK
            } else {
                S::NOT_FOUND
            }
            .into_response(),
            (M::POST, Some(("blobs", "uploads/"))) => {
                s.uploads += 1;
                let mut r = S::ACCEPTED.into_response();
                let loc = format!("/v2/acct/app/blobs/uploads/{}?state=x", s.uploads);
                r.headers_mut()
                    .insert("location", HeaderValue::from_str(&loc).unwrap());
                r
            }
            (M::PATCH, Some(("blobs", _))) => {
                let start = s.pending.len();
                let end = start + body.len() - 1;
                let state = if start == 0 {
                    "state=x".to_owned()
                } else {
                    format!("state={start}")
                };
                assert_eq!(uri.query(), Some(state.as_str()));
                assert_eq!(h[CONTENT_LENGTH], body.len().to_string());
                assert_eq!(h[CONTENT_RANGE], format!("{start}-{end}"));
                assert_eq!(h[CONTENT_TYPE], "application/octet-stream");
                s.parts.push(body.len());
                s.pending.extend_from_slice(&body);
                let mut location = format!("?state={}", end + 1);
                let mut range = format!("0-{end}");
                match s.reject_part {
                    Some("status") => return S::RANGE_NOT_SATISFIABLE.into_response(),
                    Some("redirect") => {
                        return (S::TEMPORARY_REDIRECT, [(LOCATION, "?state=redirect")])
                            .into_response();
                    }
                    Some("offset") => range = format!("0-{start}"),
                    Some("origin") => location = "https://other.invalid/upload".into(),
                    _ => {}
                }
                (S::ACCEPTED, [(LOCATION, location), (RANGE, range)]).into_response()
            }
            (M::PUT, Some(("blobs", _))) => {
                s.commits += 1;
                let q = uri.query().unwrap_or_default();
                let body = if s.pending.is_empty() {
                    body.to_vec()
                } else {
                    assert!(body.is_empty());
                    assert_eq!(h[CONTENT_LENGTH], "0");
                    assert!(q.starts_with(&format!("state={}&digest=", s.pending.len())));
                    std::mem::take(&mut s.pending)
                };
                let d = q
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("digest="))
                    .unwrap();
                let d = d.replace("%3A", ":");
                let actual = Digest::of(&body);
                if actual.to_string() != d {
                    return S::BAD_REQUEST.into_response();
                }
                s.blobs.insert(d, body);
                with_digest(S::CREATED, &actual)
            }
            (M::PUT, Some(("manifests", tag))) => {
                if s.deny_push {
                    let msg = "requested access to the resource is denied";
                    let e = serde_json::json!({"errors": [{"code": "DENIED", "message": msg}]});
                    return (S::FORBIDDEN, e.to_string()).into_response();
                }
                if s.encrypted_only && !encrypted_layers(&body) {
                    let msg = "this account accepts encrypted layers only: media type \
                               application/vnd.oci.image.layer.v1.tar+encrypted";
                    let e = serde_json::json!({"errors": [{"code": "DENIED", "message": msg}]});
                    return (S::FORBIDDEN, e.to_string()).into_response();
                }
                let d = Digest::of(&body);
                s.manifests.insert(tag.to_owned(), body.to_vec());
                s.manifests.insert(d.to_string(), body.to_vec());
                with_digest(S::CREATED, &d)
            }
            (M::GET, Some(("manifests", r))) => {
                match s.tampered.clone().or(s.manifests.get(r).cloned()) {
                    Some(b) => ([(CONTENT_TYPE, OCI_MANIFEST)], b).into_response(),
                    None => S::NOT_FOUND.into_response(),
                }
            }
            (M::GET, Some(("blobs", d))) => match s.blobs.get(d).cloned() {
                Some(b) => b.into_response(),
                None => S::NOT_FOUND.into_response(),
            },
            _ => S::METHOD_NOT_ALLOWED.into_response(),
        }
    }

    fn encrypted_layers(manifest: &[u8]) -> bool {
        let m: serde_json::Value = serde_json::from_slice(manifest).unwrap();
        m["layers"].as_array().unwrap().iter().all(|l| {
            let t = l["mediaType"].as_str().unwrap();
            t == triton_machine_image::encrypt::LAYER_TAR_ENCRYPTED
                || t == triton_machine_image::encrypt::LAYER_TAR_GZIP_ENCRYPTED
        })
    }

    fn write_blob(dir: &Path, bytes: &[u8]) -> Digest {
        let d = Digest::of(bytes);
        let p = dir.join("blobs/sha256").join(hex::encode(d.as_bytes()));
        std::fs::write(p, bytes).unwrap();
        d
    }

    fn desc(media_type: &str, d: &Digest, size: usize) -> serde_json::Value {
        serde_json::json!({"mediaType": media_type, "digest": d.to_string(), "size": size})
    }

    /// An OCI layout with one image. With `as_index`, the top entry is an index with an amd64
    /// manifest and an arm64 manifest that is not in the layout. Returns the manifest digest.
    fn layout(dir: &Path, as_index: bool) -> (Digest, Digest) {
        layout_with(dir, as_index, "application/vnd.oci.image.layer.v1.tar")
    }

    const LAYER: &[u8] = b"not really a tar, the registry does not care";
    const OWNER: &str = "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10";

    fn layout_with(dir: &Path, as_index: bool, layer_type: &str) -> (Digest, Digest) {
        let config =
            br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
        layout_with_content(dir, as_index, layer_type, config, LAYER)
    }

    fn layout_with_content(
        dir: &Path,
        as_index: bool,
        layer_type: &str,
        config: &[u8],
        layer: &[u8],
    ) -> (Digest, Digest) {
        std::fs::create_dir_all(dir.join("blobs/sha256")).unwrap();
        std::fs::write(dir.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
        let cd = write_blob(dir, config);
        let ld = write_blob(dir, layer);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": desc("application/vnd.oci.image.config.v1+json", &cd, config.len()),
            "layers": [desc(layer_type, &ld, layer.len())],
        }))
        .unwrap();
        let md = write_blob(dir, &manifest);
        let mut top = desc(OCI_MANIFEST, &md, manifest.len());
        if as_index {
            let mut amd = top.clone();
            amd["platform"] = serde_json::json!({"architecture": "amd64", "os": "linux"});
            let mut arm = desc(OCI_MANIFEST, &Digest::of(b"absent"), 6);
            arm["platform"] = serde_json::json!({"architecture": "arm64", "os": "linux"});
            let idx = serde_json::to_vec(&serde_json::json!({
                "schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": [arm, amd],
            }))
            .unwrap();
            let id = write_blob(dir, &idx);
            top = desc(OCI_INDEX, &id, idx.len());
        }
        top["annotations"] =
            serde_json::json!({"io.containerd.image.name": "docker.io/library/app:v1"});
        let index = serde_json::json!({"schemaVersion": 2, "manifests": [top]});
        std::fs::write(dir.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
        (md, ld)
    }

    fn resolver() -> Resolver {
        Resolver::with_creds(Box::new(|_| Box::pin(async { Ok(None) }))).unwrap()
    }

    /// Plain push arguments: `--no-encrypt` to the test registry.
    fn args(source: &Path, registry: &str) -> Args {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            push: Args,
        }
        let source = format!("oci:{}", source.display());
        let cli = Cli::try_parse_from(["t", &source, "--registry", registry, "--no-encrypt"]);
        let mut a = cli.unwrap().push;
        a.name = None;
        a.tag = None;
        a.plain_http = false;
        a
    }

    async fn push_as(
        a: &Args,
        owner: &str,
        fallback: Option<&ApiCredential>,
        key: Option<(&Kek, &KeyId)>,
    ) -> anyhow::Result<Pushed> {
        let source = prepare(a, owner).await?;
        push(&resolver(), a, source, fallback, key).await
    }

    /// The API credential for the test registry at `host`.
    fn creds(host: &str) -> ApiCredential {
        ApiCredential::at(&format!("http://{host}"), "acct", "tok")
    }

    #[tokio::test]
    async fn push_prints_the_digest_the_registry_stores() {
        for as_index in [false, true] {
            let store = Shared::default();
            let host = registry(store.clone()).await;
            let dir = tempfile::tempdir().unwrap();
            let (md, _) = layout(dir.path(), as_index);
            let p = push_as(&args(dir.path(), &host), "acct", Some(&creds(&host)), None)
                .await
                .unwrap();
            assert_eq!(p.image, format!("{host}/acct/app@{md}"));
            assert_eq!(p.tag, "v1");
            let s = store.lock().unwrap();
            assert_eq!(Digest::of(&s.manifests["v1"]), md);
            assert_eq!(p.digest, md.to_string());
            assert_eq!(s.blobs.len(), 2);
        }
    }

    #[test]
    fn chunks_end_on_a_complete_or_shorter_part() {
        for size in [2 * MAX_CHUNK, 2 * MAX_CHUNK + 1, 3 * MAX_CHUNK - 1] {
            let chunk = chunk_size(size);
            let last = (size - 1) % chunk + 1;
            assert!((5 * 1024 * 1024..=MAX_CHUNK).contains(&chunk));
            assert!((2..=chunk).contains(&last));
            assert_eq!(size.div_ceil(chunk), size.div_ceil(MAX_CHUNK));
        }
    }

    #[tokio::test]
    async fn large_layer_tracks_each_location_and_commits_the_complete_digest() {
        let dir = tempfile::tempdir().unwrap();
        let store = Shared::default();
        let host = registry(store.clone()).await;
        let mut layer = vec![0; 105 * 1024 * 1024 + 1];
        for (i, block) in layer.chunks_mut(1024 * 1024).enumerate() {
            block.fill(i as u8);
        }
        let (_, digest) = layout_with_content(
            dir.path(),
            false,
            "application/vnd.oci.image.layer.v1.tar",
            br#"{"architecture":"amd64","os":"linux"}"#,
            &layer,
        );
        let size = layer.len();
        drop(layer);
        push_as(&args(dir.path(), &host), "acct", Some(&creds(&host)), None)
            .await
            .unwrap();
        let s = store.lock().unwrap();
        let part = size.div_ceil(4);
        assert_eq!(s.parts, [part, part, part, size - 3 * part]);
        assert_eq!(s.blobs[&digest.to_string()].len(), size);
        assert_eq!(s.commits, 2);
    }

    #[tokio::test]
    async fn invalid_patch_answers_stop_before_commit() {
        let dir = tempfile::tempdir().unwrap();
        let size = MAX_CHUNK as usize + 1;
        let file = upload_file(dir.path(), size).await;
        drop(file);
        let blob: Descriptor =
            serde_json::from_value(desc("layer", &Digest::of(&[]), size)).unwrap();
        for (failure, expected) in [
            ("status", "416"),
            ("redirect", "307"),
            ("offset", "acknowledge"),
            ("origin", "outside the registry"),
        ] {
            let store = Shared::default();
            store.lock().unwrap().reject_part = Some(failure);
            let host = registry(store.clone()).await;
            let dest = Reference::parse(&format!("{host}/acct/app:v1")).unwrap();
            let resolver = resolver();
            let auth = creds(&host);
            let session = Session::connect(&resolver, &dest, true, Some(&auth))
                .await
                .unwrap();
            let err = session
                .upload_blob(&dir.path().join("blob"), &blob)
                .await
                .unwrap_err();
            assert!(err.to_string().contains(expected), "{err:#}");
            let s = store.lock().unwrap();
            assert_eq!(s.parts.len(), 1);
            assert_eq!(s.commits, 0);
        }
    }

    #[tokio::test]
    async fn push_skips_blobs_the_registry_has() {
        let store = Shared::default();
        let host = registry(store.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        layout(dir.path(), false);
        let a = args(dir.path(), &host);
        push_as(&a, "acct", Some(&creds(&host)), None)
            .await
            .unwrap();
        push_as(&a, "acct", Some(&creds(&host)), None)
            .await
            .unwrap();
        assert_eq!(store.lock().unwrap().uploads, 2);
    }

    #[tokio::test]
    async fn a_changed_blob_fails_before_upload() {
        let store = Shared::default();
        let host = registry(store.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (_, ld) = layout(dir.path(), false);
        std::fs::write(
            dir.path()
                .join("blobs/sha256")
                .join(hex::encode(ld.as_bytes())),
            b"changed",
        )
        .unwrap();
        let err = push_as(&args(dir.path(), &host), "acct", Some(&creds(&host)), None)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains(&format!("blob {ld} in the layout does not match")),
            "{err}"
        );
        assert!(store.lock().unwrap().blobs.is_empty());
    }

    #[tokio::test]
    async fn a_different_stored_manifest_fails() {
        let store = Shared::default();
        store.lock().unwrap().tampered = Some(b"{}".to_vec());
        let host = registry(store).await;
        let dir = tempfile::tempdir().unwrap();
        layout(dir.path(), false);
        let err = push_as(&args(dir.path(), &host), "acct", Some(&creds(&host)), None)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("the registry serves manifest"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn push_needs_credentials() {
        let host = registry(Shared::default()).await;
        let dir = tempfile::tempdir().unwrap();
        layout(dir.path(), false);
        let err = push_as(&args(dir.path(), &host), "acct", None, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("needs credentials"), "{err}");
    }

    #[tokio::test]
    async fn pushes_an_oci_tar_with_name_and_tag() {
        let store = Shared::default();
        let host = registry(store.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let (md, _) = layout(dir.path(), false);
        let tar_path = dir.path().join("image.tar");
        {
            let mut b = tar::Builder::new(std::fs::File::create(&tar_path).unwrap());
            for f in ["oci-layout", "index.json", "blobs"] {
                let p = dir.path().join(f);
                if p.is_dir() {
                    b.append_dir_all(f, p).unwrap();
                } else {
                    b.append_path_with_name(p, f).unwrap();
                }
            }
            b.finish().unwrap();
        }
        let mut a = args(&tar_path, &host);
        a.name = None;
        a.tag = Some("prod".into());
        let p = push_as(&a, "acct", Some(&creds(&host)), None)
            .await
            .unwrap();
        assert_eq!(p.image, format!("{host}/acct/app@{md}"));
        assert!(store.lock().unwrap().manifests.contains_key("prod"));
    }

    /// The layer key options inside a key packet, unwrapped with the KEK as CDH does.
    #[cfg(unix)]
    fn unwrap_packet(packet: &str, kek: &Kek, kid: &KeyId) -> Vec<u8> {
        use aes_gcm::aead::{Aead as _, KeyInit as _};
        let packet: serde_json::Value =
            serde_json::from_slice(&STANDARD.decode(packet).unwrap()).unwrap();
        assert_eq!(packet["kid"], kid.as_str());
        assert_eq!(packet["wrap_type"], "A256GCM");
        let iv = STANDARD.decode(packet["iv"].as_str().unwrap()).unwrap();
        let wrapped = STANDARD
            .decode(packet["wrapped_data"].as_str().unwrap())
            .unwrap();
        aes_gcm::Aes256Gcm::new(kek.as_bytes().into())
            .decrypt(aes_gcm::Nonce::from_slice(&iv), wrapped.as_slice())
            .unwrap()
    }

    fn encrypting(dir: &Path, host: &str) -> (Args, Kek, KeyId) {
        let mut a = args(dir, host);
        a.no_encrypt = false;
        let kek = Kek::from_slice(&[4; 32]).unwrap();
        let id = imagekey::key_id(OWNER, "default", &kek).unwrap();
        (a, kek, id)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn push_encrypts_every_layer_for_the_guest() {
        use tokio::io::AsyncReadExt as _;
        use triton_machine_image::encrypt::{
            ANNOTATION_KEY_PACKET, ANNOTATION_PUBOPTS, LAYER_TAR_ENCRYPTED,
        };
        for as_index in [false, true] {
            let store = Shared::default();
            store.lock().unwrap().encrypted_only = true;
            let host = registry(store.clone()).await;
            let dir = tempfile::tempdir().unwrap();
            let (plain, ld) = layout(dir.path(), as_index);
            let (a, kek, id) = encrypting(dir.path(), &host);
            let p = push_as(&a, "acct", Some(&creds(&host)), Some((&kek, &id)))
                .await
                .unwrap();
            assert_eq!(p.key_id.as_deref(), Some(id.as_str()));
            let json = serde_json::to_value(&p).unwrap();
            assert_eq!(json["key_id"], id.as_str());
            let (stored, blobs) = {
                let s = store.lock().unwrap();
                (s.manifests["v1"].clone(), s.blobs.clone())
            };
            let stored = &stored;
            assert_ne!(Digest::of(stored), plain);
            assert_eq!(p.image, format!("{host}/acct/app@{}", Digest::of(stored)));
            let m: serde_json::Value = serde_json::from_slice(stored).unwrap();
            assert_eq!(m["mediaType"], OCI_MANIFEST);
            let layers = m["layers"].as_array().unwrap();
            assert_eq!(layers.len(), 1);
            let layer = &layers[0];
            assert_eq!(layer["mediaType"], LAYER_TAR_ENCRYPTED);
            let ann: BTreeMap<String, String> =
                serde_json::from_value(layer["annotations"].clone()).unwrap();
            assert!(ann.contains_key(ANNOTATION_PUBOPTS));
            // The stored blob opens with the KEK through the guest's decrypt call.
            let ct = &blobs[layer["digest"].as_str().unwrap()];
            assert_ne!(ct.as_slice(), LAYER);
            let opts = unwrap_packet(&ann[ANNOTATION_KEY_PACKET], &kek, &id);
            let (mut r, digest) =
                ocicrypt_rs::encryption::async_decrypt_layer(ct.as_slice(), Some(&ann), &opts)
                    .unwrap();
            let mut out = Vec::new();
            r.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, LAYER);
            assert_eq!(digest, ld.to_string());
            // The config travels unchanged; the plain layer never reaches the registry.
            assert!(blobs.contains_key(m["config"]["digest"].as_str().unwrap()));
            assert!(!blobs.contains_key(&ld.to_string()));
        }
    }

    #[tokio::test]
    async fn the_registry_refusal_of_a_plain_image_is_shown() {
        let store = Shared::default();
        store.lock().unwrap().encrypted_only = true;
        let host = registry(store.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        layout(dir.path(), false);
        let a = args(dir.path(), &host);
        let e = push_as(&a, "acct", Some(&creds(&host)), None).await;
        let e = format!("{:#}", e.unwrap_err());
        assert!(e.contains("without --no-encrypt"), "{e}");
        assert!(
            e.contains("DENIED this account accepts encrypted layers only"),
            "{e}"
        );
        assert!(store.lock().unwrap().manifests.is_empty());
    }

    #[tokio::test]
    async fn an_authorization_refusal_keeps_its_own_message() {
        let store = Shared::default();
        store.lock().unwrap().deny_push = true;
        let host = registry(store.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        layout(dir.path(), false);
        let a = args(dir.path(), &host);
        let e = push_as(&a, "acct", Some(&creds(&host)), None).await;
        let e = format!("{:#}", e.unwrap_err());
        assert!(e.contains("DENIED requested access"), "{e}");
        assert!(!e.contains("--no-encrypt"), "{e}");
    }

    #[tokio::test]
    async fn no_encrypt_is_refused_for_the_machine_registry() {
        let dir = tempfile::tempdir().unwrap();
        layout(dir.path(), false);
        for r in [
            DEFAULT_REGISTRY,
            "Registry.OnTriton.io",
            "registry.ontriton.io:443/",
        ] {
            let a = args(dir.path(), r);
            let e = push_as(&a, "acct", None, None).await.unwrap_err();
            assert!(
                e.to_string().contains("accepts encrypted images only"),
                "{e}"
            );
        }
    }

    #[tokio::test]
    async fn a_zstd_layer_is_refused_before_any_upload() {
        let store = Shared::default();
        let host = registry(store.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        layout_with(
            dir.path(),
            false,
            "application/vnd.oci.image.layer.v1.tar+zstd",
        );
        let (a, kek, id) = encrypting(dir.path(), &host);
        let e = push_as(&a, "acct", Some(&creds(&host)), Some((&kek, &id)))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("zstd") && e.contains("compression=gzip"), "{e}");
        assert!(store.lock().unwrap().blobs.is_empty());
        // The same words come from the encryption itself.
        let mapped = encrypt_error(EncryptError::ZstdLayer {
            digest: "sha256:00".into(),
        });
        assert!(mapped.to_string().contains("force-compression=true"));
    }

    #[test]
    fn parses_sources() {
        assert_eq!(parse_source("nginx:1"), Source::Docker("nginx:1".into()));
        assert_eq!(parse_source("docker:/x"), Source::Docker("/x".into()));
        assert_eq!(parse_source("oci:img"), Source::Oci("img".into()));
        assert_eq!(parse_source("/"), Source::Oci("/".into()));
        assert_eq!(
            Hint::from_ref("ghcr.io/rpcpool/guest:v2"),
            Hint {
                name: Some("guest".into()),
                tag: Some("v2".into())
            }
        );
    }

    #[test]
    fn checks_names_and_tags() {
        for ok in ["app", "team/app", "a.b-c_d"] {
            check_name(ok).unwrap();
        }
        for bad in ["", "App", "../x", "a//b", "/a", "a/", "-a"] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        check_tag("v1.2_3-rc").unwrap();
        for bad in ["", ".x", "a/b", "a:b"] {
            assert!(check_tag(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn the_registry_token_goes_only_to_its_registry() {
        let app = axum::Router::new().route(
            "/v1/registry/token",
            axum::routing::post(
                |axum::Json(request): axum::Json<serde_json::Value>| async move {
                    assert_eq!(
                        request,
                        serde_json::json!({"scope": "push", "ttl_seconds": 43200})
                    );
                    axum::Json(serde_json::json!({
                        "registry": "registry.ontriton.io", "username": "acct", "token": "jwt-1",
                    }))
                },
            ),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let tok = super::super::config::Token::new("tok").unwrap();
        let c = Client::new(&format!("http://{addr}"), tok).unwrap();
        let creds = registry_creds(&c, "registry.ontriton.io/").await.unwrap();
        let shown = format!("{creds:?}");
        assert_eq!(
            shown,
            "ApiCredential(registry.ontriton.io, acct, <redacted>)"
        );
        assert!(registry_creds(&c, "other.example").await.is_none());
        let down = Client::new(
            "http://127.0.0.1:1",
            super::super::config::Token::new("t").unwrap(),
        );
        assert!(
            registry_creds(&down.unwrap(), "registry.ontriton.io")
                .await
                .is_none()
        );
    }

    #[test]
    fn owner_images_stay_under_the_owner() {
        let d = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let r = DEFAULT_REGISTRY;
        check_owner_image(&format!("{r}/acct/app@{d}"), "acct", r).unwrap();
        check_owner_image(&format!("ghcr.io/rpcpool/app@{d}"), "acct", r).unwrap();
        let err = check_owner_image(&format!("{r}/other/app@{d}"), "acct", r).unwrap_err();
        assert!(err.to_string().contains("not one of your images"), "{err}");
        assert!(check_owner_image(&format!("{r}/acct-2/app@{d}"), "acct", r).is_err());
        // Every spelling of the registry is the registry.
        for other in ["Registry.OnTriton.io", "registry.ontriton.io:443"] {
            assert!(check_owner_image(&format!("{other}/other/app@{d}"), "acct", r).is_err());
            assert!(in_registry(
                &Reference::parse(&format!("{other}/a/b:1")).unwrap(),
                r
            ));
        }
        let port = Reference::parse("registry.ontriton.io:444/a/b:1").unwrap();
        assert!(!in_registry(&port, r));
    }
}
