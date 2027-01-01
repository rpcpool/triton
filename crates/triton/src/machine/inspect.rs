//! Reads OCI image manifests and indexes for `triton image inspect`.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use tokio::sync::OnceCell;
use triton_machine_image::Digest;
use triton_machine_image::encrypt::{
    ANNOTATION_KEY_PACKET, LAYER_TAR_ENCRYPTED, LAYER_TAR_GZIP_ENCRYPTED, OCI_MANIFEST,
};

use super::apicred::ApiCredential;
use super::registry::{Access, FetchedManifest, Reference, Resolver};
use super::{api, config, imagekey, kbs};
use crate::kbs::write::{Kind, valid_name};

pub(super) const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub(super) const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
pub(super) const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const LIMITS: &str = "Compatibility also depends on layer contents, KBS key availability, genpolicy, and the runtime.";

#[derive(clap::Subcommand)]
pub enum Command {
    /// Inspect the manifest, layers and encryption of a registry image.
    Inspect(Args),
}

#[derive(clap::Args)]
pub struct Args {
    /// Registry image name with an optional tag or sha256 digest.
    #[arg(value_name = "REF")]
    reference: String,
    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,
}

pub async fn run(command: Command) -> anyhow::Result<()> {
    let Command::Inspect(args) = command;
    let reference = parse_reference(&args.reference)?;
    let report = inspect(&Resolver::new()?, &reference).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        report.print();
    }
    Ok(())
}

fn parse_reference(input: &str) -> anyhow::Result<Reference> {
    let mut reference =
        Reference::parse(input).map_err(|_| anyhow::anyhow!("invalid image reference"))?;
    let host = reqwest::Url::parse(&format!("https://{}", reference.registry))
        .map_err(|_| anyhow::anyhow!("invalid registry host"))?;
    ensure!(
        host.has_host()
            && host.username().is_empty()
            && host.password().is_none()
            && host.path() == "/"
            && host.query().is_none()
            && host.fragment().is_none(),
        "invalid registry host"
    );
    ensure!(
        reference
            .repository
            .split('/')
            .all(|part| !matches!(part, "" | "." | "..")),
        "invalid image repository path"
    );
    if let Some(tag) = &reference.tag {
        let tag = tag.as_bytes();
        ensure!(
            (1..=128).contains(&tag.len())
                && (tag[0].is_ascii_alphanumeric() || tag[0] == b'_')
                && tag
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(c)),
            "invalid image tag"
        );
    }
    if matches!(
        reference.registry.as_str(),
        "docker.io" | "index.docker.io" | "registry-1.docker.io"
    ) && !reference.repository.contains('/')
    {
        reference.repository = format!("library/{}", reference.repository);
    }
    Ok(reference)
}

async fn configured_pull() -> anyhow::Result<Option<ApiCredential>> {
    let path = config::path()?;
    let file = config::load(&path)?;
    let env_token = std::env::var("TRITON_TOKEN").ok().filter(|t| !t.is_empty());
    if env_token.is_none() && file.token.is_none() {
        return Ok(None);
    }
    let token = config::token(env_token, &file, &path)?;
    let endpoint = config::api(std::env::var("TRITON_API").ok(), &file);
    let client = api::Client::new(&endpoint, token)?;
    Ok(Some(kbs::mint_local_pull(&client).await?))
}

async fn fetch(
    resolver: &Resolver,
    reference: &Reference,
    triton_pull: &OnceCell<Option<ApiCredential>>,
) -> anyhow::Result<FetchedManifest> {
    resolver
        .fetch_manifest(reference, async |base, challenge| {
            access(resolver, reference, base, challenge, triton_pull).await
        })
        .await
}

/// Answers a 401 `challenge` of the registry of `reference`.
async fn access<'a>(
    resolver: &Resolver,
    reference: &Reference,
    base: &reqwest::Url,
    challenge: &str,
    triton_pull: &'a OnceCell<Option<ApiCredential>>,
) -> anyhow::Result<Access<'a>> {
    if resolver.is_triton(reference)
        && let Some(api) = triton_pull.get_or_try_init(configured_pull).await?.as_ref()
    {
        ensure!(
            api.serves(reference, base),
            "the pull credential is for another registry origin"
        );
        let scope = format!("repository:{}:pull", reference.repository);
        let bearer = api.answer(reference, challenge, Some(&scope)).await?;
        return Ok(Access::Api(api, bearer));
    }
    resolver
        .access(reference, base, challenge, None, None)
        .await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    schema_version: u32,
    media_type: Option<String>,
    manifests: Option<Vec<IndexEntry>>,
    layers: Option<Vec<LayerDescriptor>>,
    config: Option<ConfigDescriptor>,
    artifact_type: Option<String>,
}

impl Document {
    fn parse(fetched: &FetchedManifest) -> anyhow::Result<Self> {
        let document: Self = serde_json::from_slice(&fetched.bytes).map_err(|e| {
            anyhow::anyhow!(
                "invalid manifest JSON at line {}, column {}",
                e.line(),
                e.column()
            )
        })?;
        ensure!(
            document.schema_version == 2,
            "expected a schema version 2 OCI manifest or index"
        );
        Ok(document)
    }

    fn kind(&self, fetched: &FetchedManifest) -> anyhow::Result<&'static str> {
        let declared = self.media_type.as_deref().or(fetched.media_type.as_deref());
        document_kind(self.manifests.is_some(), self.layers.is_some(), declared)
    }
}

pub(super) fn document_kind(
    index: bool,
    layers: bool,
    declared: Option<&str>,
) -> anyhow::Result<&'static str> {
    match (index, layers, declared) {
        (true, false, Some(DOCKER_LIST)) => Ok(DOCKER_LIST),
        (true, false, None | Some(OCI_INDEX | "application/json" | "application/octet-stream")) => {
            Ok(OCI_INDEX)
        }
        (false, true, Some(DOCKER_MANIFEST)) => Ok(DOCKER_MANIFEST),
        (
            false,
            true,
            None | Some(OCI_MANIFEST | "application/json" | "application/octet-stream"),
        ) => Ok(OCI_MANIFEST),
        _ => {
            anyhow::bail!("unsupported OCI document: expected an image manifest or image index")
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IndexEntry {
    media_type: String,
    digest: String,
    size: u64,
    platform: Option<Platform>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct Platform {
    os: String,
    architecture: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    variant: Option<String>,
}

impl Platform {
    fn is_linux_amd64(&self) -> bool {
        self.os == "linux" && self.architecture == "amd64"
    }

    fn name(&self) -> String {
        let suffix = self
            .variant
            .as_ref()
            .map(|v| format!("/{v}"))
            .unwrap_or_default();
        format!("{}/{}{suffix}", self.os, self.architecture)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfigDescriptor {
    media_type: String,
    digest: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LayerDescriptor {
    size: u64,
    media_type: String,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
    #[serde(default)]
    urls: Vec<String>,
}

#[derive(Serialize)]
struct Inspection {
    pinned_reference: String,
    digest: String,
    media_type: &'static str,
    platform: Option<Platform>,
    platform_source: &'static str,
    available_platforms: BTreeSet<Platform>,
    manifest: Option<ManifestReport>,
    compatibility_notes: Vec<&'static str>,
    limits: &'static str,
}

/// The `<type>/<name>` of the image keys of `owner` that the Linux/amd64 layers of `image` name. `pull` serves its own
/// registry, as in [`Resolver::resolve`].
pub async fn image_keys(
    resolver: &Resolver,
    image: &str,
    owner: &str,
    pull: Option<&ApiCredential>,
) -> anyhow::Result<Vec<String>> {
    let manifest = key_manifest(resolver, image, pull).await?;
    Ok(owner_keys(manifest, owner))
}

/// Key removal needs a complete answer even for a Machine outside the account registry.
pub(super) async fn external_image_keys(
    resolver: &Resolver,
    image: &str,
    owner: &str,
) -> anyhow::Result<Vec<String>> {
    let manifest = key_manifest(resolver, image, None)
        .await?
        .context("the index has no Linux/amd64 image manifest")?;
    ensure!(
        manifest
            .layers
            .iter()
            .filter(|l| l.encrypted)
            .all(|l| l.keys_complete && !l.kbs_keys.is_empty()),
        "cannot identify all the keys of the encrypted image"
    );
    Ok(owner_keys(Some(manifest), owner))
}

async fn key_manifest(
    resolver: &Resolver,
    image: &str,
    pull: Option<&ApiCredential>,
) -> anyhow::Result<Option<ManifestReport>> {
    let reference = parse_reference(image)?;
    let report = inspect_with(
        resolver,
        &reference,
        &OnceCell::new_with(Some(pull.cloned())),
    )
    .await
    .context("read the image keys from the image manifest")?;
    Ok(report.manifest)
}

fn owner_keys(manifest: Option<ManifestReport>, owner: &str) -> Vec<String> {
    let layers = manifest.into_iter().flat_map(|m| m.layers);
    let keys = layers
        .filter(|layer| layer.encrypted)
        .flat_map(|layer| layer.kbs_keys)
        .filter(|key| key.owner == owner);
    keys.map(|k| k.resource()).collect()
}

async fn inspect(resolver: &Resolver, reference: &Reference) -> anyhow::Result<Inspection> {
    inspect_with(resolver, reference, &OnceCell::new()).await
}

async fn inspect_with(
    resolver: &Resolver,
    reference: &Reference,
    triton_pull: &OnceCell<Option<ApiCredential>>,
) -> anyhow::Result<Inspection> {
    let root = fetch(resolver, reference, triton_pull).await?;
    let document = Document::parse(&root)?;
    let media_type = document.kind(&root)?;
    let mut report = Inspection {
        pinned_reference: reference.pinned(&root.digest),
        digest: root.digest.to_string(),
        media_type,
        platform: None,
        platform_source: "unknown",
        available_platforms: BTreeSet::new(),
        manifest: None,
        compatibility_notes: Vec::new(),
        limits: LIMITS,
    };

    let Some(index) = document.manifests else {
        let config = document.config.as_ref().and_then(|c| c.digest.clone());
        match config_platform(resolver, reference, config, triton_pull).await {
            Some(platform) => {
                if !platform.is_linux_amd64() {
                    report
                        .compatibility_notes
                        .push("The image config names a platform that is not Linux/amd64");
                }
                report.platform = Some(platform);
                report.platform_source = "image_config";
            }
            None => report.compatibility_notes.push(
                "The image manifest declares no platform, and its image config could not be read",
            ),
        }
        report.manifest = Some(describe_manifest(
            document,
            root.digest,
            media_type,
            &mut report.compatibility_notes,
        )?);
        return Ok(report);
    };
    report.available_platforms = index
        .iter()
        .filter_map(|entry| entry.platform.clone())
        .collect();
    let chosen = index.into_iter().find(|entry| {
        matches!(entry.media_type.as_str(), OCI_MANIFEST | DOCKER_MANIFEST)
            && entry
                .platform
                .as_ref()
                .is_some_and(Platform::is_linux_amd64)
    });
    let Some(chosen) = chosen else {
        report
            .compatibility_notes
            .push("The index lists no Linux/amd64 image manifest");
        return Ok(report);
    };
    let digest: Digest = chosen
        .digest
        .parse()
        .context("invalid Linux/amd64 manifest digest in index")?;
    let mut child = reference.clone();
    child.digest = Some(digest);
    let fetched = fetch(resolver, &child, triton_pull).await?;
    ensure!(
        fetched.bytes.len() as u64 == chosen.size,
        "the Linux/amd64 manifest size does not match its index descriptor"
    );
    let manifest = Document::parse(&fetched)?;
    let media_type = manifest.kind(&fetched)?;
    ensure!(
        media_type == chosen.media_type,
        "the Linux/amd64 manifest media type does not match its index descriptor"
    );
    report.platform = chosen.platform;
    report.platform_source = "index_descriptor";
    report.manifest = Some(describe_manifest(
        manifest,
        digest,
        media_type,
        &mut report.compatibility_notes,
    )?);
    Ok(report)
}

/// The largest image config that `inspect` reads.
const MAX_CONFIG: usize = 4 * 1024 * 1024;

/// The platform that the image config `digest` names, when it can be read.
async fn config_platform(
    resolver: &Resolver,
    reference: &Reference,
    digest: Option<String>,
    triton_pull: &OnceCell<Option<ApiCredential>>,
) -> Option<Platform> {
    let digest: Digest = digest?.parse().ok()?;
    let authorize = async |base: &reqwest::Url, challenge: &str| {
        access(resolver, reference, base, challenge, triton_pull).await
    };
    let bytes = resolver
        .fetch_blob(reference, &digest, MAX_CONFIG, authorize)
        .await
        .ok()?;
    serde_json::from_slice::<Platform>(&bytes).ok()
}

#[derive(Serialize)]
struct ManifestReport {
    digest: String,
    media_type: &'static str,
    layer_count: usize,
    declared_layer_bytes: u64,
    declared_encryption: &'static str,
    encrypted_layer_count: usize,
    layers: Vec<Layer>,
}

#[derive(Serialize)]
struct Layer {
    size_bytes: u64,
    media_type: String,
    encrypted: bool,
    kbs_keys: BTreeSet<KbsKey>,
    #[serde(skip)]
    keys_complete: bool,
}

fn describe_manifest(
    document: Document,
    digest: Digest,
    media_type: &'static str,
    notes: &mut Vec<&'static str>,
) -> anyhow::Result<ManifestReport> {
    let Some(layers) = document.layers else {
        anyhow::bail!("the selected manifest does not declare image layers");
    };
    if !document.config.as_ref().is_some_and(|config| {
        matches!(
            config.media_type.as_str(),
            "application/vnd.oci.image.config.v1+json"
                | "application/vnd.docker.container.image.v1+json"
        )
    }) || document.artifact_type.is_some()
    {
        notes.push("The manifest does not identify a runnable container image config");
    }
    let mut layer_bytes = 0u64;
    let mut encrypted_layer_count = 0;
    let mut unknown_key = false;
    let mut unsupported_encryption = false;
    let mut external_layer = false;
    let mut clear_key_packet = false;
    let mut report = Vec::with_capacity(layers.len());
    for layer in layers {
        layer_bytes = layer_bytes
            .checked_add(layer.size)
            .context("declared layer sizes overflow")?;
        let encrypted = layer.media_type.ends_with("+encrypted");
        let packet = layer.annotations.get(ANNOTATION_KEY_PACKET);
        let mut keys_complete = true;
        let mut kbs_keys = BTreeSet::new();
        for encoded in packet.into_iter().flat_map(|p| p.split(',')) {
            if let Some(key) = recognize_key(encoded) {
                kbs_keys.insert(key);
            } else {
                keys_complete = false;
            }
        }
        if encrypted {
            encrypted_layer_count += 1;
            unknown_key |= kbs_keys.is_empty();
            unsupported_encryption |= !matches!(
                layer.media_type.as_str(),
                LAYER_TAR_ENCRYPTED | LAYER_TAR_GZIP_ENCRYPTED
            );
        } else {
            clear_key_packet |= packet.is_some();
        }
        external_layer |= !layer.urls.is_empty()
            || layer.media_type.contains("nondistributable")
            || layer.media_type.contains(".foreign.");
        report.push(Layer {
            size_bytes: layer.size,
            media_type: layer.media_type,
            encrypted,
            kbs_keys,
            keys_complete,
        });
    }
    let declared_encryption = match encrypted_layer_count {
        0 => "clear",
        n if n == report.len() => "full",
        _ => "partial",
    };
    if unknown_key {
        notes.push("Some encrypted layers have no recognized Triton KBS key reference");
    }
    if unsupported_encryption {
        notes.push("Some encrypted layers use a media type outside Triton's encrypted tar and gzip formats");
    }
    if external_layer {
        notes.push("Some layers declare external URLs or non-distributable media types");
    }
    if clear_key_packet {
        notes.push("Some layers declare a key packet without an encrypted media type");
    }
    if encrypted_layer_count < report.len() {
        notes.push("Encrypted-only registries require an encrypted media type on each layer");
    }
    Ok(ManifestReport {
        digest: digest.to_string(),
        media_type,
        layer_count: report.len(),
        declared_layer_bytes: layer_bytes,
        declared_encryption,
        encrypted_layer_count,
        layers: report,
    })
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(super) struct KbsKey {
    pub(super) owner: String,
    #[serde(rename = "type")]
    kind: String,
    name: String,
    resource_name: String,
    fingerprint: Option<String>,
}

impl KbsKey {
    /// `<type>/<name>` in the KBS.
    pub(super) fn resource(&self) -> String {
        format!("{}/{}", self.kind, self.resource_name)
    }
}

pub(super) fn recognize_key(encoded: &str) -> Option<KbsKey> {
    #[derive(Deserialize)]
    struct Packet {
        kid: String,
    }
    let packet: Packet = serde_json::from_slice(&STANDARD.decode(encoded).ok()?).ok()?;
    let mut parts = packet.kid.strip_prefix("kbs:///")?.split('/');
    let owner = parts.next()?;
    let kind = parts.next()?;
    let resource = parts.next()?;
    if parts.next().is_some()
        || !api::valid_account(owner)
        || !kind.parse::<Kind>().is_ok_and(|k| k.is_image_key())
        || !valid_name(resource)
    {
        return None;
    }
    let (name, fingerprint) = imagekey::parse_tag(resource)
        .map(|(label, fp)| (label, Some(fp.to_owned())))
        .unwrap_or((resource, None));
    Some(KbsKey {
        owner: owner.to_owned(),
        kind: kind.to_owned(),
        name: name.to_owned(),
        resource_name: resource.to_owned(),
        fingerprint,
    })
}

impl Inspection {
    fn print(&self) {
        println!("Image {}", self.pinned_reference);
        println!("Media type {}", self.media_type);
        if let Some(platform) = &self.platform {
            let from = match self.platform_source {
                "image_config" => "image config",
                _ => "index",
            };
            println!("Platform {:?} (from {from})", platform.name());
        } else {
            println!("Platform unknown");
        }
        if !self.available_platforms.is_empty() {
            let available: Vec<_> = self
                .available_platforms
                .iter()
                .map(Platform::name)
                .collect();
            println!("Index platforms {available:?}");
        }
        if let Some(manifest) = &self.manifest {
            println!("Manifest {}", manifest.digest);
            println!(
                "Layers {} ({} declared bytes)",
                manifest.layer_count, manifest.declared_layer_bytes
            );
            println!(
                "Declared encryption {} ({}/{} layers)",
                manifest.declared_encryption, manifest.encrypted_layer_count, manifest.layer_count
            );
            for (i, layer) in manifest.layers.iter().enumerate() {
                println!(
                    "  {}. {:?} ({} bytes)",
                    i + 1,
                    layer.media_type,
                    layer.size_bytes
                );
                for key in &layer.kbs_keys {
                    println!("     KBS key kbs:///{}/{}", key.owner, key.resource());
                }
            }
        }
        for note in &self.compatibility_notes {
            println!("{note}");
        }
        println!("{}", self.limits);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::http::{HeaderMap, StatusCode, Uri};
    use axum::response::IntoResponse as _;
    use serde_json::{Value, json};

    use super::*;
    use crate::machine::registry::Creds;

    const CLEAR: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
    const PACKET_SECRET: &str = "private-packet-fixture";

    fn manifest(media_types: &[&str]) -> Vec<u8> {
        let packet = STANDARD.encode(
            serde_json::to_vec(&json!({
                "kid": "kbs:///12345678-1234-1234-1234-123456789abc/image-key/demo.aabb112233445566",
                "wrapped_data": PACKET_SECRET,
            }))
            .unwrap(),
        );
        let layers: Vec<_> = media_types
            .iter()
            .map(|kind| {
                let annotations = if kind.ends_with("+encrypted") {
                    json!({ ANNOTATION_KEY_PACKET: format!("!,{packet}"), "demo.note": PACKET_SECRET })
                } else {
                    json!({})
                };
                json!({"mediaType":kind,"size":42,"annotations":annotations})
            })
            .collect();
        serde_json::to_vec(&json!({
            "schemaVersion":2,
            "mediaType":OCI_MANIFEST,
            "config":{"mediaType":"application/vnd.oci.image.config.v1+json"},
            "layers":layers,
        }))
        .unwrap()
    }

    fn index(child: &[u8], platform: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schemaVersion":2,
            "mediaType":OCI_INDEX,
            "manifests":[{
                "mediaType":OCI_MANIFEST,
                "digest":Digest::of(child).to_string(),
                "size":child.len(),
                "platform":{"os":"linux","architecture":platform},
            }],
        }))
        .unwrap()
    }

    type Requests = Arc<Mutex<Vec<String>>>;

    async fn serve(entries: BTreeMap<String, Vec<u8>>, auth: bool) -> (String, Requests) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Requests::default();
        let server_calls = calls.clone();
        let app = axum::Router::new().fallback(move |uri: Uri, headers: HeaderMap| {
            let entries = entries.clone();
            let calls = server_calls.clone();
            async move {
                let path = uri.path();
                calls.lock().unwrap().push(path.to_owned());
                if auth
                    && headers.get("authorization").and_then(|v| v.to_str().ok())
                        != Some("Basic dTpw")
                {
                    return (
                        StatusCode::UNAUTHORIZED,
                        [("www-authenticate", "Basic realm=\"test\"")],
                    )
                        .into_response();
                }
                let entry = path.strip_prefix("/v2/acct/app/manifests/");
                let entry = entry.or_else(|| path.strip_prefix("/v2/acct/app/blobs/"));
                match entry.and_then(|m| entries.get(m)) {
                    Some(body) => body.clone().into_response(),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (addr.to_string(), calls)
    }

    fn resolver(auth: bool) -> Resolver {
        Resolver::with_creds(Box::new(move |_| {
            Box::pin(async move {
                Ok(auth.then(|| Creds {
                    username: "u".into(),
                    secret: "p".into(),
                }))
            })
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn reports_only_authenticated_manifest_metadata_for_an_index() {
        let child = manifest(&[CLEAR, LAYER_TAR_ENCRYPTED]);
        let child_digest = Digest::of(&child).to_string();
        let root = index(&child, "amd64");
        let root_digest = Digest::of(&root).to_string();
        let (host, calls) = serve(
            BTreeMap::from([("v1".into(), root), (child_digest.clone(), child)]),
            true,
        )
        .await;
        let r = parse_reference(&format!("{host}/acct/app:v1")).unwrap();
        let output = inspect(&resolver(true), &r).await.unwrap();
        let value = serde_json::to_value(output).unwrap();
        assert_eq!(value["digest"], root_digest);
        assert_eq!(
            value["pinned_reference"],
            format!("{host}/acct/app@{root_digest}")
        );
        assert_eq!(value["manifest"]["digest"], child_digest);
        assert_eq!(value["platform"]["architecture"], "amd64");
        assert_eq!(value["platform_source"], "index_descriptor");
        assert_eq!(value["manifest"]["layer_count"], 2);
        assert_eq!(value["manifest"]["declared_layer_bytes"], 84);
        assert_eq!(value["manifest"]["declared_encryption"], "partial");
        let key = &value["manifest"]["layers"][1]["kbs_keys"][0];
        assert_eq!(key["owner"], "12345678-1234-1234-1234-123456789abc");
        assert_eq!(key["name"], "demo");
        assert_eq!(key["resource_name"], "demo.aabb112233445566");
        assert_eq!(key["fingerprint"], "aabb112233445566");
        assert!(!value.to_string().contains(PACKET_SECRET));
        assert_eq!(
            *calls.lock().unwrap(),
            [
                "/v2/acct/app/manifests/v1".to_owned(),
                "/v2/acct/app/manifests/v1".to_owned(),
                format!("/v2/acct/app/manifests/{child_digest}"),
                format!("/v2/acct/app/manifests/{child_digest}"),
            ]
        );
    }

    #[tokio::test]
    async fn image_keys_are_those_of_the_owner_in_the_amd64_manifest() {
        let owner = "12345678-1234-1234-1234-123456789abc";
        let other = "87654321-1234-1234-1234-123456789abc";
        let sealed = manifest(&[LAYER_TAR_ENCRYPTED, LAYER_TAR_ENCRYPTED]);
        let clear = manifest(&[CLEAR]);
        let mut stale: Value =
            serde_json::from_slice(&manifest(&[LAYER_TAR_GZIP_ENCRYPTED])).unwrap();
        stale["layers"][0]["mediaType"] = json!(CLEAR);
        let entries = [
            ("v1".into(), index(&sealed, "amd64")),
            ("clear".into(), clear),
            ("stale".into(), serde_json::to_vec(&stale).unwrap()),
        ];
        let sealed = [(Digest::of(&sealed).to_string(), sealed)];
        let (host, _) = serve(entries.into_iter().chain(sealed).collect(), true).await;
        let resolver = resolver(true);
        for (tag, owner, want) in [
            ("v1", owner, &["image-key/demo.aabb112233445566"; 2][..]),
            ("v1", other, &[]),
            ("clear", owner, &[]),
            ("stale", owner, &[]),
        ] {
            let image = format!("{host}/acct/app:{tag}");
            let keys = image_keys(&resolver, &image, owner, None).await.unwrap();
            assert_eq!(keys, want, "{tag} {owner}");
        }
        let missing = format!("{host}/acct/app:none");
        assert!(image_keys(&resolver, &missing, owner, None).await.is_err());
    }

    #[tokio::test]
    async fn a_pinned_manifest_is_downloaded_and_checked() {
        let bytes = manifest(&[LAYER_TAR_GZIP_ENCRYPTED]);
        let digest = Digest::of(&bytes).to_string();
        let wrong = Digest::of(b"another manifest").to_string();
        let (host, calls) = serve(
            BTreeMap::from([(digest.clone(), bytes.clone()), (wrong.clone(), bytes)]),
            false,
        )
        .await;
        let resolver = resolver(false);
        let r = parse_reference(&format!("{host}/acct/app@{digest}")).unwrap();
        let report = serde_json::to_value(inspect(&resolver, &r).await.unwrap()).unwrap();
        assert_eq!(report["platform"], Value::Null);
        assert_eq!(report["platform_source"], "unknown");
        assert_eq!(report["manifest"]["declared_encryption"], "full");
        let r = parse_reference(&format!("{host}/acct/app@{wrong}")).unwrap();
        let error = inspect(&resolver, &r).await.err().unwrap();
        assert!(
            error
                .to_string()
                .contains("does not match the pinned reference")
        );
        assert_eq!(
            *calls.lock().unwrap(),
            [
                format!("/v2/acct/app/manifests/{digest}"),
                format!("/v2/acct/app/manifests/{wrong}"),
            ]
        );
    }

    /// A single-platform manifest whose config blob is `config`.
    fn single(config: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schemaVersion":2,
            "mediaType":OCI_MANIFEST,
            "config":{
                "mediaType":"application/vnd.oci.image.config.v1+json",
                "digest":Digest::of(config).to_string(),
                "size":config.len(),
            },
            "layers":[{"mediaType":CLEAR,"size":42}],
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn a_single_platform_image_takes_its_platform_from_the_config() {
        let config = br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers"}}"#;
        let config_digest = Digest::of(config).to_string();
        let entries = BTreeMap::from([
            ("v1".into(), single(config)),
            (config_digest.clone(), config.to_vec()),
        ]);
        let (host, calls) = serve(entries, true).await;
        let r = parse_reference(&format!("{host}/acct/app:v1")).unwrap();
        let report = serde_json::to_value(inspect(&resolver(true), &r).await.unwrap()).unwrap();
        assert_eq!(
            report["platform"],
            json!({"os":"linux","architecture":"amd64"})
        );
        assert_eq!(report["platform_source"], "image_config");
        assert!(
            !report["compatibility_notes"]
                .to_string()
                .contains("platform")
        );
        let blob = format!("/v2/acct/app/blobs/{config_digest}");
        assert_eq!(calls.lock().unwrap().last(), Some(&blob));
        // Another platform in the config is named, and so is a config that does not match its digest.
        let arm = br#"{"architecture":"arm64","os":"linux"}"#;
        let entries = BTreeMap::from([
            ("arm".into(), single(arm)),
            (Digest::of(arm).to_string(), arm.to_vec()),
            ("bad".into(), single(config)),
            (config_digest, arm.to_vec()),
        ]);
        let (host, _) = serve(entries, false).await;
        let inspect_tag = async |tag: &str| {
            let r = parse_reference(&format!("{host}/acct/app:{tag}")).unwrap();
            serde_json::to_value(inspect(&resolver(false), &r).await.unwrap()).unwrap()
        };
        let report = inspect_tag("arm").await;
        assert_eq!(report["platform"]["architecture"], "arm64");
        let notes = report["compatibility_notes"].to_string();
        assert!(notes.contains("not Linux/amd64"), "{notes}");
        let report = inspect_tag("bad").await;
        assert_eq!(report["platform"], Value::Null);
        assert_eq!(report["platform_source"], "unknown");
        let notes = report["compatibility_notes"].to_string();
        assert!(notes.contains("could not be read"), "{notes}");
    }

    #[tokio::test]
    async fn reports_other_platforms_without_downloading_layers() {
        let root = index(&manifest(&[CLEAR]), "arm64");
        let (host, calls) = serve(BTreeMap::from([("latest".into(), root)]), false).await;
        let r = parse_reference(&format!("{host}/acct/app")).unwrap();
        let report = serde_json::to_value(inspect(&resolver(false), &r).await.unwrap()).unwrap();
        assert_eq!(report["manifest"], Value::Null);
        assert_eq!(report["available_platforms"][0]["architecture"], "arm64");
        assert_eq!(
            report["compatibility_notes"][0],
            "The index lists no Linux/amd64 image manifest"
        );
        assert_eq!(*calls.lock().unwrap(), ["/v2/acct/app/manifests/latest"]);
    }

    #[test]
    fn a_clear_layer_needs_no_key_metadata() {
        let bytes = manifest(&[CLEAR]);
        let digest = Digest::of(&bytes);
        let document = Document::parse(&FetchedManifest {
            bytes,
            digest,
            media_type: None,
        })
        .unwrap();
        let report = describe_manifest(document, digest, OCI_MANIFEST, &mut Vec::new()).unwrap();
        assert_eq!(report.declared_encryption, "clear");
        assert!(report.layers[0].kbs_keys.is_empty());
    }

    #[test]
    fn a_pinned_docker_hub_name_gets_its_official_namespace() {
        let digest = format!("sha256:{}", "a".repeat(64));
        for (name, repository) in [
            ("busybox", "library/busybox"),
            ("docker.io/busybox", "library/busybox"),
            ("docker.io/acct/app", "acct/app"),
        ] {
            let r = parse_reference(&format!("{name}@{digest}")).unwrap();
            assert_eq!(r.repository, repository, "{name}");
        }
    }
}
