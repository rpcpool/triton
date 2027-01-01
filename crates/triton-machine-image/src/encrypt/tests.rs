use std::collections::BTreeMap;

use serde_json::json;
use tempfile::TempDir;

use super::*;

const OCI_TAR: &str = "application/vnd.oci.image.layer.v1.tar";
const OCI_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const DOCKER_GZIP: &str = "application/vnd.docker.image.rootfs.diff.tar.gzip";
const CONFIG: &[u8] =
    br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;

fn kek() -> Kek {
    Kek::from_slice(&[0x42; 32]).unwrap()
}

fn kid() -> KeyId {
    "kbs:///default/image-key/app".parse().unwrap()
}

fn put(root: &Path, bytes: &[u8]) -> Digest {
    fs::create_dir_all(root.join("blobs/sha256")).unwrap();
    let d = Digest::of(bytes);
    fs::write(blob_path(root, &d), bytes).unwrap();
    d
}

fn desc(media_type: &str, bytes: &[u8]) -> Value {
    json!({"mediaType": media_type, "digest": Digest::of(bytes).to_string(), "size": bytes.len()})
}

/// A source layout with one manifest. `edit` changes the manifest before it is stored.
fn source(
    manifest_type: &str,
    config_type: &str,
    layers: &[(&str, &[u8])],
    edit: impl FnOnce(&mut Map<String, Value>),
) -> (TempDir, Digest) {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    put(&src, CONFIG);
    let mut descs = Vec::new();
    for (media_type, bytes) in layers {
        put(&src, bytes);
        descs.push(desc(media_type, bytes));
    }
    let mut m = json!({
        "schemaVersion": 2,
        "mediaType": manifest_type,
        "config": desc(config_type, CONFIG),
        "layers": descs,
    })
    .as_object()
    .unwrap()
    .clone();
    edit(&mut m);
    let d = put(&src, &serde_json::to_vec(&m).unwrap());
    (dir, d)
}

fn run(dir: &TempDir, manifest: &Digest) -> Result<EncryptedImage> {
    encrypt_image(
        &dir.path().join("src"),
        manifest,
        &dir.path().join("out"),
        &kek(),
        &kid(),
    )
}

fn read_json(path: &Path) -> Map<String, Value> {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn out_manifest(dir: &TempDir, image: &EncryptedImage) -> (Vec<u8>, Map<String, Value>) {
    let bytes = fs::read(blob_path(&dir.path().join("out"), &image.digest)).unwrap();
    let m = serde_json::from_slice(&bytes).unwrap();
    (bytes, m)
}

/// The fields of CDH's `AnnotationPacketV2`, with its defaults.
#[derive(serde::Deserialize)]
struct Packet {
    #[serde(default = "default_version")]
    version: String,
    kid: String,
    wrapped_data: String,
    #[serde(default = "default_provider")]
    provider: String,
    iv: Option<String>,
    wrap_type: Option<String>,
}

fn default_version() -> String {
    "0.1.0".into()
}

fn default_provider() -> String {
    "kbs".into()
}

/// Unwraps the private options as the guest does: ocicrypt-rs `pre_unwrap_key` (src/encryption.rs),
/// then CDH `unwrap_key` (hub/src/image/annotation_packet/v2.rs and v1.rs) with a KEK from `kbs`.
fn guest_unwrap(ann: &BTreeMap<String, String>, kbs: &[(&str, &Kek)]) -> Result<Vec<u8>, String> {
    let b64 = ann
        .iter()
        .find(|(k, _)| k.starts_with("org.opencontainers.image.enc.keys.provider."))
        .map(|(_, v)| v)
        .ok_or("no key provider annotation")?;
    let mut errs = Vec::new();
    for one in b64.split(',') {
        let bytes = STANDARD.decode(one).map_err(|e| e.to_string())?;
        match unwrap_packet(&bytes, kbs) {
            Ok(opts) => return Ok(opts),
            Err(e) => errs.push(e),
        }
    }
    Err(errs.join("; "))
}

fn unwrap_packet(bytes: &[u8], kbs: &[(&str, &Kek)]) -> Result<Vec<u8>, String> {
    let p: Packet = serde_json::from_slice(bytes).map_err(|e| format!("packet: {e}"))?;
    if p.version != "0.1.0" || p.provider != "kbs" {
        return Err("version or provider".into());
    }
    let (Some(iv), Some(wrap_type)) = (p.iv, p.wrap_type) else {
        return Err("no iv or wrap_type".into());
    };
    if wrap_type != "A256GCM" {
        return Err(format!("wrap type {wrap_type}"));
    }
    let uri =
        resource_uri::ResourceUri::try_from(p.kid.as_str()).map_err(|e| format!("kid: {e}"))?;
    let path = resource_uri::ResourcePluginPath::try_from(uri).map_err(|e| format!("kid: {e}"))?;
    let path = format!("{}/{}/{}", path.repo, path.r#type, path.tag);
    let kek = kbs
        .iter()
        .find(|(p, _)| *p == path)
        .map(|(_, k)| *k)
        .ok_or("no such KBS resource")?;
    let iv = STANDARD.decode(iv).map_err(|e| e.to_string())?;
    if iv.len() != 12 {
        return Err("iv length".into());
    }
    let wrapped = STANDARD.decode(p.wrapped_data).map_err(|e| e.to_string())?;
    Aes256Gcm::new(kek.as_bytes().into())
        .decrypt(Nonce::from_slice(&iv), wrapped.as_slice())
        .map_err(|_| "aes-256-gcm decrypt failed".into())
}

/// Decrypts a layer with `async_decrypt_layer`, the call that image-rs makes in `decrypt.rs`.
async fn guest_decrypt(
    ct: &[u8],
    ann: &Map<String, Value>,
    kek: &Kek,
) -> Result<(Vec<u8>, String), String> {
    use tokio::io::AsyncReadExt as _;
    let ann: BTreeMap<String, String> = serde_json::from_value(Value::Object(ann.clone())).unwrap();
    let opts = guest_unwrap(&ann, &[("default/image-key/app", kek)])?;
    let (mut reader, digest) = ocicrypt_rs::encryption::async_decrypt_layer(ct, Some(&ann), &opts)
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    reader
        .read_to_end(&mut out)
        .await
        .map_err(|e| e.to_string())?;
    Ok((out, digest))
}

fn decoded(ann: &Map<String, Value>, name: &str) -> Value {
    serde_json::from_slice(&STANDARD.decode(ann[name].as_str().unwrap()).unwrap()).unwrap()
}

#[test]
fn key_packet_matches_a_fixed_vector() {
    // The expected packet comes from an independent AES-256-GCM implementation.
    // The symmetric key is the fixed test bytes 0x00..0x1f.
    let privopts = br#"{"symkey":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","cipheroptions":{"nonce":"8PHy8/T19vf4+fr7/P3+/w=="},"digest":"sha256:344c9605363cd8feb56282a1de9352535e47eb9b5eb6dd33dde3e749c7399999"}"#; // gitleaks:allow
    let kek = Kek::from_slice(&(0x40..0x60).collect::<Vec<u8>>()).unwrap();
    let iv: [u8; 12] = std::array::from_fn(|i| 0xa0 + i as u8);
    let packet = key_packet(&kid(), &kek, &iv, privopts).unwrap();
    assert_eq!(
        String::from_utf8(packet).unwrap(),
        r#"{"kid":"kbs:///default/image-key/app","wrapped_data":"rK11Ro+A+VRbVWO/yPlzt5hGs4WLDMxus7Oi3qjyMbwi1iAGqB1x57oD8Nkch0aOmjtjLoPBLzL2Uv6MAbaw4ujpznlxmJK7DEQMANhxNI6DIJt8WhU7A9+qsGgc/9CqnsZ04SJk44SzHi9GsXJ0KjAVr+5bi6lstcMFM6t64bDW6LtVVgr/3K75BSXsl1DUvQ5wVZg0yFqQm1ZtCPZAkMwY7otucXCRfId5BwNNRunr1yLoP2zA5nu+xUx26Z96sAAj/2CFLiZ9aL4JafHVx90=","iv":"oKGio6Slpqeoqaqr","wrap_type":"A256GCM"}"#
    );
}

#[tokio::test]
async fn layer_annotations_have_the_ocicrypt_shape() {
    let plain = b"triton layer\n".repeat(5);
    let mut ct = Vec::new();
    let kek = kek();
    let sealed = seal_layer(
        plain.as_slice(),
        &mut ct,
        Digest::of(&plain),
        plain.len() as u64,
        &kek,
        &kid(),
    )
    .unwrap();
    assert_eq!(ct.len(), plain.len());
    assert_eq!(sealed.digest, Digest::of(&ct));
    let [(packet_name, packet), (pub_name, pubopts)] = &sealed.annotations;
    assert_eq!(
        *packet_name,
        "org.opencontainers.image.enc.keys.provider.attestation-agent"
    );
    assert_eq!(*pub_name, "org.opencontainers.image.enc.pubopts");

    let pubopts = String::from_utf8(STANDARD.decode(pubopts).unwrap()).unwrap();
    let hmac = pubopts
        .strip_prefix(r#"{"cipher":"AES_256_CTR_HMAC_SHA256","cipheroptions":{},"hmac":""#)
        .and_then(|r| r.strip_suffix(r#""}"#))
        .unwrap();
    assert_eq!(STANDARD.decode(hmac).unwrap().len(), 32);

    let packet: Value = serde_json::from_slice(&STANDARD.decode(packet).unwrap()).unwrap();
    let keys: Vec<&String> = packet.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["iv", "kid", "wrap_type", "wrapped_data"]);
    assert_eq!(packet["kid"], "kbs:///default/image-key/app");
    assert_eq!(packet["wrap_type"], "A256GCM");
    assert_eq!(
        STANDARD
            .decode(packet["iv"].as_str().unwrap())
            .unwrap()
            .len(),
        12
    );

    let ann: BTreeMap<String, String> = sealed
        .annotations
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    let privopts = guest_unwrap(&ann, &[("default/image-key/app", &kek)]).unwrap();
    let privopts: Value = serde_json::from_slice(&privopts).unwrap();
    let keys: Vec<&String> = privopts.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["cipheroptions", "digest", "symkey"]);
    assert_eq!(privopts["digest"], Digest::of(&plain).to_string());
    assert_eq!(
        STANDARD
            .decode(privopts["symkey"].as_str().unwrap())
            .unwrap()
            .len(),
        32
    );
    let nonce = &privopts["cipheroptions"]["nonce"];
    assert_eq!(STANDARD.decode(nonce.as_str().unwrap()).unwrap().len(), 16);
    assert_eq!(privopts["cipheroptions"].as_object().unwrap().len(), 1);
}

#[tokio::test]
async fn round_trip_keeps_every_layer_and_the_config() {
    let big: Vec<u8> = (0..(5 * CHUNK + 7)).map(|i| (i % 251) as u8).collect();
    let layers: [(&str, &[u8]); 4] = [
        (OCI_GZIP, b"\x1f\x8b gzip bytes"),
        (OCI_TAR, b""),
        (OCI_TAR, b"x"),
        (OCI_GZIP, &big),
    ];
    let (dir, md) = source(OCI_MANIFEST, OCI_CONFIG, &layers, |m| {
        m["layers"][0]["annotations"] = json!({"org.example.note": "kept"});
        m.insert("annotations".into(), json!({"org.example.image": "kept"}));
        m.insert("artifactType".into(), json!("application/example"));
    });
    let image = run(&dir, &md).unwrap();
    let out = dir.path().join("out");
    let (bytes, m) = out_manifest(&dir, &image);

    assert_eq!(image.size, bytes.len() as u64);
    assert_eq!(image.digest, Digest::of(&bytes));
    let mut canonical = Vec::new();
    canonical_json(&serde_json::from_slice(&bytes).unwrap(), &mut canonical);
    assert_eq!(bytes, canonical);

    let index = read_json(&out.join("index.json"));
    assert_eq!(
        index["manifests"],
        json!([{"mediaType": OCI_MANIFEST, "digest": image.digest.to_string(), "size": image.size}])
    );
    assert_eq!(
        read_json(&out.join("oci-layout")),
        *json!({"imageLayoutVersion": "1.0.0"}).as_object().unwrap()
    );

    assert_eq!(m["mediaType"], OCI_MANIFEST);
    assert_eq!(m["schemaVersion"], 2);
    assert_eq!(m["annotations"], json!({"org.example.image": "kept"}));
    assert_eq!(m["artifactType"], "application/example");
    assert_eq!(m["config"], desc(OCI_CONFIG, CONFIG));
    assert_eq!(
        fs::read(blob_path(&out, &Digest::of(CONFIG))).unwrap(),
        CONFIG
    );

    let out_layers = m["layers"].as_array().unwrap();
    assert_eq!(out_layers.len(), layers.len());
    for ((media_type, plain), layer) in layers.iter().zip(out_layers) {
        let expected = if *media_type == OCI_TAR {
            LAYER_TAR_ENCRYPTED
        } else {
            LAYER_TAR_GZIP_ENCRYPTED
        };
        assert_eq!(layer["mediaType"], expected);
        let d: Digest = layer["digest"].as_str().unwrap().parse().unwrap();
        let ct = fs::read(blob_path(&out, &d)).unwrap();
        assert_eq!(Digest::of(&ct), d);
        assert_eq!(layer["size"], ct.len());
        assert_eq!(ct.len(), plain.len());
        let ann = layer["annotations"].as_object().unwrap();
        let (out, digest) = guest_decrypt(&ct, ann, &kek()).await.unwrap();
        assert_eq!(out, *plain);
        assert_eq!(digest, Digest::of(plain).to_string());
    }
    assert_eq!(out_layers[0]["annotations"]["org.example.note"], "kept");
    assert_eq!(out_layers[1]["annotations"].as_object().unwrap().len(), 2);

    let blobs = fs::read_dir(out.join("blobs/sha256")).unwrap().count();
    assert_eq!(blobs, 2 + layers.len());
    let leftovers = fs::read_dir(dir.path())
        .unwrap()
        .filter(|e| {
            e.as_ref().unwrap().file_name() != "src" && e.as_ref().unwrap().file_name() != "out"
        })
        .count();
    assert_eq!(leftovers, 0);
}

#[test]
fn each_layer_gets_a_fresh_key() {
    let (dir, md) = source(
        OCI_MANIFEST,
        OCI_CONFIG,
        &[(OCI_TAR, b"same"), (OCI_TAR, b"same")],
        |_| {},
    );
    let image = run(&dir, &md).unwrap();
    let (_, m) = out_manifest(&dir, &image);
    assert_ne!(m["layers"][0]["digest"], m["layers"][1]["digest"]);
    assert_ne!(
        m["layers"][0]["annotations"][ANNOTATION_KEY_PACKET],
        m["layers"][1]["annotations"][ANNOTATION_KEY_PACKET]
    );
}

#[test]
fn drops_embedded_layer_data() {
    let plain = b"secret layer bytes";
    let embedded = STANDARD.encode(plain);
    let (dir, md) = source(OCI_MANIFEST, OCI_CONFIG, &[(OCI_TAR, plain)], |m| {
        m["layers"][0]["data"] = json!(embedded);
    });
    let image = run(&dir, &md).unwrap();
    let (bytes, m) = out_manifest(&dir, &image);
    assert!(!m["layers"][0].as_object().unwrap().contains_key("data"));
    let needle = embedded.as_bytes();
    assert!(!bytes.windows(needle.len()).any(|w| w == needle));
}

#[tokio::test]
async fn docker_manifest_becomes_an_oci_manifest() {
    let (dir, md) = source(
        DOCKER_MANIFEST,
        DOCKER_CONFIG,
        &[
            (DOCKER_GZIP, b"layer"),
            ("application/vnd.docker.image.rootfs.diff.tar", b"tar"),
        ],
        |_| {},
    );
    let image = run(&dir, &md).unwrap();
    let (_, m) = out_manifest(&dir, &image);
    assert_eq!(m["mediaType"], OCI_MANIFEST);
    assert_eq!(m["config"], desc(OCI_CONFIG, CONFIG));
    assert_eq!(m["layers"][0]["mediaType"], LAYER_TAR_GZIP_ENCRYPTED);
    assert_eq!(m["layers"][1]["mediaType"], LAYER_TAR_ENCRYPTED);
    let out = dir.path().join("out");
    for (layer, plain) in m["layers"]
        .as_array()
        .unwrap()
        .iter()
        .zip([&b"layer"[..], b"tar"])
    {
        let ct = fs::read(blob_path(
            &out,
            &layer["digest"].as_str().unwrap().parse().unwrap(),
        ))
        .unwrap();
        let ann = layer["annotations"].as_object().unwrap();
        assert_eq!(guest_decrypt(&ct, ann, &kek()).await.unwrap().0, plain);
    }
    assert_eq!(
        fs::read(blob_path(&out, &Digest::of(CONFIG))).unwrap(),
        CONFIG
    );
}

#[tokio::test]
async fn tampering_fails_to_open() {
    let (dir, md) = source(
        OCI_MANIFEST,
        OCI_CONFIG,
        &[(OCI_GZIP, b"secret layer bytes")],
        |_| {},
    );
    let image = run(&dir, &md).unwrap();
    let (_, m) = out_manifest(&dir, &image);
    let layer = &m["layers"][0];
    let ct = fs::read(blob_path(
        &dir.path().join("out"),
        &layer["digest"].as_str().unwrap().parse().unwrap(),
    ))
    .unwrap();
    let ann = layer["annotations"].as_object().unwrap().clone();
    assert!(guest_decrypt(&ct, &ann, &kek()).await.is_ok());

    let mut flipped = ct.clone();
    flipped[3] ^= 1;
    let e = guest_decrypt(&flipped, &ann, &kek()).await.unwrap_err();
    assert!(e.contains("failed decrypt byte stream"), "{e}");

    let other = Kek::from_slice(&[0x43; 32]).unwrap();
    let e = guest_decrypt(&ct, &ann, &other).await.unwrap_err();
    assert_eq!(e, "aes-256-gcm decrypt failed");

    let packet = decoded(&ann, ANNOTATION_KEY_PACKET);
    let mut wrapped = STANDARD
        .decode(packet["wrapped_data"].as_str().unwrap())
        .unwrap();
    wrapped[0] ^= 1;
    let mut changed = packet.clone();
    changed["wrapped_data"] = STANDARD.encode(wrapped).into();
    let mut bad = ann.clone();
    bad.insert(
        ANNOTATION_KEY_PACKET.into(),
        STANDARD.encode(changed.to_string()).into(),
    );
    let e = guest_decrypt(&ct, &bad, &kek()).await.unwrap_err();
    assert_eq!(e, "aes-256-gcm decrypt failed");

    let mut changed = packet;
    changed["kid"] = "kbs:///default/image-key/other".into();
    bad.insert(
        ANNOTATION_KEY_PACKET.into(),
        STANDARD.encode(changed.to_string()).into(),
    );
    let e = guest_decrypt(&ct, &bad, &kek()).await.unwrap_err();
    assert_eq!(e, "no such KBS resource");

    let mut pubopts = decoded(&ann, ANNOTATION_PUBOPTS);
    pubopts["hmac"] = STANDARD.encode([0u8; 32]).into();
    let mut bad = ann.clone();
    bad.insert(
        ANNOTATION_PUBOPTS.into(),
        STANDARD.encode(pubopts.to_string()).into(),
    );
    let e = guest_decrypt(&ct, &bad, &kek()).await.unwrap_err();
    assert!(e.contains("failed decrypt byte stream"), "{e}");
}

fn refused(
    manifest_type: &str,
    layers: &[(&str, &[u8])],
    edit: impl FnOnce(&mut Map<String, Value>),
) -> EncryptError {
    let (dir, md) = source(manifest_type, OCI_CONFIG, layers, edit);
    let err = run(&dir, &md).unwrap_err();
    assert_eq!(
        fs::read_dir(dir.path()).unwrap().count(),
        1,
        "only src remains"
    );
    err
}

#[test]
fn refuses_layers_the_guest_cannot_open() {
    let e = refused(
        OCI_MANIFEST,
        &[
            (OCI_TAR, b"a"),
            ("application/vnd.oci.image.layer.v1.tar+zstd", b"z"),
        ],
        |_| {},
    );
    assert!(matches!(e, EncryptError::ZstdLayer { .. }), "{e}");
    assert!(e.to_string().contains("gzip"));

    let e = refused(OCI_MANIFEST, &[(LAYER_TAR_GZIP_ENCRYPTED, b"z")], |_| {});
    assert!(matches!(e, EncryptError::AlreadyEncrypted { .. }), "{e}");

    let e = refused(OCI_MANIFEST, &[(OCI_GZIP, b"z")], |m| {
        m["layers"][0]["annotations"] = json!({ANNOTATION_PUBOPTS: "x"});
    });
    assert!(matches!(e, EncryptError::AlreadyEncrypted { .. }), "{e}");

    for media_type in [
        "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
        "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
    ] {
        let e = refused(OCI_MANIFEST, &[(media_type, b"z")], |_| {});
        assert!(matches!(e, EncryptError::NonDistributable { .. }), "{e}");
    }
    let e = refused(OCI_MANIFEST, &[(OCI_GZIP, b"z")], |m| {
        m["layers"][0]["urls"] = json!(["https://example.com/layer"]);
    });
    assert!(matches!(e, EncryptError::NonDistributable { .. }), "{e}");

    let e = refused(OCI_MANIFEST, &[("application/octet-stream", b"z")], |_| {});
    assert!(matches!(e, EncryptError::UnsupportedLayer { .. }), "{e}");
}

#[test]
fn refuses_images_without_layers_and_indexes() {
    let e = refused(OCI_MANIFEST, &[], |_| {});
    assert!(matches!(e, EncryptError::NoLayers), "{e}");
    let e = refused(OCI_MANIFEST, &[], |m| {
        m.remove("layers");
    });
    assert!(matches!(e, EncryptError::NoLayers), "{e}");

    for media_type in [OCI_INDEX, DOCKER_LIST] {
        let e = refused(media_type, &[(OCI_TAR, b"a")], |_| {});
        assert!(matches!(e, EncryptError::ImageIndex(_)), "{e}");
    }
    let e = refused(OCI_MANIFEST, &[(OCI_TAR, b"a")], |m| {
        m.remove("mediaType");
        m.insert("manifests".into(), json!([]));
    });
    assert!(matches!(e, EncryptError::ImageIndex(_)), "{e}");

    let e = refused(
        "application/vnd.oci.artifact.manifest.v1+json",
        &[(OCI_TAR, b"a")],
        |_| {},
    );
    assert!(matches!(e, EncryptError::NotAManifest { .. }), "{e}");

    let e = refused(OCI_MANIFEST, &[(OCI_TAR, b"a")], |m| {
        m["config"]["mediaType"] = json!("application/vnd.cncf.helm.config.v1+json");
    });
    assert!(matches!(e, EncryptError::UnsupportedConfig(_)), "{e}");
}

#[test]
fn refuses_blobs_that_do_not_match_the_manifest() {
    let (dir, md) = source(OCI_MANIFEST, OCI_CONFIG, &[(OCI_TAR, b"layer")], |_| {});
    let src = dir.path().join("src");
    fs::write(blob_path(&src, &Digest::of(b"layer")), b"LAYER").unwrap();
    let e = run(&dir, &md).unwrap_err();
    assert!(matches!(e, EncryptError::BlobDigest { .. }), "{e}");
    assert!(!dir.path().join("out").exists());

    let (dir, md) = source(OCI_MANIFEST, OCI_CONFIG, &[(OCI_TAR, b"layer")], |m| {
        m["layers"][0]["size"] = json!(4);
    });
    let e = run(&dir, &md).unwrap_err();
    assert!(
        matches!(
            e,
            EncryptError::BlobSize {
                expected: 4,
                actual: 5,
                ..
            }
        ),
        "{e}"
    );

    let (dir, _) = source(OCI_MANIFEST, OCI_CONFIG, &[(OCI_TAR, b"layer")], |_| {});
    let e = run(&dir, &Digest::of(CONFIG)).unwrap_err();
    assert!(
        matches!(e, EncryptError::NoLayers | EncryptError::Manifest(_)),
        "{e}"
    );
    let wrong = put(&dir.path().join("src"), b"{}");
    fs::write(blob_path(&dir.path().join("src"), &wrong), b"{ }").unwrap();
    let e = run(&dir, &wrong).unwrap_err();
    assert!(matches!(e, EncryptError::BlobDigest { .. }), "{e}");
}

#[test]
fn refuses_an_existing_output() {
    let (dir, md) = source(OCI_MANIFEST, OCI_CONFIG, &[(OCI_TAR, b"layer")], |_| {});
    fs::create_dir(dir.path().join("out")).unwrap();
    assert!(matches!(run(&dir, &md), Err(EncryptError::OutputExists(_))));
}

#[test]
fn publish_keeps_an_existing_empty_directory() {
    let dir = TempDir::new().unwrap();
    let staging = dir.path().join("staging");
    fs::create_dir(&staging).unwrap();
    fs::write(staging.join("index.json"), b"{}").unwrap();
    let dst = dir.path().join("out");
    fs::create_dir(&dst).unwrap();
    assert!(matches!(
        publish(&staging, &dst),
        Err(EncryptError::OutputExists(_))
    ));
    assert_eq!(fs::read_dir(&dst).unwrap().count(), 0);
    assert!(!staging.exists());
}

#[test]
fn kek_takes_exactly_32_bytes() {
    assert!(matches!(
        Kek::from_slice(&[0; 31]),
        Err(EncryptError::KekLength(31))
    ));
    assert!(matches!(
        Kek::from_slice(&[0; 33]),
        Err(EncryptError::KekLength(33))
    ));
    let a = Kek::generate().unwrap();
    let b = Kek::generate().unwrap();
    assert_ne!(a.as_bytes(), b.as_bytes());
    assert_eq!(format!("{a:?}"), "Kek(..)");
}

#[test]
fn key_id_follows_the_kbs_resource_path_rule() {
    for ok in [
        "kbs:///default/image-key/app",
        "kbs:///a/b/c",
        "kbs:///my_repo/key-1/v1.2.3",
        "kbs:///A-/_b/c.",
    ] {
        assert_eq!(ok.parse::<KeyId>().unwrap().as_str(), ok);
    }
    for bad in [
        "",
        "kbs://host/a/b/c",
        "kbs:///a/b",
        "kbs:///a/b/c/d",
        "kbs:///a//c",
        "kbs:///.a/b/c",
        "kbs:///a/b/c d",
        "kbs:///a/b/c?x=1",
        "kbs+pkcs11:///a/b/c",
        "https:///a/b/c",
    ] {
        assert!(
            matches!(bad.parse::<KeyId>(), Err(EncryptError::KeyId(_))),
            "{bad}"
        );
    }
    assert_eq!(
        KeyId::new("r", "t", "g").unwrap().to_string(),
        "kbs:///r/t/g"
    );
    assert!(KeyId::new("r", "t/x", "g").is_err());
}

#[test]
fn canonical_json_sorts_keys() {
    let mut out = Vec::new();
    canonical_json(
        &json!({"b": 1, "a": [{"d": 2, "c": "x\"y"}], "e": null}),
        &mut out,
    );
    assert_eq!(out, br#"{"a":[{"c":"x\"y","d":2}],"b":1,"e":null}"#);
}

#[test]
fn refuses_symlink_blobs() {
    let (dir, md) = source(OCI_MANIFEST, OCI_CONFIG, &[(OCI_TAR, b"layer")], |_| {});
    let src = dir.path().join("src");
    let layer_path = blob_path(&src, &Digest::of(b"layer"));
    let outside = dir.path().join("outside");
    fs::write(&outside, b"layer").unwrap();
    fs::remove_file(&layer_path).unwrap();
    std::os::unix::fs::symlink(&outside, &layer_path).unwrap();
    assert!(matches!(run(&dir, &md), Err(EncryptError::Io { .. })));
}
