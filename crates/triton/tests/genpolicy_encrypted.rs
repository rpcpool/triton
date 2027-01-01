//! Runs the built CLI as genpolicy over an encrypted image that a test registry serves.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::sync::Arc;

use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse as _, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use triton_machine_image::Digest;
use triton_machine_image::encrypt::{Kek, KeyId, encrypt_image};

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OWNER: &str = "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10";
/// A pod in the form the API serves, with stand-in labels.
const POD_TEMPLATE: &str = include_str!("data/pod-template.json");

fn write_blob(dir: &Path, bytes: &[u8]) -> Digest {
    let d = Digest::of(bytes);
    let hex = d.to_string().trim_start_matches("sha256:").to_owned();
    std::fs::write(dir.join("blobs/sha256").join(hex), bytes).unwrap();
    d
}

fn desc(media_type: &str, d: &Digest, size: usize) -> Value {
    json!({"mediaType": media_type, "digest": d.to_string(), "size": size})
}

/// An OCI layout of one image whose layer holds `etc/passwd` and `etc/group`.
fn plain_image(dir: &Path) -> Digest {
    let mut layer = tar::Builder::new(Vec::new());
    for (path, record) in [
        ("etc/passwd", "app:x:1200:1300::/home/app:/bin/sh\n"),
        ("etc/group", "app:x:1300:\nextra:x:1400:app\n"),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(record.len() as u64);
        layer
            .append_data(&mut header, path, record.as_bytes())
            .unwrap();
    }
    let layer = layer.into_inner().unwrap();
    let config = serde_json::to_vec(&json!({
        "architecture": "amd64",
        "os": "linux",
        "config": {"User": "app", "Cmd": ["/bin/app"]},
        "rootfs": {"type": "layers", "diff_ids": [Digest::of(&layer).to_string()]},
    }))
    .unwrap();
    std::fs::create_dir_all(dir.join("blobs/sha256")).unwrap();
    std::fs::write(dir.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
    let cd = write_blob(dir, &config);
    let ld = write_blob(dir, &layer);
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": desc("application/vnd.oci.image.config.v1+json", &cd, config.len()),
        "layers": [desc("application/vnd.oci.image.layer.v1.tar", &ld, layer.len())],
    }))
    .unwrap();
    write_blob(dir, &manifest)
}

/// A read-only registry for `acct/app` that serves the blobs of `layout` to `acct:tok`.
async fn registry(layout: &Path) -> String {
    let mut blobs = BTreeMap::new();
    for entry in std::fs::read_dir(layout.join("blobs/sha256")).unwrap() {
        let entry = entry.unwrap();
        let name = format!("sha256:{}", entry.file_name().to_str().unwrap());
        blobs.insert(name, std::fs::read(entry.path()).unwrap());
    }
    let blobs = Arc::new(blobs);
    let app = axum::Router::new().fallback(move |uri: Uri, h: HeaderMap| {
        let blobs = blobs.clone();
        async move { serve(&blobs, &uri, &h) }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("127.0.0.1:{}", addr.port())
}

fn serve(blobs: &BTreeMap<String, Vec<u8>>, uri: &Uri, h: &HeaderMap) -> Response {
    let want = format!("Basic {}", STANDARD.encode("acct:tok"));
    if h.get("authorization").and_then(|v| v.to_str().ok()) != Some(&want) {
        let mut r = StatusCode::UNAUTHORIZED.into_response();
        let realm = HeaderValue::from_static(r#"Basic realm="t""#);
        r.headers_mut().insert("www-authenticate", realm);
        return r;
    }
    if uri.path() == "/v2/" {
        return StatusCode::OK.into_response();
    }
    let Some((kind, d)) = uri
        .path()
        .strip_prefix("/v2/acct/app/")
        .and_then(|r| r.split_once('/'))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(body) = blobs.get(d).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut r = body.into_response();
    let headers = r.headers_mut();
    headers.insert("docker-content-digest", HeaderValue::from_str(d).unwrap());
    if kind == "manifests" {
        headers.insert("content-type", HeaderValue::from_static(OCI_MANIFEST));
    }
    r
}

#[tokio::test]
async fn an_encrypted_named_user_image_uses_the_scheduler_identity_in_policy() {
    let temp = tempfile::tempdir().unwrap();
    let work = temp.path();
    let plain = work.join("plain");
    let manifest = plain_image(&plain);
    let kek = Kek::from_slice(&[4; 32]).unwrap();
    let id = KeyId::new(OWNER, "image-key", "default.0000000000000000").unwrap();
    let encrypted = work.join("encrypted");
    let made = encrypt_image(&plain, &manifest, &encrypted, &kek, &id).unwrap();
    let host = registry(&encrypted).await;
    let image = format!("{host}/acct/app@{}", made.digest);

    let pod = POD_TEMPLATE
        .replace("${ID}", "0123456789abcdef")
        .replace("${OWNER}", "acct-1")
        .replace("${IMAGE}", &image)
        .replace("${VCPUS}", "2")
        .replace("${MEMORY_MB}", "1024");
    let mut settings: Value =
        serde_json::from_str(include_str!("../src/machine/kata/genpolicy-settings.json")).unwrap();
    settings["kata_config"]["oci_version"] = json!("1.3.0");
    settings["cluster_config"]["pause_container_image"] = json!(image);
    std::fs::write(work.join("settings.json"), settings.to_string()).unwrap();
    let keys = (0..16)
        .map(|n| {
            let mut wire = b"\0\0\0\x13ssh-mldsa44-ed25519\0\0\x05\x40".to_vec();
            wire.extend([n; 1344]);
            format!("ssh-mldsa44-ed25519 {}", STANDARD.encode(wire))
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(keys.len(), 29583);
    let mut pod: Value = serde_json::from_str(&pod).unwrap();
    pod["spec"]["containers"][0]["env"] =
        json!([{"name":"TRITON_SSH_AUTHORIZED_KEYS","value":keys}]);
    pod["spec"]["hostname"] = json!("web");
    std::fs::write(work.join("pod.yaml"), pod.to_string()).unwrap();
    let rules = include_str!("../src/machine/kata/rules.rego");
    std::fs::write(work.join("rules.rego"), rules).unwrap();
    let auth = json!({"auths": {host.clone(): {"auth": STANDARD.encode("acct:tok")}}});
    std::fs::write(work.join("config.json"), auth.to_string()).unwrap();

    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_triton"));
    command
        .arg0("genpolicy")
        .current_dir(work)
        .env("DOCKER_CONFIG", work);
    let output = tokio::process::Command::from(command)
        .args([
            "-y",
            "pod.yaml",
            "-p",
            "rules.rego",
            "-j",
            "settings.json",
            "--raw-out",
            "--insecure-registry",
            &host,
        ])
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rego = String::from_utf8(output.stdout).unwrap();
    let (_, data) = rego.rsplit_once("\npolicy_data := ").unwrap();
    let data: Value = serde_json::from_str(data).unwrap();
    let process = &data["containers"][1]["OCI"]["Process"];
    assert!(
        process["Env"]
            .as_array()
            .unwrap()
            .contains(&json!(format!("TRITON_SSH_AUTHORIZED_KEYS={keys}")))
    );
    assert_eq!(process["Args"], json!(["/bin/app"]));
    assert_eq!(process["User"]["UID"], 0);
    assert_eq!(process["User"]["GID"], 0);
    assert_eq!(process["User"]["AdditionalGids"], json!([0, 10]));

    // The host cannot start the machine under another name. Regorus takes no line with 16 keys.
    let rego = rego.replace(&keys.replace('\n', "\\n"), "keys");
    let mut engine = regorus::Engine::new();
    engine.set_rego_v0(true);
    let test = "\ndefault named := false\nnamed if { allow_sandbox_hostname(input.hostname) }\n";
    engine
        .add_policy("policy.rego".into(), rego + test)
        .unwrap();
    for (hostname, allowed) in [("web", true), ("db", false), ("web2", false), ("", false)] {
        let input = json!({"hostname": hostname}).to_string();
        engine.set_input_json(&input).unwrap();
        let named = engine.eval_rule("data.agent_policy.named".into()).unwrap();
        assert_eq!(named, regorus::Value::from(allowed), "{hostname}");
    }
}
