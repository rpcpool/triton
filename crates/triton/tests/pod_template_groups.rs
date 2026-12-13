//! Runs genpolicy of the built CLI over the Pod template, for images whose `/etc/group` puts
//! root in different groups. A registry on localhost serves the images.
#![cfg(unix)]

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::Path;
use std::process::Output;
use std::sync::Arc;

use sha2::{Digest as _, Sha256};

/// The module that `machine create` starts the child with.
#[allow(dead_code)]
#[path = "../src/machine/genpolicy/child.rs"]
mod child;

const TEMPLATE: &str = include_str!("../src/machine/pod-template.json");
const RULES: &str = include_str!("../src/machine/kata/rules.rego");
const SETTINGS: &str = include_str!("../src/machine/kata/genpolicy-settings.json");
const K3S_SETTINGS: &str = include_str!("../src/machine/k3s.json");
const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\nbin:x:1:1:bin:/bin:/sbin/nologin\n";
/// The groups that hold root in the `/etc/group` of Alpine.
const ALPINE_GROUPS: &str = "root:x:0:root\nbin:x:1:root,bin,daemon\ndaemon:x:2:root,bin,daemon\n\
    sys:x:3:root,bin,adm\nadm:x:4:root,adm,daemon\ndisk:x:6:root,adm\nwheel:x:10:root\n\
    floppy:x:11:root\ndialout:x:20:root\ntape:x:26:root\nvideo:x:27:root\nnobody:x:65534:\n";
const NO_GROUPS: &str = "root:x:0:\nbin:x:1:\nnobody:x:65534:\n";
const OTHER_GROUP: &str = "root:x:0:\ntty:x:5:root\n";

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

/// The blobs and manifests of a registry, by request path.
#[derive(Default)]
struct Registry(HashMap<String, Vec<u8>>);

impl Registry {
    fn blob(&mut self, name: &str, bytes: Vec<u8>) -> serde_json::Value {
        let digest = digest(&bytes);
        let size = bytes.len();
        self.0.insert(format!("/v2/{name}/blobs/{digest}"), bytes);
        serde_json::json!({"digest": digest, "size": size})
    }

    /// Adds the image `name:t`, with one gzip layer that holds `files` when there are any.
    fn image(&mut self, name: &str, files: &[(&str, &str)]) {
        let mut layers = Vec::new();
        let mut diff_ids = Vec::new();
        if !files.is_empty() {
            let mut tar = tar::Builder::new(Vec::new());
            for (path, data) in files {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                tar.append_data(&mut header, path, data.as_bytes()).unwrap();
            }
            let tar = tar.into_inner().unwrap();
            diff_ids.push(digest(&tar));
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            gz.write_all(&tar).unwrap();
            let mut layer = self.blob(name, gz.finish().unwrap());
            layer["mediaType"] = "application/vnd.oci.image.layer.v1.tar+gzip".into();
            layers.push(layer);
        }
        let config = serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "config": {"Cmd": ["/bin/sh"]},
            "rootfs": {"type": "layers", "diff_ids": diff_ids},
        });
        let mut config = self.blob(name, serde_json::to_vec(&config).unwrap());
        config["mediaType"] = "application/vnd.oci.image.config.v1+json".into();
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": config,
            "layers": layers,
        });
        let manifest = serde_json::to_vec(&manifest).unwrap();
        let by_digest = format!("/v2/{name}/manifests/{}", digest(&manifest));
        self.0.insert(by_digest, manifest.clone());
        self.0.insert(format!("/v2/{name}/manifests/t"), manifest);
    }

    /// Serves the registry over plain HTTP on a free port of localhost, and returns the port.
    fn serve(mut self) -> u16 {
        self.0.insert("/v2/".to_owned(), b"{}".to_vec());
        let files = Arc::new(self.0);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let files = files.clone();
                std::thread::spawn(move || answer(stream, &files));
            }
        });
        port
    }
}

fn answer(mut stream: std::net::TcpStream, files: &HashMap<String, Vec<u8>>) {
    let mut request = Vec::new();
    let mut byte = [0u8; 1];
    while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
        request.push(byte[0]);
    }
    let request = String::from_utf8_lossy(&request).into_owned();
    let path = request.split(' ').nth(1).unwrap_or_default();
    let head = match files.get(path) {
        Some(body) => {
            let kind = if path.contains("/manifests/") {
                "application/vnd.oci.image.manifest.v1+json"
            } else {
                "application/octet-stream"
            };
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nDocker-Content-Digest: {}\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                digest(body),
                body.len()
            )
        }
        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
    };
    let _ = stream.write_all(head.as_bytes());
    if let Some(body) = files.get(path) {
        let _ = stream.write_all(body);
    }
}

/// The registry of the test: the pause image and one image for each `/etc/group`.
fn registry() -> u16 {
    let mut registry = Registry::default();
    registry.image("pause", &[]);
    for (name, group) in [
        ("alpine-groups", ALPINE_GROUPS),
        ("no-groups", NO_GROUPS),
        ("other-group", OTHER_GROUP),
    ] {
        registry.image(name, &[("etc/passwd", PASSWD), ("etc/group", group)]);
    }
    registry.image("no-files", &[]);
    registry.serve()
}

/// Runs genpolicy as `machine create` starts it, over the Pod template with `image`.
fn genpolicy(port: u16, image: &str) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, data: &str| std::fs::write(dir.path().join(name), data).unwrap();
    let registry = format!("localhost:{port}");
    let pod = TEMPLATE
        .replace("${ID}", "0123456789abcdef")
        .replace("${OWNER}", "unknown")
        .replace("${IMAGE}", &format!("{registry}/{image}:t"))
        .replace("${VCPUS}", "1")
        .replace("${MEMORY_MB}", "512")
        .replace("${INIT_DATA}", "");
    write("pod.yaml", &pod);
    write("rules.rego", RULES);
    std::fs::create_dir_all(dir.path().join("settings/genpolicy-settings.d")).unwrap();
    write("settings/genpolicy-settings.json", SETTINGS);
    write("settings/genpolicy-settings.d/k3s.json", K3S_SETTINGS);
    let pause = serde_json::json!([{
        "op": "replace",
        "path": "/cluster_config/pause_container_image",
        "value": format!("{registry}/pause:t"),
    }]);
    write(
        "settings/genpolicy-settings.d/pause.json",
        &pause.to_string(),
    );
    // An empty Docker config folder, so genpolicy reads no credential of this computer.
    std::fs::create_dir(dir.path().join("docker")).unwrap();
    let env = [("DOCKER_CONFIG", dir.path().join("docker"))];
    let env = env.into_iter().map(|(k, v)| (k.into(), v.into()));
    let cli = Path::new(env!("CARGO_BIN_EXE_triton"));
    let mut command = child::command(cli, dir.path(), env).unwrap();
    command.args(["-y", "pod.yaml", "-p", "rules.rego", "-j", "settings"]);
    command.args(["--insecure-registry", &registry, "--raw-out"]);
    command.output().unwrap()
}

/// The user of the machine container in the policy that genpolicy printed.
fn user(out: &Output) -> serde_json::Value {
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    let policy = String::from_utf8_lossy(&out.stdout);
    let at = policy.rfind("\"User\":").expect("a user in the policy");
    let rest = &policy[at + "\"User\":".len()..];
    serde_json::from_str(&rest[..=rest.find('}').unwrap()]).unwrap()
}

#[test]
fn the_policy_is_the_same_for_every_group_file_that_the_template_covers() {
    let port = registry();
    let expected = serde_json::json!({
        "UID": 0,
        "GID": 0,
        "AdditionalGids": [0, 1, 2, 3, 4, 6, 10, 11, 20, 26, 27],
        "Username": "",
    });
    for image in ["alpine-groups", "no-groups", "no-files"] {
        assert_eq!(user(&genpolicy(port, image)), expected, "{image}");
    }
}

#[test]
fn an_image_with_root_in_another_group_is_refused_with_the_group() {
    let out = genpolicy(registry(), "other-group");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.contains("other-group:t") && err.contains("supplementalGroups: [5]"),
        "{err}"
    );
}
