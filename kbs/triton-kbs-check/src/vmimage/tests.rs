use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const INITRD: &str = "cpio triton-kbs-writer: listening; triton-kbs-front: serving with a new leaf";

/// One path of a layer.
struct Item {
    path: String,
    kind: tar::EntryType,
    mode: u32,
    data: Vec<u8>,
    link: String,
}

fn file(path: impl Into<String>, mode: u32, data: impl AsRef<[u8]>) -> Item {
    Item {
        path: path.into(),
        kind: tar::EntryType::Regular,
        mode,
        data: data.as_ref().to_vec(),
        link: String::new(),
    }
}

fn symlink(path: impl Into<String>, target: &str) -> Item {
    Item {
        kind: tar::EntryType::Symlink,
        link: target.into(),
        ..file(path, 0o777, "")
    }
}

fn hard_link(path: impl Into<String>, target: &str) -> Item {
    Item {
        kind: tar::EntryType::Link,
        link: target.into(),
        ..file(path, 0o444, "")
    }
}

/// A VM image and the host files that the check compares it with.
struct Fixture {
    dir: PathBuf,
    image: PathBuf,
    launcher: PathBuf,
    qemu: String,
    entrypoint: Vec<String>,
    env: Vec<String>,
    /// The layers, first to last.
    layers: Vec<Vec<Item>>,
}

fn script(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

impl Fixture {
    /// An image that passes, with host files in a new folder.
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("triton-kbs-check-vm-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let image = dir.join("kbs-image");
        std::fs::create_dir_all(&image).unwrap();
        std::fs::write(image.join("OVMF.fd"), "ovmf").unwrap();
        std::fs::write(image.join("initrd.cpio"), INITRD).unwrap();
        let sums: String = ["OVMF.fd", "initrd.cpio"]
            .iter()
            .map(|f| {
                format!(
                    "{}  {f}\n",
                    crate::measure::sha256_file(&image.join(f)).unwrap()
                )
            })
            .collect();
        std::fs::write(image.join("SHA256SUMS"), &sums).unwrap();
        let launcher = dir.join("0123456789abcdfghijklmnpqrsvwxyz-triton-kbs-launch-0.0.0");
        script(
            &launcher.join("bin/triton-kbs-launch"),
            "#!/bin/sh\necho '      --image <DIR>'\n",
        );
        let qemu = dir.join("qemu/bin/qemu-system-x86_64");
        script(&qemu, "#!/bin/sh\necho 'QEMU emulator version 10.2.4'\n");

        let text = |p: &Path| p.to_str().unwrap().to_owned();
        let binary = text(&launcher.join("bin/triton-kbs-launch"));
        let layers = vec![
            vec![
                file(text(&qemu), 0o555, "host"),
                file("/etc/ssl/ca-bundle.crt", 0o444, "certs"),
            ],
            vec![
                file(binary.clone(), 0o555, "host"),
                file(text(&image.join("OVMF.fd")), 0o444, "ovmf"),
                file(text(&image.join("initrd.cpio")), 0o444, INITRD),
                file(text(&image.join("SHA256SUMS")), 0o444, sums),
            ],
        ];
        Self {
            entrypoint: [
                &binary,
                "run",
                "--image",
                &text(&image),
                "--qemu",
                &text(&qemu),
            ]
            .map(String::from)
            .to_vec(),
            env: vec![
                "SSL_CERT_FILE=/etc/ssl/ca-bundle.crt".into(),
                "TMPDIR=/tmp".into(),
            ],
            qemu: text(&qemu),
            dir,
            image,
            launcher,
            layers,
        }
    }

    /// Writes the image tarball as `docker save` lays it out.
    fn tarball(&self, name: &str) -> PathBuf {
        let mut outer = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let mut add = |path: &str, data: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            outer.append_data(&mut header, path, data).unwrap();
        };
        let mut names = Vec::new();
        for (i, layer) in self.layers.iter().enumerate() {
            let mut inner = tar::Builder::new(Vec::new());
            for item in layer {
                // The launcher and the QEMU of the image are the host files, unless a test changes them.
                let host = std::fs::read(&item.path)
                    .ok()
                    .filter(|_| item.data == b"host");
                let data = host.as_ref().unwrap_or(&item.data);
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(item.kind);
                header.set_mode(item.mode);
                header.set_size(data.len() as u64);
                let path = format!(".{}", item.path);
                if let Some(name) = item.path.strip_prefix("raw:") {
                    // A name that the builder refuses to write, as it is.
                    header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
                    header.set_cksum();
                    inner.append(&header, data.as_slice()).unwrap();
                } else if item.link.is_empty() {
                    inner
                        .append_data(&mut header, path, data.as_slice())
                        .unwrap();
                } else {
                    inner.append_link(&mut header, path, &item.link).unwrap();
                }
            }
            names.push(format!("layer{i}/layer.tar"));
            add(&names[i], &inner.into_inner().unwrap());
        }
        let config =
            serde_json::json!({"config": {"Entrypoint": self.entrypoint, "Env": self.env}});
        add("config.json", config.to_string().as_bytes());
        let manifest = serde_json::json!([{"Config": "config.json", "Layers": names}]);
        add("manifest.json", manifest.to_string().as_bytes());
        let path = self.dir.join(name);
        let mut out = std::fs::File::create(&path).unwrap();
        out.write_all(&outer.into_inner().unwrap().finish().unwrap())
            .unwrap();
        path
    }

    fn check(&self) -> (Result<()>, Vec<String>) {
        let mut lines = Vec::new();
        let result = check(
            &self.tarball("vm.tar.gz"),
            &self.image,
            &self.launcher,
            &mut lines,
        );
        (result, lines)
    }

    /// The error of the check, which must refuse the image.
    fn refusal(&self) -> String {
        self.check().0.expect_err("the check passed")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_release_image_passes() {
    let _serial = crate::serial();
    let f = Fixture::new();
    let (result, lines) = f.check();
    result.unwrap();
    assert!(lines[0].starts_with("{\"Entrypoint\":["), "{lines:?}");
    assert_eq!(lines[1], "QEMU emulator version 10.2.4");
    assert_eq!(lines[2], format!("image files: {}", f.image.display()));
    assert_eq!(
        lines[3],
        "VM image: static release launcher, no test marker, no shell or interpreter"
    );
}

#[test]
fn the_entrypoint_must_be_the_launcher_with_this_image_and_a_qemu() {
    let _serial = crate::serial();
    for (at, value) in [
        (0, "/bin/other"),
        (1, "serve"),
        (3, "/other/image"),
        (4, "--tcg"),
    ] {
        let mut f = Fixture::new();
        f.entrypoint[at] = value.into();
        assert!(f.refusal().contains("the entrypoint is"), "{at}");
    }
    // The image holds the bytes of the host launcher and QEMU, which the check runs and reads.
    let mut f = Fixture::new();
    f.layers[1][0].data = b"#!/bin/sh\necho other\n".to_vec();
    assert!(
        f.refusal().contains("the image files differ from")
            && f.refusal().contains("/bin/triton-kbs-launch")
    );
    let mut f = Fixture::new();
    let extra = format!("{}/bin/extra", f.launcher.display());
    f.layers[1].push(file(extra, 0o555, "x"));
    assert!(f.refusal().contains("/bin/extra"));
    let mut f = Fixture::new();
    f.layers[0][0].data = b"#!/bin/sh\necho 'QEMU emulator version 10.2.4 (other)'\n".to_vec();
    assert!(
        f.refusal()
            .ends_with("qemu-system-x86_64 in the image differs from the host file")
    );
    // The image holds the launcher, and it is executable.
    let mut f = Fixture::new();
    f.layers[1].remove(0);
    assert!(f.refusal().contains("the image holds no executable"));
    let mut f = Fixture::new();
    f.layers[1][0].mode = 0o444;
    assert!(f.refusal().contains("the image holds no executable"));
    let mut f = Fixture::new();
    f.entrypoint.push("--certs".into());
    assert!(f.refusal().contains("the entrypoint is"));
}

#[test]
fn the_qemu_must_be_in_the_image_and_the_pinned_release() {
    let _serial = crate::serial();
    let mut f = Fixture::new();
    f.layers[0].remove(0);
    assert!(f.refusal().contains("holds no executable"));
    let mut f = Fixture::new();
    f.layers[0][0].mode = 0o444;
    assert!(f.refusal().contains("holds no executable"));
    let f = Fixture::new();
    script(
        Path::new(&f.qemu),
        "#!/bin/sh\necho 'QEMU emulator version 9.2.0'\n",
    );
    assert!(f.refusal().contains("is not QEMU emulator version 10.2.4"));
}

#[test]
fn the_ca_bundle_must_be_set_and_present() {
    let _serial = crate::serial();
    let mut f = Fixture::new();
    f.env.remove(0);
    assert!(f.refusal().contains("sets no SSL_CERT_FILE"));
    let mut f = Fixture::new();
    f.layers[0][1].data.clear();
    assert!(f.refusal().contains("holds no CA bundle"));
    // A link to the bundle counts.
    let mut f = Fixture::new();
    f.layers[0][1].path = "/store/ca-bundle.crt".into();
    f.layers[0].push(symlink(
        "/etc/ssl/ca-bundle.crt",
        "../../store/ca-bundle.crt",
    ));
    f.check().0.unwrap();
}

#[test]
fn the_image_files_must_equal_the_build() {
    let _serial = crate::serial();
    let mut f = Fixture::new();
    f.layers[1][1].data = b"other ovmf".to_vec();
    assert!(f.refusal().contains("the image files differ"));
    let mut f = Fixture::new();
    f.layers[1].remove(1);
    assert!(f.refusal().contains("/OVMF.fd"));
    let mut f = Fixture::new();
    let extra = format!("{}/extra", f.image.display());
    f.layers[1].push(file(extra, 0o444, "extra"));
    assert!(f.refusal().contains("/extra"));
    // A hard link keeps the bytes of its target when a later layer replaces the target.
    let mut f = Fixture::new();
    let ovmf = format!("{}/OVMF.fd", f.image.display());
    f.layers[1][1] = file("/opt/first", 0o444, "other ovmf");
    f.layers[1].push(hard_link(ovmf, "opt/first"));
    f.layers.push(vec![file("/opt/first", 0o444, "ovmf")]);
    assert!(f.refusal().contains("the image files differ"));
    let mut f = Fixture::new();
    f.layers[1][1] = file("/opt/first", 0o444, "ovmf");
    f.layers[1].push(hard_link("/opt/second", "opt/first"));
    let ovmf = format!("{}/OVMF.fd", f.image.display());
    f.layers.push(vec![
        hard_link(ovmf, "opt/second"),
        file("/opt/first", 0o444, "new"),
    ]);
    f.check().0.unwrap();
    // The same holds when the same layer replaces the target after the link.
    for below in [false, true] {
        let mut f = Fixture::new();
        let ovmf = format!("{}/OVMF.fd", f.image.display());
        let first = file("/opt/first", 0o444, "other ovmf");
        let rest = vec![
            hard_link("/opt/second", "opt/first"),
            hard_link(ovmf, "opt/second"),
            file("/opt/first", 0o444, "ovmf"),
        ];
        f.layers[1].remove(1);
        if below {
            f.layers[0].push(first);
        } else {
            f.layers[1].push(first);
        }
        f.layers[1].extend(rest);
        assert!(f.refusal().contains("the image files differ"), "{below}");
    }
    let mut f = Fixture::new();
    f.layers[1].push(hard_link("/opt/link", "opt/none"));
    assert!(
        f.refusal()
            .contains("the hard link /opt/link names no file")
    );
    // SHA256SUMS grammar is strict, and the list covers every file of the folder.
    let hash = crate::measure::sha256_file(&Fixture::new().image.join("OVMF.fd")).unwrap();
    assert_eq!(sums(&format!("{hash}  a\n")).unwrap()["a"], hash);
    for bad in [
        String::new(),
        format!("{}  a\n", &hash[1..]),
        format!("{}  a\n", "A".repeat(64)),
        format!("{hash}  ./OVMF.fd\n"),
        format!("{hash}  ../a\n"),
        format!("{hash}  ..\n"),
        format!("{hash}  a\n{hash}  a\n"),
    ] {
        assert!(sums(&bad).is_err(), "{bad:?}");
    }
    let mut f = Fixture::new();
    let incomplete = format!("{hash}  OVMF.fd\n");
    std::fs::write(f.image.join("SHA256SUMS"), &incomplete).unwrap();
    f.layers[1][3].data = incomplete.into();
    assert!(
        f.refusal()
            .contains("SHA256SUMS has no record for /initrd.cpio")
    );
    // A folder that the build lacks, also an empty one.
    let mut f = Fixture::new();
    let extra = format!("{}/extra", f.image.display());
    f.layers[1].push(folder(&extra));
    assert!(f.refusal().contains("/extra/"));
    let mut f = Fixture::new();
    f.layers[1].push(folder(f.image.to_str().unwrap()));
    f.check().0.unwrap();
    // SHA256SUMS in both places lists a hash that the file does not have.
    let mut f = Fixture::new();
    let sums = format!("{}  OVMF.fd\n", "0".repeat(64));
    std::fs::write(f.image.join("SHA256SUMS"), &sums).unwrap();
    f.layers[1][3].data = sums.into();
    assert!(f.refusal().contains("does not match SHA256SUMS"));
}

#[test]
fn a_test_marker_is_refused() {
    let _serial = crate::serial();
    for marker in ["INSECURE TEST LAUNCHER", "INSECURE TEST BUILD"] {
        let mut f = Fixture::new();
        // The marker crosses the border of two reads.
        let mut data = vec![b'x'; (1 << 16) - 5];
        data.extend_from_slice(marker.as_bytes());
        f.layers[0].push(file("/opt/tool", 0o555, data));
        let (result, lines) = f.check();
        assert_eq!(result.unwrap_err(), "the VM image holds a test marker");
        assert_eq!(lines.last().unwrap(), "/opt/tool");
    }
}

#[test]
fn a_test_or_check_tool_is_refused() {
    let _serial = crate::serial();
    for name in ["triton-kbs-launch-test", "triton-kbs-check"] {
        let mut f = Fixture::new();
        f.layers[0].push(file(format!("/opt/bin/{name}"), 0o555, "tool"));
        assert!(f.refusal().contains("holds a test or check tool"), "{name}");
        // A folder of that name, with and without its own entry.
        let mut f = Fixture::new();
        f.layers[0].push(file(format!("/opt/{name}/data"), 0o444, "x"));
        assert!(f.refusal().contains("holds a test or check tool"), "{name}");
        let mut f = Fixture::new();
        f.layers[0].push(folder(&format!("/opt/{name}")));
        assert!(f.refusal().contains("holds a test or check tool"), "{name}");
    }
    // A name that only holds one passes.
    let mut f = Fixture::new();
    f.layers[0].push(file("/opt/triton-kbs-check-0.0.0.txt", 0o444, "x"));
    f.check().0.unwrap();
}

#[test]
fn shell_and_interpreter_predicates_match_strictly() {
    for name in [
        "sh",
        "bash",
        "dash",
        "ash",
        "zsh",
        "busybox",
        "python",
        "python3",
        "python3.13",
        "perl",
        "perl5",
    ] {
        assert!(interpreter(name), "{name}");
    }
    for name in ["pythonic", "perlish", "shell", "triton-kbs-launch"] {
        assert!(!interpreter(name), "{name}");
    }
    for pkg in [
        "0123456789abcdfghijklmnpqrsvwxyz-bash-5.3p9",
        "0123456789abcdfghijklmnpqrsvwxyz-bash-interactive-5.3p9",
        "0123456789abcdfghijklmnpqrsvwxyz-python3-3.13.9",
        "0123456789abcdfghijklmnpqrsvwxyz-perl-5.42.0",
        "0123456789abcdfghijklmnpqrsvwxyz-busybox-static-1.37",
        "0123456789abcdfghijklmnpqrsvwxyz-dash-0.5.13",
    ] {
        assert!(package(pkg), "{pkg}");
    }
    assert!(!package("0123456789abcdfghijklmnpqrsvwxyz-bash-completion"));
}

#[test]
fn a_shell_or_an_interpreter_is_refused() {
    let _serial = crate::serial();
    let refused = "holds a shell or an interpreter";
    let mut f = Fixture::new();
    f.layers[0].push(file("/opt/bin/sh", 0o555, "tool"));
    assert!(f.refusal().contains(refused));
    let mut f = Fixture::new();
    f.layers[0].push(symlink("/bin/sh", "/opt/tool"));
    assert!(f.refusal().contains(refused));
    // A layer that leaves out the folder of the package.
    let mut f = Fixture::new();
    f.layers[0].push(file(
        "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-python3-3.13.9/share/doc",
        0o444,
        "doc",
    ));
    assert!(f.refusal().contains("-python3-3.13.9\""));
    // Names that only resemble one pass.
    let mut f = Fixture::new();
    f.layers[0].push(file(
        "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-bash-completion/share/shell",
        0o444,
        "x",
    ));
    f.layers[0].push(file("/opt/pythonic", 0o444, "x"));
    f.check().0.unwrap();
}

#[test]
fn the_launcher_must_be_static_without_store_references_or_test_options() {
    let _serial = crate::serial();
    let f = Fixture::new();
    let binary = f.launcher.join("bin/triton-kbs-launch");
    script(
        &binary,
        "#!/bin/sh\n# /lib64/ld-linux-x86-64.so.2\necho run\n",
    );
    assert_eq!(f.refusal(), "the launcher is not static");
    script(
        &binary,
        "#!/bin/sh\n# /nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-glibc-2.42/lib\necho run\n",
    );
    assert!(f.refusal().contains("names other store paths"));
    // Its own path and a scrubbed path are no references.
    let own = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-triton-kbs-launch-0.0.0 /nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-openssl";
    script(&binary, &format!("#!/bin/sh\n# {own}\necho run\n"));
    f.check().0.unwrap();
    // A symlink to another store path is a reference, whatever its target holds.
    let other = "/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-glibc-2.42/lib";
    let mut f = f;
    for name in ["lib", "bin/libc.so"] {
        let link = f.launcher.join(name);
        std::os::unix::fs::symlink(other, &link).unwrap();
        f.layers[1].push(symlink(link.to_str().unwrap(), other));
        assert!(f.refusal().contains("names other store paths"), "{name}");
        std::fs::remove_file(&link).unwrap();
        f.layers[1].pop();
    }
    let alias = f.launcher.join("bin/alias");
    std::os::unix::fs::symlink("triton-kbs-launch", &alias).unwrap();
    assert!(f.refusal().contains("/bin/alias"));
    f.layers[1].push(symlink(alias.to_str().unwrap(), "triton-kbs-launch"));
    f.check().0.unwrap();
    for option in ["      --certs <FILE>", "      --tcg"] {
        script(&binary, &format!("#!/bin/sh\necho '{option}'\n"));
        let (result, lines) = f.check();
        assert_eq!(
            result.unwrap_err(),
            "the release launcher has a test option"
        );
        assert_eq!(lines.last().unwrap(), option);
    }
}

#[test]
fn the_initrd_must_hold_the_release_writer_and_the_front() {
    let _serial = crate::serial();
    for initrd in [
        "triton-kbs-writer: listening",
        "triton-kbs-front: serving with a new leaf",
    ] {
        let mut f = Fixture::new();
        std::fs::write(f.image.join("initrd.cpio"), initrd).unwrap();
        let hash = |name: &str| crate::measure::sha256_file(&f.image.join(name)).unwrap();
        let sums = format!(
            "{}  OVMF.fd\n{}  initrd.cpio\n",
            hash("OVMF.fd"),
            hash("initrd.cpio")
        );
        std::fs::write(f.image.join("SHA256SUMS"), &sums).unwrap();
        f.layers[1][2].data = initrd.into();
        f.layers[1][3].data = sums.into();
        assert_eq!(
            f.refusal(),
            "the initrd lacks the release writer or the front"
        );
    }
}

#[test]
fn the_tarball_must_be_one_image_without_whiteouts() {
    let _serial = crate::serial();
    let mut f = Fixture::new();
    f.layers[1].push(file("/etc/.wh.ssl", 0o444, ""));
    assert!(f.refusal().contains("holds the whiteout /etc/.wh.ssl"));
    // A later layer replaces a path of an earlier one.
    let mut f = Fixture::new();
    f.layers[1].push(file("/etc/ssl/ca-bundle.crt", 0o444, ""));
    assert!(f.refusal().contains("holds no CA bundle"));
    assert!(
        check(
            &f.dir.join("missing.tar.gz"),
            &f.image,
            &f.launcher,
            &mut Vec::new()
        )
        .is_err()
    );
}

fn folder(path: &str) -> Item {
    Item {
        kind: tar::EntryType::Directory,
        ..file(path, 0o755, "")
    }
}

/// An image whose CA bundle is at `path`.
fn with_bundle_at(path: &str, items: Vec<Item>) -> Fixture {
    let mut f = Fixture::new();
    f.env = vec![format!("SSL_CERT_FILE={path}")];
    f.layers[1].extend(items);
    f
}

#[test]
fn a_layer_applies_in_archive_order() {
    let _serial = crate::serial();
    // The later of two entries with one path stays.
    let mut f = Fixture::new();
    f.layers[0].push(file("/opt/tool", 0o555, "INSECURE TEST BUILD"));
    f.layers[0].push(file("/opt/tool", 0o555, "tool"));
    f.check().0.unwrap();
    let mut f = Fixture::new();
    f.layers[0].push(file("/opt/tool", 0o555, "tool"));
    f.layers[0].push(file("/opt/tool", 0o555, "INSECURE TEST BUILD"));
    assert!(f.refusal().contains("marker"));
    // A file or a symlink in place of a folder removes the paths below it, in one layer or two.
    for (replacement, later) in [
        (file("/opt/dir", 0o444, "x"), false),
        (file("/opt/dir", 0o444, "x"), true),
        (symlink("/opt/dir", "/etc"), true),
    ] {
        let mut f = Fixture::new();
        f.layers[0].push(folder("/opt/dir"));
        f.layers[0].push(file("/opt/dir/sub/python3", 0o555, "x"));
        assert!(f.refusal().contains("a shell or an interpreter"));
        if later {
            f.layers.push(vec![replacement]);
        } else {
            f.layers[0].push(replacement);
        }
        f.check().0.unwrap();
    }
    // A folder in place of a file keeps what follows.
    let mut f = Fixture::new();
    f.layers[0].push(file("/opt/dir", 0o444, "x"));
    f.layers[1].push(folder("/opt/dir"));
    f.layers[1].push(file("/opt/dir/python3", 0o555, "x"));
    assert!(f.refusal().contains("a shell or an interpreter"));
    // No path is below a file or a symlink.
    for parent in [file("/opt/dir", 0o444, "x"), symlink("/opt/dir", "/etc")] {
        let mut f = Fixture::new();
        f.layers[0].push(parent);
        f.layers[1].push(file("/opt/dir/sub/file", 0o444, "x"));
        assert!(
            f.refusal()
                .contains("is below /opt/dir, which is not a folder")
        );
    }
}

#[test]
fn links_stay_inside_the_image() {
    let _serial = crate::serial();
    let bundle = "/etc/ssl/ca-bundle.crt";
    // A symlink may be relative, absolute, above the root or through a symlinked folder.
    for (path, items) in [
        (
            "/opt/a",
            vec![symlink("/opt/a", "../etc/ssl/ca-bundle.crt")],
        ),
        ("/opt/a", vec![symlink("/opt/a", bundle)]),
        (
            "/opt/a",
            vec![symlink("/opt/a", "../../../../etc/./ssl/ca-bundle.crt")],
        ),
        (
            "/opt/ssl/ca-bundle.crt",
            vec![symlink("/opt/ssl", "/etc/ssl")],
        ),
        (
            "/opt/a",
            vec![
                symlink("/opt/a", "b"),
                symlink("/opt/b", "ssl/ca-bundle.crt"),
                symlink("/opt/ssl", "../etc/ssl"),
            ],
        ),
    ] {
        with_bundle_at(path, items).check().0.unwrap();
    }
    // A loop, a missing target and a folder are no CA bundle.
    for items in [
        vec![symlink("/opt/a", "b"), symlink("/opt/b", "a")],
        vec![symlink("/opt/a", "/etc/none")],
        vec![symlink("/opt/a", "/etc/ssl")],
    ] {
        assert!(
            with_bundle_at("/opt/a", items)
                .refusal()
                .contains("holds no CA bundle")
        );
    }
    // No path goes through a file, directly or by a symlink to it.
    for path in [
        "/etc/ssl/ca-bundle.crt/../ca-bundle.crt",
        "/etc/ssl/ca-bundle.crt/.",
        "/etc/ssl/ca-bundle.crt/",
        "/opt/a/../a",
        "/opt/a/",
    ] {
        let f = with_bundle_at(path, vec![symlink("/opt/a", bundle)]);
        assert!(f.refusal().contains("holds no CA bundle"), "{path}");
    }
    with_bundle_at("/etc/ssl/../ssl/./ca-bundle.crt", vec![])
        .check()
        .0
        .unwrap();
    // A hard link names a file by its own path.
    with_bundle_at("/opt/a", vec![hard_link("/opt/a", "etc/ssl/ca-bundle.crt")])
        .check()
        .0
        .unwrap();
    for (items, target) in [
        (vec![], "opt/a"),
        (vec![], "etc/ssl"),
        (vec![folder("/etc/ssl")], "etc/ssl"),
        (
            vec![symlink("/opt/ssl", "/etc/ssl")],
            "opt/ssl/ca-bundle.crt",
        ),
        (vec![symlink("/opt/b", bundle)], "opt/b"),
    ] {
        let mut items = items;
        items.push(hard_link("/opt/a", target));
        assert!(
            with_bundle_at("/opt/a", items)
                .refusal()
                .contains("the hard link /opt/a names no file"),
            "{target}"
        );
    }
    let mut f = Fixture::new();
    f.layers[1].push(Item {
        link: "../etc/ssl/ca-bundle.crt".into(),
        ..hard_link("/opt/a", "x")
    });
    assert!(f.refusal().contains("unsupported path component"));
}

#[test]
fn names_and_special_files() {
    let _serial = crate::serial();
    for name in ["opt/bundle", "/opt/bundle", "./opt//bundle", "opt/./bundle"] {
        assert_eq!(absolute(Path::new(name)).unwrap(), "/opt/bundle");
    }
    assert!(
        absolute(Path::new("opt/../etc/ssl/ca-bundle.crt"))
            .unwrap_err()
            .contains("unsupported path component")
    );
    with_bundle_at(
        "/opt/bundle",
        vec![file("raw:./opt//bundle", 0o444, "certs")],
    )
    .check()
    .0
    .unwrap();
    let mut f = Fixture::new();
    f.layers[1].push(Item {
        kind: tar::EntryType::Fifo,
        ..file("/opt/special", 0o644, "")
    });
    assert!(f.refusal().contains("/opt/special is a special file"));
    let mut f = Fixture::new();
    f.layers[1].push(Item {
        kind: tar::EntryType::GNUSparse,
        ..file("/opt/special", 0o644, "")
    });
    f.refusal();
    let mut f = Fixture::new();
    f.layers[1].push(file("/etc/ssl/.wh..wh..opq", 0o444, ""));
    assert!(f.refusal().contains("holds the whiteout"));
    let mut f = Fixture::new();
    f.layers[1].push(file("raw:./", 0o444, ""));
    assert!(f.refusal().contains("the root of a layer is not a folder"));
    // The executable check reads the mode of the file, not of a symlink to it.
    let mut f = Fixture::new();
    let launcher = std::mem::replace(
        &mut f.layers[1][0],
        file("/opt/launcher", 0o444, "launcher"),
    );
    f.layers[1].push(symlink(launcher.path, "/opt/launcher"));
    assert!(f.refusal().contains("the image holds no executable"));
}

#[test]
fn cmd_env_and_outer_tarball_entries_are_strict() {
    let _serial = crate::serial();
    // Duplicate SSL_CERT_FILE and dangerous env variables are refused.
    let mut f = Fixture::new();
    f.env.push("SSL_CERT_FILE=/etc/ssl/ca-bundle.crt".into());
    assert!(f.refusal().contains("SSL_CERT_FILE more than once"));
    for bad in [
        "LD_PRELOAD=/lib/evil.so",
        "LD_LIBRARY_PATH=/tmp",
        "HTTP_PROXY=http://127.0.0.1:8080",
        "https_proxy=http://127.0.0.1:8080",
        "SSL_CERT_DIR=/tmp/certs",
    ] {
        let mut f = Fixture::new();
        f.env.push(bad.into());
        assert!(f.refusal().contains("forbidden env"), "{bad}");
    }

    // Build custom outer tarballs to test non-empty Cmd, duplicate JSON/layers, and non-file layers.
    let make_outer = |f: &Fixture,
                      cmd: serde_json::Value,
                      dup_config: bool,
                      dup_layer: bool,
                      symlink_layer: bool| {
        let mut outer = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let add = |outer: &mut tar::Builder<_>, path: &str, data: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            outer.append_data(&mut header, path, data).unwrap();
        };
        let mut names = Vec::new();
        for (i, layer) in f.layers.iter().enumerate() {
            let mut inner = tar::Builder::new(Vec::new());
            for item in layer {
                let host = std::fs::read(&item.path)
                    .ok()
                    .filter(|_| item.data == b"host");
                let data = host.as_ref().unwrap_or(&item.data);
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(item.kind);
                header.set_mode(item.mode);
                header.set_size(data.len() as u64);
                let path = format!(".{}", item.path);
                inner
                    .append_data(&mut header, path, data.as_slice())
                    .unwrap();
            }
            let name = format!("layer{i}/layer.tar");
            let bytes = inner.into_inner().unwrap();
            if symlink_layer && i == 0 {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header.set_mode(0o777);
                outer.append_link(&mut header, &name, "/etc/hosts").unwrap();
            } else {
                add(&mut outer, &name, &bytes);
                if dup_layer && i == 0 {
                    add(&mut outer, &name, &bytes);
                }
            }
            names.push(name);
        }
        let config = serde_json::json!({
            "config": {"Entrypoint": f.entrypoint, "Cmd": cmd, "Env": f.env}
        });
        let config_bytes = config.to_string().into_bytes();
        add(&mut outer, "config.json", &config_bytes);
        if dup_config {
            add(&mut outer, "config.json", &config_bytes);
        }
        let manifest = serde_json::json!([{"Config": "config.json", "Layers": names}]);
        add(&mut outer, "manifest.json", manifest.to_string().as_bytes());
        let path = f.dir.join("custom.tar.gz");
        std::fs::write(&path, outer.into_inner().unwrap().finish().unwrap()).unwrap();
        let mut lines = Vec::new();
        check(&path, &f.image, &f.launcher, &mut lines)
    };

    let f = Fixture::new();
    // Null and empty Cmd pass.
    make_outer(&f, serde_json::Value::Null, false, false, false).unwrap();
    make_outer(&f, serde_json::json!([]), false, false, false).unwrap();
    // Non-empty Cmd is rejected.
    assert!(
        make_outer(&f, serde_json::json!(["--tcg"]), false, false, false)
            .unwrap_err()
            .contains("sets Cmd")
    );
    // Duplicate config.json in outer tarball is rejected.
    assert!(
        make_outer(&f, serde_json::Value::Null, true, false, false)
            .unwrap_err()
            .contains("holds /config.json twice")
    );
    // Duplicate layer tarball in outer tarball is rejected.
    assert!(
        make_outer(&f, serde_json::Value::Null, false, true, false)
            .unwrap_err()
            .contains("holds /layer0/layer.tar twice")
    );
    // Non-regular-file layer entry in outer tarball is rejected.
    assert!(
        make_outer(&f, serde_json::Value::Null, false, false, true)
            .unwrap_err()
            .contains("is not a regular file")
    );
}
