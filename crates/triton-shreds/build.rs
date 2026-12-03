// Builds the XDP program for Linux targets. Set AYA_BUILD_SKIP=1 to skip it
// for checks that never load the program; the loader then fails at runtime.
// Keep in sync with the channel in rust-toolchain.toml.
const EBPF_TOOLCHAIN: &str = "nightly-2026-09-30";

fn main() -> anyhow::Result<()> {
    println!("cargo:rustc-check-cfg=cfg(triton_ebpf)");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return Ok(());
    }
    let skip =
        std::env::var("AYA_BUILD_SKIP").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if !skip {
        println!("cargo:rustc-cfg=triton_ebpf");
    }
    // The program also compiles the shared classifier, so rebuild when it changes.
    println!(
        "cargo:rerun-if-changed={}",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../triton-shreds-common/src")
    );
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../triton-shreds-ebpf");
    let package = aya_build::Package {
        name: "triton-shreds-ebpf",
        root_dir: root,
        ..Default::default()
    };
    aya_build::build_ebpf([package], aya_build::Toolchain::Custom(EBPF_TOOLCHAIN))
}
