# KBS

The KBS stores the secrets and image keys of Triton Machines. It runs in an AMD SEV-SNP VM and releases each resource only to an attested guest of its owner. `triton kbs verify` checks a running KBS.

## Build and test

```sh
nix build .#kbs-image
(cd kbs && cargo test)
```

The handoff test moves an identity and its data between two VMs under QEMU without SEV-SNP:

```sh
image=$(nix build --no-link --print-out-paths .#kbs-image)
test_initrd=$(nix build --no-link --print-out-paths .#kbs-test-initrd)
mkdir -p target/kbs-image && cp "$image"/* target/kbs-image/ && cp "$test_initrd/initrd.cpio" target/kbs-image/test-initrd.cpio
(cd kbs && cargo build -p triton-kbs-launch --features triton-kbs-launch/insecure-tcg)
TRITON_KBS_TEST_IMAGE=$PWD/target/kbs-image TRITON_KBS_TEST_LAUNCH=$PWD/kbs/target/debug/triton-kbs-launch-test \
  cargo test -p triton --bin triton -- --ignored handoff::live
```
