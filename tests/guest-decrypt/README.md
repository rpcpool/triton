# Guest decrypt check

This check proves that the Confidential Containers guest decrypts images that `triton machine image push` encrypts. It runs the guest's real image pull code on an ordinary Linux host. It needs no SEV-SNP hardware.

## What runs

- `confidential-data-hub` (CDH) from guest-components at `eae0bf63a3a9db7721f86e0a2b0b9941a7fcba3a`. Kata Containers 4.2.0 ships this revision. The script builds the `ttrpc-cdh` binary with the features of the shipped guest build: `bin,ttrpc,kbs,aliyun`.
- `ttrpc-cdh-tool` sends `PullImage` to CDH over ttrpc. The Kata agent sends the same request in the guest.
- CDH pulls the image with image-rs, unwraps each layer key through its own keyprovider service, decrypts, checks and unpacks the layers, and mounts the rootfs with overlayfs.
- `seal` calls `encrypt_image` from `triton-machine-image`. `push` calls the same function and uploads the output layout unchanged. `oci.py push` uploads it the same way.
- A local CNCF `distribution` registry serves the images over plain HTTP.

## Stand-ins

- The key comes from `offline_fs_kbc`, which reads it from a local file. The shipped CDH binary contains this KBC. In a machine, `cc_kbc` fetches the same 32 bytes from the KBS after attestation.
- No attestation agent runs, so CDH skips the runtime measurement of the pulled image.
- The image name is `127.0.0.1:5000/<owner>/app@sha256:…`. A registry rule marks it insecure, so the pull uses plain HTTP.

## Cases

- `oci-layers`: an OCI image with a gzip layer, a plain tar layer, whiteouts and 5 MiB of data. The rootfs must match the source image entry by entry.
- `docker-source`: the same layers with Docker media types. The engine converts them to the OCI encrypted types.
- `wrong-key`: the KBC returns another key. The key unwrap fails.
- `missing-key`: the KBC has no resource for the key ID. The key unwrap fails.
- `tampered-gzip`: one ciphertext byte of the gzip layer changes, and the manifest names the new blob. The gzip checksum fails.
- `tampered-tar`: the same change on the plain tar layer. The HMAC check fails.
- `tampered-blob`: one byte of a stored blob changes in the registry. The blob digest check fails.

## Run it

```sh
tests/guest-decrypt/run.sh [work-dir]
```

The script needs `cargo`, `rustup`, `python3`, `curl` and `git`. With root or passwordless `sudo`, CDH runs as root and the check covers the overlay mount. Without root, CDH cannot create `/run/confidential-containers`. Set `CDH_BIN` and `CDH_TOOL` to a CDH build with another base directory to run the other steps. The check then compares the unpacked layer directories, because the overlay mount needs root.

The workflow `.github/workflows/guest-decrypt.yml` runs the script on pull requests that change the image crate or this directory.
