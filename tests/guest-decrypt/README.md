# Guest decrypt check

Checks that the guest's image pull code decrypts images that `triton machine image push` encrypts. It needs no SEV-SNP hardware.

```sh
tests/guest-decrypt/run.sh [work-dir]
```

The script needs `cargo`, `rustup`, `python3`, `curl` and `git`. The overlay mount needs root or passwordless `sudo`.
