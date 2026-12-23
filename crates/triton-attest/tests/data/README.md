# Test vectors

`report_milan.hex`, `vcek_milan.der` and `vcek_turin.der` come from the virtee `sev` crate 9.0.0, file `tests/certs_data/` (https://github.com/virtee/sev). That project licenses them under Apache-2.0. `LICENSE-Apache-2.0` in this folder holds the licence text. They are public AMD sample data and hold no customer data. The Milan report is signed by the Milan VCEK.

`test-ark.pem`, `test-ask.pem` and `test-vcek.der` are a fake AMD chain for tests only. `gen-test-chain.py` writes them. The ARK and ASK keys were random and are discarded. The VCEK key is SHA-384 of a fixed label, so `src/testing.rs` can sign reports. The pinned AMD roots reject this chain. `test-turin-ark.pem`, `test-turin-ask.pem` and `test-turin-vcek.der` are the same for Turin: `gen-test-chain.py turin` writes them, and the hwID of the VCEK has 8 bytes.

`test-approval-key.json` has the form of `src/authority/approval-key.json`. Its private key is SHA-384 of a fixed label. The feature `insecure-test-authority` puts it in place of the key of the build.

`test-guest-vceks.bin` is a guest VCEK list (see `src/guestvceks.rs`) that holds `test-vcek.der` as a Milan entry. A unit test checks that the encoder writes these bytes.
