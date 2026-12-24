# Test vectors

- `report_milan.hex`, `vcek_milan.der` and `vcek_turin.der` come from the virtee `sev` crate 9.0.0, `tests/certs_data/` (https://github.com/virtee/sev), under Apache-2.0. `LICENSE-Apache-2.0` holds the licence text.
- `gen-test-chain.py` writes the fake Milan chain, and `gen-test-chain.py turin` the fake Turin chain (`test-turin-*`).
- `trustee-snp-token.jwt` is a token of the patched Trustee, and `trustee-snp-token.pem` is the public key of its throwaway signer. `kbs/trustee/tests/snp_token.rs` issues it for Trustee's own `attestation-service/tests/e2e/evidence.json` (https://github.com/confidential-containers/trustee), under Apache-2.0.
