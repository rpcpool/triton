# Kata Containers genpolicy files

`rules.rego` and `genpolicy-settings.json` are unchanged copies from Kata Containers 4.5.0, `src/tools/genpolicy/` (https://github.com/kata-containers/kata-containers, commit `9320643bebdd1a668e3924dca2763521047f418c`), under Apache-2.0. `LICENSE-Apache-2.0` holds the licence text.

To update, change the commit in `crates/triton/Cargo.toml`, copy both files and update the hashes in `../genpolicy.rs`.
