# Kata Containers genpolicy files

`rules.rego` and `genpolicy-settings.json` are unchanged copies from Kata Containers 4.2.0, `src/tools/genpolicy/` (https://github.com/kata-containers/kata-containers, commit `c7351e797efff8bfc6bd73da0eb1909be12e2cfe`), under Apache-2.0. `LICENSE-Apache-2.0` holds the licence text.

To update, change the commit in `crates/triton/Cargo.toml`, copy both files and update the hashes in `../genpolicy.rs`.
