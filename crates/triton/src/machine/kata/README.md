# Kata Containers genpolicy files

`rules.rego` and `genpolicy-settings.json` come from Kata Containers 4.2.0, folder `src/tools/genpolicy/` (https://github.com/kata-containers/kata-containers, commit `c7351e797efff8bfc6bd73da0eb1909be12e2cfe`). They are byte-identical copies. That project licenses them under Apache-2.0. `LICENSE-Apache-2.0` in this folder holds the licence text.

The CLI compiles both files in and gives them to genpolicy, which it links from the same commit. A unit test in `../genpolicy.rs` pins their SHA-384. To move to another Kata release, change the commit in `crates/triton/Cargo.toml`, copy both files from that commit, and update the hashes.
