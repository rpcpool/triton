//! The resource policy under Trustee v0.23.0's engine (regorus 0.13), with EAR claims in the
//! shape its AS issues: SNP claims in `ear_attester_claims`, parsed init-data in `ear_verifier_claims`.

use serde_json::{Value, json};
use triton_attest::{Product, kata, tcb};

use crate::trustee::{GUEST_CHIPS, RESOURCE_POLICY};

const OWNER: &str = "0b5f3c1e-7a2d-4c9e-8f10-2a3b4c5d6e7f";

const RESOURCES: &str = "registry/auth,secret/db,image-key/default";

fn chip(generation: &str) -> String {
    let chips: Value = serde_json::from_str(GUEST_CHIPS).unwrap();
    chips[generation][0].as_str().unwrap().to_owned()
}

fn measurement() -> String {
    kata::measurements().unwrap()[0].1[&4].clone()
}

/// Claims for a guest on `generation` at exactly its floor, as Trustee v0.23.0's AS issues them.
fn claims(generation: &str, product: Product) -> Value {
    crate::doubles::ear_claims(generation, product, OWNER, RESOURCES, 1_700_000_000).unwrap()
}

fn genoa() -> Value {
    claims("genoa", Product::Genoa)
}

fn snp(c: &mut Value) -> &mut Value {
    &mut c["submods"]["cpu0"]["ear_attester_claims"]["claims"]
}

/// Claims whose init-data lists `resources`. Null leaves the list out.
fn listing(resources: Value) -> Value {
    let mut c = genoa();
    let init = &mut c["submods"]["cpu0"]["ear_verifier_claims"]["init_data"];
    match resources.is_null() {
        true => drop(init.as_object_mut().unwrap().remove("triton.resources")),
        false => init["triton.resources"] = resources,
    }
    c
}

/// Claims whose init-data lists `resources` for reads and `write_resources` for writes.
fn listing_with_write(resources: Value, write_resources: Value) -> Value {
    let mut c = listing(resources);
    let init = &mut c["submods"]["cpu0"]["ear_verifier_claims"]["init_data"];
    match write_resources.is_null() {
        true => drop(
            init.as_object_mut()
                .unwrap()
                .remove("triton.write-resources"),
        ),
        false => init["triton.write-resources"] = write_resources,
    }
    c
}

/// Evaluates `data.policy.allow` as Trustee's KBS does: request data as `data`, claims as `input`.
fn allow_path(c: &Value, plugin: &str, path: &[&str]) -> bool {
    let mut engine = regorus::Engine::new();
    engine
        .add_policy(String::new(), RESOURCE_POLICY.clone())
        .unwrap();
    let data = json!({"plugin": plugin, "resource-path": path, "query": {}});
    engine
        .add_data(regorus::Value::from_json_str(&data.to_string()).unwrap())
        .unwrap();
    engine.set_input_json(&c.to_string()).unwrap();
    let out = engine.eval_rule("data.policy.allow".into()).unwrap();
    out == regorus::Value::from(true)
}

fn allow(c: &Value, path: &[&str]) -> bool {
    allow_path(c, "resource", path)
}

#[test]
fn the_owner_reads_its_resources_on_every_listed_generation() {
    for (generation, product) in [("genoa", Product::Genoa), ("turin", Product::Turin)] {
        let c = claims(generation, product);
        assert!(allow(&c, &[OWNER, "registry", "auth"]), "{generation}");
        assert!(allow(&c, &[OWNER, "secret", "db"]), "{generation}");
        assert!(allow(&c, &[OWNER, "image-key", "default"]), "{generation}");
    }
    // Any type and name of the grammar, with a client's key name too.
    let long = "a".repeat(63);
    for (kind, tag) in [
        ("secret", "db.password-2_x"),
        ("secret", long.as_str()),
        ("image-key", "default.aaaaaaaaaaaaaaaa"),
        ("any-type.0_x", "0"),
        (long.as_str(), "k"),
    ] {
        let c = listing(json!(format!("{kind}/{tag}")));
        assert!(allow(&c, &[OWNER, kind, tag]), "{kind}/{tag}");
    }
    for launch in kata::measurements().unwrap()[0].1.values() {
        let mut c = genoa();
        snp(&mut c)["measurement"] = json!(launch);
        assert!(allow(&c, &[OWNER, "registry", "auth"]));
    }
}

#[test]
fn a_guest_reads_and_writes_only_the_resources_that_its_init_data_lists() {
    let c = listing_with_write(
        json!("image-key/default.aaaaaaaaaaaaaaaa,secret/api,secret/db"),
        json!("secret/db"),
    );
    for path in [
        &[OWNER, "secret", "db"][..],
        &[OWNER, "secret", "api"],
        &[OWNER, "image-key", "default.aaaaaaaaaaaaaaaa"],
        &["triton-guest", OWNER, "db"],
        &["triton-op", OWNER, "registry-auth"],
    ] {
        assert!(allow(&c, path), "{path:?}");
    }
    let other = "1b5f3c1e-7a2d-4c9e-8f10-2a3b4c5d6e7f";
    for path in [
        &[OWNER, "secret", "other"][..],
        &[OWNER, "secret", "d"],
        &[OWNER, "secret", "db2"],
        &[OWNER, "image-key", "default"],
        &[OWNER, "image-key", "db"],
        &[OWNER, "secret", "default.aaaaaaaaaaaaaaaa"],
        &[OWNER, "registry", "auth"],
        &[other, "secret", "db"],
        // Listed only in triton.resources, NOT in triton.write-resources: read works, write denied.
        &["triton-guest", OWNER, "api"],
        &["triton-guest", OWNER, "other"],
        &["triton-guest", OWNER, "default.aaaaaaaaaaaaaaaa"],
        &["triton-guest", other, "db"],
    ] {
        assert!(!allow(&c, path), "{path:?}");
    }
    // Without a list, or with one of another form, the guest gets only the registry credential.
    for bad in [
        json!(null),
        json!(""),
        json!("*"),
        json!("db"),
        json!("secret"),
        json!("secret/*"),
        json!("secret/db "),
        json!("secret/db;secret/api"),
        json!("Secret/db"),
        json!(format!("{OWNER}/secret/db")),
        json!(["secret/db"]),
        json!({"secret/db": true}),
        json!({"secret": ["db"]}),
        json!(true),
        json!(1),
    ] {
        let c = listing_with_write(bad.clone(), bad.clone());
        assert!(!allow(&c, &[OWNER, "secret", "db"]), "{bad}");
        assert!(!allow(&c, &["triton-guest", OWNER, "db"]), "{bad}");
        assert!(allow(&c, &["triton-op", OWNER, "registry-auth"]), "{bad}");
    }
}

#[test]
fn a_listed_prefix_covers_the_secrets_that_start_with_it() {
    let read = |c: &Value, tag: &str| allow(c, &[OWNER, "secret", tag]);
    let write = |c: &Value, tag: &str| allow(c, &["triton-guest", OWNER, tag]);
    let c = listing_with_write(
        json!("image-key/default,secret/db,secret/myapp-*"),
        json!("secret/db,secret/myapp-*"),
    );
    let long = format!("myapp-{}", "a".repeat(57));
    for tag in ["db", "myapp-", "myapp-a", "myapp-a.b_c-2", &long] {
        assert!(read(&c, tag) && write(&c, tag), "{tag}");
    }
    let over = format!("{long}a");
    for tag in [
        "db2", "myapp", "my", "other", "xmyapp-a", "myapp-*", "myapp-A", &over,
    ] {
        assert!(!read(&c, tag) && !write(&c, tag), "{tag}");
    }
    let other = "1b5f3c1e-7a2d-4c9e-8f10-2a3b4c5d6e7f";
    for path in [
        [other, "secret", "myapp-a"],
        ["triton-guest", other, "myapp-a"],
        [OWNER, "image-key", "myapp-a"],
        [OWNER, "image-key", "default2"],
    ] {
        assert!(!allow(&c, &path), "{path:?}");
    }
    assert!(allow(&c, &[OWNER, "image-key", "default"]));
    // An entry of any other form covers nothing.
    for bad in [
        "*",
        "/*",
        "secret*",
        "secret/*",
        "secret/**",
        "secret/myapp-**",
        "secret/*myapp-a",
        "secret/my*-a",
        "secret/m*app-*",
        "secret/myapp-* ",
        " secret/myapp-*",
        "secret/.*",
        "secret/Myapp-*",
        "image-key/myapp-*",
        "image-key/*",
        "*/myapp-a",
        "*/myapp-*",
        "myapp-*",
    ] {
        let c = listing_with_write(json!(bad), json!(bad));
        assert!(!read(&c, "myapp-a") && !write(&c, "myapp-a"), "{bad}");
        assert!(!allow(&c, &[OWNER, "image-key", "myapp-a"]), "{bad}");
    }
}

/// A token of the patched Trustee, with the values that its report lacks to pass the policy.
#[test]
fn the_policy_accepts_the_claims_of_a_real_token() {
    use base64::Engine as _;
    let jwt = include_str!("../../../crates/triton-attest/tests/data/trustee-snp-token.jwt");
    let payload = jwt.split('.').nth(1).unwrap();
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    let mut c: Value = serde_json::from_slice(&raw).unwrap();
    let init = &mut c["submods"]["cpu0"]["ear_verifier_claims"]["init_data"];
    init["triton.min-kata"] = json!("4.5.0");
    init["triton.owner"] = json!(OWNER);
    init["triton.resources"] = json!(RESOURCES);
    let good = genoa();
    for claim in ["chip_id", "measurement"] {
        snp(&mut c)[claim] = snp(&mut good.clone())[claim].clone();
    }
    assert!(!allow(&c, &[OWNER, "registry", "auth"]), "old firmware");
    for kind in ["reported", "launch"] {
        for part in ["bootloader", "tee", "snp", "microcode"] {
            let claim = format!("{kind}_tcb_{part}");
            snp(&mut c)[&claim] = snp(&mut good.clone())[&claim].clone();
        }
    }
    assert_eq!(snp(&mut c)["cpuid_mod_id"], 0xa0);
    assert!(allow(&c, &[OWNER, "registry", "auth"]));
}

#[test]
fn the_policy_never_reads_the_ear_status() {
    let mut c = genoa();
    c["submods"]["cpu0"]["ear_status"] = json!("affirming");
    assert!(allow(&c, &[OWNER, "registry", "auth"]));
    c["submods"]["cpu0"]
        .as_object_mut()
        .unwrap()
        .remove("ear_status");
    assert!(allow(&c, &[OWNER, "registry", "auth"]));
}

/// The registry credential that the operator stores for an owner: `triton-op/<owner>/registry-auth`.
#[test]
fn the_owner_reads_its_operator_registry_credential() {
    let other = "1b5f3c1e-7a2d-4c9e-8f10-2a3b4c5d6e7f";
    for (generation, product) in [("genoa", Product::Genoa), ("turin", Product::Turin)] {
        let c = claims(generation, product);
        assert!(
            allow(&c, &["triton-op", OWNER, "registry-auth"]),
            "{generation}"
        );
    }
    let c = genoa();
    for path in [
        &["triton-op", other, "registry-auth"][..],
        &["triton-op", OWNER, "other"],
        &["triton-op", OWNER, "Registry-auth"],
        &["triton-op", OWNER],
        &["triton-op", OWNER, "registry-auth", "x"],
        &["Triton-op", OWNER, "registry-auth"],
    ] {
        assert!(!allow(&c, path), "{path:?}");
    }
    assert!(!allow_path(
        &c,
        "other",
        &["triton-op", OWNER, "registry-auth"]
    ));
    let mut c = genoa();
    c["submods"]["cpu0"]["ear_verifier_claims"]["init_data"]["triton.owner"] = json!(other);
    assert!(!allow(&c, &["triton-op", OWNER, "registry-auth"]));
    assert!(allow(&c, &["triton-op", other, "registry-auth"]));
    let mut c = genoa();
    c["submods"]["cpu0"]["ear_verifier_claims"]["init_data"]
        .as_object_mut()
        .unwrap()
        .remove("triton.owner");
    assert!(!allow(&c, &["triton-op", OWNER, "registry-auth"]));
    let mut c = genoa();
    snp(&mut c)["policy_debug_allowed"] = json!(true);
    assert!(!allow(&c, &["triton-op", OWNER, "registry-auth"]));
}

/// The measured Kata is 4.5.0. As text, "4.10.0" sorts before it.
#[test]
fn a_guest_below_the_kata_floor_of_its_init_data_gets_nothing() {
    let with = |min: Value| {
        let mut c = genoa();
        let init = &mut c["submods"]["cpu0"]["ear_verifier_claims"]["init_data"];
        match min.is_null() {
            true => drop(init.as_object_mut().unwrap().remove("triton.min-kata")),
            false => init["triton.min-kata"] = min,
        }
        c
    };
    let paths = [
        [OWNER, "secret", "db"],
        [OWNER, "image-key", "default"],
        ["triton-op", OWNER, "registry-auth"],
    ];
    for min in ["4.5.0", "4.4.10", "3.30.0", "0.0.0"] {
        let c = with(json!(min));
        assert!(paths.iter().all(|path| allow(&c, path)), "{min}");
    }
    for min in [
        json!("4.5.1"),
        json!("4.6.0"),
        json!("4.10.0"),
        json!("10.0.0"),
        json!(null),
        json!(""),
        json!("4"),
        json!("4.5"),
        json!("4.5.0.0"),
        json!("4.05.0"),
        json!("4.5.0-rc0"),
        json!("4.5.0\n"),
        json!("-1.0.0"),
        json!(4),
        json!([4, 5, 0]),
    ] {
        let c = with(min.clone());
        assert!(paths.iter().all(|path| !allow(&c, path)), "{min}");
    }
}

#[test]
fn missing_or_bad_init_data_is_denied() {
    let path = [OWNER, "registry", "auth"];
    let mut c = genoa();
    c["submods"]["cpu0"]
        .as_object_mut()
        .unwrap()
        .remove("ear_verifier_claims");
    assert!(!allow(&c, &path));
    let mut c = genoa();
    c["submods"]["cpu0"]["ear_verifier_claims"]
        .as_object_mut()
        .unwrap()
        .remove("init_data");
    assert!(!allow(&c, &path));
    let mut c = genoa();
    c["submods"]["cpu0"]["ear_verifier_claims"]["init_data"] =
        json!({"triton.min-kata": "4.5.0", "triton.resources": RESOURCES, "policy.rego": "x"});
    assert!(!allow(&c, &path));
    for bad in [
        json!(OWNER.to_uppercase()),
        json!("not-a-uuid"),
        json!(format!("{OWNER}0")),
        json!(""),
        json!(7),
        json!([OWNER]),
    ] {
        let mut c = genoa();
        c["submods"]["cpu0"]["ear_verifier_claims"]["init_data"]["triton.owner"] = bad.clone();
        let id = bad.as_str().unwrap_or(OWNER);
        assert!(!allow(&c, &[id, "registry", "auth"]), "{bad}");
    }
}

#[test]
fn debug_and_migration_agents_are_denied() {
    for key in ["policy_debug_allowed", "policy_migrate_ma"] {
        let mut c = genoa();
        snp(&mut c)[key] = json!(true);
        assert!(!allow(&c, &[OWNER, "registry", "auth"]), "{key}");
        snp(&mut c).as_object_mut().unwrap().remove(key);
        assert!(!allow(&c, &[OWNER, "registry", "auth"]), "{key} missing");
    }
}

#[test]
fn a_foreign_chip_is_denied() {
    let mut c = genoa();
    snp(&mut c)["chip_id"] = json!("ab".repeat(64));
    assert!(!allow(&c, &[OWNER, "registry", "auth"]));
    // Trustee shortens a Turin CHIP_ID only for KDS; the claim keeps all 64 bytes.
    let mut c = claims("turin", Product::Turin);
    snp(&mut c)["chip_id"] = json!(&chip("turin")[..16]);
    assert!(!allow(&c, &[OWNER, "registry", "auth"]));
    snp(&mut c).as_object_mut().unwrap().remove("chip_id");
    assert!(!allow(&c, &[OWNER, "registry", "auth"]));
}

/// Both reported and launch TCB must meet the generation's floor and be numeric.
#[test]
fn reported_and_launch_tcb_below_the_generation_floor_are_denied() {
    let path = [OWNER, "registry", "auth"];
    for (generation, product) in [("genoa", Product::Genoa), ("turin", Product::Turin)] {
        for part in ["bootloader", "tee", "snp", "microcode"] {
            for kind in ["reported", "launch"] {
                let key = format!("{kind}_tcb_{part}");
                let mut c = claims(generation, product);
                let v = snp(&mut c)[&key].as_u64().unwrap();
                snp(&mut c)[&key] = json!(v + 1);
                assert!(allow(&c, &path), "{generation} {key}");
                // Non-numeric or absent values fail.
                for bad in [json!(v.to_string()), json!(null), json!(true)] {
                    let mut c = claims(generation, product);
                    snp(&mut c)[&key] = bad.clone();
                    assert!(!allow(&c, &path), "{generation} {key} {bad}");
                }
                let mut c = claims(generation, product);
                snp(&mut c).as_object_mut().unwrap().remove(&key);
                assert!(!allow(&c, &path), "{generation} {key} absent");
                if v > 0 {
                    let mut c = claims(generation, product);
                    snp(&mut c)[&key] = json!(v - 1);
                    if kind == "launch" {
                        snp(&mut c)[format!("reported_tcb_{part}")] = json!(v + 10);
                    }
                    assert!(!allow(&c, &path), "{generation} {key} below floor");
                }
            }
        }
    }
    // No launch claims at all, and Turin's floor on a Genoa chip, both fail.
    let mut c = genoa();
    snp(&mut c)
        .as_object_mut()
        .unwrap()
        .retain(|k, _| !k.starts_with("launch_tcb_"));
    assert!(!allow(&c, &path));
    let turin = tcb::floor(Product::Turin, None);
    for key in ["reported_tcb_bootloader", "launch_tcb_bootloader"] {
        let mut c = genoa();
        snp(&mut c)[key] = json!(turin.bootloader);
        assert!(!allow(&c, &path), "{key}");
    }
}

/// Zen 4c counts its microcode SVNs separately, so its lower minimum holds for its models alone.
#[test]
fn zen4c_has_a_microcode_floor_of_its_own() {
    let path = [OWNER, "registry", "auth"];
    let on = |family: Value, model: Value, microcode: u8| {
        let mut c = genoa();
        let snp = snp(&mut c);
        (snp["cpuid_fam_id"], snp["cpuid_mod_id"]) = (family, model);
        for kind in ["reported", "launch"] {
            snp[format!("{kind}_tcb_microcode")] = json!(microcode);
        }
        allow(&c, &path)
    };
    for model in [0xa0, 0xaf] {
        assert!(on(json!(0x19), json!(model), 28), "{model:#x}");
        assert!(!on(json!(0x19), json!(model), 27), "{model:#x}");
    }
    for (family, model) in [
        (json!(0x19), json!(0x11)),
        (json!(0x19), json!(0x9f)),
        (json!(0x19), json!(0xb0)),
        (json!(0x1a), json!(0xa0)),
        (json!(0x19), json!(null)),
        (json!(0x19), json!("160")),
    ] {
        assert!(!on(family.clone(), model.clone(), 87), "{family} {model}");
        assert!(on(family.clone(), model.clone(), 88), "{family} {model}");
    }
    // Another product with the model number of Zen 4c keeps its own row.
    let mut c = claims("turin", Product::Turin);
    snp(&mut c)["cpuid_fam_id"] = json!(0x19);
    snp(&mut c)["cpuid_mod_id"] = json!(0xa0);
    snp(&mut c)["reported_tcb_microcode"] = json!(28);
    assert!(!allow(&c, &path));
}

#[test]
fn an_unknown_measurement_is_denied() {
    let mut c = genoa();
    snp(&mut c)["measurement"] = json!("00".repeat(48));
    assert!(!allow(&c, &[OWNER, "registry", "auth"]));
    snp(&mut c)["measurement"] = json!(measurement().to_uppercase());
    assert!(!allow(&c, &[OWNER, "registry", "auth"]));
}

#[test]
fn bad_paths_are_denied() {
    let long = "a".repeat(64);
    for path in [
        &[OWNER, "Image-key", "k1"][..],
        &[OWNER, ".image-key", "k1"],
        &[OWNER, "image key", "k1"],
        &[OWNER, "image/key", "k1"],
        &[OWNER, "", "k1"],
        &[OWNER, &long, "k1"],
        &[OWNER, "secret", "Upper"],
        &[OWNER, "secret", ".hidden"],
        &[OWNER, "secret", &long],
        &[OWNER, "image-key"],
        &[OWNER, "image-key", "default", "x"],
        &[OWNER],
        &[],
    ] {
        let c = listing(json!(path.get(1..).unwrap_or_default().join("/")));
        assert!(!allow(&c, path), "{path:?}");
    }
    let c = genoa();
    assert!(!allow_path(&c, "other", &[OWNER, "registry", "auth"]));
    let mut c = genoa();
    c["submods"]["cpu0"]["ear_attester_claims"]["tee"] = json!("sample");
    assert!(!allow(&c, &[OWNER, "registry", "auth"]));
}

#[test]
fn empty_and_unattested_claims_are_denied() {
    let ticket = json!({"sub": OWNER, "account_id": OWNER, "scope": "kbs:write"});
    for claims in [json!({}), json!({"submods": {}}), ticket] {
        assert!(!allow(&claims, &[OWNER, "registry", "auth"]));
        assert!(!allow(&claims, &["triton-guest", OWNER, "db"]));
    }
}

#[test]
fn attested_guest_can_request_write_keys_for_its_own_secret_names() {
    let writable = |name: &str| listing_with_write(json!(""), json!(format!("secret/{name}")));
    for name in ["db", "a.b_c-2", &"a".repeat(63)] {
        assert!(allow(&writable(name), &["triton-guest", OWNER, name]));
    }
    // A secret listed only in `triton.resources` cannot get a write key.
    let read_only = listing(json!("secret/db"));
    assert!(allow(&read_only, &[OWNER, "secret", "db"]));
    assert!(!allow(&read_only, &["triton-guest", OWNER, "db"]));

    let c = listing_with_write(json!(RESOURCES), json!("secret/db"));
    for name in ["", "Bad", ".hidden", "a/b", &"a".repeat(64)] {
        let c = writable(name);
        assert!(!allow(&c, &["triton-guest", OWNER, name]));
    }
    assert!(!allow(
        &c,
        &["triton-guest", "1b5f3c1e-7a2d-4c9e-8f10-2a3b4c5d6e7f", "db"]
    ));
    assert!(!allow(&c, &["triton-guest", OWNER, "registry", "auth"]));
}
