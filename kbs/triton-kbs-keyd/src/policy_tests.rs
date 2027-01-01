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
    let f = tcb::floor(product, None);
    json!({
        "eat_profile": "tag:github.com,2023:veraison/ear",
        "iat": 1_700_000_000,
        "exp": 1_700_000_300,
        "ear_verifier_id": {"build": "attestation-service 0.23.0", "developer": "https://confidentialcontainers.org"},
        "submods": {
            "cpu0": {
                "ear_status": "contraindicated",
                "ear_trustworthiness_vector": {"executables": 33, "hardware": 97, "configuration": 36},
                "ear_appraisal_policy_id": "default",
                "ear_attester_claims": {
                    "tee": "snp",
                    "init_data": "11".repeat(32),
                    "report_data": "22".repeat(64),
                    "claims": {
                        "policy_abi_major": 0,
                        "policy_abi_minor": 0,
                        "policy_smt_allowed": true,
                        "policy_migrate_ma": false,
                        "policy_debug_allowed": false,
                        "policy_single_socket": false,
                        "reported_tcb_bootloader": f.bootloader,
                        "reported_tcb_tee": f.tee,
                        "reported_tcb_snp": f.snp,
                        "reported_tcb_microcode": f.microcode,
                        "launch_tcb_bootloader": f.bootloader,
                        "launch_tcb_tee": f.tee,
                        "launch_tcb_snp": f.snp,
                        "launch_tcb_microcode": f.microcode,
                        "cpuid_fam_id": if product == Product::Turin { 0x1a } else { 0x19 },
                        "cpuid_mod_id": if product == Product::Turin { 0x02 } else { 0x11 },
                        "platform_tsme_enabled": false,
                        "platform_smt_enabled": true,
                        "measurement": measurement(),
                        "chip_id": chip(generation),
                    }
                },
                "ear_verifier_claims": {
                    "init_data": {"triton.min-kata": "4.5.0", "triton.owner": OWNER, "triton.resources": RESOURCES, "policy.rego": "package agent_policy"},
                    "runtime_data": {"tee-pubkey": {"kty": "EC", "crv": "P-256", "alg": "ECDH-ES", "x": "x", "y": "y"}}
                }
            }
        }
    })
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
    let c = listing(json!(
        "image-key/default.aaaaaaaaaaaaaaaa,secret/api,secret/db"
    ));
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
        let c = listing(bad.clone());
        assert!(!allow(&c, &[OWNER, "secret", "db"]), "{bad}");
        assert!(!allow(&c, &["triton-guest", OWNER, "db"]), "{bad}");
        assert!(allow(&c, &["triton-op", OWNER, "registry-auth"]), "{bad}");
    }
}

#[test]
fn a_listed_prefix_covers_the_secrets_that_start_with_it() {
    let read = |c: &Value, tag: &str| allow(c, &[OWNER, "secret", tag]);
    let write = |c: &Value, tag: &str| allow(c, &["triton-guest", OWNER, tag]);
    let c = listing(json!("image-key/default,secret/db,secret/myapp-*"));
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
        let c = listing(json!(bad));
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
    // Another owner's guest, and every other name under `triton-op`.
    for path in [
        &["triton-op", other, "registry-auth"][..],
        &["triton-op", OWNER, "registry"],
        &["triton-op", OWNER, "auth"],
        &["triton-op", OWNER, "registry-auth2"],
        &["triton-op", OWNER, "Registry-auth"],
        &["triton-op", OWNER, "secret"],
        &["triton-op", OWNER],
        &["triton-op", OWNER, "registry-auth", "x"],
        &["triton-op", "registry-auth", OWNER],
        &["triton-op", "registry-auth", "registry-auth"],
        &["triton-op", "triton-op", "registry-auth"],
        &["triton-op"],
        &["Triton-op", OWNER, "registry-auth"],
        &["triton-ops", OWNER, "registry-auth"],
        &["op", OWNER, "registry-auth"],
        &[OWNER, "triton-op", OWNER, "registry-auth"],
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
    // A guest with no owner claim, or with one that is not an account, reads nothing there.
    for bad in [
        json!(null),
        json!("triton-op"),
        json!(""),
        json!([OWNER]),
        json!(OWNER.to_uppercase()),
    ] {
        let mut c = genoa();
        let init = &mut c["submods"]["cpu0"]["ear_verifier_claims"]["init_data"];
        match bad.is_null() {
            true => drop(init.as_object_mut().unwrap().remove("triton.owner")),
            false => init["triton.owner"] = bad.clone(),
        }
        for id in [OWNER, "triton-op", "", "registry-auth"] {
            assert!(
                !allow(&c, &["triton-op", id, "registry-auth"]),
                "{bad} {id}"
            );
        }
    }
    // The platform checks are those of every resource.
    let mut c = genoa();
    snp(&mut c)["policy_debug_allowed"] = json!(true);
    assert!(!allow(&c, &["triton-op", OWNER, "registry-auth"]));
    let mut c = genoa();
    snp(&mut c)["measurement"] = json!("00".repeat(48));
    assert!(!allow(&c, &["triton-op", OWNER, "registry-auth"]));
    let mut c = genoa();
    c["submods"]["cpu0"]["ear_attester_claims"]["tee"] = json!("tdx");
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
        ["triton-guest", OWNER, "db"],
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
fn another_owner_is_denied() {
    let c = genoa();
    let other = "1b5f3c1e-7a2d-4c9e-8f10-2a3b4c5d6e7f";
    assert!(!allow(&c, &[other, "registry", "auth"]));
    assert!(!allow(&c, &[other, "image-key", "default"]));
    let mut c = genoa();
    c["submods"]["cpu0"]["ear_verifier_claims"]["init_data"]["triton.owner"] = json!(other);
    assert!(!allow(&c, &[OWNER, "registry", "auth"]));
    assert!(!allow(&c, &[OWNER, "image-key", "default"]));
    assert!(allow(&c, &[other, "image-key", "default"]));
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

#[test]
fn a_tcb_below_the_generation_floor_is_denied() {
    for (generation, product) in [("genoa", Product::Genoa), ("turin", Product::Turin)] {
        for key in [
            "reported_tcb_bootloader",
            "reported_tcb_tee",
            "reported_tcb_snp",
            "reported_tcb_microcode",
        ] {
            let mut c = claims(generation, product);
            let v = snp(&mut c)[key].as_u64().unwrap();
            if v == 0 {
                continue;
            }
            snp(&mut c)[key] = json!(v - 1);
            assert!(
                !allow(&c, &[OWNER, "registry", "auth"]),
                "{generation} {key}"
            );
            snp(&mut c)[key] = json!(v + 1);
            assert!(
                allow(&c, &[OWNER, "registry", "auth"]),
                "{generation} {key}"
            );
        }
    }
    // Each generation numbers its SVNs separately: Turin's floor on a Genoa chip is too low.
    let turin = tcb::floor(Product::Turin, None);
    let mut c = genoa();
    snp(&mut c)["reported_tcb_bootloader"] = json!(turin.bootloader);
    assert!(!allow(&c, &[OWNER, "registry", "auth"]));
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

/// The firmware at launch meets the floor too. A guest that was launched below the floor is
/// denied when its reported TCB is at the floor or above it.
#[test]
fn a_launch_tcb_below_the_generation_floor_is_denied() {
    let path = [OWNER, "registry", "auth"];
    for (generation, product) in [("genoa", Product::Genoa), ("turin", Product::Turin)] {
        assert!(allow(&claims(generation, product), &path), "{generation}");
        for part in ["bootloader", "tee", "snp", "microcode"] {
            let (launch, reported) = (format!("launch_tcb_{part}"), format!("reported_tcb_{part}"));
            let mut c = claims(generation, product);
            let v = snp(&mut c)[&launch].as_u64().unwrap();
            snp(&mut c)[&launch] = json!(v + 1);
            assert!(allow(&c, &path), "{generation} {launch}");
            // The claim is a number. An absent one, a string or any other value fails.
            for bad in [
                json!(v.to_string()),
                json!("999"),
                json!(null),
                json!(true),
                json!([v]),
                json!({}),
            ] {
                for key in [&launch, &reported] {
                    let mut c = claims(generation, product);
                    snp(&mut c)[key] = bad.clone();
                    assert!(!allow(&c, &path), "{generation} {key} {bad}");
                }
            }
            let mut c = claims(generation, product);
            snp(&mut c).as_object_mut().unwrap().remove(&launch);
            assert!(!allow(&c, &path), "{generation} {launch} absent");
            if v == 0 {
                continue;
            }
            let mut c = claims(generation, product);
            snp(&mut c)[&launch] = json!(v - 1);
            assert!(!allow(&c, &path), "{generation} {launch}");
            snp(&mut c)[&reported] = json!(v + 10);
            assert!(!allow(&c, &path), "{generation} {launch} after an update");
        }
    }
    // No launch claim at all, as an AS without the claims issues them.
    let mut c = genoa();
    snp(&mut c)
        .as_object_mut()
        .unwrap()
        .retain(|k, _| !k.starts_with("launch_tcb_"));
    assert!(!allow(&c, &path));
    // Each generation numbers its SVNs separately: Turin's floor on a Genoa chip is too low.
    let turin = tcb::floor(Product::Turin, None);
    let mut c = genoa();
    snp(&mut c)["launch_tcb_bootloader"] = json!(turin.bootloader);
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
        &[OWNER, "-image-key", "k1"],
        &[OWNER, "image key", "k1"],
        &[OWNER, "image/key", "k1"],
        &[OWNER, "", "k1"],
        &[OWNER, &long, "k1"],
        &[OWNER, "image-key", "Upper"],
        &[OWNER, "image-key"],
        &[OWNER, "image-key", "default", "x"],
        &[OWNER, "Secret", "k1"],
        &[OWNER, "secret", "Upper"],
        &[OWNER, "secret", ".hidden"],
        &[OWNER, "secret", "-dash"],
        &[OWNER, "secret", ""],
        &[OWNER, "secret", "a b"],
        &[OWNER, "secret", &long],
        &[OWNER, "registry"],
        &[OWNER, "registry", "auth", "x"],
        &[OWNER],
        &[],
    ] {
        // A list with the name does not make it valid.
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
fn empty_claims_are_denied() {
    assert!(!allow(&json!({}), &[OWNER, "registry", "auth"]));
    assert!(!allow(
        &json!({"submods": {}}),
        &[OWNER, "registry", "auth"]
    ));
}

#[test]
fn attested_guest_can_request_write_keys_for_its_own_secret_names() {
    let listed = |name: &str| listing(json!(format!("secret/{name}")));
    for name in ["db", "a.b_c-2", &"a".repeat(63)] {
        assert!(allow(&listed(name), &["triton-guest", OWNER, name]));
    }
    let c = genoa();
    for name in ["", "Bad", ".hidden", "a/b", &"a".repeat(64)] {
        let c = listed(name);
        assert!(!allow(&c, &["triton-guest", OWNER, name]));
    }
    assert!(!allow(
        &c,
        &["triton-guest", "1b5f3c1e-7a2d-4c9e-8f10-2a3b4c5d6e7f", "db"]
    ));
    assert!(!allow(&c, &["triton-guest", OWNER, "registry", "auth"]));
}

#[test]
fn account_credentials_cannot_replace_attestation() {
    let ticket = json!({"sub": OWNER, "account_id": OWNER, "scope":"kbs:write"});
    let mut debug = genoa();
    debug["submods"]["cpu0"]["ear_attester_claims"]["claims"]["policy_debug_allowed"] = json!(true);
    let mut missing_owner = genoa();
    missing_owner["submods"]["cpu0"]["ear_verifier_claims"]["init_data"] = json!({});
    for claims in [ticket, debug, missing_owner] {
        assert!(!allow(&claims, &[OWNER, "secret", "db"]));
        assert!(!allow(&claims, &["triton-guest", OWNER, "db"]));
    }
}
