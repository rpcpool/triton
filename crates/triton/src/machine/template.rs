//! Fills the Pod template that the machine API serves. The scheduler renders machine Pods
//! from that template, and the customer reviews the filled Pod before genpolicy pins it.

use anyhow::{Context as _, bail};
use sha2::{Digest as _, Sha384};

use super::api::PodTemplate;

pub const ID: &str = "${ID}";
pub const OWNER: &str = "${OWNER}";
pub const IMAGE: &str = "${IMAGE}";
pub const VCPUS: &str = "${VCPUS}";
pub const MEMORY_MB: &str = "${MEMORY_MB}";
pub const INIT_DATA: &str = "${INIT_DATA}";

const KNOWN: [&str; 6] = [ID, OWNER, IMAGE, VCPUS, MEMORY_MB, INIT_DATA];
const REQUIRED: [&str; 5] = [ID, IMAGE, VCPUS, MEMORY_MB, INIT_DATA];

#[derive(Debug, Clone)]
pub struct Values<'a> {
    pub id: &'a str,
    pub owner: &'a str,
    pub image: &'a str,
    pub vcpus: u32,
    pub memory_mb: u32,
}

/// Every `${NAME}` in the template, in order of first use.
pub fn placeholders(template: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("${") {
        let Some(len) = rest[start..].find('}') else {
            break;
        };
        let p = &rest[start..start + len + 1];
        if !out.contains(&p) {
            out.push(p);
        }
        rest = &rest[start + len + 1..];
    }
    out
}

/// The SHA-384 of the template as the API serves it, in hex. `--accept-pod` takes this value.
pub fn hash(template: &str) -> String {
    hex::encode(Sha384::digest(template.as_bytes()))
}

/// Fills the served template: every placeholder except `${INIT_DATA}`, which genpolicy fills.
pub fn fill(served: &PodTemplate, v: &Values) -> anyhow::Result<String> {
    let template = served.template.as_str();
    let found = placeholders(template);
    let listed = served.placeholders.keys().map(String::as_str);
    if let Some(p) = found
        .iter()
        .copied()
        .chain(listed)
        .find(|p| !KNOWN.contains(p))
    {
        bail!("the pod template has an unknown placeholder {p}; update triton");
    }
    if let Some(p) = found
        .iter()
        .find(|p| !served.placeholders.contains_key(**p))
    {
        bail!("the pod template uses the placeholder {p}, which its own list lacks");
    }
    if let Some(p) = REQUIRED.iter().find(|p| !found.contains(p)) {
        bail!("the pod template lacks the placeholder {p}");
    }
    if template.matches(INIT_DATA).count() != 1 {
        bail!("the pod template must hold {INIT_DATA} exactly once");
    }
    for (what, s) in [("machine ID", v.id), ("owner", v.owner), ("image", v.image)] {
        // Values go inside JSON strings unescaped, as the scheduler's own render does.
        if s.bytes()
            .any(|b| !b.is_ascii_graphic() || b == b'"' || b == b'\\')
        {
            bail!("{what} {s:?} has characters a pod spec cannot carry");
        }
    }
    Ok(template
        .replace(ID, v.id)
        .replace(OWNER, v.owner)
        .replace(IMAGE, v.image)
        .replace(VCPUS, &v.vcpus.to_string())
        .replace(MEMORY_MB, &v.memory_mb.to_string()))
}

/// Checks a filled Pod and returns the checked value as readable JSON. Everything else in the
/// Pod is for the customer to review.
pub fn check(pod: &str, v: &Values) -> anyhow::Result<String> {
    let pod: serde_json::Value = serde_json::from_str(pod).context("the filled pod is no JSON")?;
    if pod["kind"] != "Pod" {
        bail!("the pod template is no Pod");
    }
    let spec = &pod["spec"];
    for other in ["initContainers", "ephemeralContainers"] {
        if !spec[other].is_null() {
            bail!("the pod template has {other}");
        }
    }
    let containers = spec["containers"].as_array().map(Vec::as_slice);
    let [container] = containers.unwrap_or_default() else {
        bail!("the pod template must have exactly one container");
    };
    if container["image"] != v.image {
        bail!(
            "the pod runs the image {}, not {}",
            container["image"],
            v.image
        );
    }
    let (cpu, memory) = (v.vcpus.to_string(), format!("{}Mi", v.memory_mb));
    for part in ["limits", "requests"] {
        let got = &container["resources"][part];
        if got["cpu"] != cpu.as_str() || got["memory"] != memory.as_str() {
            bail!("the pod has the {part} {got}, not cpu {cpu} and memory {memory}");
        }
    }
    serde_json::to_string_pretty(&pod).context("serialize the checked pod")
}

/// A random machine ID from the OS secure random source: 16 lowercase hex characters.
pub fn new_id() -> anyhow::Result<String> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("os random source: {e}"))?;
    Ok(hex::encode(b))
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::json;

    use super::*;

    pub const IMAGE_REF: &str = "ghcr.io/rpcpool/guest@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    pub fn values() -> Values<'static> {
        Values {
            id: "0123456789abcdef",
            owner: "acct-1",
            image: IMAGE_REF,
            vcpus: 2,
            memory_mb: 1024,
        }
    }

    /// A template in the form the API serves, changed by `edit`. Its content is a stand-in.
    pub fn served_with(edit: impl FnOnce(&mut serde_json::Value)) -> PodTemplate {
        let sizes = json!({"cpu": VCPUS, "memory": "${MEMORY_MB}Mi"});
        let mut pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "m-${ID}",
                "annotations": {"io.katacontainers.config.hypervisor.cc_init_data": INIT_DATA},
                "labels": {"example/owner": OWNER},
            },
            "spec": {
                "containers": [{
                    "name": "machine",
                    "image": IMAGE,
                    "resources": {"limits": sizes, "requests": sizes},
                }],
                "restartPolicy": "Never",
                // genpolicy needs an explicit user and the groups of root in the image.
                "securityContext": {"runAsUser": 0, "runAsGroup": 0, "supplementalGroups": [10]},
            },
        });
        edit(&mut pod);
        let template = serde_json::to_string_pretty(&pod).unwrap() + "\n";
        let placeholders = KNOWN.iter().map(|p| ((*p).to_owned(), "what".to_owned()));
        PodTemplate {
            template,
            placeholders: placeholders.collect(),
        }
    }

    pub fn served() -> PodTemplate {
        served_with(|_| {})
    }

    #[test]
    fn fills_the_served_template_and_leaves_the_init_data_to_genpolicy() {
        let out = fill(&served(), &values()).unwrap();
        let pod: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(pod["metadata"]["name"], "m-0123456789abcdef");
        assert_eq!(pod["metadata"]["labels"]["example/owner"], "acct-1");
        let c = &pod["spec"]["containers"][0];
        assert_eq!(c["image"], IMAGE_REF);
        assert_eq!(c["resources"]["limits"]["cpu"], "2");
        assert_eq!(c["resources"]["requests"]["memory"], "1024Mi");
        assert_eq!(placeholders(&out), [INIT_DATA]);
        check(&out, &values()).unwrap();
    }

    #[test]
    fn the_fill_takes_whatever_else_the_api_puts_in_the_pod() {
        // The CLI has no template of its own: the review is the control over these.
        let more = served_with(|p| {
            p["spec"]["hostNetwork"] = json!(true);
            p["spec"]["containers"][0]["env"] = json!([{"name": "A", "value": "b"}]);
        });
        let out = fill(&more, &values()).unwrap();
        assert!(out.contains("hostNetwork") && check(&out, &values()).is_ok());
        assert_ne!(hash(&more.template), hash(&served().template));
    }

    #[test]
    fn placeholder_checks() {
        assert_eq!(placeholders("a ${ID} b ${ID} ${X}"), ["${ID}", "${X}"]);
        let refused = |served: PodTemplate, word: &str| {
            let err = fill(&served, &values()).unwrap_err().to_string();
            assert!(err.contains(word), "{err}");
        };
        let mut new = served_with(|p| p["metadata"]["labels"]["x"] = json!("${NEW}"));
        refused(new.clone(), "${NEW}");
        new.placeholders.insert("${NEW}".into(), "what".into());
        refused(new, "unknown placeholder ${NEW}");
        let mut listed = served();
        listed.placeholders.insert("${NEW}".into(), "what".into());
        refused(listed, "unknown placeholder ${NEW}");
        let mut unlisted = served();
        unlisted.placeholders.remove(OWNER);
        refused(unlisted, "its own list lacks");
        refused(
            served_with(|p| p["spec"]["containers"][0]["image"] = json!("x")),
            "lacks the placeholder ${IMAGE}",
        );
        let twice = served_with(|p| p["metadata"]["labels"]["x"] = json!(INIT_DATA));
        refused(twice, "exactly once");
        let mut no_owner = served_with(|p| drop(p["metadata"]["labels"].take()));
        no_owner.placeholders.remove(OWNER);
        assert!(fill(&no_owner, &values()).is_ok());
    }

    #[test]
    fn the_filled_pod_must_be_one_container_with_the_image_and_the_sizes() {
        let refused = |edit: fn(&mut serde_json::Value), word: &str| {
            let out = fill(&served_with(edit), &values()).unwrap();
            let err = check(&out, &values()).unwrap_err().to_string();
            assert!(err.contains(word), "{err}");
        };
        let extra = |p: &mut serde_json::Value| {
            let more = json!({"name": "x", "image": "example.com/x:1"});
            p["spec"]["containers"].as_array_mut().unwrap().push(more);
        };
        refused(extra, "exactly one container");
        refused(
            |p| p["spec"]["initContainers"] = json!([{"name": "x", "image": "y"}]),
            "initContainers",
        );
        refused(
            |p| p["spec"]["ephemeralContainers"] = json!([]),
            "ephemeralContainers",
        );
        refused(
            |p| p["spec"]["containers"][0]["image"] = json!("${IMAGE}x"),
            "runs the image",
        );
        refused(
            |p| p["spec"]["containers"][0]["resources"]["limits"]["cpu"] = json!("${VCPUS}0"),
            "limits",
        );
        refused(
            |p| {
                p["spec"]["containers"][0]["resources"]["requests"]["memory"] =
                    json!("${MEMORY_MB}Gi")
            },
            "requests",
        );
        refused(|p| p["kind"] = json!("Deployment"), "no Pod");
        assert!(check("not json", &values()).is_err());
    }

    #[test]
    fn check_returns_readable_json_for_the_value_it_validates() {
        let raw = fill(&served(), &values()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let compact = serde_json::to_string(&value).unwrap();

        let checked = check(&compact, &values()).unwrap();

        assert_eq!(checked, serde_json::to_string_pretty(&value).unwrap());
        assert!(checked.contains("\n  \"apiVersion\""));
        assert_ne!(hash(&compact), hash(&checked));
    }

    #[test]
    fn the_hash_is_over_the_template_and_not_over_the_values() {
        let template = &served().template;
        assert_eq!(hash(template).len(), 96);
        assert_eq!(hash(template), hash(&served().template));
        assert_ne!(hash(template), hash(&format!("{template} ")));
        assert_eq!(
            hash("abc"),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7"
        );
    }

    #[test]
    fn rejects_values_that_break_json() {
        for image in ["a\"b", "a\\b", "a b", "a\nb"] {
            let v = Values { image, ..values() };
            assert!(fill(&served(), &v).is_err(), "{image:?}");
        }
    }

    #[test]
    fn ids_are_random_hex() {
        let (a, b) = (new_id().unwrap(), new_id().unwrap());
        assert!(crate::machine::api::valid_id(&a) && a != b);
    }
}
