//! Fills the Pod template that the machine API serves. The scheduler renders machine Pods
//! from that template, and the customer reviews the filled Pod before genpolicy pins it.

use anyhow::{Context as _, bail};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use sha2::{Digest as _, Sha384};

use super::api::PodTemplate;
use super::genpolicy::ANNOTATION;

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
    pub scratch_gib: u32,
}

/// Every `${NAME}` in the template, in order of first use.
fn placeholders(template: &str) -> anyhow::Result<Vec<&str>> {
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("${") {
        let Some(len) = rest[start..].find('}') else {
            break;
        };
        let p = &rest[start..start + len + 1];
        if !KNOWN.contains(&p) {
            bail!("the pod template has an unknown placeholder {p}; update triton");
        }
        if !out.contains(&p) {
            out.push(p);
        }
        rest = &rest[start + len + 1..];
    }
    Ok(out)
}

/// The validated canonical JSON of the unfilled Pod template.
#[derive(Debug)]
pub struct Template(String);

impl Template {
    pub fn new(served: &PodTemplate) -> anyhow::Result<Self> {
        let template = canonical_json(&served.template)?;
        check_placeholders(&template, served)?;
        Ok(Self(template))
    }

    /// The hex SHA-384 of the canonical template for `--accept-pod`.
    pub fn sha384(&self) -> String {
        hex::encode(Sha384::digest(self.0.as_bytes()))
    }

    /// Fills and checks the Pod. Genpolicy supplies `${INIT_DATA}` later.
    pub fn fill(&self, v: &Values) -> anyhow::Result<String> {
        for (what, s) in [("machine ID", v.id), ("owner", v.owner), ("image", v.image)] {
            // Substitution inserts these values directly into JSON strings.
            if s.bytes()
                .any(|b| !b.is_ascii_graphic() || b == b'"' || b == b'\\')
            {
                bail!("{what} {s:?} has characters a pod spec cannot carry");
            }
        }
        let (vcpus, memory_mb) = (v.vcpus.to_string(), v.memory_mb.to_string());
        let values = [
            (ID, v.id),
            (OWNER, v.owner),
            (IMAGE, v.image),
            (VCPUS, vcpus.as_str()),
            (MEMORY_MB, memory_mb.as_str()),
        ];
        // One pass over the template: a value that holds a placeholder stays as it is.
        let (mut pod, mut rest) = (String::with_capacity(self.0.len()), self.0.as_str());
        while let Some(at) = rest.find("${") {
            pod.push_str(&rest[..at]);
            rest = &rest[at..];
            let (taken, put) = match values.iter().find(|(p, _)| rest.starts_with(p)) {
                Some((placeholder, value)) => (placeholder.len(), *value),
                None => (2, "${"),
            };
            pod.push_str(put);
            rest = &rest[taken..];
        }
        pod.push_str(rest);
        check(&pod, v)
    }
}

fn canonical_json(input: &str) -> anyhow::Result<String> {
    let StrictJson(value) = serde_json::from_str(input).context("invalid pod template JSON")?;
    let canonical =
        serde_json_canonicalizer::to_string(&value).context("canonicalize the pod template")?;
    let roundtrip: Value =
        serde_json::from_str(&canonical).context("read canonical pod template")?;
    if value != roundtrip {
        bail!("canonical JSON changes a number in the pod template");
    }
    Ok(canonical)
}

/// Rejects control characters (other than `\n`, `\r`, `\t`) and Unicode Bidi formatting
/// characters so a hostile API cannot disguise Pod fields during interactive terminal review.
fn check_display_str(s: &str) -> Result<(), &'static str> {
    for c in s.chars() {
        if (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            || matches!(
                c,
                '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
        {
            return Err("pod template contains control or bidirectional formatting characters");
        }
    }
    Ok(())
}

/// A JSON value with unique object keys at every depth and safe display strings.
struct StrictJson(Value);

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct JsonVisitor;

        impl<'de> Visitor<'de> for JsonVisitor {
            type Value = Value;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON with unique object keys")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
                Ok(Value::Bool(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
                Ok(v.into())
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
                Ok(v.into())
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
                // Integers past the parser's integer range arrive here too, as floats.
                if v.abs() >= (1u64 << 53) as f64 {
                    return Err(E::custom(
                        "a number is a float of 2^53 or more or an integer past 64 bits, and the template hash takes neither",
                    ));
                }
                Number::from_f64(v)
                    .map(Value::Number)
                    .ok_or_else(|| E::custom("JSON numbers must be finite"))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
                check_display_str(v).map_err(E::custom)?;
                Ok(v.into())
            }

            fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
                let mut items = Vec::new();
                while let Some(StrictJson(item)) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Value::Array(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
                let mut object = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    check_display_str(&key).map_err(de::Error::custom)?;
                    match object.entry(key) {
                        serde_json::map::Entry::Occupied(entry) => {
                            return Err(de::Error::custom(format!(
                                "duplicate JSON object key {:?}",
                                entry.key()
                            )));
                        }
                        serde_json::map::Entry::Vacant(entry) => {
                            let StrictJson(value) = map.next_value()?;
                            entry.insert(value);
                        }
                    }
                }
                Ok(Value::Object(object))
            }
        }

        d.deserialize_any(JsonVisitor).map(Self)
    }
}

fn check_placeholders(template: &str, served: &PodTemplate) -> anyhow::Result<()> {
    let found = placeholders(template)?;
    if let Some(p) = served
        .placeholders
        .keys()
        .map(String::as_str)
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
    // genpolicy writes the init-data to this annotation and nowhere else.
    let pod: Value = serde_json::from_str(template).context("read canonical pod template")?;
    if pod["metadata"]["annotations"][ANNOTATION] != INIT_DATA {
        bail!("{INIT_DATA} must be the whole value of the pod annotation {ANNOTATION}");
    }
    Ok(())
}

/// Checks a filled Pod and returns the checked value as readable JSON. Everything else in the
/// Pod is for the customer to review.
fn check(pod: &str, v: &Values) -> anyhow::Result<String> {
    let StrictJson(pod) = serde_json::from_str(pod).context("invalid filled pod JSON")?;
    if pod["kind"] != "Pod" {
        bail!("the pod template is no Pod");
    }
    let spec = &pod["spec"];
    for other in ["initContainers", "ephemeralContainers"] {
        if !spec[other].is_null() {
            bail!("the pod template has {other}");
        }
    }
    // Each of these gives the guest another hostname than `spec.hostname`, which the policy pins.
    for field in ["hostnameOverride", "hostNetwork", "setHostnameAsFQDN"] {
        let value = &spec[field];
        if !value.is_null() && (field == "hostnameOverride" || *value != false) {
            bail!("the pod template sets {field} to {value}, which changes the machine hostname");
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
    check_scratch(&pod, container, v.scratch_gib)?;
    let (cpu, memory) = (v.vcpus.to_string(), format!("{}Mi", v.memory_mb));
    for part in ["limits", "requests"] {
        let got = &container["resources"][part];
        if got["cpu"] != cpu.as_str() || got["memory"] != memory.as_str() {
            bail!("the pod has the {part} {got}, not cpu {cpu} and memory {memory}");
        }
    }
    serde_json::to_string_pretty(&pod).context("serialize the checked pod")
}

/// `pod` with the machine name as its hostname, which the scheduler sets too. The policy pins it.
pub fn with_hostname(pod: &str, name: &str) -> anyhow::Result<String> {
    let mut pod: Value = serde_json::from_str(pod).context("read the filled pod")?;
    let spec = pod["spec"].as_object_mut().context("the pod has no spec")?;
    spec.insert("hostname".to_owned(), name.into());
    serde_json::to_string_pretty(&pod).context("serialize the pod")
}

fn check_scratch(pod: &Value, container: &Value, size: u32) -> anyhow::Result<()> {
    use serde_json::json;
    let spec = &pod["spec"];
    let volumes = &spec["volumes"];
    let mounts = &container["volumeMounts"];
    if size > 16 || !container["volumeDevices"].is_null() {
        bail!("invalid scratch size or unexpected block device in pod template");
    }
    if size == 0 {
        if !volumes.is_null() || !mounts.is_null() {
            bail!("unexpected volumes in a pod without scratch storage");
        }
    } else if spec["runtimeClassName"] != "kata-qemu-snp"
        || pod["metadata"]["annotations"]["io.containerd.cri.runtime-handler"] != "kata-qemu-snp"
        || !spec["automountServiceAccountToken"].is_null()
        || spec["nodeSelector"] != json!({"machine-scratch":"true"})
        || *volumes != json!([{"name":"scratch","emptyDir":{"sizeLimit":format!("{size}Gi")}}])
        || *mounts != json!([{"name":"scratch","mountPath":"/scratch"}])
    {
        bail!(
            "expected a single {size} GiB disk emptyDir mounted at /scratch on a scratch-enabled Kata node"
        );
    }
    for part in ["requests", "limits"] {
        let storage = &container["resources"][part]["ephemeral-storage"];
        let expected = if size == 0 {
            Value::Null
        } else {
            json!(format!("{}Gi", size + 1))
        };
        if *storage != expected {
            bail!("unexpected ephemeral-storage in pod {part}");
        }
    }
    Ok(())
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
            scratch_gib: 0,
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
            ssh_authorized_keys: Some("ssh-v1".into()),
            template,
            placeholders: placeholders.collect(),
        }
    }

    pub fn served() -> PodTemplate {
        served_with(|_| {})
    }

    pub fn served_scratch(size: u32, edit: impl FnOnce(&mut Value)) -> PodTemplate {
        served_with(|pod| {
            pod["metadata"]["annotations"]["io.containerd.cri.runtime-handler"] =
                json!("kata-qemu-snp");
            let spec = &mut pod["spec"];
            spec["runtimeClassName"] = json!("kata-qemu-snp");
            spec["nodeSelector"] = json!({"machine-scratch":"true"});
            spec["volumes"] =
                json!([{"name":"scratch","emptyDir":{"sizeLimit":format!("{size}Gi")}}]);
            let container = &mut spec["containers"][0];
            container["volumeMounts"] = json!([{"name":"scratch","mountPath":"/scratch"}]);
            for part in ["requests", "limits"] {
                container["resources"][part]["ephemeral-storage"] =
                    json!(format!("{}Gi", size + 1));
            }
            edit(spec);
        })
    }

    pub fn scratch_pod(size: u32, edit: impl FnOnce(&mut Value)) -> anyhow::Result<String> {
        Template::new(&served_scratch(size, edit))?.fill(&Values {
            scratch_gib: size,
            ..values()
        })
    }

    #[test]
    fn scratch_size_must_be_in_range() {
        for size in [1, 16] {
            scratch_pod(size, |_| {}).unwrap();
        }
        assert!(scratch_pod(17, |_| {}).is_err());
        let unexpected = served_with(|pod| {
            pod["spec"]["volumes"] = json!([{"name":"extra","emptyDir":{}}]);
        });
        assert!(Template::new(&unexpected).unwrap().fill(&values()).is_err());
    }

    #[test]
    fn a_pod_that_changes_the_hostname_is_refused() {
        for (field, value, refused) in [
            ("hostnameOverride", json!("db"), true),
            ("hostnameOverride", json!(null), false),
            ("hostNetwork", json!(true), true),
            ("hostNetwork", json!(false), false),
            ("setHostnameAsFQDN", json!(true), true),
            ("setHostnameAsFQDN", json!(false), false),
        ] {
            let served = served_with(|pod| pod["spec"][field] = value.clone());
            let filled = Template::new(&served).unwrap().fill(&values());
            match filled {
                Ok(_) => assert!(!refused, "accepted {field}: {value}"),
                Err(e) => assert!(refused && e.to_string().contains(field), "{e}"),
            }
        }
    }

    #[test]
    fn scratch_requires_one_disk_at_the_requested_path_and_size() {
        scratch_pod(8, |_| {}).unwrap();
        let invalid: &[fn(&mut Value)] = &[
            |s| {
                s["containers"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("volumeMounts");
            },
            |s| s["containers"][0]["volumeMounts"][0]["mountPath"] = json!("/tmp"),
            |s| {
                s["volumes"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"name":"extra","emptyDir":{}}))
            },
            |s| s["volumes"][0]["emptyDir"]["sizeLimit"] = json!("7Gi"),
            |s| s["volumes"][0]["emptyDir"]["medium"] = json!("Memory"),
            |s| s["nodeSelector"]["machine-scratch"] = json!("false"),
        ];
        for (i, edit) in invalid.iter().enumerate() {
            assert!(scratch_pod(8, edit).is_err(), "accepted mutation {i}");
        }
        for part in ["requests", "limits"] {
            let result = scratch_pod(8, |s| {
                s["containers"][0]["resources"][part]["ephemeral-storage"] = json!("8Gi");
            });
            assert!(result.is_err(), "accepted wrong {part} budget");
        }
    }

    pub fn served_reformatted() -> PodTemplate {
        let mut served = served();
        let fields: Map<String, Value> = serde_json::from_str(&served.template).unwrap();
        let mut entries: Vec<_> = fields.iter().collect();
        entries.reverse();
        let entries: Vec<_> = entries
            .into_iter()
            .map(|(key, value)| format!("{key:?}:{value}"))
            .collect();
        served.template = format!("{{{}}}", entries.join(","));
        served
    }

    #[test]
    fn fills_the_served_template_and_leaves_the_init_data_to_genpolicy() {
        let out = Template::new(&served()).unwrap().fill(&values()).unwrap();
        let pod: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(pod["metadata"]["name"], "m-0123456789abcdef");
        assert_eq!(pod["metadata"]["labels"]["example/owner"], "acct-1");
        let c = &pod["spec"]["containers"][0];
        assert_eq!(c["image"], IMAGE_REF);
        assert_eq!(c["resources"]["limits"]["cpu"], "2");
        assert_eq!(c["resources"]["requests"]["memory"], "1024Mi");
        assert_eq!(placeholders(&out).unwrap(), [INIT_DATA]);
    }

    #[test]
    fn the_fill_takes_whatever_else_the_api_puts_in_the_pod() {
        // The CLI has no template of its own: the review is the control over these.
        let more = served_with(|p| {
            p["spec"]["hostPID"] = json!(true);
            p["spec"]["containers"][0]["env"] = json!([{"name": "A", "value": "b"}]);
        });
        let out = Template::new(&more).unwrap().fill(&values()).unwrap();
        let pod: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(pod["spec"]["hostPID"], true);
        assert_eq!(pod["spec"]["containers"][0]["env"][0]["value"], "b");
    }

    #[test]
    fn the_init_data_placeholder_is_the_whole_init_data_annotation() {
        const KEY: &str = "io.katacontainers.config.hypervisor.cc_init_data";
        let moved = |put: fn(&mut Value)| {
            served_with(|p| {
                p["metadata"]["annotations"] = json!({});
                put(p);
            })
        };
        // genpolicy fills only this annotation, and the scheduler fills every occurrence.
        let elsewhere: [fn(&mut Value); 5] = [
            |p| p["spec"]["containers"][0]["env"] = json!([{"name": "A", "value": INIT_DATA}]),
            |p| p["metadata"]["annotations"]["example/other"] = json!(INIT_DATA),
            |p| p["metadata"]["annotations"][KEY] = json!("x${INIT_DATA}"),
            |p| p["metadata"]["annotations"][KEY] = json!([INIT_DATA]),
            |p| p["metadata"]["labels"][KEY] = json!(INIT_DATA),
        ];
        for put in elsewhere {
            let served = moved(put);
            let err = Template::new(&served).unwrap_err().to_string();
            assert!(err.contains("whole value"), "{}: {err}", served.template);
        }
        // A key that holds the placeholder is no annotation value either.
        let in_key = moved(|p| p["metadata"]["annotations"][INIT_DATA] = json!("x"));
        assert!(Template::new(&in_key).is_err());
        assert!(
            Template::new(&moved(
                |p| p["metadata"]["annotations"][KEY] = json!(INIT_DATA)
            ))
            .is_ok()
        );
    }

    #[test]
    fn placeholder_checks() {
        assert_eq!(
            placeholders("a ${ID} b ${ID} ${OWNER}").unwrap(),
            [ID, OWNER]
        );
        assert!(
            placeholders("a ${X}")
                .unwrap_err()
                .to_string()
                .contains("unknown placeholder ${X}")
        );
        let refused = |served: PodTemplate, word: &str| {
            let err = Template::new(&served).unwrap_err().to_string();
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
        assert!(Template::new(&no_owner).unwrap().fill(&values()).is_ok());
    }

    #[test]
    fn the_filled_pod_must_be_one_container_with_the_image_and_the_sizes() {
        let refused = |edit: fn(&mut serde_json::Value), word: &str| {
            let err = Template::new(&served_with(edit))
                .unwrap()
                .fill(&values())
                .unwrap_err()
                .to_string();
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
    }

    #[test]
    fn the_pin_covers_the_canonical_unfilled_template() {
        let template = Template::new(&served()).unwrap();
        let checked = template.fill(&values()).unwrap();
        let value: Value = serde_json::from_str(&checked).unwrap();
        assert_eq!(checked, serde_json::to_string_pretty(&value).unwrap());
        let reformatted = served_reformatted();
        assert_ne!(served().template, reformatted.template);
        let alternative = Template::new(&reformatted).unwrap();
        assert_eq!(template.sha384().len(), 96);
        assert_eq!(template.sha384(), alternative.sha384());
        assert_eq!(checked, alternative.fill(&values()).unwrap());
        let other = Values {
            id: "0123456789abcdee",
            owner: "acct-2",
            vcpus: 3,
            ..values()
        };
        assert_ne!(
            template.fill(&values()).unwrap(),
            alternative.fill(&other).unwrap()
        );
        let change = served_with(|pod| pod["spec"]["restartPolicy"] = json!("Always"));
        assert_ne!(template.sha384(), Template::new(&change).unwrap().sha384());

        let groups = |list| {
            served_with(|pod| pod["spec"]["securityContext"]["supplementalGroups"] = json!(list))
        };
        assert_ne!(
            Template::new(&groups([10, 20])).unwrap().sha384(),
            Template::new(&groups([20, 10])).unwrap().sha384()
        );
    }

    #[test]
    fn canonical_json_uses_utf16_key_order_and_ecmascript_number_format() {
        assert_eq!(
            canonical_json(r#"{"\ue000": 4.50, "\ud83d\ude00": 2e-3, "a": "\u0024"}"#).unwrap(),
            r#"{"a":"$","😀":0.002,"":4.5}"#
        );
    }

    #[test]
    fn invalid_json_and_duplicate_keys_are_rejected() {
        for input in [r#"{"a":1,"a":2}"#, r#"[{"a":1,"\u0061":2}]"#] {
            let err = canonical_json(input).unwrap_err();
            assert!(format!("{err:#}").contains("duplicate JSON object key"));
        }
        assert!(canonical_json("{} {}").is_err());
    }

    #[test]
    fn numbers_must_remain_the_same_after_canonicalization() {
        assert_eq!(
            canonical_json("9007199254740992").unwrap(),
            "9007199254740992"
        );
        for input in ["9007199254740993", "1.0"] {
            assert!(canonical_json(input).is_err(), "{input}");
        }
        // An integer past u64 and an ordinary large float both arrive as floats.
        for input in ["18446744073709551617", "1e300", "-9.5e20"] {
            let err = format!("{:#}", canonical_json(input).unwrap_err());
            assert!(
                err.contains("a float of 2^53 or more or an integer past 64 bits"),
                "{input}: {err}"
            );
            assert!(!err.contains("integer range"), "{input}: {err}");
        }
    }

    #[test]
    fn a_value_that_holds_a_placeholder_is_not_filled_again() {
        let template = Template::new(&served()).unwrap();
        for owner in [
            "${IMAGE}",
            "x${ID}y",
            "${VCPUS}",
            "${MEMORY_MB}",
            "${INIT_DATA}",
        ] {
            let v = Values { owner, ..values() };
            let pod: Value = serde_json::from_str(&template.fill(&v).unwrap()).unwrap();
            assert_eq!(pod["metadata"]["labels"]["example/owner"], owner);
        }
        // An image that names a later placeholder stays as it is too.
        let v = Values {
            image: "a/${VCPUS}@sha256:00",
            ..values()
        };
        let pod: Value = serde_json::from_str(&template.fill(&v).unwrap()).unwrap();
        assert_eq!(
            pod["spec"]["containers"][0]["image"],
            "a/${VCPUS}@sha256:00"
        );
        assert_eq!(pod["metadata"]["name"], "m-0123456789abcdef");
    }

    #[test]
    fn rejects_values_that_break_json() {
        let template = Template::new(&served()).unwrap();
        for image in ["a\"b", "a\\b", "a b", "a\nb"] {
            let v = Values { image, ..values() };
            assert!(template.fill(&v).is_err(), "{image:?}");
        }
    }

    #[test]
    fn ids_are_random_hex() {
        let (a, b) = (new_id().unwrap(), new_id().unwrap());
        assert!(crate::machine::api::valid_id(&a) && a != b);
    }

    #[test]
    fn rejects_control_and_bidi_characters_in_template_strings_and_keys() {
        for bad in [
            "\u{001b}[31mred\u{001b}[0m",
            "a\u{0000}b",
            "a\u{0008}b",
            "a\u{007f}b",
            "a\u{009b}b",
            "a\u{061c}b",
            "a\u{200e}b",
            "a\u{200f}b",
            "a\u{202a}b",
            "a\u{202e}b",
            "a\u{2066}b",
            "a\u{2069}b",
        ] {
            let in_val = served_with(|p| p["metadata"]["annotations"]["note"] = json!(bad));
            let err = format!("{:#}", Template::new(&in_val).unwrap_err());
            assert!(
                err.contains("control or bidirectional"),
                "value {bad:?}: {err}"
            );

            let in_key = served_with(|p| p["metadata"]["annotations"][bad] = json!("ok"));
            let err = format!("{:#}", Template::new(&in_key).unwrap_err());
            assert!(
                err.contains("control or bidirectional"),
                "key {bad:?}: {err}"
            );
        }
        // Normal whitespace escapes (\n, \r, \t) remain allowed.
        let allowed = served_with(|p| {
            p["metadata"]["annotations"]["note"] = json!("line1\n\tline2\r\n");
        });
        assert!(Template::new(&allowed).is_ok());
    }
}
