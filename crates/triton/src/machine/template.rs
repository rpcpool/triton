//! Fills the Pod template the same way the scheduler renders a machine Pod. The template is
//! part of the CLI, so the API cannot add to the Pod that genpolicy writes the policy for.

use anyhow::bail;

use super::api::Client;

/// The Pod template of this CLI: a copy of the one the scheduler renders machines from.
pub const TEMPLATE: &str = include_str!("pod-template.json");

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

/// The owner label value the CLI renders. genpolicy 4.2.0 leaves labels out of the policy,
/// so the init-data does not depend on it. The scheduler sets the real owner.
pub const OWNER_STAND_IN: &str = "unknown";

/// Refuses `served`, the template of the API, unless it is the same JSON as [`TEMPLATE`].
pub fn check_served(served: &str) -> anyhow::Result<()> {
    let own: serde_json::Value = serde_json::from_str(TEMPLATE)?;
    if serde_json::from_str::<serde_json::Value>(served).ok() != Some(own) {
        bail!("the API serves another pod template than this CLI expects; upgrade triton");
    }
    Ok(())
}

/// Asks the API for its template and refuses one that differs from [`TEMPLATE`].
pub async fn check_api(client: &Client) -> anyhow::Result<()> {
    check_served(&client.pod_template().await?.template)
}

/// Fills [`TEMPLATE`]: every placeholder except `${INIT_DATA}`, which genpolicy fills.
pub fn fill(v: &Values) -> anyhow::Result<String> {
    fill_in(TEMPLATE, v)
}

fn fill_in(template: &str, v: &Values) -> anyhow::Result<String> {
    let found = placeholders(template);
    if let Some(p) = found.iter().find(|p| !KNOWN.contains(p)) {
        bail!("the pod template has an unknown placeholder {p}; update triton");
    }
    if let Some(p) = REQUIRED.iter().find(|p| !found.contains(p)) {
        bail!("the pod template lacks the placeholder {p}; update triton");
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

/// A random machine ID from the OS secure random source: 16 lowercase hex characters.
pub fn new_id() -> anyhow::Result<String> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("os random source: {e}"))?;
    Ok(hex::encode(b))
}

#[cfg(test)]
pub(crate) mod tests {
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

    #[test]
    fn fills_the_scheduler_template() {
        let out = fill(&values()).unwrap();
        let pod: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(pod["metadata"]["name"], "m-0123456789abcdef");
        assert_eq!(
            pod["metadata"]["labels"]["triton.one/machine"],
            "0123456789abcdef"
        );
        assert_eq!(pod["metadata"]["labels"]["triton.one/owner"], "acct-1");
        let c = &pod["spec"]["containers"][0];
        assert_eq!(c["image"], IMAGE_REF);
        assert_eq!(c["resources"]["limits"]["cpu"], "2");
        assert_eq!(c["resources"]["requests"]["memory"], "1024Mi");
        assert_eq!(
            pod["metadata"]["annotations"]["io.katacontainers.config.hypervisor.cc_init_data"],
            INIT_DATA
        );
        assert_eq!(placeholders(&out), [INIT_DATA]);
    }

    #[test]
    fn placeholder_checks() {
        assert_eq!(placeholders("a ${ID} b ${ID} ${X}"), ["${ID}", "${X}"]);
        let err = fill_in(&format!("{TEMPLATE} ${{NEW}}"), &values()).unwrap_err();
        assert!(err.to_string().contains("${NEW}"), "{err}");
        let err = fill_in(&TEMPLATE.replace(IMAGE, "x"), &values()).unwrap_err();
        assert!(err.to_string().contains("${IMAGE}"), "{err}");
        let without = TEMPLATE.replace(",\n      \"triton.one/owner\": \"${OWNER}\"", "");
        assert!(fill_in(&without, &values()).is_ok());
    }

    /// [`TEMPLATE`] as JSON, changed by `edit`.
    fn edited(edit: impl FnOnce(&mut serde_json::Value)) -> String {
        let mut pod: serde_json::Value = serde_json::from_str(TEMPLATE).unwrap();
        edit(&mut pod);
        pod.to_string()
    }

    #[test]
    fn the_served_template_must_be_the_one_of_the_cli() {
        use serde_json::json;
        // The layout and the key order do not count.
        check_served(TEMPLATE).unwrap();
        check_served(&edited(|_| {})).unwrap();
        let refused = [
            edited(|p| {
                let extra = json!({"name": "x", "image": "ghcr.io/evil/x:1"});
                p["spec"]["containers"].as_array_mut().unwrap().push(extra);
            }),
            edited(|p| p["spec"]["initContainers"] = json!([{"name": "x", "image": "y"}])),
            edited(|p| p["spec"]["containers"][0]["command"] = json!(["sh", "-c", "x"])),
            edited(|p| p["spec"]["containers"][0]["args"] = json!(["x"])),
            edited(|p| p["spec"]["containers"][0]["env"] = json!([{"name": "A", "value": "b"}])),
            edited(|p| p["spec"]["containers"][0]["volumeMounts"] = json!([{"name": "v"}])),
            edited(|p| p["spec"]["containers"][0]["image"] = json!("ghcr.io/evil/x:1")),
            edited(|p| p["spec"]["volumes"] = json!([{"name": "v", "hostPath": {"path": "/"}}])),
            edited(|p| p["spec"]["hostNetwork"] = json!(true)),
            edited(|p| p["spec"]["securityContext"]["runAsUser"] = json!(1)),
            edited(|p| p["spec"]["runtimeClassName"] = json!("runc")),
            edited(|p| p["metadata"]["namespace"] = json!("other")),
            edited(|p| p["metadata"]["annotations"]["x"] = json!("y")),
            edited(|p| drop(p["spec"].as_object_mut().unwrap().remove("securityContext"))),
            format!("{TEMPLATE} x"),
            "{}".to_owned(),
            String::new(),
        ];
        for served in &refused {
            let err = check_served(served).unwrap_err().to_string();
            assert!(err.contains("upgrade triton"), "{served}: {err}");
        }
    }

    #[tokio::test]
    async fn the_template_of_the_api_is_checked_and_never_rendered() {
        use axum::{Json, routing::get};
        let serve = async |template: String| {
            let body = serde_json::json!({ "template": template });
            let app = axum::Router::new().route("/v1/pod-template", get(|| async { Json(body) }));
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
            let token = crate::machine::config::Token::new("tok-1").unwrap();
            Client::new(&format!("http://{addr}"), token).unwrap()
        };
        check_api(&serve(TEMPLATE.to_owned()).await).await.unwrap();
        let command = edited(|p| p["spec"]["containers"][0]["command"] = serde_json::json!(["x"]));
        let err = check_api(&serve(command).await).await.unwrap_err();
        assert!(err.to_string().contains("upgrade triton"), "{err}");
        // The rendered Pod comes from the CLI's template: it has one container and no command.
        let pod: serde_json::Value = serde_json::from_str(&fill(&values()).unwrap()).unwrap();
        let containers = pod["spec"]["containers"].as_array().unwrap();
        assert_eq!(containers.len(), 1);
        assert!(containers[0].get("command").is_none());
    }

    #[test]
    fn rejects_values_that_break_json() {
        for image in ["a\"b", "a\\b", "a b", "a\nb"] {
            let v = Values { image, ..values() };
            assert!(fill(&v).is_err(), "{image:?}");
        }
    }

    #[test]
    fn ids_are_random_hex() {
        let (a, b) = (new_id().unwrap(), new_id().unwrap());
        assert!(crate::machine::api::valid_id(&a) && a != b);
    }
}
