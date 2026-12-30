//! Runs genpolicy over a filled machine Pod.
//! `create` and `policy` both use it, so they make the same init-data for the same Pod.

use anyhow::Context as _;

use super::genpolicy::Tools;
use super::initdata::InitData;
use super::registry::GenpolicyAuth;
use super::store;

/// The init-data genpolicy made, and the Pod YAML it wrote.
pub struct Rendered {
    pub init: InitData,
    pub pod_yaml: String,
}

/// The step that makes the init-data of a filled Pod. A test replaces it to see that Pod.
pub(super) trait Render {
    async fn init_data(
        &self,
        pod: &str,
        base: &str,
        auth: Option<&GenpolicyAuth<'_>>,
    ) -> anyhow::Result<Rendered>;
}

/// The bundled genpolicy.
pub(super) struct Genpolicy;

impl Render for Genpolicy {
    async fn init_data(
        &self,
        pod: &str,
        base: &str,
        auth: Option<&GenpolicyAuth<'_>>,
    ) -> anyhow::Result<Rendered> {
        init_data(pod, base, auth).await
    }
}

/// Runs genpolicy over exactly `pod`, with `base` as the init-data to extend.
pub async fn init_data(
    pod: &str,
    base: &str,
    auth: Option<&GenpolicyAuth<'_>>,
) -> anyhow::Result<Rendered> {
    let work = tempfile::tempdir()?;
    std::fs::write(work.path().join(store::POD), pod)?;
    eprintln!("running genpolicy");
    // The validated machine Pod only has volumes when scratch was requested.
    let spec: serde_json::Value = serde_json::from_str(pod)?;
    let scratch = !spec["spec"]["volumes"].is_null();
    let init = Tools::own()?.run(work.path(), base, auth, scratch).await?;
    let pod_yaml = std::fs::read_to_string(work.path().join(store::POD))
        .context("read the Pod genpolicy wrote")?;
    Ok(Rendered { init, pod_yaml })
}
