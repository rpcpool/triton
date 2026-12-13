//! Renders a machine Pod from an accepted template and runs genpolicy over it.
//! `create` and `policy` both use it, so they make the same init-data for the same inputs.

use anyhow::Context as _;

use super::genpolicy::Tools;
use super::initdata::InitData;
use super::registry::GenpolicyAuth;
use super::{store, template};

/// The init-data genpolicy made, and the Pod YAML it wrote.
pub struct Rendered {
    pub init: InitData,
    pub pod_yaml: String,
}

/// Fills `pod_template` with `v`, then runs genpolicy with `base` as the init-data to extend.
pub async fn init_data(
    pod_template: &str,
    v: &template::Values<'_>,
    base: &str,
    auth: Option<&GenpolicyAuth<'_>>,
) -> anyhow::Result<Rendered> {
    let pod = template::fill(pod_template, v)?;
    template::check_pod(&pod)?;
    let work = tempfile::tempdir()?;
    std::fs::write(work.path().join(store::POD), &pod)?;
    eprintln!("running genpolicy for {}", v.image);
    let init = Tools::own()?.run(work.path(), base, auth).await?;
    let pod_yaml = std::fs::read_to_string(work.path().join(store::POD))
        .context("read the Pod genpolicy wrote")?;
    Ok(Rendered { init, pod_yaml })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_listed_template_that_is_no_pod_stops_before_genpolicy() {
        let text = "\"${ID} ${IMAGE} ${VCPUS} ${MEMORY_MB} ${INIT_DATA}\"";
        let v = template::tests::values();
        let err = init_data(text, &v, "", None).await.err().unwrap();
        assert_eq!(
            err.to_string(),
            "the filled pod template is not a JSON object"
        );
    }
}
