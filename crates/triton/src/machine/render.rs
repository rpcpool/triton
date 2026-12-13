//! Renders a machine Pod from an accepted template and runs genpolicy over it.
//! `create` and `policy` both use it, so they make the same init-data for the same inputs.

use std::path::PathBuf;

use anyhow::Context as _;

use super::config::xdg_dir;
use super::genpolicy::Tools;
use super::initdata::InitData;
use super::registry::GenpolicyAuth;
use super::{store, template};

#[derive(clap::Args, Debug, Clone)]
pub struct ToolsArgs {
    /// An extracted `opt/kata` from the Kata 4.2.0 tools tarball. Skips the download.
    #[arg(long, env = "TRITON_KATA_TOOLS")]
    kata_tools: Option<PathBuf>,
}

impl ToolsArgs {
    /// The given tools, or the pinned tarball from the user cache.
    pub async fn tools(&self) -> anyhow::Result<Tools> {
        match &self.kata_tools {
            Some(dir) => Tools::from_kata_dir(dir),
            None => Tools::cached(&xdg_dir("XDG_CACHE_HOME", ".cache")?.join("triton/kata")).await,
        }
    }
}

/// The init-data genpolicy made, and the Pod YAML it wrote.
pub struct Rendered {
    pub init: InitData,
    pub pod_yaml: String,
}

/// Fills `pod_template` with `v`, then runs genpolicy with `base` as the init-data to extend.
pub async fn init_data(
    tools: &Tools,
    pod_template: &str,
    v: &template::Values<'_>,
    base: &str,
    auth: Option<&GenpolicyAuth<'_>>,
) -> anyhow::Result<Rendered> {
    let pod = template::fill(pod_template, v)?;
    let work = tempfile::tempdir()?;
    std::fs::write(work.path().join(store::POD), &pod)?;
    eprintln!("running genpolicy for {}", v.image);
    let init = tools.run(work.path(), base, auth).await?;
    let pod_yaml = std::fs::read_to_string(work.path().join(store::POD))
        .context("read the Pod genpolicy wrote")?;
    Ok(Rendered { init, pod_yaml })
}
