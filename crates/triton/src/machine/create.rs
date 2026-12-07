//! `triton machine create`: pins the image, renders the Pod, runs genpolicy locally, and
//! sends the init-data to the scheduler. The customer's machine writes the policy, not Triton.

use std::path::PathBuf;

use anyhow::{Context as _, bail};

use super::api::{Client, CreateRequest, Machine, Spec};
use super::registry::Resolver;
use super::{kbs, push, render, store, template};

#[derive(clap::Args)]
pub struct Args {
    /// Image to run. A tag is resolved to its sha256 digest first.
    #[arg(long)]
    image: String,
    /// vCPU count.
    #[arg(long, default_value_t = 1)]
    vcpus: u32,
    /// Memory in MiB.
    #[arg(long, default_value_t = 1024)]
    memory_mb: u32,
    #[command(flatten)]
    tools: render::ToolsArgs,
    #[command(flatten)]
    kbs: kbs::KbsArgs,
}

/// What create made, for the output.
pub struct Created {
    pub machine: Machine,
    pub host_data: String,
    pub dir: PathBuf,
}

pub async fn run(client: &Client, args: Args) -> anyhow::Result<Created> {
    let kbs = args.kbs.resolve().await?;
    let owner = client.owner();
    if kbs.is_some() && owner.is_none() {
        bail!(
            "the KBS releases secrets to the owner named in the init-data: \
             pass --owner (or TRITON_OWNER) with your account ID, or --no-kbs"
        );
    }
    if let Some(o) = owner {
        let registry = std::env::var("TRITON_REGISTRY")
            .ok()
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| push::DEFAULT_REGISTRY.to_owned());
        push::check_owner_image(&args.image, o, &registry)?;
    }
    let id = template::new_id()?;
    let base = kbs::initdata_toml(&id, owner, kbs.as_ref())?;
    let tpl = client
        .pod_template()
        .await
        .context("get the pod template")?;
    let (image, _) = Resolver::new()?
        .resolve(&args.image)
        .await
        .context("resolve the image digest")?;
    let tools = args.tools.tools().await?;
    let render::Rendered { init, pod_yaml } = render::init_data(
        &tools,
        &tpl.template,
        &template::Values {
            id: &id,
            owner: template::OWNER_STAND_IN,
            image: &image,
            vcpus: args.vcpus,
            memory_mb: args.memory_mb,
        },
        &base,
    )
    .await?;
    let dir = store::save(&store::root()?, &id, &init, &pod_yaml)?;

    let spec = Spec {
        image,
        vcpus: args.vcpus,
        memory_mb: args.memory_mb,
    };
    let machine = client
        .create(&CreateRequest {
            id: &id,
            spec: &spec,
            init_data: &init.encoded,
        })
        .await
        .with_context(|| {
            format!(
                "create machine {id} (local files kept in {})",
                dir.display()
            )
        })?;
    let host_data = init.host_data_hex();
    if machine.id != id || machine.init_data_sha256 != host_data {
        bail!(
            "the scheduler answered machine {} with init-data sha256 {}, want {id} and {host_data}",
            machine.id,
            machine.init_data_sha256
        );
    }
    if let Some(o) = owner
        && machine.owner != o
    {
        bail!(
            "the scheduler made machine {id} for owner {}, but its init-data names {o}; delete it",
            machine.owner
        );
    }
    store::set_owner(&dir, &machine.owner)?;
    Ok(Created {
        machine,
        host_data,
        dir,
    })
}
