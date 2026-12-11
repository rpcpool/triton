//! `triton machine create`: pins the image, renders the Pod, runs genpolicy locally, and
//! sends the init-data to the scheduler. The customer's machine writes the policy, not Triton.
//! Before the scheduler call it stores a registry pull token in the KBS for the machine.

use std::path::PathBuf;

use anyhow::{Context as _, bail};

use super::api::{Client, CreateRequest, Machine, Spec};
use super::registry::Resolver;
use super::{kbs, push, render, store, template};
use crate::kbs::write::Writer;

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

const NO_AUTH_HINT: &str = "store the registry pull credentials in the KBS (--no-registry-auth \
                            creates a machine that pulls public images only)";

pub async fn run(client: &Client, args: Args) -> anyhow::Result<Created> {
    let kbs = args.kbs.resolve().await?;
    // The init-data names the owner, and the KBS releases secrets only to that owner.
    let owner = client.account().await.context("look up your account")?;
    let registry = std::env::var("TRITON_REGISTRY")
        .ok()
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| push::DEFAULT_REGISTRY.to_owned());
    push::check_owner_image(&args.image, &owner, &registry)?;
    let id = template::new_id()?;
    let base = kbs::initdata_toml(&id, Some(&owner), kbs.as_ref().map(|r| &r.kbs))?;
    let tpl = client
        .pod_template()
        .await
        .context("get the pod template")?;
    // One pull token resolves a private image here and goes to the KBS for the machine.
    let pull = match kbs.as_ref().filter(|r| r.kbs.registry_auth) {
        Some(_) => Some(
            kbs::mint_registry_auth(client)
                .await
                .context(NO_AUTH_HINT)?,
        ),
        None => None,
    };
    let fallback = pull.as_ref().map(kbs::resolver_fallback);
    let resolver = Resolver::new()?;
    let (image, _) = resolver
        .resolve(&args.image, fallback.as_ref())
        .await
        .context("resolve the image digest")?;
    // genpolicy pulls the image too, so it gets the same credential when Docker has none.
    let auth = resolver.api_creds(&image, fallback.as_ref()).await?;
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
        auth.as_ref(),
    )
    .await?;
    let dir = store::save(&store::root()?, &id, &init, &pod_yaml)?;

    if let (Some(r), Some(token)) = (&kbs, &pull) {
        let writer = Writer::connect(&r.checked)?;
        kbs::store_registry_auth(client, &writer, &owner, token)
            .await
            .context(NO_AUTH_HINT)?;
    }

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
    if machine.owner != owner {
        bail!(
            "the scheduler made machine {id} for owner {}, but its init-data names {owner}; delete it",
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
