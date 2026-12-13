//! `triton machine create`: pins the image, renders the Pod, runs genpolicy locally, and
//! sends the init-data to the scheduler. The customer's machine writes the policy, not Triton.
//! Before the scheduler call it stores a registry pull token in the KBS for the machine.

use std::path::PathBuf;

use anyhow::{Context as _, bail};

use super::api::{Client, CreateRequest, Machine, Spec};
use super::apicred::ApiCredential;
use super::registry::Resolver;
use super::{genpolicy, kbs, push, render, store, template};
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

/// The pull credential for this computer and genpolicy, for a machine that pulls with
/// credentials. It is short-lived: genpolicy sends it with its own registry client.
async fn local_pull(client: &Client, wanted: bool) -> anyhow::Result<Option<ApiCredential>> {
    if !wanted {
        return Ok(None);
    }
    let minted = kbs::mint_local_pull(client).await;
    Ok(Some(minted.context(NO_AUTH_HINT)?))
}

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
    let stores = kbs.as_ref().filter(|r| r.kbs.registry_auth);
    let pull = local_pull(client, stores.is_some()).await?;
    let resolver = Resolver::new()?;
    let (image, _) = resolver
        .resolve(&args.image, pull.as_ref())
        .await
        .context("resolve the image digest")?;
    // genpolicy pulls the image too, so it gets the short credential when Docker has none.
    let others = genpolicy::other_images()?;
    let others: Vec<&str> = others.iter().map(String::as_str).collect();
    let auth = resolver
        .for_genpolicy(&image, pull.as_ref(), &others)
        .await?;
    let render::Rendered { init, pod_yaml } = render::init_data(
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

    // The 30-day credential goes to the KBS and nowhere else.
    if let Some(r) = stores {
        let writer = Writer::connect(&r.checked)?;
        let credential = kbs::mint_registry_auth(client).await;
        kbs::store_registry_auth(client, &writer, &owner, &credential.context(NO_AUTH_HINT)?)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::api::mock;

    #[tokio::test]
    async fn create_never_reads_the_pod_template_of_the_api() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: Args,
        }
        let (api, seen) = mock::serve("registry.ontriton.io").await;
        // A pinned public image needs no registry read. The run stops at genpolicy at the latest.
        let image = format!("example.invalid/a@sha256:{}", "0".repeat(64));
        let cli = Cli::try_parse_from(["t", "--image", &image, "--no-kbs"]).unwrap();
        assert!(run(&api, cli.args).await.is_err());
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter().all(|(what, _)| what != "pod-template"),
            "{seen:?}"
        );
    }

    #[tokio::test]
    async fn genpolicy_gets_a_short_credential_and_never_the_one_for_the_kbs() {
        let (api, seen) = mock::serve("registry.ontriton.io").await;
        assert!(local_pull(&api, false).await.unwrap().is_none());
        assert!(seen.lock().unwrap().is_empty());
        assert!(local_pull(&api, true).await.unwrap().is_some());
        let want = serde_json::json!({"scope": "pull", "ttl_seconds": 3600});
        let want = [("registry-token".to_owned(), want)];
        assert_eq!(*seen.lock().unwrap(), want);
        // `machine policy` mints the same one-hour credential.
        let (api, seen) = mock::serve("registry.ontriton.io").await;
        kbs::mint_local_pull(&api).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), want);
    }
}
