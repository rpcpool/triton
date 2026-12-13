//! `triton machine create`: pins the image, fills the Pod template of the API, has the
//! customer accept the Pod, runs genpolicy locally and sends the init-data to the scheduler.

use std::path::PathBuf;

use anyhow::{Context as _, bail};

use super::accept::{self, Terminal};
use super::api::{Client, CreateRequest, Machine, Spec};
use super::apicred::ApiCredential;
use super::registry::{Reference, Resolver};
use super::{genpolicy, kbs, push, render, store, template};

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
    /// Accept the pod without a prompt when the pod template of the API has this SHA-384.
    #[arg(long, value_name = "SHA384", value_parser = accept::parse_hash)]
    accept_pod: Option<String>,
    #[command(flatten)]
    kbs: kbs::KbsArgs,
}

/// What create made, for the output.
pub struct Created {
    pub machine: Machine,
    pub host_data: String,
    pub dir: PathBuf,
}

/// The pull credential for this computer and genpolicy, for an image in the Triton registry.
/// It is short-lived: genpolicy sends it with its own registry client.
async fn local_pull(client: &Client, wanted: bool) -> anyhow::Result<Option<ApiCredential>> {
    if !wanted {
        return Ok(None);
    }
    Ok(Some(kbs::mint_local_pull(client).await?))
}

pub async fn run(client: &Client, args: Args) -> anyhow::Result<Created> {
    run_at(client, args, &mut accept::Console).await
}

async fn run_at(client: &Client, args: Args, term: &mut dyn Terminal) -> anyhow::Result<Created> {
    let kbs = args.kbs.resolve().await?;
    // The init-data names the owner, and the KBS releases secrets only to that owner.
    let owner = client.account().await.context("look up your account")?;
    let registry = std::env::var("TRITON_REGISTRY")
        .ok()
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| push::DEFAULT_REGISTRY.to_owned());
    push::check_owner_image(&args.image, &owner, &registry)?;
    let id = template::new_id()?;
    let base = kbs::initdata_toml(&id, Some(&owner), kbs.as_ref())?;
    let own = Reference::parse(&args.image).is_ok_and(|r| push::in_registry(&r, &registry));
    let pull = local_pull(client, own).await?;
    let resolver = Resolver::new()?;
    let (image, _) = resolver
        .resolve(&args.image, pull.as_ref())
        .await
        .context("resolve the image digest")?;
    // The scheduler renders the Pod from its template, so the customer accepts that Pod first.
    let served = client
        .pod_template()
        .await
        .context("read the pod template")?;
    let values = template::Values {
        id: &id,
        owner: &owner,
        image: &image,
        vcpus: args.vcpus,
        memory_mb: args.memory_mb,
    };
    let pod = template::fill(&served, &values)?;
    template::check(&pod, &values)?;
    let review = accept::Review {
        pod: &pod,
        template_sha384: &template::hash(&served.template),
    };
    accept::decide(&review, args.accept_pod.as_deref(), term)?;
    // genpolicy pulls the image too, so it gets the short credential when Docker has none.
    let others = genpolicy::other_images()?;
    let others: Vec<&str> = others.iter().map(String::as_str).collect();
    let auth = resolver
        .for_genpolicy(&image, pull.as_ref(), &others)
        .await?;
    let render::Rendered { init, pod_yaml } = render::init_data(&pod, &base, auth.as_ref()).await?;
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
    if machine.owner != owner {
        bail!(
            "the scheduler made machine {id} for owner {}, but its init-data names {owner}; delete it",
            machine.owner
        );
    }
    Ok(Created {
        machine,
        host_data,
        dir,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::accept::tests::Script;
    use crate::machine::api::mock;

    /// Runs create for a pinned public image, which needs no registry read before the review.
    async fn create(flags: &[&str], term: &mut Script) -> (String, Vec<String>) {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: Args,
        }
        let (api, seen) = mock::serve("registry.ontriton.io").await;
        let image = format!("example.invalid/a@sha256:{}", "0".repeat(64));
        let args = [&["t", "--image", &image, "--no-kbs"], flags].concat();
        let cli = Cli::try_parse_from(args).unwrap();
        let Err(err) = run_at(&api, cli.args, term).await else {
            panic!("a machine from an image that does not exist");
        };
        let seen = seen.lock().unwrap();
        let calls = seen.iter().map(|(what, _)| what.clone()).collect();
        (format!("{err:#}"), calls)
    }

    fn served_hash() -> String {
        template::hash(&template::tests::served().template)
    }

    #[tokio::test]
    async fn create_shows_the_filled_pod_of_the_api_and_stops_without_a_yes() {
        let mut term = Script {
            interactive: true,
            answer: "\n",
            ..Script::default()
        };
        let (err, calls) = create(&[], &mut term).await;
        assert!(err.contains("not accepted"), "{err}");
        assert_eq!(calls, ["pod-template"]);
        // The pod shown is the template of the API with the values of this machine.
        let pod: serde_json::Value = serde_json::from_str(&term.shown[0]).unwrap();
        let image = pod["spec"]["containers"][0]["image"].as_str().unwrap();
        assert!(image.starts_with("example.invalid/a@sha256:"), "{pod}");
        assert_eq!(pod["metadata"]["labels"]["example/owner"], mock::OWNER);
        assert!(term.notes.iter().any(|n| n.contains(&served_hash())));
    }

    #[tokio::test]
    async fn create_without_a_terminal_needs_the_hash_of_the_template() {
        let mut term = Script::default();
        let (err, _) = create(&[], &mut term).await;
        assert!(
            err.contains(&format!("--accept-pod {}", served_hash())),
            "{err}"
        );
        let other = "0".repeat(96);
        let (err, _) = create(&["--accept-pod", &other], &mut Script::default()).await;
        assert!(err.contains(&format!("not the accepted {other}")), "{err}");
        // With the hash of the served template the run goes on to genpolicy.
        let mut term = Script::default();
        let (err, _) = create(&["--accept-pod", &served_hash()], &mut term).await;
        assert!(!err.contains("accept"), "{err}");
        assert_eq!(term.asked, 0);
    }

    #[tokio::test]
    async fn a_typed_yes_goes_on_to_genpolicy() {
        let mut term = Script {
            interactive: true,
            answer: "y\n",
            ..Script::default()
        };
        let (err, _) = create(&[], &mut term).await;
        assert!(!err.contains("accept"), "{err}");
        assert_eq!(term.asked, 1);
    }

    #[tokio::test]
    async fn create_asks_for_one_short_pull_token_and_writes_nothing_to_a_kbs() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: Args,
        }
        let (api, seen) = mock::serve("registry.ontriton.io").await;
        let digest = "0".repeat(64);
        let image = format!("registry.ontriton.io/{}/app@sha256:{digest}", mock::OWNER);
        let hash = served_hash();
        let flags = ["t", "--image", &image, "--no-kbs", "--accept-pod", &hash];
        let cli = Cli::try_parse_from(flags).unwrap();
        // The run goes past the review and stops at genpolicy, which this test binary is not.
        assert!(
            run_at(&api, cli.args, &mut Script::default())
                .await
                .is_err()
        );
        let seen = seen.lock().unwrap();
        let tokens = seen.iter().filter(|(what, _)| what == "registry-token");
        let tokens: Vec<_> = tokens.map(|(_, body)| body.clone()).collect();
        assert_eq!(
            tokens,
            [serde_json::json!({"scope": "pull", "ttl_seconds": 3600})]
        );
        assert!(
            seen.iter().all(|(what, _)| what != "kbs-ticket"),
            "{seen:?}"
        );
    }

    #[test]
    fn there_is_no_flag_that_accepts_any_pod() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: Args,
        }
        for flags in [
            &["--yes"][..],
            &["-y"],
            &["--accept-pod"],
            &["--accept-pod", "yes"],
        ] {
            let args = [&["t", "--image", "a"], flags].concat();
            assert!(Cli::try_parse_from(args).is_err(), "{flags:?}");
        }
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
