//! `triton machine start`: refreshes the registry pull credentials in the KBS when the
//! machine uses them, then asks the scheduler to start the machine from its record.

use anyhow::{Context as _, bail};

use super::api::{Client, Machine};
use super::{initdata, kbs};
use crate::kbs::verify::TrustArgs;

#[derive(clap::Args)]
pub struct Args {
    /// Machine ID, 16 lowercase hex characters.
    id: String,
    /// Start without new pull credentials. The machine then pulls with the stored ones.
    #[arg(long)]
    no_registry_auth: bool,
    #[command(flatten)]
    trust: TrustArgs,
}

pub async fn run(client: &Client, args: Args) -> anyhow::Result<Machine> {
    let refresh = async || {
        kbs::refresh_registry_auth(client, &args.trust)
            .await
            .map(drop)
    };
    start(client, &args.id, args.no_registry_auth, refresh).await
}

/// Whether the record of machine `id` points the guest at registry credentials in the KBS.
async fn uses_registry_auth(client: &Client, id: &str) -> anyhow::Result<bool> {
    let machine = client.get(id).await?;
    let Some(encoded) = machine.init_data.as_deref() else {
        return Ok(false);
    };
    let init = initdata::check(encoded).context("the machine's init-data")?;
    Ok(kbs::uses_registry_auth(&init.toml))
}

/// Runs `refresh` for a machine that uses the credentials, then starts the machine. A failed
/// refresh is a warning: the stored credentials may still be valid, so the start goes ahead.
async fn start(
    client: &Client,
    id: &str,
    skip: bool,
    refresh: impl AsyncFnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<Machine> {
    if !super::api::valid_id(id) {
        bail!("machine ID must be 16 lowercase hex characters");
    }
    if !skip {
        let refreshed = match uses_registry_auth(client, id).await {
            Ok(true) => refresh().await,
            Ok(false) => Ok(()),
            Err(e) => Err(e),
        };
        if let Err(e) = refreshed {
            eprintln!("{}", warning(&e));
        }
    }
    client.start(id).await
}

fn warning(e: &anyhow::Error) -> String {
    format!(
        "triton: WARNING: the registry pull credentials in the KBS were not refreshed: {e:#}. \
         The machine starts with the stored credentials, which last 30 days. If it cannot pull \
         its image, run `triton machine registry-auth` and start it again."
    )
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::machine::api::mock;
    use crate::machine::initdata::tests::encode;

    const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";

    /// Encoded init-data of a machine with or without registry credentials in the KBS.
    fn init_data(registry_auth: bool) -> String {
        let kbs = kbs::Kbs::new("https://kbs-a.ontriton.io", CERT.into(), registry_auth).unwrap();
        let toml = kbs::initdata_toml(mock::MACHINE, Some("acct-1"), Some(&kbs)).unwrap();
        encode(toml.as_bytes())
    }

    #[test]
    fn start_takes_the_trust_flags_of_create() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: Args,
        }
        let cli = Cli::try_parse_from(["t", mock::MACHINE, "--series", "b", "--no-revocations"]);
        let args = cli.unwrap().args;
        assert_eq!(args.trust.series.as_deref(), Some("b"));
        assert!(!args.no_registry_auth);
        let cli = Cli::try_parse_from(["t", mock::MACHINE, "--no-registry-auth"]).unwrap();
        assert!(cli.args.no_registry_auth);
    }

    fn starts(seen: &mock::Seen) -> usize {
        let seen = seen.lock().unwrap();
        seen.iter().filter(|(what, _)| what == "start").count()
    }

    #[tokio::test]
    async fn start_refreshes_the_credentials_of_a_machine_that_uses_them() {
        let (api, seen) = mock::serve_machine("registry.ontriton.io", Some(init_data(true))).await;
        let calls = Cell::new(0);
        let refresh = async || {
            // The refresh runs before the scheduler starts the machine.
            assert_eq!(starts(&seen), 0);
            calls.set(calls.get() + 1);
            Ok(())
        };
        let m = start(&api, mock::MACHINE, false, refresh).await.unwrap();
        assert_eq!(
            (m.status.as_str(), calls.get(), starts(&seen)),
            ("starting", 1, 1)
        );
        // --no-registry-auth starts without a refresh.
        let refresh = async || panic!("no refresh with --no-registry-auth");
        start(&api, mock::MACHINE, true, refresh).await.unwrap();
        assert_eq!(starts(&seen), 2);
    }

    #[tokio::test]
    async fn a_machine_without_the_credentials_starts_without_a_refresh() {
        for init in [Some(init_data(false)), None] {
            let (api, seen) = mock::serve_machine("registry.ontriton.io", init).await;
            let refresh = async || panic!("this machine uses no registry credentials");
            start(&api, mock::MACHINE, false, refresh).await.unwrap();
            assert_eq!(starts(&seen), 1);
        }
    }

    #[tokio::test]
    async fn a_failed_refresh_warns_and_the_machine_still_starts() {
        let (api, seen) = mock::serve_machine("registry.ontriton.io", Some(init_data(true))).await;
        let refresh = async || bail!("the KBS is starting");
        let m = start(&api, mock::MACHINE, false, refresh).await.unwrap();
        assert_eq!((m.status.as_str(), starts(&seen)), ("starting", 1));
        // Init-data that does not parse also warns and starts.
        let (api, seen) = mock::serve_machine("registry.ontriton.io", Some("%".into())).await;
        let refresh = async || panic!("unreadable init-data gives no refresh");
        start(&api, mock::MACHINE, false, refresh).await.unwrap();
        assert_eq!(starts(&seen), 1);
        let text = warning(&anyhow::anyhow!("the KBS is starting"));
        assert!(text.contains("the KBS is starting"), "{text}");
        assert!(text.contains("`triton machine registry-auth`"), "{text}");
        // A bad machine ID fails before any call.
        let refresh = async || panic!("no refresh for a bad ID");
        assert!(start(&api, "nope", false, refresh).await.is_err());
        assert_eq!(starts(&seen), 1);
    }
}
