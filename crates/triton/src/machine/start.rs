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
    let refresh = async |recorded: kbs::Recorded| {
        let done = kbs::refresh_registry_auth(client, &args.trust, Some(&recorded)).await;
        done.map(drop)
    };
    start(client, &args.id, args.no_registry_auth, refresh).await
}

/// `triton machine registry-auth`: stores new pull credentials in the KBS that machine `id`
/// reads, or in the KBS of the resolved series without an ID.
pub async fn refresh(
    client: &Client,
    trust: &TrustArgs,
    id: Option<&str>,
) -> anyhow::Result<kbs::Refreshed> {
    let Some(id) = id else {
        return kbs::refresh_registry_auth(client, trust, None).await;
    };
    if !super::api::valid_id(id) {
        bail!("machine ID must be 16 lowercase hex characters");
    }
    let recorded = recorded_kbs(client, id).await?.with_context(|| {
        format!("machine {id} reads no registry credentials from a KBS, so it needs none")
    })?;
    kbs::refresh_registry_auth(client, trust, Some(&recorded)).await
}

/// The KBS in the record of machine `id`, when the guest reads registry credentials from it.
async fn recorded_kbs(client: &Client, id: &str) -> anyhow::Result<Option<kbs::Recorded>> {
    let machine = client.get(id).await?;
    let Some(encoded) = machine.init_data.as_deref() else {
        return Ok(None);
    };
    let init = initdata::check(encoded).context("the machine's init-data")?;
    kbs::recorded_registry_kbs(&init.toml).context("the machine's init-data")
}

/// Runs `refresh` for the KBS that the machine reads its credentials from, then starts the
/// machine. A failed refresh is a warning: the stored credentials may still be valid.
async fn start(
    client: &Client,
    id: &str,
    skip: bool,
    refresh: impl AsyncFnOnce(kbs::Recorded) -> anyhow::Result<()>,
) -> anyhow::Result<Machine> {
    if !super::api::valid_id(id) {
        bail!("machine ID must be 16 lowercase hex characters");
    }
    if !skip {
        let refreshed = match recorded_kbs(client, id).await {
            Ok(Some(recorded)) => refresh(recorded).await,
            Ok(None) => Ok(()),
            Err(e) => Err(e),
        };
        if let Err(e) = refreshed {
            eprintln!("{}", warning(id, &e));
        }
    }
    client.start(id).await
}

fn warning(id: &str, e: &anyhow::Error) -> String {
    format!(
        "triton: WARNING: the registry pull credentials in the KBS were not refreshed: {e:#}. \
         The machine starts with the stored credentials, which last 30 days. If it cannot pull \
         its image, run `triton machine registry-auth {id}` and start it again."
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

    #[tokio::test]
    async fn registry_auth_for_a_machine_needs_a_machine_that_reads_the_credentials() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            trust: TrustArgs,
        }
        let trust = Cli::try_parse_from(["t", "--no-revocations"])
            .unwrap()
            .trust;
        for init in [Some(init_data(false)), None] {
            let (api, _) = mock::serve_machine("registry.ontriton.io", init).await;
            let err = refresh(&api, &trust, Some(mock::MACHINE))
                .await
                .err()
                .unwrap();
            assert!(
                err.to_string().contains("reads no registry credentials"),
                "{err}"
            );
        }
        let (api, seen) = mock::serve_machine("registry.ontriton.io", Some("%".into())).await;
        assert!(refresh(&api, &trust, Some(mock::MACHINE)).await.is_err());
        assert!(refresh(&api, &trust, Some("nope")).await.is_err());
        // No token and no ticket were asked for.
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn registry_auth_writes_nothing_for_a_machine_that_reads_other_credentials() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            trust: TrustArgs,
        }
        let trust = Cli::try_parse_from(["t", "--no-revocations"])
            .unwrap()
            .trust;
        let kbs = kbs::Kbs::new("https://kbs-a.ontriton.io", CERT.into(), true).unwrap();
        let toml = kbs::initdata_toml(mock::MACHINE, Some(mock::OWNER), Some(&kbs)).unwrap();
        let uri = kbs::registry_auth_uri(mock::OWNER);
        let cases = [
            (
                toml.replace("registry.ontriton.io", "registry.internal:5000"),
                "nothing was written",
            ),
            (toml.replace(&uri, &format!("{uri}-2")), "a refresh writes"),
        ];
        for (toml, want) in cases {
            let init = Some(encode(toml.as_bytes()));
            let (api, seen) = mock::serve_machine("registry.ontriton.io", init).await;
            let err = refresh(&api, &trust, Some(mock::MACHINE))
                .await
                .err()
                .unwrap();
            assert!(err.to_string().contains(want), "{err:#}");
            // The check runs before the KBS is asked and before a token is minted.
            assert!(seen.lock().unwrap().is_empty());
        }
    }

    fn starts(seen: &mock::Seen) -> usize {
        let seen = seen.lock().unwrap();
        seen.iter().filter(|(what, _)| what == "start").count()
    }

    #[tokio::test]
    async fn start_refreshes_the_credentials_of_a_machine_that_uses_them() {
        let (api, seen) = mock::serve_machine("registry.ontriton.io", Some(init_data(true))).await;
        let calls = Cell::new(0);
        let refresh = async |recorded: kbs::Recorded| {
            // The refresh runs before the scheduler starts the machine, for the recorded KBS.
            assert_eq!(starts(&seen), 0);
            assert_eq!(recorded.url, "https://kbs-a.ontriton.io");
            assert_eq!(recorded.cert.trim(), CERT);
            calls.set(calls.get() + 1);
            Ok(())
        };
        let m = start(&api, mock::MACHINE, false, refresh).await.unwrap();
        assert_eq!(
            (m.status.as_str(), calls.get(), starts(&seen)),
            ("starting", 1, 1)
        );
        // --no-registry-auth starts without a refresh.
        let refresh = async |_| panic!("no refresh with --no-registry-auth");
        start(&api, mock::MACHINE, true, refresh).await.unwrap();
        assert_eq!(starts(&seen), 2);
    }

    #[tokio::test]
    async fn a_machine_without_the_credentials_starts_without_a_refresh() {
        for init in [Some(init_data(false)), None] {
            let (api, seen) = mock::serve_machine("registry.ontriton.io", init).await;
            let refresh = async |_| panic!("this machine uses no registry credentials");
            start(&api, mock::MACHINE, false, refresh).await.unwrap();
            assert_eq!(starts(&seen), 1);
        }
    }

    #[tokio::test]
    async fn a_failed_refresh_warns_and_the_machine_still_starts() {
        let (api, seen) = mock::serve_machine("registry.ontriton.io", Some(init_data(true))).await;
        let refresh = async |_| bail!("the KBS is starting");
        let m = start(&api, mock::MACHINE, false, refresh).await.unwrap();
        assert_eq!((m.status.as_str(), starts(&seen)), ("starting", 1));
        // Init-data that does not parse also warns and starts.
        let (api, seen) = mock::serve_machine("registry.ontriton.io", Some("%".into())).await;
        let refresh = async |_| panic!("unreadable init-data gives no refresh");
        start(&api, mock::MACHINE, false, refresh).await.unwrap();
        assert_eq!(starts(&seen), 1);
        let text = warning(mock::MACHINE, &anyhow::anyhow!("the KBS is starting"));
        assert!(text.contains("the KBS is starting"), "{text}");
        let command = format!("`triton machine registry-auth {}`", mock::MACHINE);
        assert!(text.contains(&command), "{text}");
        // A bad machine ID fails before any call.
        let refresh = async |_| panic!("no refresh for a bad ID");
        assert!(start(&api, "nope", false, refresh).await.is_err());
        assert_eq!(starts(&seen), 1);
    }
}
