//! The Triton customer CLI.

use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod kbs;
mod key;
mod machine;
#[cfg(all(feature = "shreds", target_os = "linux"))]
mod receive;
mod registry;
mod secret;
#[cfg(feature = "shreds")]
mod status;

#[derive(Parser)]
#[command(
    name = "triton",
    version,
    about = "Triton customer CLI: verify the confidential KBS (`triton kbs`), store secrets in it (`triton secret`), run confidential machines (`triton machine`) and log Docker in to the registry (`triton registry`)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Receive and check Triton shred delivery.
    #[cfg(feature = "shreds")]
    #[command(subcommand)]
    Shreds(Shreds),
    /// Create and manage Triton machines.
    Machine(machine::Args),
    /// Inspect registry images.
    #[command(subcommand)]
    Image(machine::inspect::Command),
    /// Verify the confidential KBS and pin its genesis identity.
    #[command(subcommand, after_help = kbs::EXAMPLES)]
    Kbs(kbs::Command),
    /// Manage the hardware keys that protect your secrets and approve your machines.
    #[command(after_help = key::EXAMPLES)]
    Key(key::Args),
    /// Diagnose Triton services.
    #[command(subcommand)]
    Debug(DebugCommand),
    /// Log Docker in to the machine registry and print registry tokens.
    Registry(registry::Args),
    /// Store, list and delete secrets in the confidential KBS for your machines.
    #[command(after_help = secret::EXAMPLES)]
    Secret(secret::Args),
}

#[derive(Subcommand)]
enum DebugCommand {
    /// Inspect a confidential KBS endpoint.
    #[command(subcommand)]
    Kbs(kbs::debug::Command),
}

#[cfg(feature = "shreds")]
#[derive(Subcommand)]
enum Shreds {
    /// Register with Aegis and watch shreds arrive, in the foreground.
    #[cfg(target_os = "linux")]
    Receive(receive::Args),
    /// Show the status of a running `triton shreds receive`.
    Status(status::Args),
}

#[tokio::main]
async fn main() -> ExitCode {
    #[cfg(unix)]
    if machine::invoked_as_genpolicy() {
        return machine::genpolicy_main().await;
    }
    if registry::invoked_as_helper() {
        return registry::helper_main().await;
    }
    let result = match Cli::parse().command {
        #[cfg(all(feature = "shreds", target_os = "linux"))]
        Command::Shreds(Shreds::Receive(args)) => receive::run(args).await,
        #[cfg(feature = "shreds")]
        Command::Shreds(Shreds::Status(args)) => status::run(args).await,
        Command::Machine(args) => match machine::run(args).await {
            Ok(code) => return code,
            Err(err) => Err(err),
        },
        Command::Image(command) => machine::inspect::run(command).await,
        Command::Kbs(command) => kbs::run(command).await,
        Command::Debug(DebugCommand::Kbs(command)) => kbs::debug::run(command).await,
        Command::Key(args) => key::run(args).await,
        Command::Registry(args) => registry::run(args).await,
        Command::Secret(args) => secret::run(args).await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("triton: {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn image_inspect_is_a_top_level_command() {
        assert!(Cli::try_parse_from(["triton", "image", "inspect", "alpine", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["triton", "image", "inspect"]).is_err());
        assert!(Cli::try_parse_from(["triton", "machine", "image", "key", "list"]).is_ok());
    }

    #[test]
    fn debug_kbs_inspection_requires_one_target() {
        let inspect = ["triton", "debug", "kbs", "inspect"];
        assert!(Cli::try_parse_from(inspect).is_err());
        assert!(Cli::try_parse_from(inspect.into_iter().chain(["--json"])).is_err());
        assert!(
            Cli::try_parse_from(inspect.into_iter().chain(["--series", "a", "--json"])).is_ok()
        );
        assert!(
            Cli::try_parse_from(inspect.into_iter().chain([
                "--series",
                "a",
                "--url",
                "https://kbs-a.ontriton.io"
            ]))
            .is_err()
        );
        assert!(
            Cli::try_parse_from(
                inspect
                    .into_iter()
                    .chain(["--url", "https://kbs-a.ontriton.io"])
            )
            .is_ok()
        );
        for command in ["tls", "evidence", "verify"] {
            let error = Cli::try_parse_from(["triton", "debug", "kbs", command])
                .err()
                .unwrap();
            assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
        }
    }

    #[test]
    fn kbs_verify_verbose_accepts_json_and_trust_options() {
        let verify = ["triton", "kbs", "verify"];
        assert!(Cli::try_parse_from(verify).is_ok());
        assert!(Cli::try_parse_from(verify.into_iter().chain(["--verbose"])).is_ok());
        assert!(
            Cli::try_parse_from(
                verify
                    .into_iter()
                    .chain(["--verbose", "--json", "--series", "a",])
            )
            .is_ok()
        );
    }
}
