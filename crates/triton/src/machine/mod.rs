//! `triton machine`: create and manage Triton machines through the Triton Machines scheduler API.

use std::io::{BufRead as _, Write as _};

use anyhow::bail;
use serde_json::json;

mod accept;
pub mod api;
pub(crate) mod apicred;
pub mod approval;
pub(crate) mod attest;
mod cleanup;
pub mod config;
mod create;
mod genpolicy;
mod imagekey;
pub mod initdata;
pub(crate) mod inspect;
mod kbs;
mod login;
mod names;
mod policy;
mod push;
pub(crate) mod registry;
mod render;
mod ssh;
pub mod store;
mod template;
mod verify;

use api::{Client, Machine};
#[cfg(unix)]
pub(crate) use genpolicy::{
    child_main as genpolicy_main, invoked_as_child as invoked_as_genpolicy,
};

#[derive(clap::Args)]
pub struct Args {
    #[command(flatten)]
    pub opts: Opts,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(clap::Args)]
pub struct Opts {
    /// Triton Machines API base URL. The config file may also set `api`.
    #[arg(long, env = "TRITON_API", global = true)]
    pub api: Option<String>,
    /// Print the result as JSON.
    #[arg(long, global = true)]
    pub json: bool,
}

#[derive(clap::Subcommand)]
pub enum Command {
    /// Create a machine: pin the image, run genpolicy locally, and start it.
    Create(create::Args),
    /// Preview the Pod and the pod template hash for a machine.
    ///
    /// `triton machine create --accept-pod <hash>` takes the SHA-384 that this prints.
    Plan(create::Input),
    /// Open an SSH session to a machine with the local OpenSSH client.
    Ssh(login::Args),
    /// List your machines.
    List,
    /// Show one machine.
    Get(Id),
    /// Start a stopped machine again from its record.
    Start(Id),
    /// Stop a machine and keep its record.
    Stop(Id),
    /// Delete a machine, its approvals, the secrets that it stored, and its record.
    Delete(DeleteArgs),
    /// Hand the secrets that a machine stored to another version of it, with one signature.
    Handover(approval::HandoverArgs),
    /// List and withdraw the approvals that your keys signed.
    #[command(subcommand)]
    Approval(approval::Command),
    /// Diff the init-data a machine runs with against a fresh local genpolicy run.
    Policy(policy::Args),
    /// Check a machine's Trustee attestation token against the local init-data.
    Verify(verify::Args),
    /// Manage images in the machine registry.
    #[command(subcommand)]
    Image(ImageCommand),
}

#[derive(clap::Subcommand)]
pub enum ImageCommand {
    /// List all stored images, including untagged images, and the machines using them.
    #[command(visible_alias = "list")]
    Ls,
    /// Delete an unused manifest and every tag that points to it.
    Rm(cleanup::Remove),
    /// Delete unused, untagged images and collect unreferenced data.
    Prune(cleanup::Prune),
    /// Encrypt a local image with your image key, push it to your repository in the machine
    /// registry and print it by digest.
    Push(push::Args),
    /// Manage the keys that encrypt your images.
    #[command(subcommand)]
    Key(KeyCommand),
}

#[derive(clap::Subcommand)]
pub enum KeyCommand {
    /// Remove an unused image key from the KBS and the selected local store.
    Rm(cleanup::RemoveKey),
    /// List your image keys by name and fingerprint, where this computer stores each key, and
    /// whether the KBS holds it. It never prints a key.
    #[command(visible_alias = "ls")]
    List(imagekey::ListArgs),
}

#[derive(clap::Args)]
pub struct Id {
    /// Machine ID, 16 lowercase hex characters.
    id: String,
}

#[derive(clap::Args)]
pub struct DeleteArgs {
    #[command(flatten)]
    id: Id,
    /// Do not ask for confirmation.
    #[arg(long, short = 'y')]
    yes: bool,
}

/// Builds the API client from the flags, `TRITON_TOKEN` and the config file.
pub fn client(opts: &Opts) -> anyhow::Result<Client> {
    let path = config::path()?;
    let file = config::load(&path)?;
    let token = config::token(std::env::var("TRITON_TOKEN").ok(), &file, &path)?;
    Client::new(&config::api(opts.api.clone(), &file), token)
}

pub async fn run(args: Args) -> anyhow::Result<std::process::ExitCode> {
    let client = client(&args.opts)?;
    let json = args.opts.json;
    match args.command {
        Command::Create(a) => {
            let c = create::run(&client, a).await?;
            if json {
                print_json(&json!({
                    "machine": c.machine,
                    "host_data": c.host_data,
                    "local_dir": c.dir,
                }))?;
            } else {
                print!("{}", table(std::slice::from_ref(&c.machine)));
                println!("host-data  {}", c.host_data);
                println!("files      {}", c.dir.display());
            }
        }
        Command::Plan(a) => {
            let plan = create::plan(&client, a).await?;
            if json {
                print_json(&plan)?;
            } else {
                println!("image                  {}", plan.image);
                println!("pod template SHA-384   {}", plan.template_sha384);
                println!(
                    "accept with            create --accept-pod {}",
                    plan.template_sha384
                );
                println!("preview ID             {}", plan.preview_id);
                print_json(&plan.pod)?;
            }
        }
        Command::List => {
            let ms = client.list().await?;
            if json {
                print_json(&ms)?;
            } else if ms.is_empty() {
                println!("no machines");
            } else {
                print!("{}", table(&ms));
            }
        }
        Command::Get(Id { id }) => show(json, &client.get(&id).await?)?,
        Command::Ssh(args) => return login::run(&client, args).await,
        Command::Start(Id { id }) => show(json, &login::start(&client, &id).await?)?,
        Command::Stop(Id { id }) => show(json, &client.stop(&id).await?)?,
        Command::Image(ImageCommand::Ls) => cleanup::list(&client, json).await?,
        Command::Image(ImageCommand::Rm(a)) => {
            cleanup::remove(&client, Some(a.name), false, a.confirm, json).await?
        }
        Command::Image(ImageCommand::Prune(a)) => {
            cleanup::remove(&client, None, a.all_repositories, a.confirm, json).await?
        }
        Command::Image(ImageCommand::Key(KeyCommand::Rm(a))) => {
            cleanup::remove_key(&client, a, json).await?
        }
        Command::Image(ImageCommand::Push(a)) => {
            let p = push::run(a, &client).await?;
            if json {
                print_json(&p)?;
            } else {
                println!("{}", p.image);
            }
        }
        Command::Image(ImageCommand::Key(KeyCommand::List(a))) => {
            let (series, keys) = imagekey::run_list(&client, &a).await?;
            if json {
                print_json(&json!({ "series": series, "keys": keys }))?;
            } else if keys.is_empty() {
                println!("no image keys in KBS series {series} or on this computer");
            } else {
                print!("{}", imagekey::render(&keys));
            }
        }
        Command::Delete(DeleteArgs { id: Id { id }, yes }) => {
            let ask = |question: &str| if yes { Ok(true) } else { confirm(question) };
            let open = async |trust| crate::secret::Session::open(&client, &trust).await;
            approval::delete(&client, &store::root()?, &id, ask, open).await?;
            if json {
                print_json(&json!({ "id": id, "deleted": true }))?;
            } else {
                println!("deleted {id}");
            }
        }
        Command::Handover(a) => {
            let mut desk = crate::key::group::Desk::open()?;
            let mut s = crate::secret::Session::open(&client, &a.trust).await?;
            let root = store::root()?;
            let host_data = approval::handover(&client, &mut s, &mut desk, &root, &a).await?;
            if json {
                print_json(&json!({ "host_data": host_data, "holder": true }))?;
            } else {
                println!("handed the secrets over to the machine with host-data {host_data}");
            }
        }
        Command::Approval(command) => approval::run(&client, command, json).await?,
        Command::Policy(a) => {
            let r = policy::run(&client, a).await?;
            if json {
                print_json(&r)?;
            } else {
                print!("{}", policy::render(&r));
            }
            if !r.matches() {
                bail!("the init-data of machine {} differs", r.id);
            }
        }
        Command::Verify(a) => {
            let v = verify::run(&client, a).await?;
            if json {
                print_json(&v)?;
            } else {
                print!("{}", verify::render(&v));
            }
            if !v.passed {
                bail!("machine {} failed verification", v.id);
            }
        }
    }
    Ok(std::process::ExitCode::SUCCESS)
}

fn show(json: bool, m: &Machine) -> anyhow::Result<()> {
    if json {
        print_json(m)
    } else {
        print!("{}", table(std::slice::from_ref(m)));
        Ok(())
    }
}

fn print_json(v: &impl serde::Serialize) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

fn confirm(question: &str) -> anyhow::Result<bool> {
    eprint!("{question} [y/N] ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

/// A plain table: one row per machine, columns padded to the widest cell.
fn table(ms: &[Machine]) -> String {
    let mut rows = vec![vec![
        "ID".to_owned(),
        "NAME".to_owned(),
        "STATUS".to_owned(),
        "VCPUS".to_owned(),
        "MEMORY".to_owned(),
        "CREATED".to_owned(),
        "IMAGE".to_owned(),
    ]];
    let scratch = ms.iter().any(|m| m.spec.scratch_gib > 0);
    if scratch {
        rows[0].insert(5, "SCRATCH".to_owned());
    }
    for m in ms {
        let status = match &m.reason {
            Some(r) => format!("{} ({r})", m.status),
            None => m.status.clone(),
        };
        let mut row = vec![
            m.id.clone(),
            m.name.clone(),
            status,
            m.spec.vcpus.to_string(),
            format!("{}Mi", m.spec.memory_mb),
            m.created_at.clone(),
            m.spec.image.clone(),
        ];
        if scratch {
            row.insert(5, format!("{}Gi", m.spec.scratch_gib));
        }
        rows.push(row);
    }
    let widths: Vec<usize> = (0..rows[0].len())
        .map(|c| rows.iter().map(|r| r[c].len()).max().unwrap_or(0))
        .collect();
    let mut out = String::new();
    for r in rows {
        let cells: Vec<String> = r
            .iter()
            .zip(&widths)
            .map(|(cell, w)| format!("{cell:<w$}"))
            .collect();
        out.push_str(cells.join("  ").trim_end());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_command_or_flag_stores_registry_credentials() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(subcommand)]
            command: Command,
        }
        let id = "0123456789abcdef";
        assert!(Cli::try_parse_from(["t", "start", id]).is_ok());
        for gone in [
            &["registry-auth"][..],
            &["registry-auth", id],
            &["refresh"],
            &["start", id, "--no-registry-auth"],
        ] {
            let args = [&["t"], gone].concat();
            assert!(Cli::try_parse_from(args).is_err(), "{gone:?}");
        }
    }

    #[test]
    fn plan_and_create_name_the_hash_that_links_them() {
        use clap::CommandFactory as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(subcommand)]
            command: Command,
        }
        let mut cli = Cli::command();
        cli.build();
        let help = |name: &str| {
            let sub = cli.find_subcommand(name).unwrap();
            let mut sub = sub.clone();
            sub.render_long_help().to_string()
        };
        assert!(
            help("plan").contains("create --accept-pod"),
            "{}",
            help("plan")
        );
        assert!(
            help("create").contains("triton machine plan"),
            "{}",
            help("create")
        );
    }

    #[test]
    fn table_aligns_columns() {
        let m = Machine {
            id: "0123456789abcdef".into(),
            name: "web".into(),
            owner: "acct-1".into(),
            spec: api::Spec {
                image: "ghcr.io/a/b@sha256:00".into(),
                vcpus: 2,
                memory_mb: 2048,
                scratch_gib: 0,
            },
            status: "pending".into(),
            reason: Some("ErrImagePull".into()),
            created_at: "2026-10-30T12:00:00Z".into(),
            init_data_sha256: String::new(),
            init_data: None,
        };
        let t = table(&[m]);
        let lines: Vec<_> = t.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("ID                NAME  STATUS"));
        assert!(lines[1].starts_with("0123456789abcdef  web   pending (ErrImagePull)"));
        assert_eq!(lines[0].find("VCPUS"), lines[1].find("2 "));
    }
}
