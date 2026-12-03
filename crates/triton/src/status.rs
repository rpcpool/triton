//! `triton shreds status`: reads `/status` from a running receiver.

use anyhow::Context as _;
use triton_shreds::status::Status;

#[derive(clap::Args)]
pub struct Args {
    /// Metrics and status address of the running `triton shreds receive`.
    #[arg(long, env = "TRITON_STATUS_ADDR", default_value = "127.0.0.1:9101")]
    addr: String,
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let url = format!("http://{}/status", args.addr);
    let resp = reqwest::get(&url)
        .await
        .with_context(|| format!("no triton shreds receive answered on {}", args.addr))?;
    let status: Status = resp
        .error_for_status()?
        .json()
        .await
        .context("decode status")?;
    print!("{}", status.render());
    Ok(())
}
