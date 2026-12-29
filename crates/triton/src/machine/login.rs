//! Native SSH and its binary WebSocket ProxyCommand.

use std::ffi::OsString;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::{Error, Message, protocol::frame::coding::CloseCode};
use tokio_tungstenite::{Connector, WebSocketStream, connect_async_tls_with_config};

use super::{
    api::{self, Client, Machine},
    store,
};

#[derive(clap::Args)]
pub struct Args {
    /// Machine name or ID. Use name:NAME or id:ID to resolve ambiguity.
    machine: String,
    /// Copy raw SSH bytes between standard input/output and the machine for ProxyCommand.
    #[arg(long, conflicts_with_all = ["identity", "reset_host_key", "command"])]
    stdio: bool,
    /// Private key for the local OpenSSH client.
    #[arg(short = 'i', long, value_name = "FILE")]
    identity: Option<PathBuf>,
    /// Trust a new host key on this connection after a known restart.
    #[arg(long)]
    reset_host_key: bool,
    /// Run a remote command instead of an interactive shell.
    #[arg(last = true, value_name = "COMMAND")]
    command: Vec<OsString>,
}

fn resolve(target: &str, machines: Vec<Machine>) -> anyhow::Result<Machine> {
    let target = target.strip_suffix(".triton").unwrap_or(target);
    let (name, id) = if let Some(id) = target.strip_prefix("id:") {
        (None, Some(id))
    } else if let Some(name) = target.strip_prefix("name:") {
        (Some(name), None)
    } else {
        (Some(target), Some(target))
    };
    let mut found = machines
        .into_iter()
        .filter(|m| name.is_some_and(|n| !n.is_empty() && m.name == n) || id == Some(&m.id));
    let m = found
        .next()
        .with_context(|| format!("no machine named {target:?}"))?;
    ensure!(
        found.next().is_none(),
        "ambiguous machine {target:?}, use id:ID from triton machine list"
    );
    ensure!(
        api::valid_id(&m.id),
        "the API returned an invalid machine ID"
    );
    Ok(m)
}

fn hosts(root: &Path, endpoint: &str, m: &Machine) -> anyhow::Result<PathBuf> {
    ensure!(
        api::valid_id(&m.id) && api::valid_account(&m.owner),
        "invalid machine or account ID"
    );
    let site = hex::encode(Sha256::digest(endpoint));
    Ok(root.join(&m.id).join(format!("known_hosts-{site}")))
}

fn host_keys(file: &Path, id: &str, reset: bool, available: &str) -> anyhow::Result<String> {
    let prefix = format!("{}-", file.file_name().unwrap().to_string_lossy());
    for entry in std::fs::read_dir(file.parent().unwrap())? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .strip_prefix(&prefix)
            .is_some_and(api::valid_account)
        {
            ensure!(
                reset,
                "found an account-specific SSH host key for {id}. Use --reset-host-key only if you trust the next connection"
            );
            forget(&entry.path(), id)?;
        }
    }
    if reset {
        return Ok(available.to_owned());
    }
    let pin = match std::fs::read_to_string(file) {
        Ok(pin) if pin.is_empty() => return Ok(available.to_owned()),
        Ok(pin) => pin,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(available.to_owned()),
        Err(e) => return Err(e).with_context(|| format!("read {}", file.display())),
    };
    let key = pin
        .strip_prefix(id)
        .and_then(|s| s.strip_prefix(' '))
        .context("unexpected SSH host key alias")?;
    let canonical = super::ssh::canonical(key).context("invalid pinned SSH host key")?;
    let (kind, _) = canonical
        .split_once(' ')
        .context("missing SSH host key type")?;
    ensure!(
        available.split(',').any(|k| k == kind),
        "OpenSSH lacks the pinned host key algorithm {kind}"
    );
    Ok(kind.to_owned())
}

fn forget(file: &Path, id: &str) -> anyhow::Result<()> {
    match std::fs::remove_file(file) {
        Ok(()) => {
            eprintln!("triton: forgot the SSH host key of {id}. The next login trusts the new key.")
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("remove {}", file.display())),
    }
    Ok(())
}

pub async fn start(client: &Client, id: &str) -> anyhow::Result<Machine> {
    // A first start has no local pin. A failed lookup keeps the old pin.
    let pinned = api::valid_id(id)
        && store::root().is_ok_and(|root| {
            std::fs::read_dir(root.join(id)).is_ok_and(|mut entries| {
                entries.any(|entry| {
                    entry.is_ok_and(|e| e.file_name().to_string_lossy().starts_with("known_hosts-"))
                })
            })
        });
    let before = if pinned {
        client.get(id).await.ok()
    } else {
        None
    };
    let after = client.start(id).await?;
    if after.status == "pending"
        && before.is_some_and(|m| m.status == "stopped" && m.owner == after.owner)
        && let Err(e) = store::root()
            .and_then(|root| hosts(&root, client.endpoint(), &after))
            .and_then(|file| forget(&file, id))
    {
        eprintln!("triton: started {id} but could not reset its SSH host key: {e:#}");
    }
    Ok(after)
}

pub async fn run(client: &Client, args: Args) -> anyhow::Result<ExitCode> {
    // The native wrapper already resolved this exact ID before starting its proxy.
    if args.stdio
        && let Some(id) = args.machine.strip_prefix("id:")
    {
        return proxy(client, id).await;
    }
    let m = resolve(&args.machine, client.list().await?)?;
    if args.stdio {
        return proxy(client, &m.id).await;
    }
    ensure!(m.status == "running", "machine {} is {}", m.id, m.status);
    let file = hosts(&store::root()?, client.endpoint(), &m)?;
    store::create_private_dir(file.parent().unwrap())?;
    let mut command = native(client, &m.id, &file, &args)?;
    if args.reset_host_key {
        forget(&file, &m.id)?;
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&file)
        .with_context(|| format!("open {} to remember the SSH host key", file.display()))?;
    let status = command.status().context("run the local OpenSSH client")?;
    Ok(ExitCode::from(status.code().unwrap_or(255) as u8))
}

fn supported(query: &str, allowed: &[&str]) -> anyhow::Result<String> {
    let output = Command::new("ssh")
        .args(["-Q", query])
        .output()
        .context("query the local OpenSSH client")?;
    let list = String::from_utf8(output.stdout)?;
    let common = allowed
        .iter()
        .copied()
        .filter(|a| list.lines().any(|line| line == *a))
        .collect::<Vec<_>>();
    ensure!(
        output.status.success() && !common.is_empty(),
        "OpenSSH needs one of {}",
        allowed.join(", ")
    );
    Ok(common.join(","))
}

fn native(client: &Client, id: &str, hosts: &Path, args: &Args) -> anyhow::Result<Command> {
    let kex = supported(
        "kex",
        &[
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
        ],
    )?;
    let keys = supported("key", &["ssh-mldsa44-ed25519", "ssh-ed25519"])?;
    let host = host_keys(hosts, id, args.reset_host_key, &keys)?;
    let mut cmd = Command::new("ssh");
    // OpenSSH runs the proxy through a shell on Unix. Keep paths and API settings out of it.
    cmd.env("TRITON_API", client.endpoint())
        .env("TRITON_SSH_HOSTS", hosts)
        .env("TRITON_SSH_CLIENT", std::env::current_exe()?);
    #[cfg(unix)]
    let exe = r#""$TRITON_SSH_CLIENT""#;
    #[cfg(not(unix))]
    let exe = "triton";
    cmd.args(["-F", "none", "-l", "guest"])
        .arg(format!(
            r#"-oProxyCommand={exe} machine ssh --stdio id:{id}"#
        ))
        .arg(format!("-oHostKeyAlias={id}"))
        .arg(r#"-oUserKnownHostsFile="${TRITON_SSH_HOSTS}""#)
        .arg("-oGlobalKnownHostsFile=none")
        .arg("-oStrictHostKeyChecking=accept-new")
        .arg("-oUpdateHostKeys=no")
        .arg("-oPreferredAuthentications=publickey")
        .arg(format!("-oKexAlgorithms={kex}"))
        .arg(format!("-oHostKeyAlgorithms={host}"))
        .arg(format!("-oPubkeyAcceptedAlgorithms={keys}"));
    if let Some(identity) = &args.identity {
        cmd.arg("-oIdentitiesOnly=yes").arg("-i").arg(identity);
    }
    cmd.arg("--")
        .arg(format!("{id}.triton"))
        .args(&args.command);
    Ok(cmd)
}

async fn proxy(client: &Client, id: &str) -> anyhow::Result<ExitCode> {
    let req = client.ssh_request(id)?;
    let tls = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()?
    .with_root_certificates(rustls::RootCertStore::from_iter(
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
    ))
    .with_no_client_auth();
    let connect =
        connect_async_tls_with_config(req, None, true, Some(Connector::Rustls(tls.into())));
    let (ws, _) = tokio::time::timeout(Duration::from_secs(30), connect)
        .await
        .context("timed out opening the SSH connection")?
        .map_err(|e| match e {
            Error::Http(response) => {
                let status = response.status();
                let why = match status.as_u16() {
                    401 | 403 => "check the account token",
                    404 => "machine or SSH endpoint not found",
                    409 => "machine is not running",
                    429 => "SSH session limit reached",
                    502 => "guest SSH service unavailable",
                    _ => "upgrade refused",
                };
                anyhow::anyhow!("SSH connection failed ({status}): {why}")
            }
            e => anyhow::Error::new(e).context("open the SSH connection"),
        })?;
    // A detached reader lets the proxy exit on remote close even if stdin is still blocked.
    let (tx, rx) = mpsc::channel(4);
    std::thread::Builder::new().spawn(move || {
        let mut input = io::stdin().lock();
        let mut bytes = [0; 32 * 1024];
        loop {
            match input.read(&mut bytes) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.blocking_send(Ok(bytes[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let _ = tx.blocking_send(Err(e));
                    break;
                }
            }
        }
    })?;
    relay(ws, rx, tokio::io::stdout()).await?;
    Ok(ExitCode::SUCCESS)
}

async fn relay<S: AsyncRead + AsyncWrite + Unpin>(
    ws: WebSocketStream<S>,
    mut input: mpsc::Receiver<io::Result<Vec<u8>>>,
    mut output: impl AsyncWrite + Unpin,
) -> anyhow::Result<()> {
    let (mut sender, mut receiver) = ws.split();
    let send = async {
        while let Some(bytes) = input.recv().await {
            sender.send(Message::binary(bytes?)).await?;
        }
        sender.close().await?;
        Ok(())
    };
    // Keep reading control frames during a slow stdout write, with bounded backpressure.
    let (tx, mut rx) = mpsc::channel(8);
    let receive = async {
        while let Some(msg) = receiver.next().await {
            match msg? {
                Message::Binary(bytes) => tx.send(bytes).await.context("write SSH output")?,
                // Tungstenite writes the queued pong on the next read.
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Close(frame) => {
                    if let Some(frame) = frame
                        && frame.code != CloseCode::Normal
                    {
                        eprintln!(
                            "triton: SSH connection closed ({}): {:?}",
                            frame.code,
                            frame.reason.as_str()
                        );
                    }
                    break;
                }
                _ => bail!("expected a binary SSH message"),
            }
        }
        drop(tx);
        Ok::<_, anyhow::Error>(())
    };
    let write = async {
        while let Some(bytes) = rx.recv().await {
            output.write_all(&bytes).await?;
            output.flush().await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        done = send => done,
        done = async { tokio::try_join!(receive, write) } => done.map(|_| ()),
    }
}

#[cfg(test)]
mod tests {
    use super::host_keys;
    use std::fs;

    #[test]
    fn invalid_or_unsupported_pins_require_a_deliberate_reset() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("known_hosts-site");
        let id = "0123456789abcdef";
        let available = "ssh-mldsa44-ed25519";
        let plain =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
        for pin in [
            "invalid".to_owned(),
            format!("{id} ssh-mldsa44-ed25519 invalid"),
            format!("{id} {plain}"),
        ] {
            fs::write(&file, &pin).unwrap();
            assert!(host_keys(&file, id, false, available).is_err());
            assert_eq!(host_keys(&file, id, true, available).unwrap(), available);
            assert_eq!(fs::read_to_string(&file).unwrap(), pin);
        }
        let old = dir
            .path()
            .join("known_hosts-site-12345678-1234-1234-1234-123456789abc");
        fs::rename(&file, &old).unwrap();
        assert!(host_keys(&file, id, false, available).is_err());
        assert!(old.exists());
        assert_eq!(host_keys(&file, id, true, available).unwrap(), available);
        assert!(!old.exists());
    }
}
