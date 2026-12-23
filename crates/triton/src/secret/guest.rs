//! Guest reads use the local Confidential Data Hub. Delegated writes go to the verified KBS.

use std::io::{IsTerminal as _, Read as _, Write as _};
use std::time::Duration;

use anyhow::{Context as _, ensure};
use zeroize::Zeroizing;

use super::{
    Kind, MAX_VALUE, PutArgs, TrustArgs, Writer, check_name, check_value, machine, verify, write,
};

#[derive(clap::Args)]
pub struct GetArgs {
    /// Secret name.
    name: String,
    /// Account UUID from the URI that secret put prints.
    #[arg(long, env = "TRITON_ACCOUNT_ID")]
    account: String,
}

#[derive(clap::Args)]
pub struct TicketArgs {
    /// Allow the recipient to create or replace only this secret.
    name: String,
    #[command(flatten)]
    trust: TrustArgs,
}

fn output(json: bool, terminal: bool) -> anyhow::Result<()> {
    ensure!(!json, "this command writes raw bytes and cannot use --json");
    ensure!(
        !terminal,
        "refusing to display sensitive data on a terminal. Pipe stdout to a trusted recipient"
    );
    Ok(())
}

pub(super) async fn get(args: GetArgs, json: bool) -> anyhow::Result<()> {
    let stdout = std::io::stdout();
    output(json, stdout.is_terminal())?;
    let value = fetch(8006, &args.account, &args.name).await?;
    stdout.lock().write_all(&value).context("write secret")
}

async fn fetch(port: u16, owner: &str, name: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    check_name(name)?;
    ensure!(
        write::valid_owner(owner),
        "expected a lowercase account UUID"
    );
    let response = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()?
        .get(format!(
            "http://127.0.0.1:{port}/cdh/resource/{owner}/secret/{name}"
        ))
        .send()
        .await
        .context("contact the local Confidential Data Hub inside the machine")?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "the Confidential Data Hub returned HTTP {}",
        response.status()
    );
    ensure!(
        response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .is_some_and(|v| v == "application/octet-stream"),
        "unexpected response type from the Confidential Data Hub"
    );
    let value =
        Zeroizing::new(machine::registry::read_capped(response, MAX_VALUE, "secret").await?);
    check_value(&value)?;
    Ok(value)
}

pub(super) async fn issue(args: TicketArgs, opts: &machine::Opts) -> anyhow::Result<()> {
    let stdout = std::io::stdout();
    output(opts.json, stdout.is_terminal())?;
    check_name(&args.name)?;
    let client = machine::client(opts)?;
    let owner = client.account().await?;
    let checked = verify::establish(&args.trust).await?;
    let ticket = request(&client, &checked.series, &owner, &args.name).await?;
    writeln!(stdout.lock(), "{}", ticket.as_str()).context("write ticket")
}

async fn request(
    client: &machine::api::Client,
    series: &str,
    owner: &str,
    name: &str,
) -> anyhow::Result<Zeroizing<String>> {
    let audience = write::audience_of(series)?;
    let ticket = Zeroizing::new(client.secret_ticket(series, name).await?.ticket);
    write::check_secret_ticket(&ticket, &audience, owner, name)?;
    Ok(ticket)
}

fn read_ticket(input: impl std::io::Read) -> anyhow::Result<Zeroizing<String>> {
    let mut ticket = Zeroizing::new(String::new());
    input
        .take(write::MAX_TICKET_LEN as u64 + 3)
        .read_to_string(&mut ticket)
        .context("read ticket")?;
    let size = ticket
        .strip_suffix("\r\n")
        .or_else(|| ticket.strip_suffix('\n'))
        .unwrap_or(&ticket)
        .len();
    ticket.truncate(size);
    ensure!(
        size <= write::MAX_TICKET_LEN && size > 0 && ticket.bytes().all(|b| b.is_ascii_graphic()),
        "expected one scoped ticket on stdin"
    );
    Ok(ticket)
}

pub(super) async fn put(args: PutArgs, json: bool) -> anyhow::Result<()> {
    check_name(&args.name)?;
    let owner = args
        .account
        .context("supply --account or TRITON_ACCOUNT_ID")?;
    ensure!(
        write::valid_owner(&owner),
        "expected a lowercase account UUID"
    );
    let stdin = std::io::stdin();
    ensure!(!stdin.is_terminal(), "pipe the scoped ticket to stdin");
    let ticket = read_ticket(stdin.lock())?;
    let checked = verify::establish(&args.trust).await?;
    let writer = Writer::connect(&checked)?;
    write::check_secret_ticket(&ticket, writer.audience(), &owner, &args.name)?;
    let path = args
        .from_file
        .context("supply --from-file with --ticket-stdin")?;
    let value = super::read_value(Some(&path))?;
    writer
        .put(&ticket, &owner, Kind::Secret, &args.name, value)
        .await?;
    let uri = write::uri(&owner, Kind::Secret, &args.name);
    if json {
        super::print_json(&serde_json::json!({
            "name":args.name,"uri":uri,"series":checked.series,"genesis":checked.genesis
        }))?;
    } else {
        println!("stored secret {} at {uri}", args.name);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kbs::write::double::{AUDIENCE, ticket_with};
    use crate::machine::api::mock::{self, OWNER};
    use axum::http::{StatusCode, header::CONTENT_TYPE};
    use axum::{Router, routing::get};
    use clap::Parser as _;
    use serde_json::json;

    #[tokio::test]
    async fn local_read_requires_a_bounded_binary_success() {
        let binary = || [(CONTENT_TYPE, "application/octet-stream")];
        let app = Router::new()
            .route(
                &format!("/cdh/resource/{OWNER}/secret/db"),
                get(async move || (binary(), vec![0u8, 255, 10])),
            )
            .route(
                &format!("/cdh/resource/{OWNER}/secret/large"),
                get(async move || (binary(), vec![0u8; MAX_VALUE + 1])),
            )
            .route(
                &format!("/cdh/resource/{OWNER}/secret/plain"),
                get(async || "private"),
            )
            .route(
                &format!("/cdh/resource/{OWNER}/secret/redirect"),
                get(async || axum::response::Redirect::temporary("db")),
            )
            .fallback(async || (StatusCode::FORBIDDEN, "private"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        assert_eq!(*fetch(port, OWNER, "db").await.unwrap(), [0, 255, 10]);
        for name in ["redirect", "large", "plain", "missing", "../db"] {
            let error = fetch(port, OWNER, name).await.unwrap_err();
            assert!(!format!("{error:#}").contains("private"));
        }
        assert!(fetch(port, "bad/owner", "db").await.is_err());
    }

    #[tokio::test]
    async fn an_api_that_ignores_secret_cannot_delegate_a_broad_ticket() {
        let (client, seen) = mock::serve("registry.ontriton.io").await;
        assert!(request(&client, "a", OWNER, "db").await.is_err());
        assert_eq!(
            seen.lock().unwrap()[0],
            ("kbs-ticket".into(), json!({"series":"a","secret":"db"}))
        );
    }

    #[test]
    fn require_one_account_series_and_secret() {
        let grant = json!({"iss":write::TICKET_ISSUER, "aud":AUDIENCE,"sub":OWNER,"account_id":OWNER,
            "scope":"kbs:put:secret:db","iat":100,"exp":400});
        let check = |v| write::check_secret_ticket(&ticket_with(v), AUDIENCE, OWNER, "db");
        check(grant.clone()).unwrap();
        for (key, value) in [
            ("scope", json!("kbs:write")),
            ("scope", json!("kbs:put:secret:db kbs:write")),
            ("scope", json!("kbs:put:secret:other")),
            ("scope", json!(["kbs:put:secret:db"])),
            ("aud", json!("kbs-b.ontriton.io")),
            ("aud", json!([AUDIENCE, "extra"])),
            ("sub", json!("other")),
            ("account_id", json!("other")),
            ("exp", json!(401)),
            ("iss", json!("private")),
        ] {
            let mut bad = grant.clone();
            bad[key] = value;
            assert!(!format!("{:#}", check(bad).unwrap_err()).contains("private"));
        }
    }

    #[test]
    fn ticket_is_one_bounded_line_and_sensitive_output_requires_a_pipe() {
        assert_eq!(read_ticket(&b"abc\r\n"[..]).unwrap().as_str(), "abc");
        for invalid in [
            "",
            "\n",
            "a b",
            "a\nb",
            &"x".repeat(write::MAX_TICKET_LEN + 1),
        ] {
            assert!(read_ticket(invalid.as_bytes()).is_err());
        }
        assert!(output(false, true).is_err());
        assert!(output(true, false).is_err());
        assert!(output(false, false).is_ok());
        let args = [
            "triton",
            "secret",
            "put",
            "db",
            "--ticket-stdin",
            "--account",
            OWNER,
            "--from-file",
            "db.bin",
        ];
        assert!(crate::Cli::try_parse_from(args).is_ok());
        assert!(crate::Cli::try_parse_from(&args[..7]).is_err());
    }
}
