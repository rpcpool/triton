//! Authorize a guest write through the local Confidential Data Hub.

use anyhow::{Context as _, ensure};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{PutArgs, Writer, check_name, verify, write};

pub(super) async fn put(
    args: PutArgs,
    value: Zeroizing<Vec<u8>>,
    json: bool,
) -> anyhow::Result<()> {
    let owner = args
        .account
        .context("supply --account or TRITON_ACCOUNT_ID")?;
    ensure!(
        write::valid_owner(&owner),
        "expected a lowercase account UUID"
    );
    let checked = verify::establish(&args.trust).await?;
    super::require(super::too_old(&checked).as_deref())?;
    let writer = Writer::connect(&checked)?;
    send(&writer, 8006, &owner, &args.name, &value)
        .await
        .map_err(super::hint_unknown)?;
    let uri = format!("kbs:///{owner}/{}/{}", write::OWN_TYPE, args.name);
    if json {
        super::print_json(&serde_json::json!({
            "name":args.name,"uri":uri,"series":checked.series,"genesis":checked.genesis
        }))?;
    } else {
        println!("stored secret {} at {uri}", args.name);
    }
    Ok(())
}

/// Sends the value with a fresh grant, and once more after an answer that leaves it open.
async fn send(
    writer: &Writer,
    port: u16,
    owner: &str,
    name: &str,
    value: &[u8],
) -> anyhow::Result<()> {
    let mut tries = 3;
    // Set once the KBS may have the value. A later error never clears it.
    let mut unsure = false;
    loop {
        let sent = async {
            let proof = proof(port, owner, name, value).await?;
            writer
                .put_attested(owner, name, value.to_vec(), &proof)
                .await
        };
        let Err(e) = sent.await else {
            return Ok(());
        };
        tries -= 1;
        let unknown = e.is::<write::Unconfirmed>() || e.is::<write::UnknownOutcome>();
        if tries == 0 || !(unknown || e.is::<write::Busy>()) {
            return Err(match unsure && !unknown {
                true => e.context(write::UnknownOutcome),
                false => e,
            });
        }
        unsure |= unknown;
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

async fn proof(
    port: u16,
    owner: &str,
    name: &str,
    value: &[u8],
) -> anyhow::Result<Zeroizing<String>> {
    check_name(name)?;
    ensure!(
        write::valid_owner(owner),
        "expected a lowercase account UUID"
    );
    let response = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .build()?
        .get(format!(
            "http://127.0.0.1:{port}/cdh/resource/triton-guest/{owner}/{name}"
        ))
        .send()
        .await
        .context("contact the guest Confidential Data Hub")?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "the Confidential Data Hub refused guest authorization (HTTP {}). A machine can write its own \
         secrets only, and only until a newer version of it takes them over",
        response.status()
    );
    ensure!(
        response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .is_some_and(|v| v == "application/octet-stream"),
        "unexpected response type from the Confidential Data Hub"
    );
    let key =
        Zeroizing::new(crate::kbs::http::read_bounded_as(response, 64, "guest write key").await?);
    ensure!(
        key.len() == 64
            && key
                .iter()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "invalid guest write key"
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(&key)
        .map_err(|_| anyhow::anyhow!("invalid guest write key"))?;
    mac.update(value);
    Ok(Zeroizing::new(format!(
        "{}.{}",
        std::str::from_utf8(&key[..16])?,
        hex::encode(mac.finalize().into_bytes())
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TEST_OWNER as OWNER, serve_host};
    use axum::{
        Router,
        http::{StatusCode, header::CONTENT_TYPE},
        routing::{get, put},
    };

    #[tokio::test]
    async fn guest_write_uses_the_local_grant_and_binds_the_body() {
        let path = format!("/cdh/resource/triton-guest/{OWNER}");
        let bytes = || [(CONTENT_TYPE, "application/octet-stream")];
        let app = Router::new()
            .route(&format!("{path}/db"), get(async move || (bytes(), "ab".repeat(32))))
            .route(&format!("{path}/redirect"), get(async || axum::response::Redirect::temporary("db")))
            .route(&format!("{path}/large"), get(async move || (bytes(), "a".repeat(65))))
            .route(&format!("{path}/invalid"), get(async move || (bytes(), "A".repeat(64))))
            .route(&format!("/triton/v1/resource/{OWNER}/_machine.self/db"), put(async |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                if headers["authorization"] == "Triton-Guest abababababababab.9d2d77f53036f5e5d98803336e72ed2e145e54f650a5955b1b13f321172e7b25" && body.as_ref()==[0u8,255,10] {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::FORBIDDEN
                }
            }))
            .fallback(async || (StatusCode::FORBIDDEN, "private"));
        let host = serve_host(app).await;
        let port: u16 = host.rsplit_once(':').unwrap().1.parse().unwrap();
        let writer = Writer::with_client(
            &format!("http://{host}"),
            reqwest::Client::builder().no_proxy().build().unwrap(),
        );
        let value = vec![0, 255, 10];
        let auth = proof(port, OWNER, "db", &value).await.unwrap();
        writer
            .put_attested(OWNER, "db", value.clone(), &auth)
            .await
            .unwrap();
        let other = proof(port, OWNER, "db", b"other").await.unwrap();
        assert!(
            writer
                .put_attested(OWNER, "db", value.clone(), &other)
                .await
                .is_err()
        );
        for name in ["redirect", "large", "invalid", "missing", "../db"] {
            let err = proof(port, OWNER, name, &value).await.unwrap_err();
            assert!(!format!("{err:#}").contains("private"));
        }
    }
}
