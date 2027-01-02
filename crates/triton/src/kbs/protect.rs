//! The KBS routes of key groups, approvals and secret spaces. A request without a clear answer
//! goes out again unchanged: the KBS answers a request that is already in place with success.

use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use reqwest::{Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::json;
use triton_approval::{GroupId, KeySet, Signed, Space};
use zeroize::Zeroizing;

use super::http;
use super::write::{
    Busy, Kind, MAX_VALUE, Unconfirmed, UnknownOutcome, Writer, resource_path, valid_owner,
};

/// The first KBS release that stores protected secrets, approvals and secret spaces.
pub const FIRST_RELEASE: &str = "kbs-v0.4.0";
const MAX_ANSWER: usize = 1024 * 1024;
/// The pauses between the tries of a request without a clear answer.
#[cfg(not(test))]
pub const PAUSES: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(3),
    Duration::from_secs(5),
];
#[cfg(test)]
pub const PAUSES: [Duration; 3] = [Duration::from_millis(5); 3];

/// The current member record of a key group.
#[derive(Debug, Clone, Deserialize)]
pub struct GroupRecord {
    pub group: String,
    pub change: u32,
    pub keys_hash: String,
}

/// One approval: the group and the HOST_DATA of the Machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub group: String,
    pub host_data: String,
}

/// The current holder record of a secret space.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Holder {
    pub space: String,
    pub number: u32,
    pub host_data: String,
}

/// The move of a space that an approval carries.
#[derive(Debug, Clone, Serialize)]
pub struct Move {
    pub space: String,
    pub number: u32,
    /// The HOST_DATA of the Machine that holds the space now.
    pub holder: String,
}

/// A signed approval of one Machine for one group.
pub struct Approve<'a> {
    pub group: &'a GroupId,
    pub keys: &'a KeySet,
    pub by: &'a Signed,
    pub machine: &'a str,
    pub host_data: &'a str,
    pub handover: Option<&'a Move>,
}

/// The KBS refused to move the space, and it can hold the approval of the new Machine.
#[derive(Debug)]
pub struct NotMoved;

impl std::fmt::Display for NotMoved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the KBS did not move the secrets: another handover came first, or a limit is reached",
        )
    }
}

impl std::error::Error for NotMoved {}

fn texts(keys: &KeySet) -> Vec<&str> {
    keys.iter().map(|k| k.as_str()).collect()
}

fn path(owner: &str, what: &str, rest: &str) -> anyhow::Result<String> {
    ensure!(
        valid_owner(owner),
        "owner {owner:?} is not a valid account ID"
    );
    Ok(format!("/triton/v1/{what}/{owner}{rest}"))
}

impl Writer {
    /// Sends a request until it has a clear answer, and returns its status and body. The last
    /// value is true when an earlier try has no clear answer, so it can still take effect.
    async fn settle(
        &self,
        what: &str,
        send: impl AsyncFn() -> anyhow::Result<Response>,
    ) -> anyhow::Result<(StatusCode, Vec<u8>, bool)> {
        let mut pauses = PAUSES.iter();
        // Set once a try may have changed the KBS; a later answer never clears it.
        let mut unsure = false;
        loop {
            match send().await {
                Ok(resp) => match resp.status() {
                    // A handover that stopped half way has a body, and its approval is stored.
                    StatusCode::SERVICE_UNAVAILABLE => {
                        let body = http::read_bounded(resp, MAX_ANSWER).await;
                        unsure |= match body {
                            Ok(body) => body.starts_with(b"{\"approval\""),
                            Err(_) => true,
                        };
                    }
                    StatusCode::BAD_GATEWAY
                    | StatusCode::GATEWAY_TIMEOUT
                    | StatusCode::REQUEST_TIMEOUT => unsure = true,
                    status => match http::read_bounded(resp, MAX_ANSWER).await {
                        Ok(body) => return Ok((status, body, unsure)),
                        Err(_) => unsure = true,
                    },
                },
                Err(e) if unsure || e.is::<UnknownOutcome>() => unsure = true,
                Err(e) => return Err(e),
            }
            match pauses.next() {
                Some(pause) => tokio::time::sleep(*pause).await,
                None if unsure => {
                    let text = format!("the KBS did not confirm {what}; it may or may not be done");
                    return Err(Unconfirmed(text).into());
                }
                None => {
                    let text = format!("the KBS is busy and did not do {what}; try again");
                    return Err(Busy(text).into());
                }
            }
        }
    }

    async fn change(
        &self,
        method: Method,
        path: &str,
        ticket: &str,
        body: Option<&serde_json::Value>,
        what: &str,
    ) -> anyhow::Result<(StatusCode, Vec<u8>, bool)> {
        let bytes = body.map(|b| Zeroizing::new(b.to_string().into_bytes()));
        self.settle(what, async || {
            self.send(method.clone(), path, ticket, bytes.clone()).await
        })
        .await
    }

    async fn read<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        ticket: &str,
        what: &str,
    ) -> anyhow::Result<T> {
        let resp = self.send(Method::GET, path, ticket, None).await?;
        let body = super::write::check(resp, Method::GET, what).await?;
        serde_json::from_slice(&body).with_context(|| format!("decode {what}"))
    }

    /// The groups of the account that have a member record.
    pub async fn groups(&self, ticket: &str, owner: &str) -> anyhow::Result<Vec<GroupRecord>> {
        #[derive(Deserialize)]
        struct Groups {
            groups: Vec<GroupRecord>,
        }
        let path = path(owner, "group", "")?;
        let list: Groups = self.read(&path, ticket, "the key groups").await?;
        Ok(list.groups)
    }

    pub async fn approvals(&self, ticket: &str, owner: &str) -> anyhow::Result<Vec<Approval>> {
        #[derive(Deserialize)]
        struct Approvals {
            approvals: Vec<Approval>,
        }
        let path = path(owner, "approval", "")?;
        let list: Approvals = self.read(&path, ticket, "the approvals").await?;
        Ok(list.approvals)
    }

    /// The spaces of the account that had a handover.
    pub async fn holders(&self, ticket: &str, owner: &str) -> anyhow::Result<Vec<Holder>> {
        #[derive(Deserialize)]
        struct Holders {
            holders: Vec<Holder>,
        }
        let path = path(owner, "holder", "")?;
        let list: Holders = self.read(&path, ticket, "the holders").await?;
        Ok(list.holders)
    }

    /// Stores the first member record of `group`, whose ID is the start of the hash of `keys`.
    pub async fn start_group(
        &self,
        ticket: &str,
        owner: &str,
        group: &GroupId,
        keys: &KeySet,
    ) -> anyhow::Result<()> {
        let path = path(owner, "group", &format!("/{group}"))?;
        let body = json!({"change": 0, "keys": texts(keys)});
        let what = format!("the start of key group {group}");
        let (status, _, unsure) = self
            .change(Method::PUT, &path, ticket, Some(&body), &what)
            .await?;
        done(status, unsure, &what)
    }

    /// Replaces the keys of `group`.
    #[allow(clippy::too_many_arguments)]
    pub async fn change_group(
        &self,
        ticket: &str,
        owner: &str,
        group: &GroupId,
        change: u32,
        old: &KeySet,
        new: &KeySet,
        signatures: &[Signed],
    ) -> anyhow::Result<()> {
        let path = path(owner, "group", &format!("/{group}"))?;
        let body = json!({
            "change": change, "keys": texts(old), "new_keys": texts(new), "signatures": signatures,
        });
        let what = format!("the change of key group {group}");
        let (status, _, unsure) = self
            .change(Method::PUT, &path, ticket, Some(&body), &what)
            .await?;
        done(status, unsure, &what)
    }

    /// Stores a protected secret with the signature of a group member.
    #[allow(clippy::too_many_arguments)]
    pub async fn put_protected(
        &self,
        ticket: &str,
        owner: &str,
        group: &GroupId,
        name: &str,
        value: Zeroizing<Vec<u8>>,
        keys: &KeySet,
        by: &Signed,
    ) -> anyhow::Result<()> {
        ensure!(value.len() <= MAX_VALUE, "the value is too large");
        let kind = Kind::ProtectedSecret(group.clone()).to_string();
        let path = resource_path(owner, Some((&kind, name)))?;
        let signature = json!({"keys": texts(keys), "by": by}).to_string();
        let what = format!("the store of {kind}/{name}");
        let (status, _, unsure) = self
            .settle(&what, async || {
                self.send_signed(&path, ticket, &signature, value.clone())
                    .await
            })
            .await?;
        done(status, unsure, &what)
    }

    /// Stores an approval. A handover in it takes effect only with [`Writer::hand_over`].
    pub async fn approve(
        &self,
        ticket: &str,
        owner: &str,
        approve: &Approve<'_>,
    ) -> anyhow::Result<()> {
        let (status, _, unsure) = self.send_approval(ticket, owner, approve, None).await?;
        done(
            status,
            unsure,
            &format!("the approval of group {}", approve.group),
        )
    }

    /// Stores the approval and moves the space. `holder_init_data` is the init-data of the
    /// Machine that holds it. After [`Unconfirmed`] the move can still take effect, and after any
    /// other error it cannot.
    pub async fn hand_over(
        &self,
        ticket: &str,
        owner: &str,
        approve: &Approve<'_>,
        holder_init_data: &str,
    ) -> anyhow::Result<()> {
        #[derive(Deserialize)]
        struct Moved {
            holder: bool,
        }
        let (status, body, unsure) = self
            .send_approval(ticket, owner, approve, Some(holder_init_data))
            .await?;
        if status == StatusCode::OK
            && serde_json::from_slice::<Moved>(&body).is_ok_and(|m| m.holder)
        {
            return Ok(());
        }
        if unsure || !status.is_client_error() {
            let text = format!("the KBS did not confirm the handover (last status {status})");
            return Err(Unconfirmed(text).into());
        }
        if status == StatusCode::CONFLICT {
            return Err(NotMoved.into());
        }
        done(status, unsure, "the handover")
    }

    async fn send_approval(
        &self,
        ticket: &str,
        owner: &str,
        a: &Approve<'_>,
        holder_init_data: Option<&str>,
    ) -> anyhow::Result<(StatusCode, Vec<u8>, bool)> {
        let path = path(owner, "approval", &format!("/{}/{}", a.group, a.host_data))?;
        let mut body = json!({"keys": texts(a.keys), "by": a.by, "machine": a.machine});
        if let Some(handover) = a.handover {
            body["handover"] = serde_json::to_value(handover)?;
        }
        if let Some(text) = holder_init_data {
            body["holder_init_data"] = text.into();
        }
        let what = format!("the approval of machine {}", a.machine);
        self.change(Method::PUT, &path, ticket, Some(&body), &what)
            .await
    }

    pub async fn withdraw(
        &self,
        ticket: &str,
        owner: &str,
        approval: &Approval,
    ) -> anyhow::Result<()> {
        let rest = format!("/{}/{}", approval.group, approval.host_data);
        let path = path(owner, "approval", &rest)?;
        let what = "the withdrawal of an approval";
        let (status, _, unsure) = self
            .change(Method::DELETE, &path, ticket, None, what)
            .await?;
        done(status, unsure, what)
    }

    /// Deletes one own secret of a Machine that is going away. False when that Machine does not
    /// hold the space, and then nothing changed.
    pub async fn clean_own(
        &self,
        ticket: &str,
        owner: &str,
        space: &Space,
        host_data: &str,
        name: &str,
    ) -> anyhow::Result<bool> {
        let path = path(owner, "machine", &format!("/{space}/{host_data}/{name}"))?;
        let what = format!("the deletion of own secret {name}");
        let (status, _, unsure) = self
            .change(Method::DELETE, &path, ticket, None, &what)
            .await?;
        if status == StatusCode::CONFLICT {
            return Ok(false);
        }
        done(status, unsure, &what).map(|()| true)
    }
}

/// Turns an answer other than success into an error. With `unsure` an earlier try can still take
/// effect, and the error is [`Unconfirmed`].
fn done(status: StatusCode, unsure: bool, what: &str) -> anyhow::Result<()> {
    let clear = refusal(status, what);
    if clear.is_err() && unsure {
        let text = format!("an earlier try of {what} has no answer and may be done");
        return clear.context(Unconfirmed(text));
    }
    clear
}

fn refusal(status: StatusCode, what: &str) -> anyhow::Result<()> {
    match status {
        s if s.is_success() => Ok(()),
        StatusCode::UNAUTHORIZED => {
            bail!("the KBS refused the ticket for {what}. Run the command again")
        }
        StatusCode::FORBIDDEN => bail!(
            "the KBS refused {what}: the keys of the group changed, or the ticket is for another \
             account. Run `triton key group ls`"
        ),
        StatusCode::CONFLICT => bail!(
            "the KBS refused {what}: another change came first, or the account is at its limit. \
             Run the command again"
        ),
        StatusCode::UNPROCESSABLE_ENTITY => {
            bail!("the KBS refused {what}: the signature or the init-data is not valid")
        }
        s => bail!("{what}: the KBS answered with the unexpected status {s}"),
    }
}

/// The group, approval and holder routes of the writer double. They check signatures and numbers
/// as the contract says.
#[cfg(test)]
pub(crate) mod book {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse as _, Response};
    use axum::routing::{delete, get, put};
    use axum::{Json, Router};
    use serde_json::{Value, json};
    use sha2::{Digest as _, Sha256, Sha384};
    use triton_approval::{Handover, KeySet, Scope, Signed, Statement, verify, verify_change};

    use crate::kbs::write::double::Store;

    pub(crate) const GENESIS: [u8; 64] = [7; 64];

    /// What the routes hold, and each change in the order of arrival.
    #[derive(Default)]
    pub(crate) struct Book {
        pub(crate) groups: BTreeMap<String, (u32, KeySet)>,
        pub(crate) approvals: BTreeSet<(String, String)>,
        pub(crate) holders: BTreeMap<String, (u32, String)>,
        pub(crate) log: Vec<String>,
        /// Answer 500 to each deletion of an own secret.
        pub(crate) fail_clean: bool,
        /// Answer 503 with a partial result to the next handover.
        pub(crate) partial: bool,
        /// Store each handover and answer 502.
        pub(crate) lose: bool,
        /// Answer 502 to each handover and keep its holder record in `late`.
        pub(crate) stall: bool,
        pub(crate) late: Option<(String, (u32, String))>,
        /// Answer 500 to each list of the holders.
        pub(crate) hide_holders: bool,
        /// A handover needs the files of the new machine in this folder.
        pub(crate) files: Option<PathBuf>,
    }

    pub(crate) type Shared = Arc<Mutex<Book>>;
    type Answer = Result<Response, StatusCode>;
    type Ctx = State<(Shared, Store)>;

    fn done() -> Answer {
        Ok(StatusCode::NO_CONTENT.into_response())
    }

    fn keys(v: &Value) -> Result<KeySet, StatusCode> {
        let keys: Vec<String> =
            serde_json::from_value(v.clone()).map_err(|_| StatusCode::BAD_REQUEST)?;
        KeySet::parse(&keys).map_err(|_| StatusCode::BAD_REQUEST)
    }

    fn bytes(hex_text: &str) -> Result<[u8; 32], StatusCode> {
        let mut out = [0; 32];
        hex::decode_to_slice(hex_text, &mut out).map_err(|_| StatusCode::BAD_REQUEST)?;
        Ok(out)
    }

    impl Book {
        fn current(&self, group: &str, keys: &KeySet) -> Result<(), StatusCode> {
            let (_, now) = self.groups.get(group).ok_or(StatusCode::CONFLICT)?;
            (now == keys).then_some(()).ok_or(StatusCode::FORBIDDEN)
        }

        fn holder(&self, space: &str, host_data: &str) -> Option<u32> {
            match self.holders.get(space) {
                Some((number, holder)) => (holder == host_data).then_some(*number),
                None => (host_data[..48] == *space).then_some(0),
            }
        }

        /// The checks of a PUT of a resource with a type that starts with `_`.
        pub(crate) fn check_put(
            &mut self,
            owner: &str,
            kind: &str,
            name: &str,
            h: &HeaderMap,
            value: &[u8],
        ) -> Result<(), StatusCode> {
            let header = h.get("triton-signature");
            if let Some(group) = kind.strip_prefix("_secret.") {
                let header = header.ok_or(StatusCode::FORBIDDEN)?;
                assert!(header.len() <= 2048);
                let v: Value = serde_json::from_slice(header.as_bytes()).unwrap();
                let members = keys(&v["keys"])?;
                self.current(group, &members)?;
                let by: Signed = serde_json::from_value(v["by"].clone()).unwrap();
                let scope = Scope {
                    genesis: &GENESIS,
                    account: owner,
                };
                let hash = Sha384::digest(value).into();
                let statement =
                    Statement::store(scope, &group.parse().unwrap(), name, &hash).unwrap();
                verify(&statement, &members, &by).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
            } else if header.is_some() {
                return Err(StatusCode::BAD_REQUEST);
            }
            if let Some(group) = kind.strip_prefix("_image-key.") {
                self.groups.get(group).ok_or(StatusCode::CONFLICT)?;
            }
            self.log.push(format!("put {kind}/{name}"));
            Ok(())
        }
    }

    async fn put_group(
        State((book, _)): Ctx,
        Path((owner, group)): Path<(String, String)>,
        Json(v): Json<Value>,
    ) -> Answer {
        let mut book = book.lock().unwrap();
        let old = keys(&v["keys"])?;
        if v["change"] == 0 {
            if old.group_id().as_str() != group {
                return Err(StatusCode::BAD_REQUEST);
            }
            book.log.push(format!("start {group}"));
            book.groups.entry(group).or_insert((0, old));
            return done();
        }
        book.current(&group, &old)?;
        let change = book.groups[&group].0 + 1;
        if v["change"] != change {
            return Err(StatusCode::CONFLICT);
        }
        let new = keys(&v["new_keys"])?;
        let signed: Vec<Signed> = serde_json::from_value(v["signatures"].clone()).unwrap();
        let scope = Scope {
            genesis: &GENESIS,
            account: &owner,
        };
        verify_change(scope, &group.parse().unwrap(), change, &old, &new, &signed)
            .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
        book.log.push(format!("change {group}"));
        book.groups.insert(group, (change, new));
        done()
    }

    async fn put_approval(
        State((book, _)): Ctx,
        Path((owner, group, host_data)): Path<(String, String, String)>,
        Json(v): Json<Value>,
    ) -> Answer {
        let mut book = book.lock().unwrap();
        let members = keys(&v["keys"])?;
        book.current(&group, &members)?;
        let scope = Scope {
            genesis: &GENESIS,
            account: &owner,
        };
        let text = |v: &Value| v.as_str().unwrap().to_owned();
        let (machine, hash) = (text(&v["machine"]), bytes(&host_data)?);
        let moved = v.get("handover").map(|m| {
            let number = m["number"].as_u64().unwrap() as u32;
            (text(&m["space"]), number, text(&m["holder"]))
        });
        let statement = match &moved {
            None => Statement::approval(scope, &machine, &hash),
            Some((space, number, holder)) => {
                let handover = Handover {
                    space: &space.parse().unwrap(),
                    number: *number,
                    holder_sha256: &bytes(holder)?,
                };
                Statement::handover(scope, &machine, &hash, handover)
            }
        };
        let by: Signed = serde_json::from_value(v["by"].clone()).unwrap();
        verify(&statement.unwrap(), &members, &by).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
        let approval = (group.clone(), host_data.clone());
        let Some(init) = v.get("holder_init_data") else {
            book.approvals.insert(approval);
            book.log.push(format!("approve {machine}"));
            return done();
        };
        let (space, number, holder) = moved.ok_or(StatusCode::BAD_REQUEST)?;
        if let Some(files) = &book.files {
            let saved = files.join(&machine).join("host-data.hex");
            assert_eq!(std::fs::read_to_string(saved).unwrap().trim(), host_data);
        }
        if book.holders.get(&space) != Some(&(number, host_data.clone())) {
            if book.holder(&space, &holder).map(|n| n + 1) != Some(number) {
                return Err(StatusCode::CONFLICT);
            }
            let init = crate::machine::initdata::check(init.as_str().unwrap()).unwrap();
            let toml: toml::Table = init.toml.parse().unwrap();
            assert_eq!(hex::encode(Sha256::digest(&init.toml)), holder);
            assert_eq!(toml["data"]["triton.group"].as_str(), Some(group.as_str()));
        }
        book.approvals.insert(approval);
        if std::mem::take(&mut book.partial) {
            let body = json!({"approval": "stored", "holder": "unchanged"});
            return Ok((StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response());
        }
        if book.stall {
            book.late = Some((space, (number, host_data)));
            return Err(StatusCode::BAD_GATEWAY);
        }
        book.holders.insert(space, (number, host_data));
        book.log.push(format!("hand over to {machine}"));
        if book.lose {
            return Err(StatusCode::BAD_GATEWAY);
        }
        Ok(Json(json!({"holder": true})).into_response())
    }

    async fn clean(
        State((book, store)): Ctx,
        Path((owner, space, host_data, name)): Path<(String, String, String, String)>,
    ) -> Answer {
        let mut book = book.lock().unwrap();
        if book.fail_clean {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        book.holder(&space, &host_data)
            .ok_or(StatusCode::CONFLICT)?;
        let key = (owner, format!("_machine.{space}"), name.clone());
        store.lock().unwrap().remove(&key);
        book.log.push(format!("clean {name}"));
        done()
    }

    pub(crate) fn routes(book: Shared, store: Store) -> Router {
        Router::new()
            .route(
                "/triton/v1/group/{owner}",
                get(|State((book, _)): Ctx| async move {
                    let book = book.lock().unwrap();
                    let groups = book.groups.iter().map(|(g, (change, keys))| {
                        json!({"group": g, "change": change, "keys_hash": keys.hash()})
                    });
                    Json(json!({"groups": groups.collect::<Vec<_>>()}))
                }),
            )
            .route("/triton/v1/group/{owner}/{group}", put(put_group))
            .route(
                "/triton/v1/approval/{owner}",
                get(|State((book, _)): Ctx| async move {
                    let book = book.lock().unwrap();
                    let all = book.approvals.iter();
                    let all = all.map(|(g, h)| json!({"group": g, "host_data": h}));
                    Json(json!({"approvals": all.collect::<Vec<_>>()}))
                }),
            )
            .route(
                "/triton/v1/approval/{owner}/{group}/{host_data}",
                put(put_approval).delete(
                    |State((book, _)): Ctx,
                     Path((_, g, h)): Path<(String, String, String)>| async move {
                        let mut book = book.lock().unwrap();
                        book.approvals.remove(&(g, h));
                        book.log.push("withdraw".into());
                        StatusCode::NO_CONTENT
                    },
                ),
            )
            .route(
                "/triton/v1/holder/{owner}",
                get(|State((book, _)): Ctx| async move {
                    let book = book.lock().unwrap();
                    if book.hide_holders {
                        return Err(StatusCode::INTERNAL_SERVER_ERROR);
                    }
                    let all = book.holders.iter().map(|(s, (number, h))| {
                        json!({"space": s, "number": number, "host_data": h})
                    });
                    Ok(Json(json!({"holders": all.collect::<Vec<_>>()})))
                }),
            )
            .route(
                "/triton/v1/machine/{owner}/{space}/{host_data}/{name}",
                delete(clean),
            )
            .with_state((book, store))
    }
}
