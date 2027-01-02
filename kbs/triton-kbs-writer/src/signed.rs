//! What a customer signs besides a protected secret: the approval of a Machine, the handover of
//! its own secrets to another version, and the change of the keys in a group.

use std::collections::BTreeSet;
use std::io::Read as _;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use triton_approval::{GroupId, Handover, KeySet, Signed, Space, Statement};

use crate::api::{
    App, Refused, Resource, admit, audit, authorize, busy, check_members, delete_by_ticket, finish,
    read_body, to_the_end, too_large, unknown,
};
use crate::records::{
    Condition, MARK, Record, Stored, approval_type, group_type, holder_type, host_data_ok,
};
use crate::ticket::{Role, owner_ok};
use crate::trustee::StoreError;

/// The most approvals, the most groups and the most spaces with a record in one account.
pub const MAX_RECORDS: usize = 1000;
/// The largest JSON body without the init-data of the holder.
const MAX_JSON: usize = 4096;
/// The longest init-data of the holder, as base64 text and unpacked.
const MAX_INIT_DATA: usize = 240 * 1024;
const MAX_UNPACKED: u64 = 4 * 1024 * 1024;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/triton/v1/approval/{owner}", get(approvals))
        .route(
            "/triton/v1/approval/{owner}/{group}/{host_data}",
            put(approve).delete(withdraw),
        )
        .route("/triton/v1/holder/{owner}", get(holders))
        .route("/triton/v1/group/{owner}", get(groups))
        .route("/triton/v1/group/{owner}/{group}", put(change_keys))
}

/// The body of an approval. The stored approval is this without `holder_init_data`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    keys: Vec<String>,
    by: Signed,
    machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handover: Option<Move>,
    #[serde(default, skip_serializing)]
    holder_init_data: Option<String>,
}

/// The handover `number` of `space` from the Machine `holder`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Move {
    space: String,
    number: u32,
    holder: String,
}

/// The body of a key change. Change 0 stores the first member record and has `keys` alone.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyChange {
    change: u32,
    keys: Vec<String>,
    #[serde(default, deserialize_with = "not_null")]
    new_keys: Option<Vec<String>>,
    #[serde(default, deserialize_with = "not_null")]
    signatures: Option<Vec<Signed>>,
}

/// A field that may be absent and is never null.
fn not_null<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    field: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(field).map(Some)
}

fn bad(why: &str) -> Refused {
    Refused::say(StatusCode::BAD_REQUEST, why)
}

fn conflict(why: &str) -> Refused {
    Refused::say(StatusCode::CONFLICT, why)
}

/// The HOST_DATA bytes of a text in lowercase hex.
fn host_data(text: &str) -> Option<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(text, &mut bytes).ok()?;
    host_data_ok(text).then_some(bytes)
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, Refused> {
    serde_json::from_slice(body).map_err(|_| bad("the body is not valid"))
}

async fn approve(
    State(app): State<Arc<App>>,
    names: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Ok(Path((owner, group, new))) = names else {
        return unknown("approve");
    };
    let (Ok(group), Some(new_bytes)) = (group.parse::<GroupId>(), host_data(&new)) else {
        return unknown("approve");
    };
    if !owner_ok(&owner) {
        return unknown("approve");
    }
    let resource = Resource::record(&owner, approval_type(&group), new);
    change(
        app,
        headers,
        "approve",
        resource,
        body,
        async move |app, resource, body| {
            let approval: Approval = match parse(&body) {
                Ok(approval) => approval,
                Err(refused) => return ("approve", Err(refused)),
            };
            let op = match approval.holder_init_data {
                None if body.len() > MAX_JSON => {
                    return ("approve", Err(bad("the body is too long")));
                }
                None => "approve",
                Some(_) => "handover",
            };
            (
                op,
                store_approval(&app, &resource, &group, &new_bytes, approval).await,
            )
        },
    )
    .await
}

/// Stores the approval `resource` of the Machine `new`. With the init-data of the holder, it then
/// makes this Machine the holder of the space.
async fn store_approval(
    app: &App,
    resource: &Resource,
    group: &GroupId,
    new: &[u8; 32],
    mut approval: Approval,
) -> Result<Response, Refused> {
    let init_data = approval.holder_init_data.take();
    let keys = KeySet::parse(&approval.keys)?;
    let handover = match &approval.handover {
        None => None,
        Some(Move {
            space,
            number,
            holder,
        }) => {
            let space: Space = space.parse()?;
            let holder = host_data(holder).ok_or_else(|| bad("the holder is not valid"))?;
            Some((space, *number, holder))
        }
    };
    let scope = app.scope(&resource.owner);
    let statement = match &handover {
        None => Statement::approval(scope, &approval.machine, new)?,
        Some((space, number, holder_sha256)) => {
            let (number, holder_sha256) = (*number, holder_sha256);
            let handover = Handover {
                space,
                number,
                holder_sha256,
            };
            Statement::handover(scope, &approval.machine, new, handover)?
        }
    };
    let stored = app.stored(&resource.owner).await?;
    let members = check_members(&stored, group, &keys)?;
    triton_approval::verify(&statement, &keys, &approval.by)?;
    let known = stored
        .approvals
        .iter()
        .any(|(g, h)| g == group && *h == resource.tag);
    if !known && stored.approvals.len() >= MAX_RECORDS {
        return Err(conflict("the account has too many approvals"));
    }
    let value = serde_json::to_vec(&approval).expect("JSON");
    let Some(init_data) = init_data else {
        app.put(resource, value, Some(&members)).await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    let Some((space, number, holder)) = handover else {
        return Err(bad("an init-data of a holder without a handover"));
    };
    let record = Record {
        number,
        hash: resource.tag.clone(),
    };
    let records = stored.holders.get(&space).cloned().unwrap_or_default();
    if records.last() != Some(&record) {
        check_handover(&stored, &space, number, &holder)?;
        check_init_data(&init_data, &holder, group, &resource.owner)?;
    }
    // The approval comes first. If the record fails, the same request finishes the work.
    app.put(resource, value, Some(&members)).await?;
    let advanced = advance(app, &resource.owner, holder_type(&space), &records, &record).await;
    advanced.map_err(|e| {
        let refused = Refused::from(e);
        let holder = match refused.status() {
            StatusCode::BAD_GATEWAY => "unknown",
            _ => "unchanged",
        };
        refused.json(json!({ "approval": "stored", "holder": holder }))
    })?;
    Ok(Json(json!({ "holder": true })).into_response())
}

/// Requires that the handover `number` is the next one and comes from the current holder.
fn check_handover(
    stored: &Stored,
    space: &Space,
    number: u32,
    holder: &[u8; 32],
) -> Result<(), Refused> {
    let current = stored.holders.get(space).and_then(BTreeSet::last);
    if number != current.map_or(0, |record| record.number) + 1 {
        return Err(conflict("the number of the handover is not the next one"));
    }
    if stored.held(space, &hex::encode(holder)).is_none() {
        return Err(conflict("another machine holds the secrets"));
    }
    if current.is_none() {
        let kind = format!("_machine.{space}");
        if !stored.list.resources.iter().any(|name| name.kind == kind) {
            return Err(conflict("the machine has no secrets to hand over"));
        }
        if stored.holders.len() >= MAX_RECORDS {
            return Err(conflict("the account has too many handed over machines"));
        }
    }
    Ok(())
}

/// Requires that the init-data is the one of the holder and names this group and this account.
fn check_init_data(
    text: &str,
    holder: &[u8; 32],
    group: &GroupId,
    owner: &str,
) -> Result<(), Refused> {
    let unfit = |why: &str| Refused::say(StatusCode::UNPROCESSABLE_ENTITY, why);
    let packed = (text.len() <= MAX_INIT_DATA).then(|| STANDARD.decode(text));
    let Some(Ok(packed)) = packed else {
        return Err(bad("the init-data is not valid"));
    };
    let mut init_data = Vec::new();
    let mut unpack = flate2::read::GzDecoder::new(&packed[..]).take(MAX_UNPACKED + 1);
    let read = unpack.read_to_end(&mut init_data);
    if read.is_err() || init_data.len() as u64 > MAX_UNPACKED {
        return Err(bad("the init-data is not valid"));
    }
    if Sha256::digest(&init_data)[..] != holder[..] {
        return Err(unfit("the init-data is not the one of the holder"));
    }
    let parsed: Option<toml::Table> = std::str::from_utf8(&init_data)
        .ok()
        .and_then(|text| text.parse().ok());
    let data = parsed.as_ref().and_then(|table| table.get("data"));
    let field = |name: &str| data.and_then(|data| data.get(name)?.as_str());
    if field("triton.group") != Some(group.as_str()) || field("triton.owner") != Some(owner) {
        return Err(unfit("the init-data names another key group or account"));
    }
    Ok(())
}

async fn withdraw(
    State(app): State<Arc<App>>,
    names: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((owner, group, host_data))) = names else {
        return unknown("withdraw");
    };
    let Ok(group) = group.parse::<GroupId>() else {
        return unknown("withdraw");
    };
    if !owner_ok(&owner) || !host_data_ok(&host_data) {
        return unknown("withdraw");
    }
    let resource = Resource::record(&owner, approval_type(&group), host_data);
    delete_by_ticket(app, headers, "withdraw", resource, Role::Customer, None).await
}

async fn change_keys(
    State(app): State<Arc<App>>,
    names: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Ok(Path((owner, group))) = names else {
        return unknown("key-change");
    };
    let Some(group) = group.parse::<GroupId>().ok().filter(|_| owner_ok(&owner)) else {
        return unknown("key-change");
    };
    let resource = Resource::record(&owner, group_type(&group), "-".into());
    change(
        app,
        headers,
        "key-change",
        resource,
        body,
        async move |app, resource, body| {
            (
                "key-change",
                store_members(&app, &resource, &group, &body).await,
            )
        },
    )
    .await
}

/// Stores the next member record of `group`, whose type is the one of `resource`.
async fn store_members(
    app: &App,
    resource: &Resource,
    group: &GroupId,
    body: &[u8],
) -> Result<Response, Refused> {
    if body.len() > MAX_JSON {
        return Err(bad("the body is too long"));
    }
    let KeyChange {
        change,
        keys,
        new_keys,
        signatures,
    } = parse(body)?;
    let keys = KeySet::parse(&keys)?;
    let signed = match (change, new_keys, signatures) {
        (0, None, None) => None,
        (1.., Some(new), Some(signatures)) => Some((KeySet::parse(&new)?, signatures)),
        _ => return Err(bad("the body does not fit the change")),
    };
    if signed.is_none() && keys.group_id() != *group {
        return Err(bad("the keys are not the first keys of the group"));
    }
    let hash = signed.as_ref().map_or(&keys, |(new, _)| new).hash();
    let record = Record {
        number: change,
        hash,
    };
    let stored = app.stored(&resource.owner).await?;
    let records = stored.groups.get(group).cloned().unwrap_or_default();
    let current = records.last();
    match &signed {
        // The same request again. It is stored once more, and it changes nothing.
        _ if current == Some(&record) => {}
        None if current.is_some() => return Err(conflict("the group has a member record")),
        None if stored.groups.len() >= MAX_RECORDS => {
            return Err(conflict("the account has too many key groups"));
        }
        None => {}
        Some((new, signatures)) => {
            if current.is_some_and(|current| current.number + 1 != change) {
                return Err(conflict("the number of the change is not the next one"));
            }
            check_members(&stored, group, &keys)?;
            let scope = app.scope(&resource.owner);
            triton_approval::verify_change(scope, group, change, &keys, new, signatures)?;
        }
    }
    advance(
        app,
        &resource.owner,
        resource.kind.clone(),
        &records,
        &record,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Makes `new` the current record of the type `kind`, whose records are `known`, and deletes the
/// older ones. The current record itself is stored once more, because its sync can have failed.
async fn advance(
    app: &App,
    owner: &str,
    kind: String,
    known: &BTreeSet<Record>,
    new: &Record,
) -> Result<(), StoreError> {
    let condition = Condition::on(kind.clone(), known.last());
    let record = |r: &Record| Resource::record(owner, kind.clone(), r.tag());
    app.put(&record(new), MARK, Some(&condition)).await?;
    for old in known.iter().filter(|old| *old != new) {
        // An older record that stays counts nothing, and the next change deletes it.
        let _ = app.delete(&record(old), None).await;
    }
    Ok(())
}

/// Runs a signed change with a ticket: reads its body, does it to the end and logs it. The change
/// gives the operation for the audit line.
async fn change<F>(
    app: Arc<App>,
    headers: HeaderMap,
    op: &'static str,
    resource: Resource,
    body: Body,
    run: impl FnOnce(Arc<App>, Resource, axum::body::Bytes) -> F + Send + 'static,
) -> Response
where
    F: Future<Output = (&'static str, Result<Response, Refused>)> + Send + 'static,
{
    let jti = match authorize(&app, &headers, &resource.owner, Role::Customer) {
        Ok(ticket) => ticket.jti,
        Err(denied) => return denied.respond(op, &resource.owner, Some(&resource)),
    };
    let Some(permit) = admit(&app) else {
        return busy(op, &resource, &jti);
    };
    let Some(body) = read_body(&headers, body).await else {
        return too_large(op, &resource, &jti);
    };
    let size = body.len();
    to_the_end(permit, async move {
        let (op, done) = run(app, resource.clone(), body).await;
        finish(op, &resource, size, &jti, done)
    })
    .await
}

/// Answers `{"<name>":[…]}` with one row for each entry that `rows` takes from the account.
async fn show(
    app: Arc<App>,
    owner: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    name: &str,
    rows: impl FnOnce(Stored) -> Vec<serde_json::Value>,
) -> Response {
    let Some(owner) = owner.ok().map(|Path(o)| o).filter(|o| owner_ok(o)) else {
        return unknown("list");
    };
    let jti = match authorize(&app, &headers, &owner, Role::Customer) {
        Ok(ticket) => ticket.jti,
        Err(denied) => return denied.respond("list", &owner, None),
    };
    match app.trustee.names(&owner, None, (app.clock)()).await {
        Ok(stored) => {
            let rows = rows(stored);
            audit("list", &owner, None, rows.len(), &jti, None, StatusCode::OK);
            Json(json!({ name: rows })).into_response()
        }
        Err(e) => {
            let s = StatusCode::BAD_GATEWAY;
            audit("list", &owner, None, 0, &jti, Some(&e), s);
            s.into_response()
        }
    }
}

type Owner = Result<Path<String>, PathRejection>;

async fn approvals(State(app): State<Arc<App>>, owner: Owner, headers: HeaderMap) -> Response {
    show(app, owner, headers, "approvals", |stored| {
        let row = |(group, host_data): &(GroupId, String)| {
            json!({ "group": group.as_str(), "host_data": host_data })
        };
        stored.approvals.iter().map(row).collect()
    })
    .await
}

async fn holders(State(app): State<Arc<App>>, owner: Owner, headers: HeaderMap) -> Response {
    show(app, owner, headers, "holders", |stored| {
        let current = |(space, records): (&Space, &BTreeSet<Record>)| {
            let Record { number, hash } = records.last()?;
            Some(json!({ "space": space.as_str(), "number": number, "host_data": hash }))
        };
        stored.holders.iter().filter_map(current).collect()
    })
    .await
}

async fn groups(State(app): State<Arc<App>>, owner: Owner, headers: HeaderMap) -> Response {
    show(app, owner, headers, "groups", |stored| {
        let current = |(group, records): (&GroupId, &BTreeSet<Record>)| {
            let Record { number, hash } = records.last()?;
            Some(json!({ "group": group.as_str(), "change": number, "keys_hash": hash }))
        };
        stored.groups.iter().filter_map(current).collect()
    })
    .await
}
