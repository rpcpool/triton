use super::*;
use crate::machine::api::mock::{MACHINE, OWNER};
use crate::machine::config::Token;
use axum::http::{Method, StatusCode, Uri, header::LINK};
use axum::response::IntoResponse;
use axum::{Json, Router};
use std::sync::{Arc, Mutex};
use triton_machine_image::Digest;
use triton_machine_image::encrypt::OCI_MANIFEST;

#[derive(Default, Clone, Copy, Debug)]
enum Case {
    #[default]
    Ok,
    MissingCursor,
    RepeatedCursor,
    BadCursor,
    Foreign,
    FailedList,
    MissingManifest,
    FailedMachines,
    NewMachine,
    NewPinDuringDelete,
    NewTagDuringPrune,
    Retagged,
    BadDeleteLink,
    FailedGc,
}

type Calls = Arc<Mutex<Vec<String>>>;

async fn setup(case: Case) -> (Client, Registry, Calls) {
    let calls = Calls::default();
    let log = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let origin = base.clone();
    let app = Router::new().fallback(move |method: Method, uri: Uri| {
        let calls = log.clone();
        let origin = origin.clone();
        async move {
            let mut calls = calls.lock().unwrap();
            calls.push(format!("{method} {uri}"));
            let count = |prefix: &str| calls.iter().filter(|c| c.starts_with(prefix)).count();
            let raw = json!({"schemaVersion":2,"mediaType":OCI_MANIFEST,"layers":[],
                "config":{"digest":Digest::of(b"{}").to_string(),"mediaType":"application/vnd.oci.image.config.v1+json","size":2}}).to_string();
            let digest = Digest::of(raw.as_bytes()).to_string();
            let repo = format!("{OWNER}/team/app");
            let path = format!("/v2/{repo}/manifests/{digest}");
            match (method,uri.path()) {
                (Method::GET,"/v2/_manifests") => {
                    match case {
                        Case::MissingCursor => return Json(json!({"manifests":[]})).into_response(),
                        Case::BadCursor => return Json(json!({"manifests":[],"cursor":1})).into_response(),
                        Case::FailedList => return StatusCode::BAD_GATEWAY.into_response(),
                        _ => {}
                    }
                    if matches!(case, Case::RepeatedCursor) || uri.query() == Some("limit=100") {
                        return Json(json!({"manifests":[],"cursor":"p+/="})).into_response();
                    }
                    assert_eq!(uri.query(), Some("limit=100&cursor=p%2B%2F%3D"));
                    if matches!(case,Case::NewTagDuringPrune) {
                        let first = json!({"repository":repo,"digest":digest,"size":raw.len()+2,"tags":[],"uploaded_at":"2026-02-02T00:00:00.000Z"});
                        let mut second = first.clone();
                        second["repository"] = json!(format!("{OWNER}/team/z"));
                        let manifests = if count("DELETE") == 2 {
                            second["tags"] = json!(["production"]);
                            vec![second]
                        } else {
                            vec![first,second]
                        };
                        return Json(json!({"manifests":manifests,"cursor":null})).into_response();
                    }
                    let repository = if matches!(case, Case::Foreign) { "11111111-2222-3333-4444-555555555555/team/app".to_string() } else { repo };
                    let tags = if matches!(case, Case::Retagged) && count("GET /v2/_manifests") > 2 { vec!["latest"] } else { vec![] };
                    Json(json!({"manifests":[{"repository":repository,"digest":digest,"size":raw.len()+2,"tags":tags,
                        "uploaded_at":"2026-02-02T00:00:00.000Z"}],"cursor":null})).into_response()
                }
                (Method::GET,"/v1/machines") => {
                    if matches!(case,Case::FailedMachines) && count("GET /v1/machines") > 1 {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    if (matches!(case,Case::NewMachine) && count("GET /v1/machines") > 1) || (matches!(case,Case::NewPinDuringDelete) && count("GET /v1/machines") > 2) {
                        return Json(json!([{"id":MACHINE,"owner":OWNER,"name":"old","status":"stopped",
                            "spec":{"image":format!("{DEFAULT_REGISTRY}/{repo}@{digest}"),"vcpus":1,"memory_mb":1024}}])).into_response();
                    }
                    Json(json!([])).into_response()
                }
                (Method::GET,p) if (p == path || p == path.replace("team/app", "team/z")) && !matches!(case,Case::MissingManifest) => raw.into_response(),
                (Method::DELETE,p) if p == path => {
                    if uri.query().is_none() {
                        let target = if matches!(case,Case::BadDeleteLink) { "/v2/other" } else { p };
                        let link = format!("<{origin}{target}?last=x%2Fy>; rel=\"next\"");
                        return (StatusCode::BAD_REQUEST, [(LINK,link)]).into_response();
                    }
                    assert_eq!(uri.query(), Some("last=x%2Fy"));
                    StatusCode::ACCEPTED.into_response()
                }
                (Method::POST,p) if p == format!("/v2/{repo}/gc") => {
                    assert!(uri.query().is_none());
                    Json(json!({"success":!matches!(case, Case::FailedGc)})).into_response()
                }
                _ => StatusCode::NOT_FOUND.into_response()
            }
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = Client::new(&base, Token::new("test").unwrap()).unwrap();
    let registry = Registry::new(base.parse().unwrap(), OWNER, "token".into()).unwrap();
    (client, registry, calls)
}

async fn prune(client: &Client, registry: &Registry) -> anyhow::Result<()> {
    let snapshot = Snapshot::load(client, registry).await?;
    let plan = snapshot.plan(None)?;
    ensure!(plan == [0], "expected one image");
    snapshot
        .execute(client, registry, registry, &[&snapshot.images[0]])
        .await
}

#[tokio::test]
async fn empty_inventory_pages_and_paginated_digest_deletes() {
    let (client, registry, calls) = setup(Case::Ok).await;
    prune(&client, &registry).await.unwrap();
    let calls = calls.lock().unwrap();
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.starts_with("GET /v2/_manifests"))
            .count(),
        4
    );
    let delete = calls.iter().position(|c| c.starts_with("DELETE")).unwrap();
    assert_eq!(calls[delete - 1], "GET /v1/machines");
    assert!(calls[delete].starts_with(&format!("DELETE /v2/{OWNER}/team/app/manifests/sha256:")));
    assert_eq!(calls[delete + 1], "GET /v1/machines");
    assert_eq!(calls[delete + 2], format!("{}?last=x%2Fy", calls[delete]));
    assert_eq!(calls[delete + 3], format!("POST /v2/{OWNER}/team/app/gc"));
}

#[tokio::test]
async fn failed_or_changed_snapshots_cannot_delete() {
    for case in [
        Case::MissingCursor,
        Case::BadCursor,
        Case::RepeatedCursor,
        Case::Foreign,
        Case::FailedList,
        Case::MissingManifest,
        Case::FailedMachines,
        Case::NewMachine,
        Case::Retagged,
    ] {
        let (client, registry, calls) = setup(case).await;
        assert!(prune(&client, &registry).await.is_err(), "{case:?}");
        assert!(
            calls.lock().unwrap().iter().all(|c| c.starts_with("GET ")),
            "{case:?}"
        );
    }
}

#[tokio::test]
async fn unexpected_delete_link_or_gc_failure_stops_cleanup() {
    for case in [Case::BadDeleteLink, Case::FailedGc] {
        let (client, registry, calls) = setup(case).await;
        assert!(prune(&client, &registry).await.is_err());
        if matches!(case, Case::BadDeleteLink) {
            let calls = calls.lock().unwrap();
            assert_eq!(calls.iter().filter(|c| c.starts_with("DELETE")).count(), 1);
            assert!(calls.iter().all(|c| !c.starts_with("POST")));
        }
    }
}

#[tokio::test]
async fn names_require_a_tag_or_digest_and_identify_one_own_manifest() {
    let (client, registry, _) = setup(Case::Ok).await;
    let mut snapshot = Snapshot::load(&client, &registry).await.unwrap();
    snapshot.images[0].tags = vec!["a".into(), "b".into()];
    let digest = &snapshot.images[0].digest;
    for name in [
        "team/app:a".to_owned(),
        format!("{OWNER}/team/app:b"),
        format!("{DEFAULT_REGISTRY}/{OWNER}/team/app@{digest}"),
    ] {
        assert_eq!(snapshot.plan(Some(&name)).unwrap(), [0]);
    }
    for name in [
        "team/app",
        "team/app:c",
        "other/team/app:b",
        "team/app:a@sha256:bad",
    ] {
        assert!(snapshot.plan(Some(name)).is_err());
    }
}

#[test]
fn scripts_need_explicit_confirmation_and_flags_parse() {
    use clap::Parser;
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        assert!(Confirm { yes: false }.ask("delete?").is_err());
    }
    Confirm { yes: true }.ask("delete?").unwrap();
    for args in [
        "ls --json",
        "rm team/app:latest -y",
        "prune --yes",
        "key rm demo --fingerprint 0123456789abcdef --image-key-store file --series b -y",
    ] {
        crate::Cli::try_parse_from(
            ["triton", "machine", "image"]
                .into_iter()
                .chain(args.split_whitespace()),
        )
        .unwrap();
    }
}

#[tokio::test]
async fn a_new_pin_or_tag_stops_remaining_deletes_and_gc() {
    for (case, requests) in [(Case::NewPinDuringDelete, 1), (Case::NewTagDuringPrune, 2)] {
        let (client, registry, calls) = setup(case).await;
        let snapshot = Snapshot::load(&client, &registry).await.unwrap();
        let targets: Vec<_> = snapshot
            .plan(None)
            .unwrap()
            .iter()
            .map(|&i| &snapshot.images[i])
            .collect();
        let err = snapshot
            .execute(&client, &registry, &registry, &targets)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("completed deletions"));
        let calls = calls.lock().unwrap();
        assert_eq!(
            calls.iter().filter(|c| c.starts_with("DELETE")).count(),
            requests
        );
        assert!(!calls.iter().any(|c| c.starts_with("POST")));
    }
}

#[test]
fn a_foreign_registry_or_owner_is_never_a_relative_repository() {
    for name in [
        "registry.ontriton.io/11111111-2222-3333-4444-555555555555/app",
        "11111111-2222-3333-4444-555555555555/app",
        "example.org/app",
    ] {
        let mut image = Image {
            repository: format!("{OWNER}/{name}"),
            digest: Digest::of(b"test").to_string(),
            tags: vec!["latest".into()],
            size: 1,
            uploaded_at: String::new(),
        };
        assert!(!image.matches(&format!("{name}:latest")));
        assert!(image.matches(&format!("{DEFAULT_REGISTRY}/{}:latest", image.repository)));
        image.repository = format!("{OWNER}/{}", "a".repeat(218));
        graph::validate_image(OWNER, &image).unwrap();
        image.repository.push('a');
        assert!(graph::validate_image(OWNER, &image).is_err());
    }
}
