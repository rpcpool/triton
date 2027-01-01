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
    SplitAliases,
    RetryRetainedGc,
    StoredAliases,
    LegacyPage,
    MixedManifest,
    DuplicateManifest,
    DuplicateTag,
    ConflictingTag,
    InvalidTag,
    DigestAsAlias,
    ForeignAlias,
    OrphanAlias,
    MissingCursor,
    RepeatedCursor,
    BadCursor,
    Foreign,
    FailedList,
    MissingManifest,
    FailedMachines,
    NewMachine,
    NewPinDuringDelete,
    NewIndexDuringDelete,
    NewTagDuringDelete,
    RemovedAlias,
    RestoredAlias,
    RetryGc,
    NewTagDuringPrune,
    Retagged,
    BadDeleteLink,
    FailedGc,
}

type Calls = Arc<Mutex<Vec<String>>>;

fn inventory(
    case: Case,
    uri: &Uri,
    repo: &str,
    digest: &str,
    size: usize,
    calls: &[String],
) -> serde_json::Value {
    let foreign = "11111111-2222-3333-4444-555555555555/team/app";
    let count = |prefix: &str| calls.iter().filter(|c| c.starts_with(prefix)).count();
    let deleted = count("DELETE");
    let alias = |tag: &str| json!({"repository":repo,"digest":digest,"tag":tag});
    let mut first = json!({"repository":repo,"digest":digest,"size":size,
        "uploaded_at":"2026-02-02T00:00:00.000Z"});
    match case {
        Case::MissingCursor => return json!({"manifests":[],"aliases":[]}),
        Case::BadCursor => return json!({"manifests":[],"aliases":[],"cursor":1}),
        _ => {}
    }
    if matches!(case, Case::RepeatedCursor) || uri.query() == Some("limit=100") {
        let aliases = match case {
            Case::SplitAliases
            | Case::RetryRetainedGc
            | Case::DuplicateTag
            | Case::ConflictingTag => vec![alias("stable")],
            _ => vec![],
        };
        return json!({"manifests":[],"aliases":aliases,"cursor":"p+/="});
    }
    if matches!(case, Case::SplitAliases | Case::RetryRetainedGc)
        && uri.query() == Some("limit=100&cursor=last")
    {
        return json!({"manifests":[],"aliases":[alias("beta")],"cursor":null});
    }
    assert_eq!(uri.query(), Some("limit=100&cursor=p%2B%2F%3D"));
    match case {
        Case::SplitAliases | Case::RetryRetainedGc => {
            let mut other = first.clone();
            other["repository"] = json!(format!("{OWNER}/team/z"));
            let mut tag = alias("stable");
            tag["repository"] = other["repository"].clone();
            return json!({"manifests":[other,first],"aliases":[tag],"cursor":"last"});
        }
        Case::LegacyPage => return json!({"manifests":[],"cursor":null}),
        Case::MixedManifest => first["tags"] = json!([]),
        Case::DuplicateManifest => {
            return json!({"manifests":[first,first],"aliases":[],"cursor":null});
        }
        Case::Foreign => first["repository"] = json!(foreign),
        Case::RetryGc if deleted >= 2 => return json!({"manifests":[],"aliases":[],"cursor":null}),
        Case::NewIndexDuringDelete if deleted > 0 => {
            let mut index = first.clone();
            index["digest"] = json!(Digest::of(b"index").to_string());
            let mut tag = alias("new-index");
            tag["digest"] = index["digest"].clone();
            return json!({"manifests":[first,index],"aliases":[tag],"cursor":null});
        }
        Case::NewTagDuringPrune => {
            let mut second = first.clone();
            second["repository"] = json!(format!("{OWNER}/team/z"));
            if deleted == 2 {
                let mut tag = alias("production");
                tag["repository"] = second["repository"].clone();
                return json!({"manifests":[second],"aliases":[tag],"cursor":null});
            }
            return json!({"manifests":[first,second],"aliases":[],"cursor":null});
        }
        _ => {}
    }
    let aliases = match case {
        Case::StoredAliases => vec![
            alias("release+build"),
            alias("sha256:canary"),
            alias("a=b:c"),
            alias(&"t".repeat(255)),
        ],
        Case::ForeignAlias => vec![json!({"repository":foreign,"digest":digest,"tag":"latest"})],
        Case::OrphanAlias => vec![
            json!({"repository":format!("{OWNER}/team/missing"),"digest":digest,"tag":"latest"}),
        ],
        Case::DuplicateTag => vec![alias("stable")],
        Case::ConflictingTag => {
            vec![json!({"repository":repo,"digest":Digest::of(b"new").to_string(),"tag":"stable"})]
        }
        Case::DigestAsAlias => vec![alias(&Digest::of(b"other content").to_string())],
        Case::InvalidTag => vec![alias("a/b")],
        Case::Retagged if count("GET /v2/_manifests") > 2 => vec![alias("latest")],
        Case::NewTagDuringDelete if deleted > 0 => vec![alias("new")],
        Case::RemovedAlias | Case::RestoredAlias if deleted == 1 => vec![alias("latest")],
        Case::RemovedAlias | Case::RestoredAlias => vec![alias("latest"), alias("stable")],
        _ => vec![],
    };
    json!({"manifests":[first],"aliases":aliases,"cursor":null})
}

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
                    if matches!(case,Case::FailedList) {
                        return StatusCode::BAD_GATEWAY.into_response();
                    }
                    let page = inventory(case,&uri,&repo,&digest,raw.len()+2,&calls);
                    Json(page).into_response()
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
                    if matches!(case,Case::RestoredAlias) && count("DELETE") == 2 {
                        let link = format!("<{origin}{p}?last=next>; rel=\"next\"");
                        return (StatusCode::BAD_REQUEST, [(LINK,link)]).into_response();
                    }
                    assert_eq!(uri.query(), Some("last=x%2Fy"));
                    StatusCode::ACCEPTED.into_response()
                }
                (Method::POST,p) if p == format!("/v2/{repo}/gc") || p == format!("/v2/{OWNER}/team/z/gc") => {
                    assert!(uri.query().is_none());
                    Json(json!({"success":!matches!(case, Case::FailedGc) && !(matches!(case,Case::RetryGc | Case::RetryRetainedGc) && count("POST") == 1)})).into_response()
                }
                _ => StatusCode::NOT_FOUND.into_response()
            }
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    // Every exact `GET /v1/machines` below shows that a chosen region does not limit cleanup.
    let client = Client::new(&base, Token::new("test").unwrap())
        .unwrap()
        .with_region(Some("abc".into()));
    let registry = Registry::mock(base.parse().unwrap(), OWNER, &client);
    (client, registry, calls)
}

async fn prune(client: &Client, registry: &Registry) -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    run(client, registry, temp.path(), None).await
}

async fn run(
    client: &Client,
    registry: &Registry,
    root: &std::path::Path,
    name: Option<&str>,
) -> anyhow::Result<()> {
    let mut pending = Pending::open(root, OWNER).await?;
    let snapshot = Snapshot::load(client, registry).await?;
    let images: Vec<_> = snapshot
        .plan(name)?
        .iter()
        .map(|&i| &snapshot.images[i])
        .collect();
    let repositories = pending.plan(&images, name.is_none(), &[]);
    snapshot
        .execute(
            client,
            registry,
            registry,
            &images,
            &mut pending,
            &repositories,
        )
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
        6
    );
    let delete = calls.iter().position(|c| c.starts_with("DELETE")).unwrap();
    assert_eq!(calls[delete - 1], "GET /v1/machines");
    assert!(calls[delete].starts_with(&format!("DELETE /v2/{OWNER}/team/app/manifests/sha256:")));
    assert_eq!(calls[delete + 3], "GET /v1/machines");
    assert_eq!(calls[delete + 4], format!("{}?last=x%2Fy", calls[delete]));
    assert_eq!(calls[delete + 5], format!("POST /v2/{OWNER}/team/app/gc"));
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
    for bad in [
        "key rm demo --legacy --fingerprint 0123456789abcdef",
        "rm demo:v1 --all-repositories",
    ] {
        assert!(
            crate::Cli::try_parse_from(
                ["triton", "machine", "image"]
                    .into_iter()
                    .chain(bad.split_whitespace())
            )
            .is_err()
        );
    }
    for args in [
        "ls --json",
        "rm team/app:latest -y",
        "prune --yes",
        "prune --all-repositories --yes",
        "key rm demo --legacy",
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
    for (case, requests) in [
        (Case::NewPinDuringDelete, 1),
        (Case::NewTagDuringPrune, 2),
        (Case::NewIndexDuringDelete, 1),
        (Case::NewTagDuringDelete, 1),
    ] {
        let (client, registry, calls) = setup(case).await;
        let err = prune(&client, &registry).await.unwrap_err();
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

#[tokio::test]
async fn paged_delete_allows_only_progressive_removal_of_the_targets_aliases() {
    for case in [Case::RemovedAlias, Case::RestoredAlias] {
        let (client, registry, calls) = setup(case).await;
        let temp = tempfile::tempdir().unwrap();
        let result = run(&client, &registry, temp.path(), Some("team/app:stable")).await;
        let calls = calls.lock().unwrap();
        assert_eq!(calls.iter().filter(|c| c.starts_with("DELETE")).count(), 2);
        if matches!(case, Case::RemovedAlias) {
            result.unwrap();
            assert!(calls.last().unwrap().starts_with("POST"));
        } else {
            assert!(format!("{:#}", result.unwrap_err()).contains("image list changed"));
            assert!(calls.iter().all(|c| !c.starts_with("POST")));
        }
    }
}

#[tokio::test]
async fn failed_collection_can_be_retried_after_the_last_manifest_is_gone() {
    let (client, registry, calls) = setup(Case::RetryGc).await;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let err = run(&client, &registry, root, None).await.unwrap_err();
    assert!(err.to_string().contains("cleanup failed"));
    assert!(
        run(&client, &registry, root, Some("team/app:missing"))
            .await
            .is_err()
    );
    run(&client, &registry, root, None).await.unwrap();
    run(&client, &registry, root, None).await.unwrap();
    let calls = calls.lock().unwrap();
    assert_eq!(calls.iter().filter(|c| c.starts_with("DELETE")).count(), 2);
    assert_eq!(calls.iter().filter(|c| c.starts_with("POST")).count(), 2);
}

#[tokio::test]
async fn cleanup_records_are_scoped_to_the_account_and_refuse_foreign_repositories() {
    let other = "11111111-2222-3333-4444-555555555555";
    let temp = tempfile::tempdir().unwrap();
    let mut pending = Pending::open(temp.path(), OWNER).await.unwrap();
    pending.set(&format!("{OWNER}/team/app"), true).unwrap();
    assert!(pending.plan(&[], false, &[]).is_empty());
    drop(pending);
    let foreign = Pending::open(temp.path(), other).await.unwrap();
    assert!(foreign.plan(&[], true, &[]).is_empty());
    let file = temp
        .path()
        .join(DEFAULT_REGISTRY)
        .join(OWNER)
        .join("pending-gc.json");
    std::fs::write(file, json!([format!("{other}/team/app")]).to_string()).unwrap();
    assert!(Pending::open(temp.path(), OWNER).await.is_err());
}

#[tokio::test]
async fn a_failed_journal_write_prevents_deletion() {
    let (client, registry, calls) = setup(Case::Ok).await;
    let temp = tempfile::tempdir().unwrap();
    let mut pending = Pending::open(temp.path(), OWNER).await.unwrap();
    std::fs::create_dir(
        temp.path()
            .join(DEFAULT_REGISTRY)
            .join(OWNER)
            .join("pending-gc.json"),
    )
    .unwrap();
    let snapshot = Snapshot::load(&client, &registry).await.unwrap();
    let images = [&snapshot.images[0]];
    let repos = pending.plan(&images, true, &[]);
    let result = snapshot
        .execute(&client, &registry, &registry, &images, &mut pending, &repos)
        .await;
    assert!(format!("{:#}", result.unwrap_err()).contains("record pending cleanup"));
    assert!(calls.lock().unwrap().iter().all(|c| c.starts_with("GET")));
}

#[tokio::test]
async fn tags_before_and_after_a_digest_join_only_their_own_repository() {
    let (client, registry, calls) = setup(Case::SplitAliases).await;
    let snapshot = Snapshot::load(&client, &registry).await.unwrap();
    assert_eq!(snapshot.images.len(), 2);
    assert_eq!(snapshot.images[0].tags, ["beta", "stable"]);
    assert_eq!(snapshot.images[1].tags, ["stable"]);
    assert!(snapshot.plan(None).unwrap().is_empty());
    assert_eq!(snapshot.plan(Some("team/app:beta")).unwrap(), [0]);
    assert_eq!(snapshot.plan(Some("team/z:stable")).unwrap(), [1]);
    assert!(calls.lock().unwrap().iter().all(|c| c.starts_with("GET")));
}

#[tokio::test]
async fn incomplete_or_mixed_inventory_never_reaches_manifest_fetch_or_deletion() {
    for (case, reason) in [
        (Case::LegacyPage, "missing field `aliases`"),
        (Case::MixedManifest, "unknown field `tags`"),
        (Case::DuplicateManifest, "duplicate manifest"),
        (Case::DuplicateTag, "duplicate tag"),
        (Case::ConflictingTag, "duplicate tag"),
        (Case::InvalidTag, "invalid registry alias"),
        (Case::DigestAsAlias, "invalid registry alias"),
        (Case::ForeignAlias, "another account"),
        (Case::OrphanAlias, "no matching manifest"),
    ] {
        let (client, registry, calls) = setup(case).await;
        let error = prune(&client, &registry).await.unwrap_err();
        assert!(format!("{error:#}").contains(reason), "{case:?}: {error:#}");
        assert!(
            calls
                .lock()
                .unwrap()
                .iter()
                .all(|c| c.starts_with("GET /v2/_manifests"))
        );
    }
}

#[tokio::test]
async fn removal_accepts_the_registry_alias_grammar_but_reserves_exact_digests() {
    let (client, registry, _) = setup(Case::StoredAliases).await;
    let snapshot = Snapshot::load(&client, &registry).await.unwrap();
    assert!(snapshot.plan(None).unwrap().is_empty());
    for tag in ["sha256:canary", "release+build", "a=b:c", &"t".repeat(255)] {
        assert_eq!(
            snapshot.plan(Some(&format!("team/app:{tag}"))).unwrap(),
            [0]
        );
    }
    for port in ["", ":443"] {
        for host in [DEFAULT_REGISTRY, "Registry.OnTriton.io"] {
            let name = format!("{host}{port}/{OWNER}/team/app:a=b:c");
            assert_eq!(snapshot.plan(Some(&name)).unwrap(), [0]);
            let digest = &snapshot.images[0].digest;
            let pinned = format!("{host}{port}/{OWNER}/team/app@{digest}");
            assert_eq!(snapshot.plan(Some(&pinned)).unwrap(), [0]);
        }
    }
    for host in ["foreign.example:443", &format!("{DEFAULT_REGISTRY}:5000")] {
        let name = format!("{host}/{OWNER}/team/app:a=b:c");
        assert!(snapshot.plan(Some(&name)).is_err());
    }
    for bad in [
        "",
        "x/y",
        "x@y",
        "a b",
        ".",
        "+tag",
        &"t".repeat(256),
        &format!("sha256:{}", "b".repeat(64)),
    ] {
        assert!(validate_alias(bad).is_err(), "{bad}");
    }
    assert!(snapshot.plan(Some("team/app@sha256:canary")).is_err());
}

#[test]
fn only_canonical_sha256_references_are_reserved_among_valid_aliases() {
    for suffix in [
        "",
        "bad",
        &"a".repeat(63),
        &"a".repeat(65),
        &"A".repeat(64),
        &"g".repeat(64),
        &"Aa".repeat(32),
    ] {
        validate_alias(&format!("sha256:{suffix}")).unwrap();
    }
    assert!(validate_alias(&format!("sha256:{}", "0a".repeat(32))).is_err());
}

#[tokio::test]
async fn collecting_orphan_blobs_in_retained_repositories_requires_opt_in() {
    let (client, registry, calls) = setup(Case::SplitAliases).await;
    let snapshot = Snapshot::load(&client, &registry).await.unwrap();
    let temp = tempfile::tempdir().unwrap();
    let mut pending = Pending::open(temp.path(), OWNER).await.unwrap();
    assert!(snapshot.plan(None).unwrap().is_empty());
    assert!(pending.plan(&[], true, &[]).is_empty());
    let explicit = pending.plan(&[&snapshot.images[0]], false, &snapshot.images);
    assert_eq!(explicit, BTreeSet::from([format!("{OWNER}/team/app")]));
    let all = pending.plan(&[], true, &snapshot.images);
    snapshot
        .execute(&client, &registry, &registry, &[], &mut pending, &all)
        .await
        .unwrap();
    let calls = calls.lock().unwrap();
    assert!(!calls.iter().any(|c| c.starts_with("DELETE")));
    let cleanups: Vec<_> = calls
        .iter()
        .filter(|c| c.starts_with("POST"))
        .cloned()
        .collect();
    assert_eq!(
        cleanups,
        [
            format!("POST /v2/{OWNER}/team/app/gc"),
            format!("POST /v2/{OWNER}/team/z/gc")
        ]
    );
}

#[tokio::test]
async fn plain_prune_retries_all_retained_repositories_after_first_gc_fails() {
    let (client, registry, calls) = setup(Case::RetryRetainedGc).await;
    let snapshot = Snapshot::load(&client, &registry).await.unwrap();
    let temp = tempfile::tempdir().unwrap();
    let mut pending = Pending::open(temp.path(), OWNER).await.unwrap();
    assert!(snapshot.plan(None).unwrap().is_empty());
    let all = pending.plan(&[], true, &snapshot.images);
    let err = snapshot
        .execute(&client, &registry, &registry, &[], &mut pending, &all)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("cleanup failed"));
    drop(pending);

    run(&client, &registry, temp.path(), None).await.unwrap();
    run(&client, &registry, temp.path(), None).await.unwrap();
    let calls = calls.lock().unwrap();
    assert!(!calls.iter().any(|c| c.starts_with("DELETE")));
    let cleanups: Vec<_> = calls
        .iter()
        .filter(|c| c.starts_with("POST"))
        .cloned()
        .collect();
    assert_eq!(
        cleanups,
        [
            format!("POST /v2/{OWNER}/team/app/gc"),
            format!("POST /v2/{OWNER}/team/app/gc"),
            format!("POST /v2/{OWNER}/team/z/gc")
        ]
    );
}
