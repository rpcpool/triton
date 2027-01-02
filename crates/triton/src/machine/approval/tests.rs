//! Create, handover and delete against doubles of the API and the KBS with one common log.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as Url, State};
use axum::http::{StatusCode, Uri};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser as _;
use serde_json::{Value, json};
use triton_approval::KeySet;

use super::*;
use crate::kbs::protect::book::{self, GENESIS};
use crate::kbs::write::double;
use crate::key::device::software::Software;
use crate::machine::accept::tests::Script;
use crate::machine::api::mock::OWNER;
use crate::machine::create::{self, Created};
use crate::machine::template;

const KBS: &str = "https://kbs-a.ontriton.io";
const CERT: &str = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";

#[derive(Default)]
struct Api {
    machines: BTreeMap<String, Value>,
    /// Refuse each create with "name taken".
    refuse: bool,
    /// Accept the next create and lose the answer.
    lose: bool,
    /// Answer 502 to the next create and make nothing.
    down: bool,
    /// The type under which a stopping machine stores one last secret.
    late: Option<String>,
}

struct World {
    client: Client,
    api: Arc<Mutex<Api>>,
    book: book::Shared,
    store: double::Store,
    image: String,
    kbs: String,
    files: tempfile::TempDir,
}

type Ctx = (Arc<Mutex<Api>>, book::Shared, double::Store);

async fn create(
    State((api, book, _)): State<Ctx>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut api = api.lock().unwrap();
    let id = body["id"].as_str().unwrap().to_owned();
    book.lock().unwrap().log.push(format!("create {id}"));
    if std::mem::take(&mut api.down) {
        return (StatusCode::BAD_GATEWAY, Json(Value::Null));
    }
    if api.refuse {
        let error = json!({"error": "taken", "code": "name_taken", "id_reusable": true});
        return (StatusCode::CONFLICT, Json(error));
    }
    let init = initdata::check(body["init_data"].as_str().unwrap()).unwrap();
    let machine = json!({
        "id": id, "owner": OWNER, "status": "pending", "name": body["name"], "region": body["region"],
        "init_data": body["init_data"], "init_data_sha256": init.host_data_hex(),
        "spec": {"image": body["image"], "vcpus": 1, "memory_mb": 1024},
    });
    api.machines.insert(id, machine.clone());
    match std::mem::take(&mut api.lose) {
        true => (StatusCode::BAD_GATEWAY, Json(Value::Null)),
        false => (StatusCode::CREATED, Json(machine)),
    }
}

async fn stop_machine(State((api, _, store)): State<Ctx>, Url(id): Url<String>) -> Json<Value> {
    let mut api = api.lock().unwrap();
    if let Some(kind) = api.late.take() {
        let name = (OWNER.to_owned(), kind, "late".to_owned());
        store.lock().unwrap().insert(name, b"v".to_vec());
    }
    let machine = api.machines.get_mut(&id).unwrap();
    machine["status"] = "stopped".into();
    Json(machine.clone())
}

async fn world() -> World {
    let (writer, store, faults) = double::faulty_writer().await;
    let api = Arc::new(Mutex::new(Api::default()));
    let files = tempfile::tempdir().unwrap();
    faults.book.lock().unwrap().files = Some(files.path().to_owned());
    let manifest = json!({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json", "size": 2,
            "digest": triton_machine_image::Digest::of(b"{}").to_string(),
        },
        "layers": [],
    });
    let manifest = manifest.to_string();
    let digest = triton_machine_image::Digest::of(manifest.as_bytes()).to_string();
    let app = Router::new()
        .route(
            "/v1/machines",
            post(create).get(|State((api, ..)): State<Ctx>| async move {
                Json(
                    api.lock()
                        .unwrap()
                        .machines
                        .values()
                        .cloned()
                        .collect::<Vec<_>>(),
                )
            }),
        )
        .route(
            "/v1/machines/{id}",
            get(
                |State((api, ..)): State<Ctx>, Url(id): Url<String>, uri: Uri| async move {
                    let found = api.lock().unwrap().machines.get(&id).cloned();
                    let region = uri.query().and_then(|q| q.strip_prefix("region="));
                    let found = found.filter(|m| region.is_none_or(|r| m["region"] == r));
                    found.map(Json).ok_or(StatusCode::NOT_FOUND)
                },
            )
            .delete(
                |State((api, book, _)): State<Ctx>, Url(id): Url<String>| async move {
                    book.lock().unwrap().log.push(format!("delete {id}"));
                    api.lock().unwrap().machines.remove(&id);
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .route("/v1/machines/{id}/stop", post(stop_machine))
        .route(
            "/v1/pod-template",
            get(|| async {
                let served = template::tests::served();
                Json(json!({"template": served.template, "placeholders": served.placeholders}))
            }),
        )
        .route(
            "/v1/account",
            get(|| async { Json(json!({"owner": OWNER, "regions": ["ams"]})) }),
        )
        .route(
            "/v1/kbs/ticket",
            post(|| async {
                Json(json!({"ticket": double::ticket(OWNER), "expires_at": 1_900_000_000}))
            }),
        )
        .route(
            "/v2/team/app/manifests/{digest}",
            get(move || async move { manifest }),
        )
        .with_state((api.clone(), faults.book.clone(), store.clone()));
    let address = crate::test_support::serve_host(app).await;
    let token = crate::machine::config::Token::new("tok-1").unwrap();
    World {
        client: Client::new(&format!("http://{address}"), token)
            .unwrap()
            .with_region(Some("ams".into())),
        api,
        book: faults.book,
        store,
        image: format!("{address}/team/app@{digest}"),
        kbs: writer.base().to_owned(),
        files,
    }
}

impl World {
    fn session(&self) -> Session {
        Session {
            owner: OWNER.into(),
            url: KBS.into(),
            series: double::SERIES.into(),
            genesis: hex::encode(GENESIS),
            ticket: double::ticket(OWNER).into(),
            writer: crate::kbs::write::Writer::with_client(&self.kbs, reqwest::Client::new()),
            too_old: None,
        }
    }

    /// Puts a name in the KBS as its writer or a machine does.
    fn hold(&self, kind: &str, name: &str) {
        let key = (OWNER.to_owned(), kind.to_owned(), name.to_owned());
        self.store.lock().unwrap().insert(key, b"v".to_vec());
    }

    fn holds(&self, kind: &str, name: &str) -> bool {
        let key = (OWNER.to_owned(), kind.to_owned(), name.to_owned());
        self.store.lock().unwrap().contains_key(&key)
    }

    async fn create(&self, desk: &mut Desk, flags: &[&str]) -> anyhow::Result<Created> {
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: create::Args,
        }
        let args = [&["t", "--image", self.image.as_str()], flags].concat();
        let args = Cli::try_parse_from(args).unwrap().args;
        let mut term = Script {
            interactive: true,
            answer: "y\n",
            ..Script::default()
        };
        let site = create::Site {
            registry: "registry.example".into(),
            tokens: kbs::default_registry_origin().unwrap(),
            machines: self.files.path().to_owned(),
        };
        let opened = kbs::Opened {
            kbs: kbs::Kbs::new(KBS, CERT.into(), false).unwrap(),
            session: Some(self.session()),
        };
        let render = create::tests::Fixed;
        create::run_in(
            &self.client,
            args,
            &mut term,
            &render,
            &site,
            Some(opened),
            desk,
        )
        .await
    }

    async fn delete(&self, id: &str) -> anyhow::Result<()> {
        let open = async |_| Ok(self.session());
        delete(&self.client, self.files.path(), id, |_| Ok(true), open).await
    }

    fn take_log(&self) -> Vec<String> {
        std::mem::take(&mut self.book.lock().unwrap().log)
    }

    /// Each file of the machines on this computer with its bytes.
    fn saved(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        for dir in std::fs::read_dir(self.files.path()).unwrap() {
            for file in std::fs::read_dir(dir.unwrap().path()).unwrap() {
                let path = file.unwrap().path();
                files.insert(path.clone(), std::fs::read(path).unwrap());
            }
        }
        files
    }
}

fn group_of(desk: &Desk) -> KeySet {
    let keys: Vec<&str> = desk.ring.entries.iter().map(|e| e.key.as_str()).collect();
    KeySet::parse(&keys).unwrap()
}

/// The type of the own secrets of a first version.
fn own_kind(host_data: &str) -> String {
    format!("_machine.{}", &host_data[..48])
}

#[tokio::test]
async fn the_approval_is_stored_before_the_create_and_a_refused_touch_sends_nothing() {
    let w = world().await;
    let mut desk = Desk::software(&[1, 2]);
    let keys = group_of(&desk);
    let kind = format!("_secret.{}", keys.group_id());
    let started = (0, keys.clone());
    w.book
        .lock()
        .unwrap()
        .groups
        .insert(keys.group_id().to_string(), started);
    w.hold(&kind, "db");

    desk.device = Box::new(Software {
        refuse: true,
        ..Software::default()
    });
    let err = w
        .create(&mut desk, &["--secret", "db"])
        .await
        .err()
        .unwrap();
    assert!(format!("{err:#}").contains("gave no signature"), "{err:#}");
    assert!(w.take_log().is_empty());
    assert!(w.book.lock().unwrap().approvals.is_empty());

    desk.device = Box::new(Software::default());
    let made = w.create(&mut desk, &["--secret", "db"]).await.unwrap();
    let id = &made.machine.id;
    assert_eq!(
        w.take_log(),
        [format!("approve {id}"), format!("create {id}")]
    );
    let init = initdata::check(made.machine.init_data.as_deref().unwrap()).unwrap();
    assert!(init.toml.contains(&format!("{kind}/db")), "{}", init.toml);

    // A lost answer is settled by a read of the machine.
    w.api.lock().unwrap().lose = true;
    w.create(&mut desk, &["--secret", "db"]).await.unwrap();
    assert_eq!(w.take_log().len(), 2);

    // A refused create gives its approval back.
    w.api.lock().unwrap().refuse = true;
    assert!(w.create(&mut desk, &["--secret", "db"]).await.is_err());
    assert_eq!(w.take_log().last().unwrap(), "withdraw");
    assert_eq!(w.book.lock().unwrap().approvals.len(), 2);

    // The API can still act on a request without an answer, so the approval stays.
    w.api.lock().unwrap().down = true;
    assert!(w.create(&mut desk, &["--secret", "db"]).await.is_err());
    assert_eq!(w.book.lock().unwrap().approvals.len(), 3);
}

#[tokio::test]
async fn a_replaced_machine_hands_its_secrets_over() {
    let w = world().await;
    let mut desk = Desk::software(&[1]);
    let old = w.create(&mut desk, &[]).await.unwrap();
    let own = own_kind(&old.host_data);
    let old = old.machine.id;
    assert!(w.take_log()[0].starts_with("start "));

    // The machine stores its only secret while it stops. The first answer is a partial one.
    w.api.lock().unwrap().late = Some(own.clone());
    w.book.lock().unwrap().partial = true;
    w.api.lock().unwrap().refuse = true;
    let err = w
        .create(&mut desk, &["--replace", &old])
        .await
        .err()
        .unwrap();
    let log = w.take_log();
    let new = log[0].strip_prefix("hand over to ").unwrap().to_owned();
    assert_eq!(log[1..], [format!("create {new}")]);
    assert!(
        format!("{err:#}").contains(&format!("--replace {new}")),
        "{err:#}"
    );
    let files = w.saved();
    assert!(files.contains_key(&w.files.path().join(&new).join(store::INIT_DATA)));

    // The API never knew the refused machine, and its local files are enough to go on.
    w.api.lock().unwrap().refuse = false;
    let third = w.create(&mut desk, &["--replace", &new]).await.unwrap();
    let saved = w.saved();
    assert!(
        files
            .iter()
            .all(|(path, bytes)| saved.get(path) == Some(bytes))
    );
    let id = &third.machine.id;
    assert_eq!(
        w.take_log(),
        [format!("hand over to {id}"), format!("create {id}")]
    );
    let holders = w.book.lock().unwrap().holders.clone();
    assert_eq!(
        holders[&own["_machine.".len()..]],
        (2, third.host_data.clone())
    );

    // A handover to the holder itself stops before it stops the machine.
    let trust = TrustArgs {
        series: None,
        url: None,
        measurements: None,
    };
    let (from, to) = (id.clone(), id.clone());
    let args = HandoverArgs {
        id: from,
        to,
        trust,
    };
    let same = handover(
        &w.client,
        &mut w.session(),
        &mut desk,
        w.files.path(),
        &args,
    )
    .await;
    let err = same.unwrap_err().to_string();
    assert!(err.contains("nothing to hand over"), "{err}");
    assert!(w.take_log().is_empty());
    assert_eq!(w.api.lock().unwrap().machines[id]["status"], "pending");

    // The old machine holds nothing any more, so its deletion keeps the secret.
    let err = w
        .create(&mut desk, &["--replace", &old])
        .await
        .err()
        .unwrap();
    assert!(
        format!("{err:#}").contains(&format!("Machine {id} holds them")),
        "{err:#}"
    );
    w.delete(&old).await.unwrap();
    assert!(w.holds(&own, "late"));
    w.delete(id).await.unwrap();
    assert!(!w.holds(&own, "late"));
}

#[tokio::test]
async fn a_handover_with_a_lost_answer_is_settled_by_the_holder_record() {
    let w = world().await;
    let mut desk = Desk::software(&[1]);
    let old = w.create(&mut desk, &[]).await.unwrap();
    w.hold(&own_kind(&old.host_data), "db");
    w.book.lock().unwrap().lose = true;
    let new = w.create(&mut desk, &["--replace", &old.machine.id]).await;
    let new = new.unwrap().machine.id;

    // Nobody knows the holder, so the new machine keeps its approval.
    let hide = |hide| w.book.lock().unwrap().hide_holders = hide;
    let mut s = w.session();
    let old = Version::load(w.files.path(), &w.client, &new, OWNER).await;
    let groups = Groups::read(&s, &desk.ring).await.unwrap();
    let take = Take::plan(&s, w.files.path(), &groups, old.unwrap().unwrap()).await;
    let take = take.unwrap();
    let approval = (take.group.id.to_string(), "aa".to_owned());
    w.book.lock().unwrap().approvals.insert(approval.clone());
    desk.device = Box::new(Software {
        answer: "y",
        ..Software::default()
    });
    hide(true);
    let refused = || anyhow::Error::from(NotMoved);
    let err = read_back(&w.client, &mut s, &take, "1", "aa", refused()).await;
    let err = err.unwrap_err();
    offer_withdrawal(&s, &mut desk, &err, "aa", &[]).await;
    let err = format!("{:#}", next_step(err, Some(&new), "go on".into()));
    assert!(err.contains("Machine 1 can hold them"), "{err}");
    assert!(!err.contains("machine start"), "{err}");
    assert!(w.book.lock().unwrap().approvals.contains(&approval));

    hide(false);
    let err = read_back(&w.client, &mut s, &take, "1", "aa", refused()).await;
    let err = err.unwrap_err();
    // An approval from before the handover stays.
    let before = [Approval {
        group: approval.0.clone(),
        host_data: "aa".into(),
    }];
    offer_withdrawal(&s, &mut desk, &err, "aa", &before).await;
    assert!(w.book.lock().unwrap().approvals.contains(&approval));
    offer_withdrawal(&s, &mut desk, &err, "aa", &[]).await;
    assert!(!w.book.lock().unwrap().approvals.contains(&approval));
    let err = format!("{:#}", next_step(err, Some(&new), "go on".into()));
    assert!(err.contains(&format!("machine start {new}")), "{err}");

    // The old machine holds the secrets in every read, and then the handover takes effect.
    w.book.lock().unwrap().lose = false;
    w.book.lock().unwrap().stall = true;
    let err = w.create(&mut desk, &["--replace", &new]).await;
    let err = format!("{:#}", err.err().unwrap());
    let (space, record) = w.book.lock().unwrap().late.take().unwrap();
    let third = store::hosts(w.files.path()).unwrap()[&record.1].clone();
    assert!(err.contains(&format!("--replace {third}")), "{err}");
    assert!(!err.contains("machine start"), "{err}");
    let approval = (approval.0, record.1.clone());
    assert!(w.book.lock().unwrap().approvals.contains(&approval));
    w.book.lock().unwrap().stall = false;
    w.book.lock().unwrap().holders.insert(space, record);
    w.create(&mut desk, &["--replace", &third]).await.unwrap();
}

#[tokio::test]
async fn init_data_from_the_api_alone_is_not_trusted() {
    let w = world().await;
    let mut desk = Desk::software(&[1]);
    let old = w.create(&mut desk, &[]).await.unwrap();
    w.hold(&own_kind(&old.host_data), "db");
    w.take_log();
    std::fs::remove_dir_all(w.files.path().join(&old.machine.id)).unwrap();
    let err = w.create(&mut desk, &["--replace", &old.machine.id]).await;
    let err = format!("{:#}", err.err().unwrap());
    assert!(err.contains("cannot be trusted"), "{err}");
    assert!(w.take_log().is_empty());
    assert_eq!(
        w.api.lock().unwrap().machines[&old.machine.id]["status"],
        "pending"
    );
}

#[tokio::test]
async fn a_signed_create_refuses_a_tag_before_anything_changes() {
    let mut w = world().await;
    let mut desk = Desk::software(&[1]);
    let (name, _) = w.image.split_once('@').unwrap();
    w.image = format!("{name}:latest");
    // Nothing is signed here, so the tag is fine.
    let old = w.create(&mut desk, &[]).await.unwrap();
    w.hold(&own_kind(&old.host_data), "db");
    w.take_log();
    let old = old.machine.id;
    let err = w.create(&mut desk, &["--replace", &old]).await;
    let err = format!("{:#}", err.err().unwrap());
    assert!(err.contains("--image needs the digest"), "{err}");
    assert!(w.take_log().is_empty());
    assert_eq!(w.api.lock().unwrap().machines[&old]["status"], "pending");
}

#[tokio::test]
async fn a_failed_kbs_cleanup_keeps_the_machine() {
    let w = world().await;
    let mut desk = Desk::software(&[1]);
    let made = w.create(&mut desk, &[]).await.unwrap();
    let (id, own) = (made.machine.id, own_kind(&made.host_data));
    w.hold(&own, "db");
    w.book.lock().unwrap().fail_clean = true;
    let err = format!("{:#}", w.delete(&id).await.unwrap_err());
    assert!(err.contains("not deleted"), "{err}");
    assert!(w.api.lock().unwrap().machines.contains_key(&id));
    w.book.lock().unwrap().fail_clean = false;
    w.take_log();
    w.delete(&id).await.unwrap();
    assert_eq!(
        w.take_log(),
        ["clean db".to_owned(), format!("delete {id}")]
    );
}

#[tokio::test]
async fn a_delete_in_another_region_changes_nothing() {
    let w = world().await;
    let mut desk = Desk::software(&[1]);
    let made = w.create(&mut desk, &[]).await.unwrap();
    let (id, own) = (made.machine.id, own_kind(&made.host_data));
    w.hold(&own, "db");
    let approval = ("aa".to_owned(), made.host_data.clone());
    w.book.lock().unwrap().approvals.insert(approval.clone());
    w.take_log();
    // The local files name the chosen region, and the machine runs in another one.
    let other = Some("abc");
    let dir = store::dir(w.files.path(), &id, other).unwrap();
    std::fs::rename(&made.dir, dir).unwrap();
    let client = w.client.clone().with_region(other.map(Into::into));
    let open = async |_| Ok(w.session());
    let deleted = delete(&client, w.files.path(), &id, |_| Ok(true), open).await;
    let err = format!("{:#}", deleted.unwrap_err());
    assert!(err.contains("is in region ams, not abc"), "{err}");
    assert!(w.take_log().is_empty());
    assert!(w.holds(&own, "db"));
    assert!(w.book.lock().unwrap().approvals.contains(&approval));
    assert!(w.api.lock().unwrap().machines.contains_key(&id));
}

#[tokio::test]
async fn a_secret_name_finds_one_form_or_fails() {
    let w = world().await;
    let desk = Desk::software(&[1]);
    let (known, unknown) = (group_of(&desk), group_of(&Desk::software(&[9])));
    for keys in [&known, &unknown] {
        let id = keys.group_id().to_string();
        w.book.lock().unwrap().groups.insert(id, (0, keys.clone()));
    }
    let kind = |keys: &KeySet| format!("_secret.{}", keys.group_id());
    let (ours, theirs) = (kind(&known), kind(&unknown));
    w.hold(&ours, "ours");
    w.hold(&theirs, "theirs");
    w.hold("secret", "plain");
    for kind in [&ours, "secret"] {
        w.hold(kind, "both");
    }
    let s = w.session();
    let find = async |name: &str| {
        let found = find_secrets(Some(&s), &desk.ring, &[name.to_owned()]).await;
        found.map(|(_, found)| format!("{}/{}", found[0].0, found[0].1))
    };
    assert_eq!(find("ours").await.unwrap(), format!("{ours}/ours"));
    for name in ["plain", "nothing"] {
        assert_eq!(find(name).await.unwrap(), format!("secret/{name}"));
    }
    let err = find("both").await.unwrap_err().to_string();
    assert!(err.contains(&format!("--secret {ours}/both")), "{err}");
    let err = find("theirs").await.unwrap_err().to_string();
    assert!(err.contains("triton key import"), "{err}");
    let full = format!("{ours}/both");
    assert_eq!(find(&full).await.unwrap(), full);
    // The full name never falls back to the unprotected form.
    assert!(find(&format!("{ours}/plain")).await.is_err());
}
