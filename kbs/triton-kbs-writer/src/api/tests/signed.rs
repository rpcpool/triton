//! What needs a signature of the customer: protected secrets, approvals, key changes and handovers.

use triton_approval::Handover;

use super::*;
use crate::signed::MAX_RECORDS;
use crate::testing::{CustomerKey, init_data};

const SCOPE: Scope<'static> = Scope {
    genesis: &GENESIS,
    account: TEST_OWNER,
};
const MACHINE: &str = "0123456789abcdef";

fn keys(of: &[&CustomerKey]) -> Vec<String> {
    of.iter().map(|k| k.text()).collect()
}

fn set(of: &[&CustomerKey]) -> KeySet {
    KeySet::parse(&keys(of)).unwrap()
}

fn bytes(host_data: &str) -> [u8; 32] {
    hex::decode(host_data).unwrap().try_into().unwrap()
}

/// A handover of the space of `first` from `holder` to `new`.
struct Step<'a> {
    first: &'a str,
    number: u32,
    holder: &'a (String, String),
    new: &'a str,
}

impl Step<'_> {
    fn path(&self, group: &GroupId) -> String {
        format!("/triton/v1/approval/{TEST_OWNER}/{group}/{}", self.new)
    }

    fn body(&self, key: &CustomerKey, with_init_data: bool) -> Vec<u8> {
        let space: Space = self.first[..48].parse().unwrap();
        let handover = Handover {
            space: &space,
            number: self.number,
            holder_sha256: &bytes(&self.holder.1),
        };
        let statement = Statement::handover(SCOPE, MACHINE, &bytes(self.new), handover).unwrap();
        let mut body = serde_json::json!({
            "keys": [key.text()],
            "by": key.sign(&statement),
            "machine": MACHINE,
            "handover": {"space": space.as_str(), "number": self.number, "holder": self.holder.1},
        });
        if with_init_data {
            body["holder_init_data"] = self.holder.0.as_str().into();
        }
        serde_json::to_vec(&body).unwrap()
    }
}

impl Harness {
    async fn ticket(&self, method: &str, path: &str, body: &[u8]) -> Answer {
        call(self.writer, method, path, Some(&bearer(TEST_OWNER)), body).await
    }

    /// Stores the first member record of a group with these keys.
    async fn group(&self, of: &[&CustomerKey]) -> GroupId {
        let group = set(of).group_id();
        let body = serde_json::json!({"change": 0, "keys": keys(of)}).to_string();
        let path = format!("/triton/v1/group/{TEST_OWNER}/{group}");
        let a = self.ticket("PUT", &path, body.as_bytes()).await;
        assert_eq!(a.status, 204);
        group
    }

    async fn change_keys(
        &self,
        group: &GroupId,
        change: u32,
        (old, new): (&[&CustomerKey], &[&CustomerKey]),
        by: &[&CustomerKey],
    ) -> u16 {
        let statement = Statement::key_change(SCOPE, group, change, &set(old), &set(new)).unwrap();
        let signatures: Vec<_> = by.iter().map(|k| k.sign(&statement)).collect();
        let body = serde_json::json!({
            "change": change, "keys": keys(old), "new_keys": keys(new), "signatures": signatures,
        });
        let path = format!("/triton/v1/group/{TEST_OWNER}/{group}");
        let a = self.ticket("PUT", &path, body.to_string().as_bytes()).await;
        a.status
    }

    /// Stores a protected secret, signed for `signed` by `by`.
    async fn protect(
        &self,
        group: &GroupId,
        members: &[&CustomerKey],
        by: &CustomerKey,
        (signed, value): (&[u8], &[u8]),
    ) -> u16 {
        let hash = Sha384::digest(signed).into();
        let statement = Statement::store(SCOPE, group, "db", &hash).unwrap();
        let header = serde_json::json!({"keys": keys(members), "by": by.sign(&statement)});
        let p = path(TEST_OWNER, &format!("_secret.{group}"), "db");
        let head = format!(
            "triton-signature: {header}\r\nContent-Length: {}",
            value.len()
        );
        raw_put(self.writer, &p, &bearer(TEST_OWNER), &head, value).await
    }

    async fn hand_over(&self, group: &GroupId, key: &CustomerKey, step: &Step<'_>) -> Answer {
        self.ticket("PUT", &step.path(group), &step.body(key, true))
            .await
    }

    fn names_of(&self, kind: &str) -> Vec<String> {
        let prefix = format!("{TEST_OWNER}/{kind}");
        let stored = self.stored();
        stored
            .keys()
            .filter(|n| n.starts_with(&prefix))
            .cloned()
            .collect()
    }
}

#[tokio::test]
async fn a_protected_secret_needs_a_signature_of_a_current_member() {
    let h = harness().await;
    let [a, b] = [1, 2].map(CustomerKey::new);
    let group = set(&[&a]).group_id();
    let good = (&b"value"[..], &b"value"[..]);
    assert_eq!(h.protect(&group, &[&a], &a, good).await, 409, "no record");
    let image_key = path(TEST_OWNER, &format!("_image-key.{group}"), "app.00");
    assert_eq!(h.ticket("PUT", &image_key, b"k").await.status, 409);
    assert_eq!(h.group(&[&a]).await, group);

    let p = path(TEST_OWNER, &format!("_secret.{group}"), "db");
    assert_eq!(h.ticket("PUT", &p, b"value").await.status, 403, "a ticket");
    let other = (&b"value"[..], &b"other"[..]);
    assert_eq!(h.protect(&group, &[&a], &a, other).await, 422, "the value");
    assert_eq!(h.protect(&group, &[&a], &b, good).await, 422, "the signer");
    assert_eq!(h.protect(&group, &[&b], &b, good).await, 403, "the keys");
    assert!(h.names_of("_secret").is_empty());
    assert_eq!(h.protect(&group, &[&a], &a, good).await, 204);
    assert_eq!(h.names_of("_secret").len(), 1);
    // A ticket alone stores a protected image key, once the group exists.
    assert_eq!(h.ticket("PUT", &image_key, b"k").await.status, 204);

    // A removed key signs nothing, and its old requests are refused.
    assert_eq!(
        h.change_keys(&group, 1, (&[&a], &[&b]), &[&a, &b]).await,
        204
    );
    assert_eq!(h.protect(&group, &[&a], &a, good).await, 403, "removed");
    assert_eq!(h.protect(&group, &[&b], &a, good).await, 422, "removed");
    assert_eq!(h.protect(&group, &[&b], &b, good).await, 204);
    h.check_calls();
}

/// A key change between the check and the write makes the condition of the write false.
#[tokio::test]
async fn a_late_store_of_a_removed_key_does_not_commit() {
    let h = harness().await;
    let [a, b] = [1, 2].map(CustomerKey::new);
    let group = h.group(&[&a]).await;
    h.fake().holds = true;
    let good = (&b"value"[..], &b"value"[..]);
    let change = async {
        while h.fake().arrived < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let mut fake = h.fake();
        let record = format!("{TEST_OWNER}/_group.{group}/00000001.{}", set(&[&b]).hash());
        fake.store.insert(record, vec![1]);
        fake.holds = false;
    };
    let members = [&a];
    let ((), late) = tokio::join!(change, h.protect(&group, &members, &a, good));
    assert_eq!(late, 409);
    assert!(h.names_of("_secret").is_empty());
}

/// A ticket cannot store, replace or delete an approval or a record through any route.
#[tokio::test]
async fn a_ticket_writes_no_approval_and_no_record() {
    let h = harness().await;
    let a = CustomerKey::new(1);
    let group = h.group(&[&a]).await;
    let (host_data, space) = machine(0x11);
    let hash = set(&[&a]).hash();
    let before = h.stored();
    for (kind, tag) in [
        (format!("_approval.{group}"), host_data.clone()),
        (format!("_approval.{group}"), "a".into()),
        (format!("_group.{group}"), format!("00000000.{hash}")),
        (format!("_group.{group}"), "a".into()),
        (format!("_holder.{space}"), format!("00000001.{host_data}")),
        (format!("_holder.{space}"), "a".into()),
    ] {
        for method in ["PUT", "DELETE"] {
            let p = path(TEST_OWNER, &kind, &tag);
            assert_eq!(h.ticket(method, &p, b"1").await.status, 404, "{p}");
        }
    }
    // An approval needs a signature for exactly this Machine.
    let other = Statement::approval(SCOPE, MACHINE, &[0x22; 32]).unwrap();
    let p = format!("/triton/v1/approval/{TEST_OWNER}/{group}/{host_data}");
    let mut body = serde_json::json!({
        "keys": keys(&[&a]), "by": a.sign(&other), "machine": MACHINE,
    });
    let refused = h.ticket("PUT", &p, body.to_string().as_bytes()).await;
    assert_eq!(refused.status, 422);
    // A first record with other keys, and one over an existing record.
    let b = CustomerKey::new(2);
    let first = serde_json::json!({"change": 0, "keys": keys(&[&b])}).to_string();
    let p_group = format!("/triton/v1/group/{TEST_OWNER}/{group}");
    assert_eq!(
        h.ticket("PUT", &p_group, first.as_bytes()).await.status,
        400
    );
    // Record 0 has no other field, not even a null one.
    for field in ["new_keys", "signatures"] {
        let mut first = serde_json::json!({"change": 0, "keys": keys(&[&a])});
        first[field] = serde_json::Value::Null;
        let refused = h
            .ticket("PUT", &p_group, first.to_string().as_bytes())
            .await;
        assert_eq!(refused.status, 400, "{field}");
    }
    assert_eq!(h.change_keys(&group, 1, (&[&a], &[&b]), &[&b]).await, 422);
    assert_eq!(h.stored(), before);

    let statement = Statement::approval(SCOPE, MACHINE, &bytes(&host_data)).unwrap();
    body["by"] = serde_json::to_value(a.sign(&statement)).unwrap();
    let body = body.to_string();
    assert_eq!(h.ticket("PUT", &p, body.as_bytes()).await.status, 204);
    let list = format!("/triton/v1/approval/{TEST_OWNER}");
    let want = format!(r#"{{"approvals":[{{"group":"{group}","host_data":"{host_data}"}}]}}"#);
    assert_eq!(h.ticket("GET", &list, b"").await.body, want);
    assert_eq!(h.list(TEST_OWNER).await.body, listed(&[]));
    // A ticket withdraws it.
    assert_eq!(h.ticket("DELETE", &p, b"").await.status, 204);
    assert_eq!(h.stored(), before);
}

/// At the limit no new group starts, and each old one can still change its keys.
#[tokio::test]
async fn a_key_change_works_at_the_limit_and_never_twice() {
    let h = harness().await;
    let [a, b, c] = [1, 2, 3].map(CustomerKey::new);
    let group = h.group(&[&a]).await;
    for i in 1..MAX_RECORDS {
        let name = format!("{TEST_OWNER}/_group.{i:048x}/00000000.{}", "a".repeat(96));
        h.fake().store.insert(name, vec![1]);
    }
    let first = serde_json::json!({"change": 0, "keys": keys(&[&b])}).to_string();
    let new = format!("/triton/v1/group/{TEST_OWNER}/{}", set(&[&b]).group_id());
    assert_eq!(h.ticket("PUT", &new, first.as_bytes()).await.status, 409);

    // Each added key signs too.
    let both: &[&CustomerKey] = &[&a, &b];
    assert_eq!(h.change_keys(&group, 1, (&[&a], both), &[&a]).await, 422);
    for again in 0..2 {
        let status = h.change_keys(&group, 1, (&[&a], both), &[&a, &b]).await;
        assert_eq!(status, 204, "{again}");
    }
    assert_eq!(h.change_keys(&group, 2, (both, &[&a]), &[&b]).await, 204);
    // The members are the first ones again, and the first change stays used.
    assert_eq!(
        h.change_keys(&group, 1, (&[&a], both), &[&a, &b]).await,
        409
    );
    assert_eq!(
        h.change_keys(&group, 4, (&[&a], &[&c]), &[&a, &c]).await,
        409
    );
    let record = format!("{TEST_OWNER}/_group.{group}/00000002.{}", set(&[&a]).hash());
    assert_eq!(h.names_of(&format!("_group.{group}")), [record]);
}

#[tokio::test]
async fn a_handover_locks_the_old_machine_out() {
    let h = harness().await;
    let a = CustomerKey::new(1);
    let group = h.group(&[&a]).await;
    let old = init_data(group.as_str(), TEST_OWNER, "old");
    let new = init_data(group.as_str(), TEST_OWNER, "new");
    let space = old.1[..48].to_owned();
    let step = Step {
        first: &old.1,
        number: 1,
        holder: &old,
        new: &new.1,
    };
    assert_eq!(h.hand_over(&group, &a, &step).await.status, 409, "empty");
    assert!(h.names_of("_approval").is_empty());

    assert_eq!(h.put_own(&new.1, &space, "db", b"early").await, 409);
    assert_eq!(h.put_own(&old.1, &space, "db", b"old").await, 204);
    // The init-data must be the one of the holder, and name this group and this account.
    let other = init_data(group.as_str(), OTHER_OWNER, "old");
    let wrong = (other.0, old.1.clone());
    let unfit = Step {
        holder: &wrong,
        ..step
    };
    assert_eq!(h.hand_over(&group, &a, &unfit).await.status, 422);
    let foreign = init_data(
        set(&[&CustomerKey::new(2)]).group_id().as_str(),
        TEST_OWNER,
        "old",
    );
    let own = foreign.1[..48].to_owned();
    assert_eq!(h.put_own(&foreign.1, &own, "db", b"x").await, 204);
    let unfit = Step {
        first: &foreign.1,
        holder: &foreign,
        ..step
    };
    assert_eq!(h.hand_over(&group, &a, &unfit).await.status, 422);
    assert!(h.names_of("_approval").is_empty());

    // The record fails after the approval. The answer says so, and the old machine still holds.
    for (status, want, holder) in [
        (503, 503, "unchanged"),
        (412, 409, "unchanged"),
        (500, 502, "unknown"),
    ] {
        h.fake().holder_answers = Some(StatusCode::from_u16(status).unwrap());
        let a = h.hand_over(&group, &a, &step).await;
        let body = format!(r#"{{"approval":"stored","holder":"{holder}"}}"#);
        assert_eq!((a.status, a.body), (want, body));
    }
    h.fake().holder_answers = None;
    assert_eq!(h.names_of("_approval").len(), 1);
    assert_eq!(h.put_own(&old.1, &space, "db", b"old").await, 204);

    // A PUT of the old machine is on its way while the record lands.
    let late = async {
        h.fake().holds = true;
        h.put_own(&old.1, &space, "db", b"late").await
    };
    let arrived = h.fake().arrived;
    let record = format!("{TEST_OWNER}/_holder.{space}/00000001.{}", new.1);
    let lands = async {
        while h.fake().arrived == arrived {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let mut fake = h.fake();
        fake.store.insert(record.clone(), vec![1]);
        fake.holds = false;
    };
    let (late, ()) = tokio::join!(late, lands);
    assert_eq!(late, 409);
    // The stored approval and the record give the same answer to the same request.
    let again = h.hand_over(&group, &a, &step).await;
    assert_eq!(
        (again.status, again.body.as_str()),
        (200, r#"{"holder":true}"#)
    );
    let name = format!("{TEST_OWNER}/_machine.{space}/db");
    assert_eq!(h.stored()[&name], b"old");

    assert_eq!(h.put_own(&old.1, &space, "db", b"old").await, 409);
    assert_eq!(h.put_own(&new.1, &space, "db", b"new").await, 204);
    // The cleanup of the old machine erases nothing of the new one.
    let clean = |host_data: &str| format!("/triton/v1/machine/{TEST_OWNER}/{space}/{host_data}/db");
    assert_eq!(h.ticket("DELETE", &clean(&old.1), b"").await.status, 409);
    assert_eq!(h.stored()[&name], b"new");

    // Back to the old machine, and then the first handover is used for ever.
    let back = Step {
        number: 2,
        holder: &new,
        new: &old.1,
        ..step
    };
    assert_eq!(h.hand_over(&group, &a, &back).await.status, 200);
    assert_eq!(h.hand_over(&group, &a, &step).await.status, 409);
    let holders = format!("/triton/v1/holder/{TEST_OWNER}");
    let want = format!(
        r#"{{"holders":[{{"host_data":"{}","number":2,"space":"{space}"}}]}}"#,
        old.1
    );
    assert_eq!(h.ticket("GET", &holders, b"").await.body, want);
    assert_eq!(h.names_of("_holder").len(), 1);
    assert_eq!(h.ticket("DELETE", &clean(&new.1), b"").await.status, 409);
    for _ in 0..2 {
        assert_eq!(h.ticket("DELETE", &clean(&old.1), b"").await.status, 204);
    }
    assert!(!h.stored().contains_key(&name));
    h.check_calls();
}

/// A handover without the init-data of the holder approves the new machine and moves nothing.
#[tokio::test]
async fn an_approval_alone_hands_nothing_over() {
    let h = harness().await;
    let a = CustomerKey::new(1);
    let group = h.group(&[&a]).await;
    let old = init_data(group.as_str(), TEST_OWNER, "old");
    let new = init_data(group.as_str(), TEST_OWNER, "new");
    let space = &old.1[..48];
    assert_eq!(h.put_own(&old.1, space, "db", b"old").await, 204);
    let step = Step {
        first: &old.1,
        number: 1,
        holder: &old,
        new: &new.1,
    };
    let a_status = h
        .ticket("PUT", &step.path(&group), &step.body(&a, false))
        .await
        .status;
    assert_eq!(a_status, 204);
    assert!(h.names_of("_holder").is_empty());
    assert_eq!(h.put_own(&new.1, space, "db", b"new").await, 409);
    // The stored approval does not stand for the record.
    assert_eq!(h.hand_over(&group, &a, &step).await.status, 200);
    assert_eq!(h.put_own(&new.1, space, "db", b"new").await, 204);
}

/// Protected names and own secrets count like every other name. Approvals and spaces have a
/// limit of their own.
#[tokio::test]
async fn every_kind_of_name_has_a_limit() {
    let h = harness().await;
    let a = CustomerKey::new(1);
    let group = h.group(&[&a]).await;
    let (host_data, space) = machine(0x11);
    for i in 0..MAX_NAMES - 1 {
        let kind = [format!("_secret.{group}"), format!("_machine.{space}")][i % 2].clone();
        let name = format!("{TEST_OWNER}/{kind}/n{i}");
        h.fake().store.insert(name, vec![1]);
    }
    assert_eq!(h.put_own(&host_data, &space, "last", b"v").await, 204);
    let image_key = path(TEST_OWNER, &format!("_image-key.{group}"), "over");
    assert_eq!(h.ticket("PUT", &image_key, b"k").await.status, 409);
    let value = (&b"v"[..], &b"v"[..]);
    assert_eq!(h.protect(&group, &[&a], &a, value).await, 409);
    assert_eq!(h.put("over", b"v").await, 409);
    assert_eq!(h.put_own(&host_data, &space, "over", b"v").await, 409);
    assert_eq!(h.put_own(&host_data, &space, "last", b"v").await, 204);

    for i in 0..MAX_RECORDS {
        let approval = format!("{TEST_OWNER}/_approval.{group}/{i:064x}");
        let holder = format!("{TEST_OWNER}/_holder.{i:048x}/00000001.{}", "a".repeat(64));
        h.fake()
            .store
            .extend([(approval, vec![1]), (holder, vec![1])]);
    }
    let statement = Statement::approval(SCOPE, MACHINE, &bytes(&host_data)).unwrap();
    let body = serde_json::json!({
        "keys": keys(&[&a]), "by": a.sign(&statement), "machine": MACHINE,
    });
    let p = format!("/triton/v1/approval/{TEST_OWNER}/{group}/{host_data}");
    let approve = async || {
        h.ticket("PUT", &p, body.to_string().as_bytes())
            .await
            .status
    };
    assert_eq!(approve().await, 409);
    let first = format!("{TEST_OWNER}/_approval.{group}/{:064x}", 0);
    h.fake().store.remove(&first);
    assert_eq!(approve().await, 204);
}
