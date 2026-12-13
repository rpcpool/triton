//! An image key is made once: a put of another value to its name stores nothing, and the list
//! carries its fingerprint.

use super::*;

const A: [u8; 32] = [7; 32];
const B: [u8; 32] = [9; 32];
const A_PRINT: &str = "e191b4cb135aa45d";
const B_PRINT: &str = "65bf58e435ae465e";

fn name(tag: &str) -> String {
    format!("{TEST_OWNER}/image-key/{tag}")
}

fn key(tag: &str) -> Resource {
    Resource::parse(TEST_OWNER, "image-key", tag).unwrap()
}

impl Harness {
    async fn put_key(&self, tag: &str, value: &[u8]) -> u16 {
        let auth = bearer(TEST_OWNER);
        let p = path(TEST_OWNER, "image-key", tag);
        call(self.writer, "PUT", &p, Some(&auth), value)
            .await
            .status
    }

    async fn delete_key(&self, tag: &str) -> u16 {
        let auth = bearer(TEST_OWNER);
        let p = path(TEST_OWNER, "image-key", tag);
        call(self.writer, "DELETE", &p, Some(&auth), b"")
            .await
            .status
    }

    /// The Trustee calls that wrote a value.
    fn writes(&self) -> usize {
        let calls = self.calls();
        calls.iter().filter(|c| c.0 == Method::POST).count()
    }

    /// The text of the marker file of the image key `tag`, pending with `dot`.
    fn note(&self, tag: &str, dot: &str) -> Option<String> {
        let dir = self.index.join(TEST_OWNER).join("image-key");
        std::fs::read_to_string(dir.join(format!("{dot}{tag}"))).ok()
    }
}

fn listed(print: &str) -> String {
    format!(r#"{{"resources":[{{"type":"image-key","tag":"default","fingerprint":"{print}"}}]}}"#)
}

#[test]
fn the_fingerprint_is_eight_bytes_of_sha384_over_the_label_and_the_key() {
    assert_eq!(fingerprint(&A), A_PRINT);
    assert_eq!(fingerprint(&B), B_PRINT);
    let counted: Vec<u8> = (0..32).collect();
    assert_eq!(fingerprint(&counted), "ac2b539e440e0508");
    for print in [A_PRINT, B_PRINT] {
        assert!(fingerprint_ok(print));
    }
    for bad in [
        "",
        "e191b4cb135aa45",
        "e191b4cb135aa45d0",
        "E191B4CB135AA45D",
        "e191b4cb135aa45g",
    ] {
        assert!(!fingerprint_ok(bad), "{bad}");
    }
}

/// A put of another value to a stored key gets 412 and reaches Trustee with nothing. The same
/// value again gets 204 without a write. A delete frees the name for a new value.
#[tokio::test]
async fn a_stored_image_key_keeps_its_value() {
    let h = harness().await;
    assert_eq!(h.put_key("default", &A).await, 204);
    assert_eq!(h.list(TEST_OWNER).await.body, listed(A_PRINT));
    assert_eq!(h.put_key("default", &B).await, 412);
    assert_eq!(h.stored()[&name("default")], A);
    assert_eq!(h.list(TEST_OWNER).await.body, listed(A_PRINT));
    assert_eq!(h.put_key("default", &A).await, 204);
    assert_eq!(h.writes(), 1, "a refused or repeated put wrote to Trustee");
    // Another tag is another key.
    assert_eq!(h.put_key("next", &B).await, 204);
    assert_eq!(h.stored()[&name("next")], B);
    assert_eq!(h.delete_key("next").await, 204);
    assert_eq!(h.delete_key("default").await, 204);
    assert_eq!(h.list(TEST_OWNER).await.body, r#"{"resources":[]}"#);
    assert_eq!(h.put_key("default", &B).await, 204);
    assert_eq!(h.stored()[&name("default")], B);
    assert_eq!(h.list(TEST_OWNER).await.body, listed(B_PRINT));
    h.check_calls();
}

/// Parallel puts of different values to one new key: one is stored, and the others get 412.
#[tokio::test]
async fn parallel_puts_of_one_image_key_store_one_value() {
    let h = Arc::new(harness().await);
    let puts: Vec<_> = (1..=8u8)
        .map(|i| {
            let h = h.clone();
            tokio::spawn(async move { (i, h.put_key("default", &[i; 32]).await) })
        })
        .collect();
    let mut done = Vec::new();
    for put in puts {
        done.push(put.await.unwrap());
    }
    let won: Vec<u8> = done.iter().filter(|d| d.1 == 204).map(|d| d.0).collect();
    assert_eq!(won.len(), 1, "{done:?}");
    assert_eq!(done.iter().filter(|d| d.1 == 412).count(), 7, "{done:?}");
    assert_eq!(h.stored()[&name("default")], [won[0]; 32]);
    assert_eq!(h.writes(), 1);
    assert_eq!(
        h.list(TEST_OWNER).await.body,
        listed(&fingerprint(&[won[0]; 32]))
    );
    h.check_calls();
}

/// A secret and a registry value are replaced as before, and no list entry of theirs has a
/// fingerprint, also when the value is 32 bytes.
#[tokio::test]
async fn the_other_types_are_replaced_and_have_no_fingerprint() {
    let h = harness().await;
    let auth = bearer(TEST_OWNER);
    for kind in ["registry", "secret"] {
        let p = path(TEST_OWNER, kind, "default");
        for value in [A, B, A] {
            let a = call(h.writer, "PUT", &p, Some(&auth), &value).await;
            assert_eq!(a.status, 204, "{kind}");
            assert_eq!(h.stored()[&format!("{TEST_OWNER}/{kind}/default")], value);
        }
        let marker = h.index.join(TEST_OWNER).join(kind).join("default");
        assert_eq!(std::fs::read(marker).unwrap(), b"");
    }
    assert_eq!(h.writes(), 6);
    assert_eq!(
        h.list(TEST_OWNER).await.body,
        r#"{"resources":[{"type":"registry","tag":"default"},{"type":"secret","tag":"default"}]}"#
    );
    h.check_calls();
}

/// A key that an earlier writer stored has an empty marker. It lists without the field, and a
/// put to it gets 412, also with the stored value, until a delete.
#[tokio::test]
async fn a_key_without_a_fingerprint_lists_without_one_and_is_not_replaced() {
    let store = BTreeMap::from([(name("old"), A.to_vec())]);
    let h = harness_on(index_dir(), store).await;
    reconcile(&h.app).await.map_err(|e| e.to_string()).unwrap();
    assert_eq!(h.note("old", "").as_deref(), Some(""));
    assert_eq!(h.put_key("default", &B).await, 204);
    assert_eq!(
        h.list(TEST_OWNER).await.body,
        format!(
            r#"{{"resources":[{{"type":"image-key","tag":"default","fingerprint":"{B_PRINT}"}},{{"type":"image-key","tag":"old"}}]}}"#
        )
    );
    for value in [A, B] {
        assert_eq!(h.put_key("old", &value).await, 412);
    }
    assert_eq!(h.stored()[&name("old")], A);
    assert_eq!(h.writes(), 1);
    assert_eq!(h.delete_key("old").await, 204);
    assert_eq!(h.put_key("old", &B).await, 204);
    assert_eq!(h.note("old", "").as_deref(), Some(B_PRINT));
}

/// A put whose write to Trustee failed leaves the key pending with its fingerprint. Another
/// value gets 412. The same value goes to Trustee again and is listed.
#[tokio::test]
async fn a_failed_put_of_an_image_key_runs_again_with_the_same_value_only() {
    let h = harness().await;
    h.shared.0.lock().unwrap().writes_fail = true;
    assert_eq!(h.put_key("default", &A).await, 502);
    h.shared.0.lock().unwrap().writes_fail = false;
    assert_eq!(h.note("default", ".").as_deref(), Some(A_PRINT));
    assert_eq!(h.list(TEST_OWNER).await.body, r#"{"resources":[]}"#);
    assert_eq!(h.put_key("default", &B).await, 412);
    assert!(h.stored().is_empty());
    assert_eq!(h.put_key("default", &A).await, 204);
    assert_eq!(h.stored()[&name("default")], A);
    assert_eq!(h.list(TEST_OWNER).await.body, listed(A_PRINT));
    assert_eq!(h.note("default", "."), None);
    // A delete of a pending key frees the name for another value.
    h.shared.0.lock().unwrap().writes_fail = true;
    assert_eq!(h.put_key("next", &A).await, 502);
    h.shared.0.lock().unwrap().writes_fail = false;
    assert_eq!(h.delete_key("next").await, 204);
    assert_eq!(h.put_key("next", &B).await, 204);
    assert_eq!(h.stored()[&name("next")], B);
}

/// Trustee stored the value and the writer stopped before it listed the name. Another value
/// gets 412 and the stored one stays. The same value is listed.
#[tokio::test]
async fn a_key_that_was_stored_and_not_listed_takes_the_same_value_only() {
    let h = harness().await;
    h.app.index.fail_settles(1);
    assert_eq!(h.put_key("default", &A).await, 500);
    assert_eq!(h.stored()[&name("default")], A);
    assert_eq!(h.note("default", ".").as_deref(), Some(A_PRINT));
    assert_eq!(h.note("default", ""), None);
    assert_eq!(h.put_key("default", &B).await, 412);
    assert_eq!(h.stored()[&name("default")], A);
    assert_eq!(h.list(TEST_OWNER).await.body, r#"{"resources":[]}"#);
    assert_eq!(h.put_key("default", &A).await, 204);
    assert_eq!(h.stored()[&name("default")], A);
    assert_eq!(h.list(TEST_OWNER).await.body, listed(A_PRINT));
}

/// A stop in the middle of the listing leaves both markers. The key counts as listed: the
/// same value gets 204 without a write and ends the pending marker, another value gets 412.
#[tokio::test]
async fn a_key_with_both_markers_is_listed() {
    let h = harness().await;
    assert_eq!(h.put_key("default", &A).await, 204);
    let dir = h.index.join(TEST_OWNER).join("image-key");
    std::fs::write(dir.join(".default"), A_PRINT).unwrap();
    assert_eq!(h.put_key("default", &B).await, 412);
    assert_eq!(h.note("default", ".").as_deref(), Some(A_PRINT));
    assert_eq!(h.put_key("default", &A).await, 204);
    assert_eq!(h.note("default", "."), None);
    assert_eq!(h.writes(), 1);
    assert_eq!(h.stored()[&name("default")], A);
    assert_eq!(h.list(TEST_OWNER).await.body, listed(A_PRINT));
}

/// A pending marker without a whole fingerprint is a put that no one got an answer to: a stop
/// before the fingerprint was written, or an older writer. The next value is its first.
#[tokio::test]
async fn a_pending_key_without_a_fingerprint_takes_the_next_value() {
    let h = harness().await;
    let dir = h.index.join(TEST_OWNER).join("image-key");
    std::fs::create_dir_all(&dir).unwrap();
    for (tag, cut) in [
        ("empty", ""),
        ("cut", &A_PRINT[..9]),
        ("zeroed", "\0\0\0\0\0\0\0\0"),
    ] {
        std::fs::write(dir.join(format!(".{tag}")), cut).unwrap();
        assert_eq!(h.put_key(tag, &B).await, 204, "{tag}");
        assert_eq!(h.stored()[&name(tag)], B);
        assert_eq!(h.note(tag, "").as_deref(), Some(B_PRINT), "{tag}");
        assert_eq!(h.note(tag, "."), None);
        assert_eq!(h.put_key(tag, &A).await, 412, "{tag}");
        assert_eq!(h.stored()[&name(tag)], B);
    }
    // The write fails first: the fingerprint is in the pending marker, and another value waits.
    std::fs::write(dir.join(".late"), "").unwrap();
    h.shared.0.lock().unwrap().writes_fail = true;
    assert_eq!(h.put_key("late", &A).await, 502);
    h.shared.0.lock().unwrap().writes_fail = false;
    assert_eq!(h.note("late", ".").as_deref(), Some(A_PRINT));
    assert_eq!(h.put_key("late", &B).await, 412);
    assert_eq!(h.put_key("late", &A).await, 204);
}

/// At the owner limit a put to a key that is there answers by the key: 412 for another value
/// and 204 for the same one, listed or pending. A new key gets 409.
#[tokio::test]
async fn the_key_is_checked_before_the_owner_limit() {
    let h = harness().await;
    assert_eq!(h.put_key("default", &A).await, 204);
    h.shared.0.lock().unwrap().writes_fail = true;
    assert_eq!(h.put_key("pending", &A).await, 502);
    h.shared.0.lock().unwrap().writes_fail = false;
    for i in 0..MAX_RESOURCES_PER_OWNER - 2 {
        let r = Resource::parse(TEST_OWNER, "secret", &format!("s{i}")).unwrap();
        h.app.index.mark(&r).unwrap();
        h.app.index.confirm(&r).unwrap();
    }
    assert_eq!(h.markers().len(), MAX_RESOURCES_PER_OWNER);
    assert_eq!(h.put_key("new", &A).await, 409);
    assert_eq!(h.put_key("default", &B).await, 412);
    assert_eq!(h.put_key("pending", &B).await, 412);
    assert_eq!(h.put_key("default", &A).await, 204);
    assert_eq!(h.put_key("pending", &A).await, 204);
    assert_eq!(h.put_key("new", &A).await, 409);
    assert_eq!(h.markers().len(), MAX_RESOURCES_PER_OWNER);
    assert!(!h.stored().contains_key(&name("new")));
    // Below the limit the new key is stored.
    assert_eq!(h.delete(TEST_OWNER, "s0").await, 204);
    assert_eq!(h.put_key("new", &A).await, 204);
}

/// A length check comes before the key check: a put of a wrong length to a stored key is 400.
#[tokio::test]
async fn a_wrong_length_to_a_stored_key_is_400() {
    let h = harness().await;
    assert_eq!(h.put_key("default", &A).await, 204);
    for len in [0, 31, 33] {
        assert_eq!(h.put_key("default", &vec![9; len]).await, 400, "{len}");
    }
    // Another owner's ticket learns nothing of the key.
    let other = bearer(OTHER_OWNER);
    let p = path(TEST_OWNER, "image-key", "default");
    for value in [A, B] {
        assert_eq!(
            call(h.writer, "PUT", &p, Some(&other), &value).await.status,
            403
        );
    }
    assert_eq!(h.stored()[&name("default")], A);
}

#[test]
fn the_audit_line_of_a_refused_key_names_the_reason() {
    let line = audit_line(
        "put",
        TEST_OWNER,
        Some(&key("default")),
        32,
        ("j1", "2a"),
        Some(&"image key exists"),
        StatusCode::PRECONDITION_FAILED,
    );
    assert_eq!(
        line,
        format!(
            "triton-kbs-writer: op=put owner={TEST_OWNER} type=image-key tag=default size=32 jti=j1 rid=2a reason=image_key_exists status=412"
        )
    );
}
