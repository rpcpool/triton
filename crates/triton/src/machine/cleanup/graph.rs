//! Plan deletions only after reading every manifest and every Machine in the account.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use anyhow::{Context as _, bail, ensure};
use serde::Deserialize;
use triton_machine_image::Digest;
use triton_machine_image::encrypt::{ANNOTATION_KEY_PACKET, OCI_MANIFEST};

use super::{Image, Machine};
use crate::machine::{
    api, imagekey, inspect, push,
    registry::{Reference, Resolver},
};

pub(super) fn validate_repository(owner: &str, repository: &str) -> anyhow::Result<()> {
    ensure!(api::valid_account(owner), "invalid account ID");
    let (account, name) = repository
        .split_once('/')
        .context("missing repository owner")?;
    ensure!(
        account == owner,
        "the registry returned an image of another account"
    );
    ensure!(
        !name
            .split('/')
            .any(|part| matches!(part, "blobs" | "manifests" | "insertion")),
        "reserved registry path"
    );
    push::check_repository(name, 255 - owner.len() - 1)
}

pub(super) fn validate_image(owner: &str, image: &Image) -> anyhow::Result<()> {
    validate_repository(owner, &image.repository)?;
    image.digest.parse::<Digest>()?;
    for tag in &image.tags {
        super::validate_alias(tag)?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u32,
    media_type: Option<String>,
    subject: Option<Descriptor>,
    manifests: Option<Vec<Descriptor>>,
    layers: Option<Vec<Descriptor>>,
    config: Option<Descriptor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    digest: String,
    size: u64,
    media_type: String,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

impl Descriptor {
    fn check(&self) -> anyhow::Result<()> {
        self.digest.parse::<Digest>()?;
        ensure!(!self.media_type.is_empty(), "empty descriptor media type");
        Ok(())
    }
}

#[derive(Default)]
struct Node {
    children: Vec<usize>,
    parent: Option<usize>,
    subject: Option<usize>,
    users: Vec<String>,
    keep: bool,
}

pub(super) struct Graph {
    nodes: Vec<Node>,
    refs: Vec<String>,
    keys: BTreeMap<String, usize>,
    order: Vec<usize>,
    missing: Vec<String>,
    registry: String,
}

impl Graph {
    pub(super) fn build(
        owner: &str,
        registry: &str,
        images: &[Image],
        manifests: &[Vec<u8>],
        machines: &[Machine],
    ) -> anyhow::Result<Self> {
        ensure!(api::valid_account(owner), "invalid account ID");
        ensure!(
            images.len() == manifests.len(),
            "incomplete manifest inventory"
        );
        let mut lookup = BTreeMap::new();
        let mut tags = BTreeSet::new();
        let mut graph = Self {
            nodes: Vec::new(),
            refs: Vec::new(),
            keys: BTreeMap::new(),
            order: Vec::new(),
            missing: Vec::new(),
            registry: registry.to_owned(),
        };
        for (i, image) in images.iter().enumerate() {
            validate_image(owner, image)?;
            let repo = image.repository.as_str();
            ensure!(
                lookup.insert((repo, image.digest.as_str()), i).is_none(),
                "duplicate manifest"
            );
            for tag in &image.tags {
                ensure!(tags.insert((repo, tag)), "duplicate tag for {repo}");
            }
            graph.refs.push(format!("{repo}@{}", image.digest));
            graph.nodes.push(Node {
                keep: !image.tags.is_empty(),
                ..Node::default()
            });
        }

        let mut parents = vec![0; images.len()];
        let mut referrers = vec![Vec::new(); images.len()];
        for (i, raw) in manifests.iter().enumerate() {
            ensure!(
                Digest::of(raw).to_string() == images[i].digest,
                "manifest digest mismatch for {}",
                graph.refs[i]
            );
            let m: Manifest =
                serde_json::from_slice(raw).with_context(|| format!("read {}", graph.refs[i]))?;
            ensure!(m.schema_version == 2, "unsupported manifest schema");
            let kind = inspect::document_kind(
                m.manifests.is_some(),
                m.layers.is_some(),
                m.media_type.as_deref(),
            )?;
            if let Some(subject) = m.subject {
                subject.check()?;
                // An explicit removal can leave a referrer whose subject is already gone.
                if let Some(&j) =
                    lookup.get(&(images[i].repository.as_str(), subject.digest.as_str()))
                {
                    graph.nodes[i].subject = Some(j);
                    referrers[j].push(i);
                }
            }
            match (kind, m.manifests, m.config, m.layers) {
                (inspect::OCI_INDEX | inspect::DOCKER_LIST, Some(children), None, None) => {
                    for child in children {
                        child.check()?;
                        let &j = lookup
                            .get(&(images[i].repository.as_str(), child.digest.as_str()))
                            .with_context(|| {
                                format!("missing child manifest of {}", graph.refs[i])
                            })?;
                        ensure!(
                            manifests[j].len() as u64 == child.size,
                            "index entry size mismatch"
                        );
                        graph.nodes[i].children.push(j);
                        graph.nodes[j].parent = Some(i);
                        parents[j] += 1;
                    }
                }
                (OCI_MANIFEST | inspect::DOCKER_MANIFEST, None, Some(config), Some(layers)) => {
                    config.check()?;
                    for layer in layers {
                        layer.check()?;
                        if !layer.media_type.ends_with("+encrypted") {
                            continue;
                        }
                        let packets = layer
                            .annotations
                            .get(ANNOTATION_KEY_PACKET)
                            .context("encrypted layer without an image key")?;
                        for packet in packets.split(',') {
                            let key = inspect::recognize_key(packet)
                                .context("invalid image key reference")?;
                            ensure!(
                                key.owner == owner,
                                "an image key belongs to another account"
                            );
                            graph.keys.insert(key.resource(), i);
                        }
                    }
                }
                _ => bail!("unsupported or inconsistent manifest {}", graph.refs[i]),
            }
        }

        for machine in machines {
            ensure!(
                machine.owner == owner,
                "the scheduler returned a Machine of another account"
            );
            ensure!(api::valid_id(&machine.id), "invalid Machine ID");
            let image = Reference::parse(&machine.spec.image)?;
            if !push::in_registry(&image, registry) {
                continue;
            }
            let digest = image
                .digest
                .context("Machine image has no digest")?
                .to_string();
            validate_repository(owner, &image.repository)?;
            let user = if machine.name.is_empty() {
                machine.id.clone()
            } else {
                format!("{} ({})", machine.name, machine.id)
            };
            let Some(&i) = lookup.get(&(image.repository.as_str(), digest.as_str())) else {
                graph.missing.push(format!(
                    "missing image {} for Machine {user}",
                    machine.spec.image
                ));
                continue;
            };
            graph.nodes[i].users.push(user);
            graph.nodes[i].keep = true;
        }

        // Kept subjects protect their signatures and other referrers, even across nested indexes.
        // A referrer can itself be an index that lists the subject, so visit each live node once.
        let mut live: Vec<_> = (0..images.len()).filter(|&i| graph.nodes[i].keep).collect();
        while let Some(i) = live.pop() {
            let mut links = std::mem::take(&mut referrers[i]);
            links.extend_from_slice(&graph.nodes[i].children);
            for j in links {
                if !graph.nodes[j].keep {
                    graph.nodes[j].keep = true;
                    live.push(j);
                }
            }
        }

        // Index children inherit Machine users. Referrers do not affect deletion order.
        let mut ready: VecDeque<_> = (0..images.len()).filter(|&i| parents[i] == 0).collect();
        while let Some(i) = ready.pop_front() {
            graph.order.push(i);
            let node = &mut graph.nodes[i];
            node.users.sort_unstable();
            node.users.dedup();
            let users = node.users.clone();
            for j in std::mem::take(&mut node.children) {
                graph.nodes[j].users.extend_from_slice(&users);
                parents[j] -= 1;
                if parents[j] == 0 {
                    ready.push_back(j);
                }
            }
        }
        ensure!(graph.order.len() == images.len(), "cyclic image index");
        Ok(graph)
    }

    pub(super) fn missing(&self) -> &[String] {
        &self.missing
    }

    pub(super) fn ensure_complete(&self) -> anyhow::Result<()> {
        ensure!(self.missing.is_empty(), "{}", self.missing.join(", "));
        Ok(())
    }

    pub(super) fn users(&self, i: usize) -> &[String] {
        &self.nodes[i].users
    }

    pub(super) fn remove(&self, i: usize) -> anyhow::Result<()> {
        self.ensure_complete()?;
        let node = &self.nodes[i];
        ensure!(
            node.users.is_empty(),
            "image in use by {}",
            node.users.join(", ")
        );
        if let Some(parent) = node.parent {
            bail!("image still belongs to index {}", self.refs[parent]);
        }
        if let Some(subject) = node.subject
            && self.nodes[subject].keep
        {
            bail!("image refers to retained subject {}", self.refs[subject]);
        }
        Ok(())
    }

    pub(super) fn prune(&self) -> Vec<usize> {
        self.order
            .iter()
            .copied()
            .filter(|&i| !self.nodes[i].keep)
            .collect()
    }

    pub(super) fn remove_key(&self, resource: &str) -> anyhow::Result<()> {
        self.ensure_complete()?;
        for (key, &i) in &self.keys {
            if needs_key(key, resource) {
                bail!("image {} needs key {key}", self.refs[i]);
            }
        }
        Ok(())
    }

    pub(super) async fn check_external_keys(
        &self,
        machines: &[Machine],
        owner: &str,
        resource: &str,
    ) -> anyhow::Result<()> {
        self.ensure_complete()?;
        let mut seen = BTreeSet::new();
        let resolver = Resolver::new()?;
        for machine in machines {
            ensure!(
                machine.owner == owner,
                "the scheduler returned a Machine of another account"
            );
            let image = &machine.spec.image;
            let reference = Reference::parse(image)?;
            if push::in_registry(&reference, &self.registry) || !seen.insert(image) {
                continue;
            }
            ensure!(
                reference.digest.is_some(),
                "Machine {} has no image digest",
                machine.id
            );
            let keys = inspect::external_image_keys(&resolver, image, owner)
                .await
                .with_context(|| format!("check the image of Machine {}", machine.id))?;
            ensure!(
                !keys.iter().any(|key| needs_key(key, resource)),
                "Machine {} uses image {image} which needs key {resource}",
                machine.id
            );
        }
        Ok(())
    }
}

// Both are `<type>/<name>`. Older layers name the key without its fingerprint.
fn needs_key(key: &str, resource: &str) -> bool {
    let (Some((kind, key)), Some((other, resource))) =
        (key.split_once('/'), resource.split_once('/'))
    else {
        return false;
    };
    let same = || imagekey::parse_tag(resource).is_some_and(|(label, _)| key == label);
    kind == other && (key == resource || same())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};
    use triton_machine_image::encrypt::LAYER_TAR_ENCRYPTED;

    const OWNER: &str = "12345678-1234-1234-1234-123456789abc";
    const OTHER: &str = "87654321-4321-4321-4321-abcdef123456";
    const HOST: &str = "registry.example.org";

    fn descriptor(kind: &str, bytes: &[u8]) -> Value {
        json!({"mediaType": kind, "size": bytes.len(), "digest": Digest::of(bytes).to_string()})
    }

    fn manifest(config: &[u8]) -> Value {
        json!({
            "schemaVersion": 2, "mediaType": OCI_MANIFEST,
            "config": descriptor("application/vnd.oci.image.config.v1+json", config),
            "layers": []
        })
    }

    fn index(children: &[&[u8]]) -> Vec<u8> {
        let descriptors: Vec<_> = children
            .iter()
            .map(|child| {
                let doc: Value = serde_json::from_slice(child).unwrap();
                descriptor(doc["mediaType"].as_str().unwrap(), child)
            })
            .collect();
        json!({"schemaVersion": 2, "mediaType": inspect::OCI_INDEX, "manifests": descriptors})
            .to_string()
            .into_bytes()
    }

    fn image(raw: &[u8]) -> Image {
        Image {
            repository: format!("{OWNER}/team/app"),
            digest: Digest::of(raw).to_string(),
            tags: vec![],
            size: raw.len() as u64,
            uploaded_at: "2026-04-30T12:34:56Z".into(),
        }
    }

    fn machine(image: &Image, id: &str, status: &str) -> Machine {
        serde_json::from_value(json!({
            "id": id, "name": status, "status": status, "owner": OWNER,
            "spec": {"vcpus": 1, "memory_mb": 512, "image": format!("{HOST}/{}@{}",image.repository,image.digest)}
        })).unwrap()
    }

    #[test]
    fn nested_indexes_propagate_running_and_stopped_users() {
        let leaf = manifest(b"linux").to_string().into_bytes();
        let mid = index(&[&leaf]);
        let root = index(&[&mid]);
        let raw = [leaf, mid, root];
        let images = raw.each_ref().map(|b| image(b));
        let machines = [
            machine(&images[2], "aaaaaaaaaaaaaaaa", "running"),
            machine(&images[1], "bbbbbbbbbbbbbbbb", "stopped"),
        ];
        let g = Graph::build(OWNER, HOST, &images, &raw, &machines).unwrap();
        assert_eq!(
            g.users(0),
            ["running (aaaaaaaaaaaaaaaa)", "stopped (bbbbbbbbbbbbbbbb)"]
        );
        assert_eq!(g.users(1), g.users(0));
        assert_eq!(g.users(2), ["running (aaaaaaaaaaaaaaaa)"]);
        assert!(g.prune().is_empty());
        let why = g.remove(0).unwrap_err().to_string();
        assert!(why.contains("running") && why.contains("stopped"));
        let g = Graph::build(OWNER, HOST, &images, &raw, &[]).unwrap();
        assert_eq!(g.prune(), [2, 1, 0]);
        g.remove(2).unwrap();
        assert!(g.remove(0).is_err());
    }

    #[test]
    fn tagged_roots_keep_shared_children_and_digests_are_repository_local() {
        let leaf = manifest(b"one").to_string().into_bytes();
        let other = manifest(b"two").to_string().into_bytes();
        let tagged = index(&[&leaf]);
        let unused = index(&[&leaf, &other]);
        let raw = [leaf.clone(), other, tagged, unused, leaf];
        let mut images = raw.each_ref().map(|b| image(b));
        images[2].tags.push("latest".into());
        images[4].repository.push_str("-copy");
        let g = Graph::build(OWNER, HOST, &images, &raw, &[]).unwrap();
        assert_eq!(g.prune(), [3, 4, 1]);
        assert!(g.remove(0).is_err());
        g.remove(2).unwrap();
        g.remove(4).unwrap();
    }

    #[test]
    fn inventory_must_be_complete_and_account_scoped() {
        let leaf = manifest(b"one").to_string().into_bytes();
        let root = index(&[&leaf]);
        let mut row = image(&leaf);
        let raw = [leaf];
        let build = |row: &Image, raw: &[Vec<u8>], machines: &[Machine]| {
            Graph::build(OWNER, HOST, std::slice::from_ref(row), raw, machines)
        };
        assert!(build(&row, &[], &[]).is_err());
        assert!(build(&row, std::slice::from_ref(&root), &[]).is_err());
        assert!(build(&image(&root), &[root], &[]).is_err());
        for bad in [
            "null",
            "{}",
            "{",
            r#"{"schemaVersion":2,"mediaType":"bad","layers":[]}"#,
        ] {
            assert!(build(&image(bad.as_bytes()), &[bad.into()], &[]).is_err());
        }
        let mut user = machine(&row, "bbbbbbbbbbbbbbbb", "stopped");
        user.owner = OTHER.into();
        assert!(build(&row, &raw, &[user]).is_err());
        for repo in [
            format!("{OTHER}/team/app"),
            format!("{OWNER}/../app"),
            format!("{OWNER}/x?z"),
            format!("{OWNER}/manifests/team"),
            format!("{OWNER}/repo/blobs"),
            format!("{OWNER}/repo/insertion/name"),
        ] {
            row.repository = repo;
            assert!(build(&row, &raw, &[]).is_err());
        }
    }

    #[test]
    fn all_packets_of_unused_images_protect_their_keys() {
        let packet = |owner: &str, name: &str| {
            STANDARD.encode(json!({"kid": format!("kbs:///{owner}/image-key/{name}")}).to_string())
        };
        let encrypted = |packets: &str| {
            let mut doc = manifest(b"config");
            let mut layer = descriptor(LAYER_TAR_ENCRYPTED, b"layer");
            layer["annotations"] = json!({ANNOTATION_KEY_PACKET: packets});
            doc["layers"] = json!([layer]);
            let raw = doc.to_string().into_bytes();
            Graph::build(OWNER, HOST, &[image(&raw)], &[raw], &[])
        };
        let old = packet(OWNER, "legacy");
        let version = "team.0123456789abcdef";
        let g = encrypted(&format!("{old},{}", packet(OWNER, version))).unwrap();
        for key in ["legacy", "legacy.1111111111111111", version] {
            assert!(g.remove_key(&format!("image-key/{key}")).is_err(), "{key}");
            // The same name in another scope is another key.
            let other = format!("_image-key.{}/{key}", "a".repeat(48));
            g.remove_key(&other).unwrap();
        }
        g.remove_key("image-key/team").unwrap();
        g.remove_key("image-key/team.1111111111111111").unwrap();
        g.remove_key("image-key/free").unwrap();
        for bad in [
            "".into(),
            format!("{old},bad"),
            packet(OTHER, "team"),
            packet(OWNER, "../key"),
        ] {
            assert!(encrypted(&bad).is_err());
        }
    }

    #[test]
    fn missing_machine_image_allows_listing_but_blocks_deletion() {
        let raw = [manifest(b"local").to_string().into_bytes()];
        let images = [image(&raw[0])];
        let local = machine(&images[0], "aaaaaaaaaaaaaaaa", "running");
        let absent = machine(&image(b"absent"), "bbbbbbbbbbbbbbbb", "stopped");
        let g = Graph::build(OWNER, HOST, &images, &raw, &[local, absent.clone()]).unwrap();
        assert_eq!(g.users(0), ["running (aaaaaaaaaaaaaaaa)"]);
        assert_eq!(
            g.missing(),
            [format!(
                "missing image {} for Machine stopped (bbbbbbbbbbbbbbbb)",
                absent.spec.image
            )]
        );
        assert!(g.ensure_complete().is_err());
        assert!(g.remove_key("image-key/free").is_err());
        let g = Graph::build(OWNER, HOST, &images, &raw, std::slice::from_ref(&absent)).unwrap();
        assert!(g.remove(0).is_err());
        let empty = Graph::build(OWNER, HOST, &[], &[], &[absent]).unwrap();
        assert_eq!(empty.missing(), g.missing());
        assert!(empty.ensure_complete().is_err());
    }

    #[test]
    fn optional_media_types_still_identify_the_manifest_and_index() {
        let mut leaf = manifest(b"linux");
        leaf.as_object_mut().unwrap().remove("mediaType");
        let leaf = leaf.to_string().into_bytes();
        let root = json!({"schemaVersion":2, "manifests":[descriptor(OCI_MANIFEST, &leaf)]});
        let raw = [leaf, root.to_string().into_bytes()];
        let mut images = raw.each_ref().map(|b| image(b));
        images[1].tags.push("latest".into());
        let g = Graph::build(OWNER, HOST, &images, &raw, &[]).unwrap();
        assert!(g.prune().is_empty());
        assert!(g.remove(0).is_err());
    }

    #[test]
    fn prune_and_explicit_removal_protect_referrers_of_retained_subjects() {
        let subject = manifest(b"app").to_string().into_bytes();
        let mut signature = manifest(b"signature");
        signature["subject"] = descriptor(OCI_MANIFEST, &subject);
        let signature = signature.to_string().into_bytes();
        let sbom = json!({"schemaVersion":2,"mediaType":inspect::OCI_INDEX,
            "subject":descriptor(OCI_MANIFEST,&signature), "manifests":[]});
        let raw = [sbom.to_string().into_bytes(), signature, subject];
        let mut images = raw.each_ref().map(|b| image(b));
        let user = machine(&images[2], "aaaaaaaaaaaaaaaa", "stopped");
        let pinned = Graph::build(OWNER, HOST, &images, &raw, &[user]).unwrap();
        assert!(pinned.prune().is_empty());
        assert!(pinned.remove(0).is_err());
        let error = pinned.remove(1).unwrap_err().to_string();
        assert!(error.contains(&images[2].digest));

        let unused = Graph::build(OWNER, HOST, &images, &raw, &[]).unwrap();
        assert_eq!(unused.prune(), [0, 1, 2]);
        unused.remove(0).unwrap();
        unused.remove(1).unwrap();

        images[2].tags.push("release".into());
        let tagged = Graph::build(OWNER, HOST, &images, &raw, &[]).unwrap();
        assert!(tagged.prune().is_empty());
        assert!(tagged.remove(0).is_err());
        assert!(tagged.remove(1).is_err());
        tagged.remove(2).unwrap();

        images[1].tags.push("signature".into());
        let both = Graph::build(OWNER, HOST, &images, &raw, &[]).unwrap();
        assert!(both.remove(1).is_err());
    }

    #[tokio::test]
    async fn key_removal_checks_the_pinned_linux_image_of_an_external_machine() {
        use axum::http::StatusCode;
        use axum::routing::get;
        let packet = STANDARD.encode(
            json!({"kid":format!("kbs:///{OWNER}/image-key/team.0123456789abcdef")}).to_string(),
        );
        let mut encrypted = manifest(b"config");
        let mut layer = descriptor(LAYER_TAR_ENCRYPTED, b"layer");
        layer["annotations"] = json!({ANNOTATION_KEY_PACKET: packet});
        encrypted["layers"] = json!([layer]);
        let leaf = encrypted.to_string().into_bytes();
        encrypted["layers"][0]["annotations"] =
            json!({ANNOTATION_KEY_PACKET:format!("{packet},bad")});
        let malformed = encrypted.to_string().into_bytes();
        let mut root = descriptor(OCI_MANIFEST, &leaf);
        root["platform"] = json!({"os":"linux", "architecture":"amd64"});
        let mut index = json!({"schemaVersion":2,"manifests":[root]});
        let amd = index.to_string().into_bytes();
        index["manifests"][0]["platform"]["architecture"] = json!("arm64");
        let arm = index.to_string().into_bytes();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut app = axum::Router::new().fallback(|| async { StatusCode::NOT_FOUND });
        for doc in [&leaf, &amd, &arm, &malformed] {
            let path = format!("/v2/team/app/manifests/{}", Digest::of(doc));
            let bytes = doc.clone();
            app = app.route(&path, get(move || async move { bytes }));
        }
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let external = |bytes: &[u8]| {
            let mut m = machine(&image(bytes), "bbbbbbbbbbbbbbbb", "stopped");
            m.spec.image = format!("{addr}/team/app@{}", Digest::of(bytes));
            m
        };
        let machines = [external(&amd)];
        let graph = Graph::build(OWNER, HOST, &[], &[], &machines).unwrap();
        let err = graph
            .check_external_keys(&machines, OWNER, "image-key/team.0123456789abcdef")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("bbbbbbbbbbbbbbbb"));
        graph
            .check_external_keys(&machines, OWNER, "image-key/free")
            .await
            .unwrap();
        for bad in [arm.as_slice(), malformed.as_slice(), b"missing"] {
            assert!(
                graph
                    .check_external_keys(&[external(bad)], OWNER, "image-key/free")
                    .await
                    .is_err()
            );
        }
    }
}
