//! Plan deletions only after reading every manifest and every Machine in the account.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use anyhow::{Context as _, bail, ensure};
use serde::Deserialize;
use triton_machine_image::Digest;
use triton_machine_image::encrypt::{ANNOTATION_KEY_PACKET, OCI_MANIFEST};

use super::{Image, Machine};
use crate::machine::{api, imagekey, inspect, push, registry::Reference};

pub(super) fn validate_image(owner: &str, image: &Image) -> anyhow::Result<()> {
    ensure!(api::valid_account(owner), "invalid account ID");
    let (account, name) = image
        .repository
        .split_once('/')
        .context("missing repository owner")?;
    ensure!(
        account == owner,
        "the registry returned an image of another account"
    );
    push::check_repository(name, 255 - owner.len() - 1)?;
    image.digest.parse::<Digest>()?;
    for tag in &image.tags {
        push::check_tag(tag)?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u32,
    media_type: String,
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
    users: Vec<String>,
    keep: bool,
}

pub(super) struct Graph {
    nodes: Vec<Node>,
    refs: Vec<String>,
    keys: BTreeMap<String, usize>,
    order: Vec<usize>,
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
        for (i, raw) in manifests.iter().enumerate() {
            ensure!(
                Digest::of(raw).to_string() == images[i].digest,
                "manifest digest mismatch for {}",
                graph.refs[i]
            );
            let m: Manifest =
                serde_json::from_slice(raw).with_context(|| format!("read {}", graph.refs[i]))?;
            ensure!(m.schema_version == 2, "unsupported manifest schema");
            match (m.media_type.as_str(), m.manifests, m.config, m.layers) {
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
                            graph.keys.insert(key.resource_name, i);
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
            let &i = lookup
                .get(&(image.repository.as_str(), digest.as_str()))
                .with_context(|| format!("missing image for Machine {}", machine.id))?;
            let user = if machine.name.is_empty() {
                machine.id.clone()
            } else {
                format!("{} ({})", machine.name, machine.id)
            };
            graph.nodes[i].users.push(user);
            graph.nodes[i].keep = true;
        }

        // Visit an index before its children. A shared child inherits every parent's protections.
        let mut ready: VecDeque<_> = (0..images.len()).filter(|&i| parents[i] == 0).collect();
        while let Some(i) = ready.pop_front() {
            graph.order.push(i);
            let node = &mut graph.nodes[i];
            node.users.sort_unstable();
            node.users.dedup();
            let keep = node.keep;
            let users = node.users.clone();
            for j in std::mem::take(&mut node.children) {
                graph.nodes[j].keep |= keep;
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

    pub(super) fn users(&self, i: usize) -> &[String] {
        &self.nodes[i].users
    }

    pub(super) fn remove(&self, i: usize) -> anyhow::Result<()> {
        let node = &self.nodes[i];
        ensure!(
            node.users.is_empty(),
            "image in use by {}",
            node.users.join(", ")
        );
        if let Some(parent) = node.parent {
            bail!("image still belongs to index {}", self.refs[parent]);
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

    pub(super) fn remove_key(&self, resource_name: &str) -> anyhow::Result<()> {
        for (key, &i) in &self.keys {
            // Older layers name the key without its fingerprint.
            if key == resource_name
                || imagekey::parse_tag(resource_name).is_some_and(|(label, _)| key == label)
                || imagekey::parse_tag(key).is_some_and(|(label, _)| resource_name == label)
            {
                bail!("image {} needs key {key}", self.refs[i]);
            }
        }
        Ok(())
    }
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
        assert!(build(&row, &raw, &[user.clone()]).is_err());
        user.owner = OWNER.into();
        user.spec.image = format!("{HOST}/{OWNER}/missing@{}", row.digest);
        assert!(build(&row, &raw, &[user]).is_err());
        for repo in [
            format!("{OTHER}/team/app"),
            format!("{OWNER}/../app"),
            format!("{OWNER}/x?z"),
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
        for key in ["legacy", "legacy.1111111111111111", "team", version] {
            assert!(g.remove_key(key).is_err(), "{key}");
        }
        g.remove_key("team.1111111111111111").unwrap();
        g.remove_key("free").unwrap();
        for bad in [
            "".into(),
            format!("{old},bad"),
            packet(OTHER, "team"),
            packet(OWNER, "../key"),
        ] {
            assert!(encrypted(&bad).is_err());
        }
    }
}
