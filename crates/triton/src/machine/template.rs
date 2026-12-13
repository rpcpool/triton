//! Fills the Pod template the same way the scheduler renders a machine Pod. The signed trust
//! document names the accepted templates by hash. A build without an approval key, or a
//! document without the list, accepts the template compiled into this CLI alone.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use sha2::{Digest as _, Sha384};

use super::store;
use crate::kbs::{domain, series, trust};

/// The Pod template compiled into this CLI.
pub const TEMPLATE: &str = include_str!("pod-template.json");
/// The init-data key that names the template of a machine by its hash.
pub const KEY: &str = "triton.pod-template";
/// The largest template file.
pub const MAX_LEN: usize = 64 * 1024;

pub const ID: &str = "${ID}";
pub const OWNER: &str = "${OWNER}";
pub const IMAGE: &str = "${IMAGE}";
pub const VCPUS: &str = "${VCPUS}";
pub const MEMORY_MB: &str = "${MEMORY_MB}";
pub const INIT_DATA: &str = "${INIT_DATA}";

const KNOWN: [&str; 6] = [ID, OWNER, IMAGE, VCPUS, MEMORY_MB, INIT_DATA];
const REQUIRED: [&str; 5] = [ID, IMAGE, VCPUS, MEMORY_MB, INIT_DATA];

#[derive(Debug, Clone)]
pub struct Values<'a> {
    pub id: &'a str,
    pub owner: &'a str,
    pub image: &'a str,
    pub vcpus: u32,
    pub memory_mb: u32,
}

/// Every `${NAME}` in the template, in order of first use.
pub fn placeholders(template: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("${") {
        let Some(len) = rest[start..].find('}') else {
            break;
        };
        let p = &rest[start..start + len + 1];
        if !out.contains(&p) {
            out.push(p);
        }
        rest = &rest[start + len + 1..];
    }
    out
}

/// The owner label value the CLI renders. genpolicy 4.2.0 leaves labels out of the policy,
/// so the init-data does not depend on it. The scheduler sets the real owner.
pub const OWNER_STAND_IN: &str = "unknown";

/// The SHA-384 of the exact bytes of a template file, 96 hex characters.
pub fn hash_of(file: &[u8]) -> String {
    hex::encode(Sha384::digest(file))
}

/// The network reads of the template rules. Tests replace them.
pub trait Source {
    async fn trust_document(&self, url: &str) -> anyhow::Result<Vec<u8>>;
    async fn template(&self, url: &str) -> anyhow::Result<Vec<u8>>;
}

/// The public HTTPS reads.
pub struct Web;

impl Source for Web {
    async fn trust_document(&self, url: &str) -> anyhow::Result<Vec<u8>> {
        series::trust_document(url).await
    }

    async fn template(&self, url: &str) -> anyhow::Result<Vec<u8>> {
        series::pod_template(url, MAX_LEN).await
    }
}

/// What the template rules stand on: the approval key, the trust document and the cache folder.
pub struct Ground {
    pub key: Option<trust::Key>,
    pub trust_url: String,
    /// The folder of the verified template files, one file per hash.
    pub cache: PathBuf,
    pub now: u64,
}

impl Ground {
    pub fn compiled() -> anyhow::Result<Self> {
        Ok(Self {
            key: domain::OFFICIAL.key()?,
            trust_url: domain::OFFICIAL.trust_url()?,
            cache: crate::kbs::data_root()?.join("pod-templates"),
            now: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs(),
        })
    }
}

/// The templates that this run accepts. `signed` is the list of the signed trust document.
/// None: the template of this CLI alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    signed: Option<Vec<String>>,
}

impl Accepted {
    /// Reads the signed trust document when the build has a key. A list in it is the rule.
    pub async fn read(source: &impl Source, ground: &Ground) -> anyhow::Result<Self> {
        let Some(key) = &ground.key else {
            return Ok(Self { signed: None });
        };
        let fetched = source.trust_document(&ground.trust_url).await;
        let (read, _) = trust::read(fetched, key, &ground.trust_url, ground.now)?;
        let signed = Some(read.pod_templates).filter(|list| !list.is_empty());
        Ok(Self { signed })
    }

    /// The hash that `create` uses: the last signed one, or the one of this CLI.
    pub fn current(&self) -> String {
        match self.signed.as_deref().and_then(<[String]>::last) {
            Some(hash) => hash.clone(),
            None => hash_of(TEMPLATE.as_bytes()),
        }
    }

    /// Where the accepted templates come from, for a message.
    pub fn origin(&self) -> &'static str {
        match self.signed {
            Some(_) => "the signed trust document",
            None => "this triton build",
        }
    }

    /// Refuses a hash that is not accepted.
    pub fn check(&self, hash: &str) -> anyhow::Result<()> {
        ensure!(
            trust::is_sha384_hex(hash),
            "the pod template hash {hash:?} is not 96 lowercase hex characters"
        );
        match &self.signed {
            Some(list) => ensure!(
                list.contains(&hash.to_owned()),
                "the pod template {hash} is not on the list of the signed trust document: it \
                 was never accepted, or it is retired"
            ),
            None => ensure!(
                hash == hash_of(TEMPLATE.as_bytes()),
                "the pod template {hash} is not the template of this triton build, and no \
                 signed trust document names another one"
            ),
        }
        Ok(())
    }
}

/// The current template for a new machine: its hash, its text and where the rule comes from.
pub async fn for_create(
    source: &impl Source,
    ground: &Ground,
) -> anyhow::Result<(String, String, &'static str)> {
    let accepted = Accepted::read(source, ground).await?;
    let hash = accepted.current();
    let text = obtain(&hash, source, ground).await?;
    Ok((hash, text, accepted.origin()))
}

/// Refuses init-data that names a template which is not accepted. Returns the named hash.
/// Init-data without the key is from a machine made with the template of the CLI.
pub async fn check_machine(
    init_data_toml: &str,
    source: &impl Source,
    ground: &Ground,
) -> anyhow::Result<Option<String>> {
    let named = named_in(init_data_toml)?;
    if let Some(hash) = &named {
        Accepted::read(source, ground).await?.check(hash)?;
    }
    Ok(named)
}

/// [`check_machine`], with the text of the template that the machine was made from.
pub async fn of_machine(
    init_data_toml: &str,
    source: &impl Source,
    ground: &Ground,
) -> anyhow::Result<(Option<String>, String)> {
    let named = check_machine(init_data_toml, source, ground).await?;
    let text = match &named {
        Some(hash) => obtain(hash, source, ground).await?,
        None => TEMPLATE.to_owned(),
    };
    Ok((named, text))
}

/// The text of a file whose bytes hash to `hash`.
fn verified(hash: &str, bytes: Vec<u8>) -> anyhow::Result<String> {
    ensure!(
        bytes.len() <= MAX_LEN,
        "it is {} bytes, more than {MAX_LEN}",
        bytes.len()
    );
    let have = hash_of(&bytes);
    ensure!(have == hash, "its bytes hash to {have}");
    String::from_utf8(bytes).context("it is not UTF-8 text")
}

/// The template file with `hash`: the copy of this CLI, the verified copy on disk, or the
/// file of the domain. Every copy is hashed before use.
pub async fn obtain(hash: &str, source: &impl Source, ground: &Ground) -> anyhow::Result<String> {
    let url = domain::OFFICIAL.pod_template_url(hash)?;
    if hash == hash_of(TEMPLATE.as_bytes()) {
        return Ok(TEMPLATE.to_owned());
    }
    let path = ground.cache.join(format!("{hash}.json"));
    if let Some(text) = std::fs::read(&path)
        .ok()
        .and_then(|b| verified(hash, b).ok())
    {
        return Ok(text);
    }
    let bytes = source.template(&url).await?;
    let text = verified(hash, bytes).with_context(|| format!("the pod template at {url}"))?;
    save(&ground.cache, &path, &text)?;
    Ok(text)
}

/// Writes a verified file into the cache: a temporary file, then a rename.
fn save(dir: &Path, path: &Path, text: &str) -> anyhow::Result<()> {
    store::create_private_dir(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    std::io::Write::write_all(&mut tmp, text.as_bytes())?;
    tmp.persist(path)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// The template hash that an init-data document names, if it names one.
pub fn named_in(init_data_toml: &str) -> anyhow::Result<Option<String>> {
    let doc: toml::Table = toml::from_str(init_data_toml).context("parse the init-data")?;
    match doc.get("data").and_then(|d| d.get(KEY)) {
        None => Ok(None),
        Some(toml::Value::String(hash)) => Ok(Some(hash.clone())),
        Some(_) => bail!("the init-data key {KEY} is not a string"),
    }
}

/// Fills `template`: every placeholder except `${INIT_DATA}`, which genpolicy fills.
pub fn fill(template: &str, v: &Values) -> anyhow::Result<String> {
    let found = placeholders(template);
    if let Some(p) = found.iter().find(|p| !KNOWN.contains(p)) {
        bail!("the pod template has an unknown placeholder {p}; update triton");
    }
    if let Some(p) = REQUIRED.iter().find(|p| !found.contains(p)) {
        bail!("the pod template lacks the placeholder {p}; update triton");
    }
    // Create and policy fill a stand-in owner, so the policy must not cover the owner.
    ensure!(
        owner_only_in_label(template),
        "the pod template puts {OWNER} outside the value of the triton.one/owner label"
    );
    for (what, s) in [("machine ID", v.id), ("owner", v.owner), ("image", v.image)] {
        // Values go inside JSON strings unescaped, as the scheduler's own render does.
        if s.bytes()
            .any(|b| !b.is_ascii_graphic() || b == b'"' || b == b'\\')
        {
            bail!("{what} {s:?} has characters a pod spec cannot carry");
        }
    }
    Ok(template
        .replace(ID, v.id)
        .replace(OWNER, v.owner)
        .replace(IMAGE, v.image)
        .replace(VCPUS, &v.vcpus.to_string())
        .replace(MEMORY_MB, &v.memory_mb.to_string()))
}

/// Checks that a filled template has the shape of a Pod: v1, a metadata object and a container.
pub fn check_pod(filled: &str) -> anyhow::Result<()> {
    let pod: serde_json::Value =
        serde_json::from_str(filled).context("the filled pod template is not JSON")?;
    let containers = pod["spec"]["containers"].as_array();
    let missing = if !pod.is_object() {
        "is not a JSON object"
    } else if pod["apiVersion"] != "v1" {
        "has no apiVersion v1"
    } else if pod["kind"] != "Pod" {
        "has no kind Pod"
    } else if !pod["metadata"].is_object() {
        "has no metadata object"
    } else if containers.is_none_or(Vec::is_empty) {
        "has no container in spec.containers"
    } else {
        return Ok(());
    };
    bail!("the filled pod template {missing}")
}

/// Whether every `${OWNER}` is the whole value of the owner label.
fn owner_only_in_label(template: &str) -> bool {
    template.match_indices(OWNER).all(|(i, _)| {
        let before = template[..i].strip_suffix('"').map(str::trim_end);
        let key = before.and_then(|b| b.strip_suffix(':')).map(str::trim_end);
        template[i + OWNER.len()..].starts_with('"')
            && key.is_some_and(|k| k.ends_with("\"triton.one/owner\""))
    })
}

/// A random machine ID from the OS secure random source: 16 lowercase hex characters.
pub fn new_id() -> anyhow::Result<String> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("os random source: {e}"))?;
    Ok(hex::encode(b))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const IMAGE_REF: &str = "ghcr.io/rpcpool/guest@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    pub fn values() -> Values<'static> {
        Values {
            id: "0123456789abcdef",
            owner: "acct-1",
            image: IMAGE_REF,
            vcpus: 2,
            memory_mb: 1024,
        }
    }

    #[test]
    fn fills_the_scheduler_template() {
        let out = fill(TEMPLATE, &values()).unwrap();
        let pod: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(pod["metadata"]["name"], "m-0123456789abcdef");
        assert_eq!(
            pod["metadata"]["labels"]["triton.one/machine"],
            "0123456789abcdef"
        );
        assert_eq!(pod["metadata"]["labels"]["triton.one/owner"], "acct-1");
        let c = &pod["spec"]["containers"][0];
        assert_eq!(c["image"], IMAGE_REF);
        assert_eq!(c["resources"]["limits"]["cpu"], "2");
        assert_eq!(c["resources"]["requests"]["memory"], "1024Mi");
        assert_eq!(
            pod["metadata"]["annotations"]["io.katacontainers.config.hypervisor.cc_init_data"],
            INIT_DATA
        );
        assert_eq!(placeholders(&out), [INIT_DATA]);
    }

    #[test]
    fn placeholder_checks() {
        assert_eq!(placeholders("a ${ID} b ${ID} ${X}"), ["${ID}", "${X}"]);
        let err = fill(&format!("{TEMPLATE} ${{NEW}}"), &values()).unwrap_err();
        assert!(err.to_string().contains("${NEW}"), "{err}");
        let err = fill(&TEMPLATE.replace(IMAGE, "x"), &values()).unwrap_err();
        assert!(err.to_string().contains("${IMAGE}"), "{err}");
        let without = TEMPLATE.replace(",\n      \"triton.one/owner\": \"${OWNER}\"", "");
        assert!(fill(&without, &values()).is_ok());
    }

    #[test]
    fn the_owner_fills_only_the_owner_label() {
        // The label form passes, with any spacing around the colon.
        fill(TEMPLATE, &values()).unwrap();
        let tight = TEMPLATE.replace("\"triton.one/owner\": \"", "\"triton.one/owner\":\"");
        fill(&tight, &values()).unwrap();
        // The scheduler fills the real owner where create and policy fill a stand-in, so a
        // field that the policy covers must not carry it.
        let label = "\"triton.one/owner\": \"${OWNER}\"";
        for bad in [
            TEMPLATE.replace(IMAGE, "${IMAGE}\", \"env\": [\"O=${OWNER}"),
            TEMPLATE.replace(label, "\"triton.one/other\": \"${OWNER}\""),
            TEMPLATE.replace(label, "\"triton.one/owner\": \"x-${OWNER}\""),
        ] {
            let err = fill(&bad, &values()).unwrap_err().to_string();
            assert_eq!(
                err,
                "the pod template puts ${OWNER} outside the value of the triton.one/owner label"
            );
        }
    }

    #[test]
    fn a_filled_template_must_have_the_shape_of_a_pod() {
        check_pod(&fill(TEMPLATE, &values()).unwrap()).unwrap();
        let pod: serde_json::Value =
            serde_json::from_str(&fill(TEMPLATE, &values()).unwrap()).unwrap();
        let edited = |edit: fn(&mut serde_json::Value)| {
            let mut p = pod.clone();
            edit(&mut p);
            p.to_string()
        };
        for (text, want) in [
            ("\"${ID}\"".to_owned(), "is not a JSON object"),
            ("[1]".to_owned(), "is not a JSON object"),
            (
                edited(|p| p["apiVersion"] = "v2".into()),
                "has no apiVersion v1",
            ),
            (
                edited(|p| p["kind"] = "Deployment".into()),
                "has no kind Pod",
            ),
            (
                edited(|p| p["metadata"] = "x".into()),
                "has no metadata object",
            ),
            (
                edited(|p| p["spec"]["containers"] = serde_json::json!([])),
                "has no container in spec.containers",
            ),
            (
                edited(|p| _ = p.as_object_mut().unwrap().remove("spec")),
                "has no container in spec.containers",
            ),
        ] {
            let err = check_pod(&text).unwrap_err().to_string();
            assert_eq!(err, format!("the filled pod template {want}"), "{text}");
        }
    }

    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use crate::kbs::trust::tests as signed;

    /// Serves one trust document and template files by URL, and records every read.
    #[derive(Default)]
    struct Fake {
        document: RefCell<Option<Vec<u8>>>,
        files: RefCell<BTreeMap<String, Vec<u8>>>,
        calls: RefCell<Vec<String>>,
    }

    impl Fake {
        /// A source whose signed part names `list`.
        fn naming(seq: u64, list: &[&str]) -> Self {
            let fake = Self::default();
            fake.name(seq, list);
            fake
        }

        fn name(&self, seq: u64, list: &[&str]) {
            let mut part = signed::signed(seq);
            part.pod_templates = list.iter().map(|h| (*h).to_owned()).collect();
            *self.document.borrow_mut() = Some(signed::body(&part));
        }

        /// Publishes `text` under the name `hash`.
        fn publish(&self, hash: &str, text: &[u8]) {
            let url = domain::OFFICIAL.pod_template_url(hash).unwrap();
            self.files.borrow_mut().insert(url, text.to_vec());
        }

        fn calls(&self) -> Vec<String> {
            std::mem::take(&mut self.calls.borrow_mut())
        }
    }

    impl Source for Fake {
        async fn trust_document(&self, url: &str) -> anyhow::Result<Vec<u8>> {
            assert_eq!(url, signed::URL);
            self.calls.borrow_mut().push("trust document".into());
            self.document.borrow().clone().context("connection refused")
        }

        async fn template(&self, url: &str) -> anyhow::Result<Vec<u8>> {
            self.calls.borrow_mut().push(format!("template {url}"));
            self.files
                .borrow()
                .get(url)
                .cloned()
                .context("404 Not Found")
        }
    }

    fn ground(dir: &Path, key: bool) -> Ground {
        Ground {
            key: key.then(signed::key),
            trust_url: signed::URL.into(),
            cache: dir.join("pod-templates"),
            now: signed::NOW,
        }
    }

    /// Another template than the compiled one, and its hash.
    fn other() -> (String, String) {
        let text = format!("{TEMPLATE}\n");
        (hash_of(text.as_bytes()), text)
    }

    fn own() -> String {
        hash_of(TEMPLATE.as_bytes())
    }

    fn init_data(named: Option<&str>) -> String {
        crate::machine::kbs::initdata_for(
            "0123456789abcdef",
            Some("6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10"),
            None,
            named,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_build_without_a_key_accepts_its_own_template_alone() {
        let dir = tempfile::tempdir().unwrap();
        let (ground, (new, _)) = (ground(dir.path(), false), other());
        // A signed list changes nothing for a build that verifies no signature.
        let fake = Fake::naming(1, &[&new]);
        let accepted = Accepted::read(&fake, &ground).await.unwrap();
        assert_eq!(
            (accepted.current(), accepted.origin()),
            (own(), "this triton build")
        );
        accepted.check(&own()).unwrap();
        let err = accepted.check(&new).unwrap_err().to_string();
        assert!(
            err.contains("is not the template of this triton build"),
            "{err}"
        );
        let (hash, text, _) = for_create(&fake, &ground).await.unwrap();
        assert_eq!((hash, text.as_str()), (own(), TEMPLATE));
        // No read happens, and nothing is stored.
        assert!(fake.calls().is_empty() && std::fs::read_dir(dir.path()).unwrap().next().is_none());
        // A build with a key and a document without the list has the same rule.
        let keyed = self::ground(dir.path(), true);
        let fake = Fake::naming(1, &[]);
        let accepted = Accepted::read(&fake, &keyed).await.unwrap();
        assert_eq!(
            (accepted.current(), accepted.origin()),
            (own(), "this triton build")
        );
        assert!(accepted.check(&new).is_err());
        assert_eq!(fake.calls(), ["trust document"]);
    }

    #[tokio::test]
    async fn the_last_signed_template_is_the_current_one() {
        let dir = tempfile::tempdir().unwrap();
        let (ground, (new, text)) = (ground(dir.path(), true), other());
        let fake = Fake::naming(1, &[&own(), &new]);
        fake.publish(&new, text.as_bytes());
        let accepted = Accepted::read(&fake, &ground).await.unwrap();
        assert_eq!(accepted.origin(), "the signed trust document");
        assert_eq!(accepted.current(), new);
        accepted.check(&own()).unwrap();
        accepted.check(&new).unwrap();
        // A hash off the list is refused, in any form.
        for bad in [
            "0c".repeat(48),
            "0C".repeat(48),
            String::new(),
            "../x".to_owned(),
        ] {
            assert!(accepted.check(&bad).is_err(), "{bad}");
        }
        // `create` reads the document, then the file of the current hash, and keeps a copy.
        let (hash, got, _) = for_create(&fake, &ground).await.unwrap();
        assert_eq!((hash.as_str(), got.as_str()), (new.as_str(), text.as_str()));
        let url = domain::OFFICIAL.pod_template_url(&new).unwrap();
        assert_eq!(
            fake.calls(),
            [
                "trust document".to_owned(),
                "trust document".to_owned(),
                format!("template {url}")
            ]
        );
        // The other order makes the template of this CLI current: no file is read for it.
        fake.name(2, &[&new, &own()]);
        let (hash, got, _) = for_create(&fake, &ground).await.unwrap();
        assert_eq!((hash, got.as_str()), (own(), TEMPLATE));
        assert_eq!(fake.calls(), ["trust document"]);
        // A list without the template of this CLI refuses it.
        fake.name(3, &[&new]);
        let accepted = Accepted::read(&fake, &ground).await.unwrap();
        let err = accepted.check(&own()).unwrap_err().to_string();
        assert!(
            err.contains("is not on the list of the signed trust document"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_template_file_is_used_only_when_its_bytes_hash_to_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let (ground, (new, text)) = (ground(dir.path(), true), other());
        let fake = Fake::default();
        let cached = ground.cache.join(format!("{new}.json"));
        let url = domain::OFFICIAL.pod_template_url(&new).unwrap();
        // Other bytes, bytes over the limit and bytes that are no text are refused and not kept.
        let mut long = text.clone().into_bytes();
        long.resize(MAX_LEN + 1, b' ');
        for (want, bytes) in [
            ("its bytes hash to", TEMPLATE.as_bytes().to_vec()),
            ("more than 65536", long),
        ] {
            fake.publish(&new, &bytes);
            let err = obtain(&new, &fake, &ground).await.unwrap_err();
            assert!(format!("{err:#}").contains(want), "{want}: {err:#}");
            assert!(format!("{err:#}").contains(&url), "{err:#}");
            assert!(!cached.exists());
        }
        let binary = [0xff, 0xfe];
        fake.publish(&hash_of(&binary), &binary);
        let err = obtain(&hash_of(&binary), &fake, &ground).await.unwrap_err();
        assert!(format!("{err:#}").contains("not UTF-8"), "{err:#}");
        assert!(obtain(&"0c".repeat(48), &fake, &ground).await.is_err());
        assert!(obtain("../x", &fake, &ground).await.is_err());
        fake.calls();
        // The right bytes are kept, and the copy serves the next run without a read.
        fake.publish(&new, text.as_bytes());
        assert_eq!(obtain(&new, &fake, &ground).await.unwrap(), text);
        assert_eq!(std::fs::read_to_string(&cached).unwrap(), text);
        assert_eq!(fake.calls(), [format!("template {url}")]);
        assert_eq!(obtain(&new, &fake, &ground).await.unwrap(), text);
        assert!(fake.calls().is_empty());
        // A changed copy is hashed, found wrong, read again and replaced.
        std::fs::write(&cached, TEMPLATE).unwrap();
        assert_eq!(obtain(&new, &fake, &ground).await.unwrap(), text);
        assert_eq!(fake.calls(), [format!("template {url}")]);
        assert_eq!(std::fs::read_to_string(&cached).unwrap(), text);
        // With a changed copy and no file to read, nothing is returned.
        std::fs::write(&cached, TEMPLATE).unwrap();
        fake.files.borrow_mut().clear();
        assert!(obtain(&new, &fake, &ground).await.is_err());
    }

    #[tokio::test]
    async fn a_machine_must_name_an_accepted_template() {
        let dir = tempfile::tempdir().unwrap();
        let (ground, (new, text)) = (ground(dir.path(), true), other());
        let fake = Fake::naming(1, &[&own(), &new]);
        fake.publish(&new, text.as_bytes());
        assert_eq!(named_in(&init_data(Some(&new))).unwrap(), Some(new.clone()));
        // A machine without the key was made from the template of the CLI: no read.
        let old = init_data(None);
        assert_eq!(
            of_machine(&old, &fake, &ground).await.unwrap(),
            (None, TEMPLATE.to_owned())
        );
        assert!(fake.calls().is_empty());
        // A machine on the list gets the file of its hash.
        let made = init_data(Some(&new));
        assert_eq!(
            check_machine(&made, &fake, &ground).await.unwrap(),
            Some(new.clone())
        );
        assert_eq!(
            of_machine(&made, &fake, &ground).await.unwrap(),
            (Some(new.clone()), text)
        );
        // A later document retires the template. The machine no longer verifies.
        fake.name(2, &[&own()]);
        for err in [
            check_machine(&made, &fake, &ground).await.unwrap_err(),
            of_machine(&made, &fake, &ground).await.unwrap_err(),
        ] {
            assert_eq!(
                err.to_string(),
                format!(
                    "the pod template {new} is not on the list of the signed trust document: it \
                     was never accepted, or it is retired"
                )
            );
        }
        // A hash that was never accepted, and a key that is no string, are refused.
        let never = init_data(Some(&"0c".repeat(48)));
        assert!(check_machine(&never, &fake, &ground).await.is_err());
        let number = old.replace("[data]", "[data]\n\"triton.pod-template\" = 7");
        assert!(check_machine(&number, &fake, &ground).await.is_err());
        // A build without a key accepts the hash of its own template and no other.
        let plain = self::ground(dir.path(), false);
        let own_made = init_data(Some(&own()));
        assert_eq!(
            of_machine(&own_made, &fake, &plain).await.unwrap().1,
            TEMPLATE
        );
        assert!(check_machine(&made, &fake, &plain).await.is_err());
    }

    #[tokio::test]
    async fn a_template_url_must_be_https() {
        let err = Web
            .template("http://kbs.ontriton.io/x.json")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("is not an https:// URL"), "{err}");
    }

    #[test]
    fn rejects_values_that_break_json() {
        for image in ["a\"b", "a\\b", "a b", "a\nb"] {
            let v = Values { image, ..values() };
            assert!(fill(TEMPLATE, &v).is_err(), "{image:?}");
        }
    }

    #[test]
    fn ids_are_random_hex() {
        let (a, b) = (new_id().unwrap(), new_id().unwrap());
        assert!(crate::machine::api::valid_id(&a) && a != b);
    }
}
