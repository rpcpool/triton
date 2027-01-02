//! The key groups of an account. The KBS holds the hash of the current keys of each group, and
//! this computer finds the members by hashing every set of its own keys.

use anyhow::{Context as _, bail, ensure};
use triton_approval::{GroupId, KeySet, MAX_KEYS, Signed, Statement, verify};

use super::device::{Device, Hardware};
use super::ring::{Entry, Ring};
use crate::kbs::protect::GroupRecord;
use crate::kbs::write::Kind;
use crate::secret::Session;

/// A group whose keys are all in `keys.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub id: GroupId,
    pub keys: KeySet,
    /// The number of the last key change.
    pub change: u32,
    /// False until the KBS has the first member record.
    pub started: bool,
}

impl Group {
    fn new(keys: KeySet) -> Self {
        Self {
            id: keys.group_id(),
            keys,
            change: 0,
            started: false,
        }
    }

    /// Stores the first member record when the KBS has none. No route refuses it later.
    pub async fn start(&self, s: &Session) -> anyhow::Result<()> {
        if self.started {
            return Ok(());
        }
        s.writer
            .start_group(&s.ticket, &s.owner, &self.id, &self.keys)
            .await
    }

    pub fn warn_single(&self) {
        if self.keys.iter().count() == 1 {
            eprintln!(
                "warning: key group {} has one key. Without that key you can never change its \
                 secrets or approve a machine again, and there is no reset. Add a backup: `triton \
                 key add`, then `triton key group add`",
                self.id
            );
        }
    }
}

/// The groups of the account in one KBS series.
#[derive(Debug, Default)]
pub struct Groups {
    pub known: Vec<Group>,
    /// Groups with a key that this computer does not have.
    pub unknown: Vec<GroupId>,
    /// Every set of 1 to 4 keys of this computer.
    sets: Vec<KeySet>,
}

/// Every set of 1 to [`MAX_KEYS`] of the keys in `ring`: at most 162.
fn sets(ring: &Ring) -> Vec<KeySet> {
    let count = ring.entries.len();
    (1u32..1 << count)
        .filter(|bits| bits.count_ones() as usize <= MAX_KEYS)
        .filter_map(|bits| {
            let picked = ring.entries.iter().enumerate();
            let picked = picked.filter(|(i, _)| bits & (1 << i) != 0);
            let keys: Vec<&str> = picked.map(|(_, e)| e.key.as_str()).collect();
            KeySet::parse(&keys).ok()
        })
        .collect()
}

impl Groups {
    pub async fn read(s: &Session, ring: &Ring) -> anyhow::Result<Self> {
        Self::of(s.writer.groups(&s.ticket, &s.owner).await?, ring)
    }

    fn of(records: Vec<GroupRecord>, ring: &Ring) -> anyhow::Result<Self> {
        let mut groups = Self {
            sets: sets(ring),
            ..Self::default()
        };
        for record in records {
            let id: GroupId = record.group.parse().context("the KBS listed a bad group")?;
            match groups.sets.iter().find(|s| s.hash() == record.keys_hash) {
                Some(keys) => groups.known.push(Group {
                    id,
                    keys: keys.clone(),
                    change: record.change,
                    started: true,
                }),
                None => groups.unknown.push(id),
            }
        }
        Ok(groups)
    }

    /// The group `id`: one in the KBS, or one that starts with a set of this computer's keys.
    pub fn get(&self, id: &GroupId) -> anyhow::Result<Group> {
        if let Some(group) = self.known.iter().find(|g| g.id == *id) {
            return Ok(group.clone());
        }
        let started = self.unknown.contains(id);
        let first = self.sets.iter().find(|s| s.group_id() == *id);
        match first.filter(|_| !started) {
            Some(keys) => Ok(Group::new(keys.clone())),
            None => bail!(
                "this computer does not have all the keys of group {id}. Add them with `triton \
                 key import`"
            ),
        }
    }

    /// The group that starts with `keys`, or the group in the KBS that has them now.
    fn with(&self, keys: KeySet) -> anyhow::Result<Group> {
        if let Some(group) = self.known.iter().find(|g| g.keys == keys) {
            return Ok(group.clone());
        }
        let id = keys.group_id();
        let taken = self.unknown.contains(&id) || self.known.iter().any(|g| g.id == id);
        ensure!(
            !taken,
            "group {id} started with these keys and has other keys now. Name its current keys, \
             or make a new key for a new group"
        );
        Ok(Group::new(keys))
    }

    /// The group that `create` names in the init-data when nothing else decides it: the first one
    /// in the KBS, or the one that all keys of this computer start.
    pub fn usual(&self, ring: &Ring) -> Option<Group> {
        match self.known.first() {
            Some(first) => Some(first.clone()),
            None => self.with(all(ring).ok()?).ok(),
        }
    }

    /// Picks the group to protect a value with. `named` are key names, and `holding` are the
    /// groups that protect a value with this name already.
    pub fn choose(
        &self,
        ring: &Ring,
        named: &[String],
        holding: &[GroupId],
    ) -> anyhow::Result<Group> {
        if !named.is_empty() {
            let keys = named.iter().map(|n| Ok(ring.get(n)?.key.as_str()));
            let keys = keys.collect::<anyhow::Result<Vec<_>>>()?;
            let keys = KeySet::parse(&keys)?;
            let same: Vec<&Group> = self.known.iter().filter(|g| g.keys == keys).collect();
            let holds: Vec<&&Group> = same.iter().filter(|g| holding.contains(&g.id)).collect();
            return match (holds.as_slice(), same.as_slice()) {
                ([one], _) => Ok((**one).clone()),
                ([], [] | [_]) => self.with(keys),
                _ => bail!(
                    "several key groups have exactly these keys: `triton key group ls` shows \
                     them. Change the keys of one with `triton key group add` or `rm` first"
                ),
            };
        }
        if let Some(id) = holding.iter().find(|id| self.unknown.contains(id)) {
            bail!(
                "key group {id} protects a value with this name, and this computer does not have \
                 all the keys of that group. Add them with `triton key import`, or name other keys \
                 with --key to store a separate value"
            );
        }
        let holding: Vec<&Group> = self
            .known
            .iter()
            .filter(|g| holding.contains(&g.id))
            .collect();
        let group = match (holding.as_slice(), self.known.as_slice()) {
            ([one], _) => (*one).clone(),
            ([], [one]) => one.clone(),
            ([], []) => self.with(all(ring)?)?,
            _ => bail!(
                "you have several key groups. `triton key group ls` shows them: name one by its keys or its ID"
            ),
        };
        for id in &self.unknown {
            eprintln!("note: this computer does not have the keys of group {id}");
        }
        Ok(group)
    }
}

/// The set of every key on this computer.
fn all(ring: &Ring) -> anyhow::Result<KeySet> {
    ensure!(
        !ring.entries.is_empty(),
        "there is no key on this computer. Make one with `triton key add`"
    );
    ensure!(
        ring.entries.len() <= MAX_KEYS,
        "a group has at most {MAX_KEYS} keys, and this computer has more. Name the keys with --key"
    );
    let keys: Vec<&str> = ring.entries.iter().map(|e| e.key.as_str()).collect();
    Ok(KeySet::parse(&keys)?)
}

/// The keys of this computer and the device that signs with them.
pub struct Desk {
    pub ring: Ring,
    pub device: Box<dyn Device>,
}

impl Desk {
    pub fn open() -> anyhow::Result<Self> {
        Ok(Self {
            ring: Ring::open()?,
            device: Box::new(Hardware),
        })
    }

    /// The keys with these seeds, in memory.
    #[cfg(test)]
    pub(crate) fn software(seeds: &[u8]) -> Self {
        use super::device::software::{Software, entry};
        let entries = seeds.iter().map(|s| entry(&format!("k{s}"), *s));
        let mut ring = Ring::default();
        ring.entries.extend(entries);
        Self {
            ring,
            device: Box::new(Software::default()),
        }
    }

    /// Fails when nobody can sign here for one of `groups`. Call it before anything changes.
    pub fn ready<'a>(&self, groups: impl IntoIterator<Item = &'a Group>) -> anyhow::Result<()> {
        self.device.ready()?;
        for group in groups {
            ensure!(
                self.ring.can_sign(&group.keys),
                "this computer has only the public keys of group {}. Use the computer that made one \
                 of them, or import the line that `triton key ls` prints there: {}",
                group.id,
                self.ring.names(&group.keys)
            );
        }
        Ok(())
    }

    /// Signs `statement` so that every set in `sets` has the signature of a member, with as few
    /// touches as it can. The result has one signature for each set, each checked here.
    pub fn sign_for(
        &mut self,
        statement: &Statement,
        sets: &[&KeySet],
    ) -> anyhow::Result<Vec<Signed>> {
        let mut signed: Vec<Option<Signed>> = vec![None; sets.len()];
        loop {
            let open: Vec<usize> = (0..sets.len()).filter(|&i| signed[i].is_none()).collect();
            if open.is_empty() {
                return Ok(signed.into_iter().flatten().collect());
            }
            let serves = |e: &Entry| open.iter().filter(|&&i| sets[i].contains(&e.key)).count();
            let usable = self.ring.entries.iter().filter(|e| e.handle.is_some());
            let mut keys: Vec<&Entry> = usable.filter(|e| serves(e) > 0).collect();
            // The key for the most sets comes first. The others stay, because it can be lost.
            keys.sort_by_key(|e| std::cmp::Reverse(serves(e)));
            ensure!(
                !keys.is_empty(),
                "this computer has only the public line of every key that can sign this. Use the \
                 computer that made one of them, or import the line that `triton key ls` prints \
                 there: {}",
                self.ring.names(sets[open[0]])
            );
            let signature = self.device.sign(&keys, statement)?;
            let mut used = false;
            for i in open {
                if sets[i].iter().any(|k| k.as_str() == signature.key) {
                    verify(statement, sets[i], &signature).context("check the new signature")?;
                    signed[i] = Some(signature.clone());
                    used = true;
                }
            }
            ensure!(used, "another key signed");
        }
    }
}

/// The groups that the types in `kinds` need an approval of, each once.
pub fn needed<'a>(kinds: impl IntoIterator<Item = &'a Kind>) -> Vec<GroupId> {
    let mut groups: Vec<GroupId> = kinds
        .into_iter()
        .filter_map(|k| k.group().cloned())
        .collect();
    groups.sort();
    groups.dedup();
    groups
}
