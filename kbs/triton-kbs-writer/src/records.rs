//! What the name list says about one account: its names, its approvals, and the numbered records
//! of its key groups and secret spaces. The record with the highest number is the current one.

use std::collections::{BTreeMap, BTreeSet};

use triton_approval::{GroupId, Space};

use crate::api::{List, Name, Resource};

/// The value of a record. Its name says everything.
pub const MARK: &[u8] = b"1";

pub fn lower_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The hash of an init-data, 64 lowercase hex characters.
pub fn host_data_ok(text: &str) -> bool {
    lower_hex(text, 64)
}

/// The tag `<8 digits>.<hash>`. The hash is the one of a key set or of an init-data.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Record {
    pub number: u32,
    pub hash: String,
}

impl Record {
    fn parse(tag: &str, hash_len: usize) -> Option<Self> {
        let (number, hash) = tag.split_once('.')?;
        let digits = number.len() == 8 && number.bytes().all(|b| b.is_ascii_digit());
        (digits && lower_hex(hash, hash_len)).then(|| Self {
            number: number.parse().expect("8 digits"),
            hash: hash.to_owned(),
        })
    }

    pub fn tag(&self) -> String {
        format!("{:08}.{}", self.number, self.hash)
    }
}

/// `current` is the current record of the type `record`. It is empty when there is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    pub record: String,
    pub current: String,
}

impl Condition {
    pub fn on(record: String, current: Option<&Record>) -> Self {
        let current = current.map(Record::tag).unwrap_or_default();
        Self { record, current }
    }
}

pub fn group_type(group: &GroupId) -> String {
    format!("_group.{group}")
}

pub fn holder_type(space: &Space) -> String {
    format!("_holder.{space}")
}

pub fn approval_type(group: &GroupId) -> String {
    format!("_approval.{group}")
}

/// The names of one account.
#[derive(Debug, Default)]
pub struct Stored {
    pub list: List,
    /// The group and the HOST_DATA of each approval.
    pub approvals: BTreeSet<(GroupId, String)>,
    pub groups: BTreeMap<GroupId, BTreeSet<Record>>,
    pub holders: BTreeMap<Space, BTreeSet<Record>>,
}

/// A stored name of an account.
pub enum Entry {
    /// A name that the list shows.
    Name(Name),
    Approval(GroupId, String),
    Group(GroupId, Record),
    Holder(Space, Record),
}

impl Entry {
    /// `None` for a name that this writer never stores.
    pub fn parse(owner: &str, kind: &str, tag: &str) -> Option<Self> {
        if let Some(Resource { kind, tag, .. }) = Resource::parse(owner, kind, tag) {
            return Some(Self::Name(Name { kind, tag }));
        }
        match kind.split_once('.')? {
            ("_approval", g) => {
                host_data_ok(tag).then_some(Self::Approval(g.parse().ok()?, tag.to_owned()))
            }
            ("_group", g) => Some(Self::Group(g.parse().ok()?, Record::parse(tag, 96)?)),
            ("_holder", s) => Some(Self::Holder(s.parse().ok()?, Record::parse(tag, 64)?)),
            _ => None,
        }
    }
}

impl Stored {
    /// The condition under which the Machine `host_data` holds `space`. `None` when another
    /// Machine holds it. Without a record, the first version holds it.
    pub fn held(&self, space: &Space, host_data: &str) -> Option<Condition> {
        let current = self.holders.get(space).and_then(BTreeSet::last);
        let holds = match current {
            None => host_data.starts_with(space.as_str()),
            Some(record) => record.hash == host_data,
        };
        holds.then(|| Condition::on(holder_type(space), current))
    }
}
