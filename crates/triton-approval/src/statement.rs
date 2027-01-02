//! The exact bytes that a customer signs: ASCII lines in a fixed order, each ending with `\n`.
//! The first line separates the statements from each other and from every other use of a key.

use std::fmt;
use std::str::FromStr;

use crate::{Error, GroupId, KeySet, Result, lower_hex};

/// The highest number of a key change or a handover: 8 decimal digits.
const MAX_CHANGE: u32 = 99_999_999;

/// The KBS series and the account of a statement. Neither accepts a statement of another one.
#[derive(Debug, Clone, Copy)]
pub struct Scope<'a> {
    /// The pinned genesis hash of the KBS series.
    pub genesis: &'a [u8; 64],
    /// The account ID, a lowercase UUID.
    pub account: &'a str,
}

/// The secrets that the versions of one Machine write: the first 48 hex characters of the
/// init-data hash of the first version. A handover does not change it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Space(String);

impl Space {
    pub const LEN: usize = 48;

    /// The space of a first version, whose init-data names none.
    pub fn of_first(init_data_sha256: &[u8; 32]) -> Self {
        Self(hex::encode(&init_data_sha256[..Self::LEN / 2]))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Space {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        lower_hex(text, Self::LEN)
            .then(|| Self(text.to_owned()))
            .ok_or(Error::Space)
    }
}

impl fmt::Display for Space {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The move of a space from its holder to the approved Machine.
#[derive(Debug, Clone, Copy)]
pub struct Handover<'a> {
    pub space: &'a Space,
    /// 1 for the first handover of a space.
    pub number: u32,
    /// The init-data hash of the Machine that holds the space.
    pub holder_sha256: &'a [u8; 32],
}

/// The bytes of one statement. Only the functions here make one, so its fields are checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement(String);

impl Statement {
    /// Lets the Machine with this init-data hash read the protected secrets that it lists.
    pub fn approval(scope: Scope<'_>, machine: &str, init_data_sha256: &[u8; 32]) -> Result<Self> {
        let head = scope.head("triton machine approval v1")?;
        let subject = subject(machine, init_data_sha256)?;
        Ok(Self(format!("{head}{subject}")))
    }

    /// Approves the Machine as [`Statement::approval`] does and makes it the holder of a space.
    pub fn handover(
        scope: Scope<'_>,
        machine: &str,
        init_data_sha256: &[u8; 32],
        handover: Handover<'_>,
    ) -> Result<Self> {
        let Handover {
            space,
            number,
            holder_sha256,
        } = handover;
        if !(1..=MAX_CHANGE).contains(&number) {
            return Err(Error::Field("handover number"));
        }
        if holder_sha256 == init_data_sha256 {
            return Err(Error::Field("holder"));
        }
        // Before the first handover, only the first version can hold the space.
        if number == 1 && *space != Space::of_first(holder_sha256) {
            return Err(Error::Field("secret space"));
        }
        let head = scope.head("triton machine handover v1")?;
        let subject = subject(machine, init_data_sha256)?;
        let holder = hex::encode(holder_sha256);
        Ok(Self(format!(
            "{head}{subject}space={space}\nhandover={number:08}\nholder-sha256={holder}\n"
        )))
    }

    /// Stores or replaces the protected secret `name` of `group`.
    pub fn store(
        scope: Scope<'_>,
        group: &GroupId,
        name: &str,
        value_sha384: &[u8; 48],
    ) -> Result<Self> {
        if !name_ok(name) {
            return Err(Error::Field("secret name"));
        }
        let head = scope.head("triton secret store v1")?;
        let value = hex::encode(value_sha384);
        Ok(Self(format!(
            "{head}group={group}\nname={name}\nvalue-sha384={value}\n"
        )))
    }

    /// Replaces the keys `old` of `group` by `new`. `change` is 1 for the first change of a group.
    pub fn key_change(
        scope: Scope<'_>,
        group: &GroupId,
        change: u32,
        old: &KeySet,
        new: &KeySet,
    ) -> Result<Self> {
        if !(1..=MAX_CHANGE).contains(&change) {
            return Err(Error::Field("change number"));
        }
        if old == new {
            return Err(Error::Field("new key set"));
        }
        let head = scope.head("triton key change v1")?;
        let (old, new) = (old.hash(), new.hash());
        Ok(Self(format!(
            "{head}group={group}\nchange={change:08}\nold-keys={old}\nnew-keys={new}\n"
        )))
    }

    /// The message for the device. A FIDO2 device gets its SHA-256 as the `clientDataHash`.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// The lines that name the approved Machine.
fn subject(machine: &str, init_data_sha256: &[u8; 32]) -> Result<String> {
    if !lower_hex(machine, 16) {
        return Err(Error::Field("machine ID"));
    }
    let hash = hex::encode(init_data_sha256);
    Ok(format!("machine={machine}\ninit-data-sha256={hash}\n"))
}

impl Scope<'_> {
    fn head(&self, title: &str) -> Result<String> {
        let account = self.account;
        if !account_ok(account) {
            return Err(Error::Field("account"));
        }
        let genesis = hex::encode(self.genesis);
        Ok(format!("{title}\ngenesis={genesis}\naccount={account}\n"))
    }
}

fn account_ok(account: &str) -> bool {
    account.len() == 36
        && account.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// The name rule of the KBS: `[a-z0-9][a-z0-9._-]{0,62}`.
fn name_ok(name: &str) -> bool {
    let word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=63).contains(&name.len())
        && word(name.as_bytes()[0])
        && name.bytes().all(|b| word(b) || b"._-".contains(&b))
}
