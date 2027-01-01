//! The client for Trustee's admin resource API on loopback. It writes, deletes, lists names and
//! reads the usage of each owner.
//! It has no call that reads a resource value: Trustee serves values only to attested guests.

use std::collections::BTreeSet;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use axum::body::{Body, Bytes, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use hyper::body::Body as _;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::admin::AdminKey;
use crate::api::{Account, List, MAX_LIST, Name, Resource, Usage};
use crate::records::{Condition, Entry, Stored};
use crate::ticket::owner_ok;

/// The largest answer to a write or a delete. Trustee answers both with an empty body.
const MAX_REPLY: usize = 64 * 1024;
/// The time that Trustee gets for one usage count. The proxy waits 30 seconds for the answer.
const USAGE_TIMEOUT: Duration = Duration::from_secs(25);
/// The longest stored name of an owner is a member record: `_group.<48>/<8>.<96>`.
const MAX_NAME: usize = 36 + 1 + 55 + 1 + 105;
// Entry sizes include a comma, so subtract the last comma from the envelope.
const LIST_OVERHEAD: usize = r#"{"resources":[]}"#.len() - 1;
const MAX_CURSOR_OVERHEAD: usize = r#","next":"""#.len() + 63 + 1 + 63;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("Trustee is unreachable: {0}")]
    Unreachable(String),
    #[error("Trustee answered {0}")]
    Status(StatusCode),
    #[error("Trustee answered a bad name list")]
    BadList,
    #[error("Trustee answered a bad usage")]
    BadUsage,
}

/// One entry of Trustee's usage answer: the first path segment of the names, and their totals.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Total {
    name: String,
    keys: u64,
    bytes: u64,
}

pub struct Trustee {
    addr: SocketAddr,
    admin: AdminKey,
    timeout: Duration,
    usage_timeout: Duration,
}

/// What becomes of the body of an answer.
enum Sink<'a> {
    /// At most `MAX_REPLY` bytes, and dropped.
    Drop,
    /// A name list of any length, read through the filter.
    Names(&'a mut NameFilter),
    /// Kept whole, up to `MAX_LIST` bytes.
    Whole(&'a mut Bytes),
}

impl Trustee {
    pub fn new(addr: SocketAddr, admin: AdminKey) -> Self {
        Self {
            addr,
            admin,
            timeout: Duration::from_secs(10),
            usage_timeout: USAGE_TIMEOUT,
        }
    }

    /// The same with another time limit, for the tests.
    #[cfg(test)]
    pub(crate) fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self.usage_timeout = timeout;
        self
    }

    /// Stores `value` under `resource`, replacing any stored value. Trustee answers after
    /// the value is on the disk. With a false condition it stores nothing and answers 412.
    pub async fn put(
        &self,
        resource: &Resource,
        value: Bytes,
        condition: Option<&Condition>,
        now: i64,
    ) -> Result<(), StoreError> {
        self.call(
            Method::POST,
            &under(resource, condition),
            value,
            now,
            Sink::Drop,
        )
        .await
    }

    /// Deletes `resource`. Trustee treats a missing resource as deleted.
    pub async fn delete(
        &self,
        resource: &Resource,
        condition: Option<&Condition>,
        now: i64,
    ) -> Result<(), StoreError> {
        self.call(
            Method::DELETE,
            &under(resource, condition),
            Bytes::new(),
            now,
            Sink::Drop,
        )
        .await
    }

    /// Streams Trustee's names into the records of `owner` and one bounded page of its names.
    pub async fn names(
        &self,
        owner: &str,
        after: Option<Name>,
        now: i64,
    ) -> Result<Stored, StoreError> {
        let mut filter = NameFilter::new(owner, after);
        self.call(
            Method::GET,
            "/kbs/v0/resource",
            Bytes::new(),
            now,
            Sink::Names(&mut filter),
        )
        .await?;
        filter.finish()
    }

    /// One page of at most `limit` owners after `after`. Trustee adds up the stored files, so this
    /// process sees no name and no value.
    pub async fn usage(&self, after: &str, limit: usize, now: i64) -> Result<Usage, StoreError> {
        // One entry more for `triton-op`, and one that tells if another page follows.
        let asked = limit + 2;
        let path = format!("/kbs/v0/resource?usage={asked}&after={after}");
        let mut body = Bytes::new();
        self.call(
            Method::GET,
            &path,
            Bytes::new(),
            now,
            Sink::Whole(&mut body),
        )
        .await?;
        let totals: Vec<Total> = serde_json::from_slice(&body).map_err(|_| StoreError::BadUsage)?;
        let first = totals.first().is_none_or(|t| t.name.as_str() > after);
        if !first || !totals.is_sorted_by(|a, b| a.name < b.name) {
            return Err(StoreError::BadUsage);
        }
        let cut = totals.len() >= asked;
        // Any other first segment is no account, as `triton-op` for the operator's names.
        let mut accounts: Vec<Account> = totals
            .into_iter()
            .filter(|t| owner_ok(&t.name))
            .map(|t| Account {
                owner: t.name,
                keys: t.keys,
                bytes: t.bytes,
            })
            .collect();
        let more = accounts.len() > limit;
        if cut && !more {
            return Err(StoreError::BadUsage);
        }
        accounts.truncate(limit);
        let next = accounts.last().map(|a| a.owner.clone()).filter(|_| more);
        Ok(Usage { accounts, next })
    }

    /// Sends one admin request and gives the answer to `sink`. The time limit bounds each wait for
    /// Trustee, and the whole of a call that drops its answer.
    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Bytes,
        now: i64,
        sink: Sink<'_>,
    ) -> Result<(), StoreError> {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, self.addr.to_string())
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", self.admin.token(now)),
            )
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::from(body))
            .map_err(|e| StoreError::Unreachable(e.to_string()))?;
        match sink {
            Sink::Drop => step(self.timeout, self.send(request, sink, self.timeout)).await?,
            Sink::Names(_) => self.send(request, sink, self.timeout).await,
            Sink::Whole(_) => {
                let limit = self.usage_timeout;
                step(limit, self.send(request, sink, limit)).await?
            }
        }
    }

    async fn send(
        &self,
        request: Request<Body>,
        sink: Sink<'_>,
        limit: Duration,
    ) -> Result<(), StoreError> {
        let err = |e: &dyn std::fmt::Display| StoreError::Unreachable(e.to_string());
        let tcp = step(limit, TcpStream::connect(self.addr))
            .await?
            .map_err(|e| err(&e))?;
        let connecting = hyper::client::conn::http1::handshake(TokioIo::new(tcp));
        let (mut sender, conn) = step(limit, connecting).await?.map_err(|e| err(&e))?;
        let _conn = AbortOnDrop(tokio::spawn(conn));
        let response = step(limit, sender.send_request(request))
            .await?
            .map_err(|e| err(&e))?;
        if response.status() != StatusCode::OK {
            return Err(StoreError::Status(response.status()));
        }
        let mut body = response.into_body();
        let filter = match sink {
            Sink::Names(filter) => filter,
            Sink::Drop => {
                let read = to_bytes(Body::new(body), MAX_REPLY).await;
                return read.map(drop).map_err(|e| err(&e));
            }
            Sink::Whole(whole) => {
                *whole = to_bytes(Body::new(body), MAX_LIST)
                    .await
                    .map_err(|e| err(&e))?;
                return Ok(());
            }
        };
        while let Some(frame) =
            step(limit, poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))).await?
        {
            if let Some(data) = frame.map_err(|e| err(&e))?.data_ref() {
                filter.feed(data)?;
            }
        }
        Ok(())
    }
}

/// Aborts a spawned connection driver when dropped (including on timeout or cancellation).
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The path of a change with its condition.
fn under(resource: &Resource, condition: Option<&Condition>) -> String {
    let path = resource.trustee_path();
    match condition {
        None => path,
        Some(Condition { record, current }) => {
            format!("{path}?record={record}&current={current}")
        }
    }
}

/// Waits for `future` for at most `limit`.
async fn step<T>(
    limit: Duration,
    future: impl std::future::Future<Output = T>,
) -> Result<T, StoreError> {
    timeout(limit, future)
        .await
        .map_err(|_| StoreError::Unreachable("timeout".into()))
}

/// Reads a JSON array of stored names into the records of the owner and a sorted page of its names.
struct NameFilter {
    owner: String,
    /// The records. Its list stays empty until the end.
    stored: Stored,
    after: Option<Name>,
    kept: BTreeSet<Name>,
    size: usize,
    /// All names at or beyond this name belong to a later page.
    first_excluded: Option<Name>,
    /// The bytes of the string being read. `None` between strings.
    name: Option<Vec<u8>>,
    /// The string being read cannot be a resource name: it has an escape or is too long.
    skip: bool,
    escape: bool,
    opened: bool,
    closed: bool,
}

impl NameFilter {
    fn new(owner: &str, after: Option<Name>) -> Self {
        Self {
            owner: owner.into(),
            stored: Stored::default(),
            after,
            kept: BTreeSet::new(),
            size: LIST_OVERHEAD,
            first_excluded: None,
            name: None,
            skip: false,
            escape: false,
            opened: false,
            closed: false,
        }
    }

    fn feed(&mut self, data: &[u8]) -> Result<(), StoreError> {
        for &b in data {
            let Some(name) = &mut self.name else {
                match b {
                    b'[' if !self.opened => self.opened = true,
                    b']' if self.opened && !self.closed => self.closed = true,
                    b'"' if self.opened && !self.closed => {
                        self.name = Some(Vec::new());
                        self.skip = false;
                    }
                    b',' if self.opened && !self.closed => {}
                    b' ' | b'\t' | b'\r' | b'\n' => {}
                    _ => return Err(StoreError::BadList),
                }
                continue;
            };
            if self.escape {
                self.escape = false;
            } else if b == b'\\' {
                self.escape = true;
                self.skip = true;
            } else if b == b'"' {
                let name = self.name.take().unwrap();
                self.sort(&name)?;
            } else if !self.skip {
                name.push(b);
                if name.len() > MAX_NAME {
                    self.skip = true;
                }
            }
        }
        Ok(())
    }

    /// Keeps one whole name of the owner. A name with an underscore that is no record fails the
    /// list, because a record that goes missing would make an older one the current one.
    fn sort(&mut self, name: &[u8]) -> Result<(), StoreError> {
        let rest = name
            .strip_prefix(self.owner.as_bytes())
            .and_then(|rest| rest.strip_prefix(b"/"));
        let Some(rest) = rest else { return Ok(()) };
        let rest = std::str::from_utf8(rest).map_err(|_| StoreError::BadList)?;
        let entry = rest
            .split_once('/')
            .filter(|_| !self.skip)
            .and_then(|(kind, tag)| Entry::parse(&self.owner, kind, tag));
        match entry {
            Some(Entry::Name(name)) => self.keep(name),
            Some(Entry::Approval(group, host_data)) => {
                self.stored.approvals.insert((group, host_data));
            }
            Some(Entry::Group(group, record)) => {
                self.stored.groups.entry(group).or_default().insert(record);
            }
            Some(Entry::Holder(space, record)) => {
                self.stored.holders.entry(space).or_default().insert(record);
            }
            None if rest.starts_with('_') => return Err(StoreError::BadList),
            None => {}
        }
        Ok(())
    }

    fn keep(&mut self, name: Name) {
        if self.after.as_ref().is_some_and(|after| &name <= after)
            || self
                .first_excluded
                .as_ref()
                .is_some_and(|first| &name >= first)
        {
            return;
        }
        let size = entry_size(&name);
        if !self.kept.insert(name) {
            return;
        }
        self.size += size;
        let has_next = self.first_excluded.is_some() || self.size > MAX_LIST;
        if has_next {
            while self.size > MAX_LIST - MAX_CURSOR_OVERHEAD {
                let name = self.kept.pop_last().expect("the page contains a name");
                self.size -= entry_size(&name);
                self.first_excluded = Some(name);
            }
        }
    }

    fn finish(self) -> Result<Stored, StoreError> {
        if self.closed && self.name.is_none() {
            let mut next = None;
            if self.first_excluded.is_some() {
                next = self.kept.last().map(Name::cursor);
            }
            let list = List {
                resources: self.kept.into_iter().collect(),
                next,
            };
            Ok(Stored {
                list,
                ..self.stored
            })
        } else {
            Err(StoreError::BadList)
        }
    }
}

fn entry_size(name: &Name) -> usize {
    name.kind.len() + name.tag.len() + r#"{"type":"","tag":""},"#.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "00000000-0000-4000-8000-000000000001";

    fn filter(pieces: &[&[u8]]) -> Result<Vec<String>, StoreError> {
        let mut f = NameFilter::new(OWNER, None);
        for p in pieces {
            f.feed(p)?;
        }
        Ok(f.finish()?
            .list
            .resources
            .iter()
            .map(Name::cursor)
            .collect())
    }

    #[test]
    fn the_filter_keeps_one_owner_from_a_list_in_pieces() {
        let other = "00000000-0000-4000-8000-000000000002";
        let list = serde_json::to_vec(&[
            format!("{other}/secret/a"),
            format!("{OWNER}/secret/a"),
            "default/key/1".to_string(),
            format!("{OWNER}/secret/q\"uote"),
            format!("{OWNER}/secret/{}", "x".repeat(200)),
            format!("{OWNER}/registry/auth"),
            format!("{OWNER}0/secret/b"),
        ])
        .unwrap();
        let want = vec!["registry/auth", "secret/a"];
        assert_eq!(filter(&[&list]).unwrap(), want);
        // Every split point gives the same names.
        for at in 0..list.len() {
            assert_eq!(filter(&[&list[..at], &list[at..]]).unwrap(), want, "{at}");
        }
        let bytes: Vec<&[u8]> = list.chunks(1).collect();
        assert_eq!(filter(&bytes).unwrap(), want);
        assert_eq!(filter(&[b" [ ]\n"]).unwrap(), Vec::<String>::new());
    }

    /// A lost member record would make removed keys valid again.
    #[test]
    fn the_filter_keeps_the_longest_record_and_loses_none() {
        let group = format!(
            "{OWNER}/_group.{}/99999999.{}",
            "a".repeat(48),
            "b".repeat(96)
        );
        assert_eq!(group.len(), MAX_NAME);
        let holder = format!(
            "{OWNER}/_holder.{}/00000001.{}",
            "a".repeat(48),
            "b".repeat(64)
        );
        let mut f = NameFilter::new(OWNER, None);
        f.feed(&serde_json::to_vec(&[&group, &holder]).unwrap())
            .unwrap();
        let stored = f.finish().unwrap();
        let groups: Vec<_> = stored.groups.values().flatten().collect();
        assert_eq!((groups.len(), groups[0].number), (1, 99_999_999));
        assert_eq!(stored.holders.len(), 1);
        assert!(stored.list.resources.is_empty());
        for bad in [
            format!("{group}b"),
            group.replace("99999999", "9999999"),
            group.replace("_group", "_groups"),
            format!("{OWNER}/_new/x"),
        ] {
            let list = serde_json::to_vec(&[&bad]).unwrap();
            assert!(
                matches!(filter(&[&list]), Err(StoreError::BadList)),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_filter_refuses_what_is_not_a_whole_array_of_strings() {
        for bad in [
            &b""[..],
            b"[",
            b"[\"a\"",
            b"[\"a",
            b"{\"a\":1}",
            b"[1]",
            b"[null]",
            b"[\"a\"]]",
            b"[\"a\"][",
            b"\"a\"",
            b"[\"a\"] x",
        ] {
            assert!(
                matches!(filter(&[bad]), Err(StoreError::BadList)),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn the_filter_holds_only_the_owner_names_of_a_list_over_4_mib() {
        let mut f = NameFilter::new(OWNER, None);
        f.feed(b"[").unwrap();
        let other = format!(
            "\"00000000-0000-4000-8000-000000000002/secret/{}\",",
            "t".repeat(63)
        );
        let mut fed = 1;
        while fed < 5 * 1024 * 1024 {
            f.feed(other.as_bytes()).unwrap();
            fed += other.len();
        }
        f.feed(format!("\"{OWNER}/secret/mine\"]").as_bytes())
            .unwrap();
        let page = f.finish().unwrap().list;
        assert_eq!(page.resources.len(), 1);
        assert_eq!(page.resources[0].cursor(), "secret/mine");
        assert!(page.next.is_none());
    }
}
