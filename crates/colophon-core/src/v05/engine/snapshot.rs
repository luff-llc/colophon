//! The local store's sealed snapshot (the storage lane of the foundation line): what a device keeps so that opening
//! costs what changed, not what the library holds.
//!
//! A saved state is one small sealed header ([`super::checkpoint::Body`]) and, per namespace, sealed parts:
//!
//! * **memo chunks** (`<namespace>/memo/<id>`): the judgement memo of the records held, in a compact binary form.
//!   A chunk is immutable: a save adds one chunk for the records that arrived since the last, and a compaction folds
//!   the chunks into one. So an everyday save seals what changed, never the whole history;
//! * **the fold** (`<namespace>/fold/<id>`): the namespace's folded state at some prefix of its operations. It is sealed
//!   again only at a compaction, or when it no longer is a prefix of what the account folds; the operations after it
//!   are folded again at open, which costs the tail.
//!
//! Every part is a cache under the device-held key and bound to the account, the identity, the scope and its own
//! name (`seal::seal`). A part that fails its seal is ignored and what it covered opens cold. Nothing here is read
//! as verified state: a memo entry is used only for the exact bytes and the exact author key it was made for.
use crate::v05::records::{HeaderMemo, Level, LiveStamp, RecordMemo};
use crate::v05::Unknown;

/// The memo chunk format.
const MEMO_MAGIC: &[u8; 4] = b"CSM1";
/// Chunks per namespace past which a save compacts the memo into one.
pub const MAX_CHUNKS: usize = 8;

/// The part name of a namespace's fold.
pub fn fold_part(namespace: &str, id: &str) -> String {
    format!("{namespace}/fold/{id}")
}
/// The part name of a memo chunk.
pub fn memo_part(namespace: &str, id: &str) -> String {
    format!("{namespace}/memo/{id}")
}
/// What a part name names: `(namespace, true)` for a memo chunk, `(namespace, false)` for a fold. Every name ends in
/// an ID made from the part's content and everything it is sealed under ([`chunk_id`]), so a host that keeps parts as
/// files writes only the names it does not hold yet, and a part sealed differently is always another name.
pub fn parse_part(name: &str) -> Option<(&str, bool)> {
    if let Some((ns, _)) = name.split_once("/memo/") {
        return Some((ns, true));
    }
    let (ns, _) = name.split_once("/fold/")?;
    Some((ns, false))
}

struct W(Vec<u8>);
impl W {
    fn v(&mut self, mut n: u64) {
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                self.0.push(b);
                return;
            }
            self.0.push(b | 0x80);
        }
    }
    fn i(&mut self, n: i64) {
        self.v(((n << 1) ^ (n >> 63)) as u64);
    }
    fn b(&mut self, bytes: &[u8]) {
        self.v(bytes.len() as u64);
        self.0.extend_from_slice(bytes);
    }
    fn s(&mut self, s: &str) {
        self.b(s.as_bytes());
    }
    fn hex32(&mut self, s: &str) {
        self.0
            .extend_from_slice(&unhex(s).unwrap_or_else(|| vec![0; 32]));
    }
}
struct R<'a>(&'a [u8]);
impl<'a> R<'a> {
    fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
    fn v(&mut self) -> Option<u64> {
        let mut n = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.u8()?;
            n |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Some(n);
            }
        }
        None
    }
    fn i(&mut self) -> Option<i64> {
        let n = self.v()?;
        Some(((n >> 1) as i64) ^ -((n & 1) as i64))
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(a)
    }
    fn b(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.v()?).ok()?;
        self.take(n)
    }
    fn s(&mut self) -> Option<String> {
        String::from_utf8(self.b()?.to_vec()).ok()
    }
    fn hex32(&mut self) -> Option<String> {
        Some(crate::v05::engine::hex(self.take(32)?))
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
    Some(
        s.as_bytes()
            .chunks_exact(2)
            .map(|p| digit(p[0]) * 16 + digit(p[1]))
            .collect(),
    )
}

const HAS_HEADER: u8 = 1;
const HAS_VERIFIED: u8 = 2;
const HAS_BODY: u8 = 4;
const HAS_PLAINTEXT: u8 = 8;
const PATH_EXPLICIT: u8 = 16;

/// Encode memo entries as one chunk's plaintext. Signing keys are kept once per chunk; a path is kept only when it is
/// not the one its header names (it always is for a record that verified).
pub fn encode_memo(memo: &[RecordMemo]) -> Vec<u8> {
    let mut keys: Vec<&str> = memo
        .iter()
        .filter_map(|m| m.header.as_ref()?.signing.as_deref())
        .collect();
    keys.sort_unstable();
    keys.dedup();
    let mut w = W(Vec::with_capacity(64 + memo.len() * 320));
    w.0.extend_from_slice(MEMO_MAGIC);
    w.v(keys.len() as u64);
    for k in &keys {
        w.b(&unhex(k).unwrap_or_default());
    }
    // Only entries whose digests are 64 lowercase hex are memos of a record; the rest are left out.
    let ok32 = |s: &str| s.len() == 64 && unhex(s).is_some();
    let kept: Vec<&RecordMemo> = memo
        .iter()
        .filter(|m| {
            ok32(&m.sha256)
                && m.verified.as_deref().is_none_or(ok32)
                && m.body.as_deref().is_none_or(ok32)
        })
        .collect();
    w.v(kept.len() as u64);
    for m in kept {
        let derived = m
            .header
            .as_ref()
            .map(|h| crate::v05::records::operation_path(&h.author, &h.namespace, h.clock, &h.id));
        let explicit = derived.as_deref() != Some(m.path.as_str());
        let flags = (u8::from(m.header.is_some()) * HAS_HEADER)
            | (u8::from(m.verified.is_some()) * HAS_VERIFIED)
            | (u8::from(m.body.is_some()) * HAS_BODY)
            | (u8::from(m.plaintext.is_some()) * HAS_PLAINTEXT)
            | (u8::from(explicit) * PATH_EXPLICIT);
        w.0.push(flags);
        if explicit {
            w.s(&m.path);
        }
        w.hex32(&m.sha256);
        if let Some(v) = &m.verified {
            w.hex32(v);
        }
        if let Some(b) = &m.body {
            w.hex32(b);
        }
        if let Some(p) = &m.plaintext {
            w.b(&serde_json::to_vec(p).unwrap_or_default());
        }
        if let Some(h) = &m.header {
            w.s(&h.namespace);
            w.s(&h.author);
            w.v(h.epoch);
            w.s(&h.id);
            w.v(h.clock);
            w.v(h.authority);
            w.s(&h.created.0);
            w.i(h.created.1);
            w.0.push(match h.level {
                Level::Write => 0,
                Level::Propose => 1,
            });
            match &h.previous {
                Some(p) => {
                    w.0.push(1);
                    w.s(p);
                }
                None => w.0.push(0),
            }
            w.s(&h.nonce);
            match &h.live {
                Some(l) => {
                    w.0.push(1);
                    w.s(&l.account);
                    w.s(&l.slot);
                    w.v(l.generation);
                    w.s(&l.operation_id);
                }
                None => w.0.push(0),
            }
            w.v(h.unknown.0.len() as u64);
            for u in &h.unknown.0 {
                w.s(u);
            }
            let ki = h
                .signing
                .as_deref()
                .and_then(|s| keys.binary_search(&s).ok())
                .map_or(0, |i| i as u64 + 1);
            w.v(ki);
        }
    }
    w.0
}

/// Decode a chunk's plaintext; `None` when it is not one. Entries after a damaged one are dropped.
pub fn decode_memo(bytes: &[u8]) -> Option<Vec<RecordMemo>> {
    let mut r = R(bytes);
    if r.take(4)? != MEMO_MAGIC {
        return None;
    }
    let nk = usize::try_from(r.v()?).ok()?;
    let mut keys = Vec::with_capacity(nk.min(1024));
    for _ in 0..nk {
        keys.push(crate::v05::engine::hex(r.b()?));
    }
    let n = usize::try_from(r.v()?).ok()?;
    let mut out = Vec::with_capacity(n.min(1 << 20));
    for _ in 0..n {
        let Some(m) = entry(&mut r, &keys) else { break };
        out.push(m);
    }
    Some(out)
}

fn entry(r: &mut R<'_>, keys: &[String]) -> Option<RecordMemo> {
    let flags = r.u8()?;
    let path = if flags & PATH_EXPLICIT != 0 {
        Some(r.s()?)
    } else {
        None
    };
    let sha256 = r.hex32()?;
    let verified = if flags & HAS_VERIFIED != 0 {
        Some(r.hex32()?)
    } else {
        None
    };
    let body = if flags & HAS_BODY != 0 {
        Some(r.hex32()?)
    } else {
        None
    };
    let plaintext = if flags & HAS_PLAINTEXT != 0 {
        Some(serde_json::from_slice(r.b()?).ok()?)
    } else {
        None
    };
    let header = if flags & HAS_HEADER != 0 {
        let namespace = r.s()?;
        let author = r.s()?;
        let epoch = r.v()?;
        let id = r.s()?;
        let clock = r.v()?;
        let authority = r.v()?;
        let created = (r.s()?, r.i()?);
        let level = match r.u8()? {
            0 => Level::Write,
            1 => Level::Propose,
            _ => return None,
        };
        let previous = match r.u8()? {
            0 => None,
            1 => Some(r.s()?),
            _ => return None,
        };
        let nonce = r.s()?;
        let live = match r.u8()? {
            0 => None,
            1 => Some(LiveStamp {
                account: r.s()?,
                slot: r.s()?,
                generation: r.v()?,
                operation_id: r.s()?,
            }),
            _ => return None,
        };
        let nu = usize::try_from(r.v()?).ok()?;
        let mut unknown = Unknown::default();
        for _ in 0..nu.min(4096) {
            unknown.push(r.s()?);
        }
        let ki = usize::try_from(r.v()?).ok()?;
        let signing = match ki {
            0 => None,
            k => Some(keys.get(k - 1)?.clone()),
        };
        Some(HeaderMemo {
            namespace,
            author,
            epoch,
            id,
            clock,
            authority,
            created,
            level,
            previous,
            nonce,
            live,
            unknown,
            signing,
        })
    } else {
        None
    };
    let path = match path {
        Some(p) => p,
        None => {
            let h = header.as_ref()?;
            crate::v05::records::operation_path(&h.author, &h.namespace, h.clock, &h.id)
        }
    };
    Some(RecordMemo {
        path,
        sha256,
        verified,
        body,
        plaintext,
        header,
    })
}

/// A chunk's ID: the first 16 hex of the SHA-256 of its plaintext, so equal chunks have equal names.
/// Keyed by the device's checkpoint key, so a name says nothing about what the part holds, and bound to the seal's
/// account, member and scope: the same content sealed under another scope (an open that reads more namespaces) or
/// another key is another name, never a held file the host keeps instead.
/// `binding` is [`super::seal::binding`] of the seal.
pub fn chunk_id(key: &[u8; 32], binding: &[u8], plain: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"colophon/saved-part-id\0");
    h.update(key);
    h.update((binding.len() as u64).to_be_bytes());
    h.update(binding);
    h.update(plain);
    crate::v05::engine::hex(&h.finalize()[..8])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_memo_chunk_reads_back_as_it_was_written() {
        let h = HeaderMemo {
            namespace: "notes".into(),
            author: "a".repeat(32),
            epoch: 3,
            id: "b".repeat(32),
            clock: 77,
            authority: 5,
            created: ("2026-12-14T00:00:00Z".into(), 1_765_670_400_000),
            level: Level::Write,
            previous: Some("c".repeat(64)),
            nonce: "0123456789abcdef01234567".into(),
            live: None,
            unknown: Unknown::default(),
            signing: Some("04".to_string() + &"d".repeat(128)),
        };
        let path = crate::v05::records::operation_path(&h.author, &h.namespace, h.clock, &h.id);
        let memo = vec![
            RecordMemo {
                path: path.clone(),
                sha256: "e".repeat(64),
                verified: Some("f".repeat(64)),
                body: Some("1".repeat(64)),
                plaintext: Some(json!({"kind": "x", "payload": {"a": 1}}).into()),
                header: Some(h),
            },
            RecordMemo {
                path: "ops/odd".into(),
                sha256: "2".repeat(64),
                verified: None,
                body: None,
                plaintext: None,
                header: None,
            },
        ];
        let back = decode_memo(&encode_memo(&memo)).expect("decode saved memo");
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].path, path);
        assert_eq!(back[0].plaintext, memo[0].plaintext);
        assert_eq!(
            serde_json::to_value(back[0].header.as_ref().expect("back header"))
                .expect("header JSON"),
            serde_json::to_value(memo[0].header.as_ref().expect("memo header"))
                .expect("header JSON")
        );
        assert_eq!(back[1].path, "ops/odd");
        assert_eq!(back[1].sha256, "2".repeat(64));
    }
}
