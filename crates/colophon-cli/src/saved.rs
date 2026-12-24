//! `colophon import saved FILE [--dry-run]`: bring a Reader export into `reading.saved`.
//!
//! The port of the JavaScript CLI's `import saved`, with the same rules and the same records:
//!
//! - Each article's ID is `reader:<id>`; an article already in the library is not captured again,
//!   its author is filled only if it has none, and a source already retained is not retained
//!   again. A deleted item is left deleted.
//! - The article body (HTML, else Markdown) and Reader's other fields are kept verbatim as
//!   encrypted blobs; a source's ID is the hash of both, so the same export imports once.
//! - A note becomes an annotation thread `reader-note:<id>`, once.
//! - Nothing is skipped silently: every refused article or note is counted by its reason.
//!
//! `--dry-run` reads the library and reports the same counts without writing anything.
use crate::commands::Reply;
use crate::error::{CliError, CliResult};
use crate::host::{fresh, Env, Session};
use colophon_core::model::Outcome;
use colophon_core::v05::records::Level;
use colophon_core::v05::write::format_date;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

const SAVED: &str = "reading.saved";
const CHUNK: usize = 64 * 1024;
const MAX_RECORD: usize = 1024 * 1024;

fn sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn json_error(e: serde_json::Error) -> CliError {
    CliError::local(e.to_string())
}

fn skip(code: &str, detail: &str) -> CliError {
    CliError::refused(code, detail)
}

/// A Reader ID: a non-empty string, or a safe integer written as one.
fn source_id(v: &Value) -> CliResult<String> {
    let id = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) if n.as_i64().is_some_and(|i| i.unsigned_abs() < 1 << 53) => n.to_string(),
        _ => String::new(),
    };
    if id.is_empty() || id.len() > 1000 || id.chars().any(char::is_control) {
        return Err(skip("invalidId", "Expected a valid Reader ID."));
    }
    Ok(id)
}

/// An http(s) URL with a host, no spaces, control characters, backslashes or user info.
fn valid_url(v: &Value) -> Option<&str> {
    let s = v.as_str()?;
    let rest = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))?;
    let host = rest.split('/').next().unwrap_or("");
    let bad = s
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\');
    (!host.is_empty() && !bad && !host.contains('@')).then_some(s)
}

/// A Reader timestamp (milliseconds) as an ISO date with milliseconds, years 0001 to 9999.
fn instant(v: &Value) -> Option<String> {
    let ms = v.as_i64()?;
    if !(-62_135_596_800_000..=253_402_300_799_999).contains(&ms) {
        return None;
    }
    let d = format_date(ms);
    Some(match d.strip_suffix('Z') {
        Some(head) if !head.contains('.') => format!("{head}.000Z"),
        _ => d,
    })
}

fn bounded(v: &Value, field: &str, max: usize) -> CliResult<Option<String>> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) if s.is_empty() => Ok(None),
        Value::String(s) if s.len() > max => Err(skip(
            &format!("{field}TooLarge"),
            &format!("{field} exceeds {max} bytes."),
        )),
        Value::String(s) => Ok(Some(s.clone())),
        _ => Err(skip("invalidField", &format!("Invalid {field}."))),
    }
}

fn status(v: &Value) -> Option<Value> {
    Some(match v.as_str()? {
        "unread" => json!({"consumption": "notStarted"}),
        "reading" => json!({"consumption": "inProgress"}),
        "finished" => json!({"consumption": "completed"}),
        "archived" => json!({"retention": "released"}),
        _ => return None,
    })
}

#[derive(Clone)]
struct Blob {
    data: Vec<u8>,
    digest: String,
    media_type: &'static str,
}

impl Blob {
    fn new(data: Vec<u8>, media_type: &'static str, max: usize, code: &str) -> CliResult<Self> {
        if data.len() > max {
            return Err(skip(code, &format!("The source blob exceeds {max} bytes.")));
        }
        Ok(Self {
            digest: sha256(&data),
            data,
            media_type,
        })
    }
    fn descriptor(&self) -> Value {
        json!({"digest": self.digest, "size": self.data.len(), "mediaType": self.media_type})
    }
}

#[derive(Default)]
struct Counts {
    imported: u64,
    unchanged: u64,
    skipped: BTreeMap<String, u64>,
}

impl Counts {
    fn skip(&mut self, e: &CliError) {
        *self.skipped.entry(e.reason().to_string()).or_default() += 1;
    }
    fn json(&self) -> Value {
        json!({"imported": self.imported, "unchanged": self.unchanged, "skipped": self.skipped})
    }
}

struct Import<'a> {
    s: &'a mut Session,
    dry_run: bool,
    wrote: bool,
}

impl Import<'_> {
    fn query(&self, name: &str, args: Value) -> CliResult<Value> {
        match self.s.engine.query(SAVED, name, args)? {
            Outcome::Success { value, .. } => {
                let value = value.get("value").cloned().unwrap_or(value);
                match value["outcome"].as_str() {
                    Some(o) if o != "notFound" && o != "deleted" => {
                        Err(skip(o, "The saved library query could not be completed."))
                    }
                    _ => Ok(value),
                }
            }
            Outcome::Failure { reason, detail, .. } => Err(CliError::refused(&reason, &detail)),
        }
    }

    fn write(&mut self, kind: &str, payload: Value) -> CliResult<()> {
        if serde_json::to_vec(&payload).map_err(json_error)?.len() > MAX_RECORD {
            return Err(skip("commandTooLarge", "The saved record exceeds 1 MiB."));
        }
        if self.dry_run {
            return Ok(());
        }
        let action = match self.s.engine.account().begin_write(
            SAVED,
            kind,
            payload,
            Level::Write,
            fresh()?,
        )? {
            Ok(a) => a,
            Err(d) => return Err(CliError::refused(&d.reason, &d.detail)),
        };
        self.s.act(action)?;
        self.wrote = true;
        Ok(())
    }

    /// Store a blob's chunks and publish its manifest with one reference; content already
    /// published gets the reference only.
    fn store(&mut self, blob: &Blob, reference: &str) -> CliResult<Value> {
        if self.dry_run {
            return Ok(blob.descriptor());
        }
        if let Outcome::Success { value, .. } = self.s.engine.blob_manifest(SAVED, &blob.digest)? {
            self.write(
                "colophon.blobReference",
                json!({"reference": reference, "required": false, "digest": blob.digest, "retain": true}),
            )?;
            return Ok(
                json!({"digest": blob.digest, "size": value.descriptor.size, "mediaType": value.descriptor.media_type}),
            );
        }
        let mut writer = match self
            .s
            .engine
            .begin_blob(SAVED, blob.media_type.into(), fresh()?)?
        {
            Outcome::Success { value, .. } => value,
            Outcome::Failure { reason, detail, .. } => {
                return Err(CliError::refused(&reason, &detail))
            }
        };
        let mut stores = Vec::new();
        for part in blob.data.chunks(CHUNK) {
            stores.push(
                writer
                    .push(part)
                    .map_err(|e| CliError::local(e.to_string()))?,
            );
        }
        // Chunks are on disk before the manifest that names them is written.
        self.s.store_chunks(&stores)?;
        let manifest = writer
            .finish()
            .map_err(|e| CliError::local(e.to_string()))?;
        self.write(
            "colophon.blobPublish",
            json!({"reference": reference, "required": false, "manifest": manifest}),
        )?;
        Ok(blob.descriptor())
    }

    fn article(
        &mut self,
        row: &Value,
        seen: &mut HashSet<String>,
        seen_notes: &mut HashSet<String>,
        notes_count: &mut Counts,
        now: &str,
    ) -> CliResult<bool> {
        let Some(fields) = row.as_object() else {
            return Err(skip(
                "invalidArticle",
                "Expected an article with a notes array.",
            ));
        };
        let Some(notes) = fields.get("notes").and_then(Value::as_array) else {
            return Err(skip(
                "invalidArticle",
                "Expected an article with a notes array.",
            ));
        };
        let document = source_id(&row["id"])?;
        let id = format!("reader:{document}");
        if !seen.insert(id.clone()) {
            return Err(skip("duplicateId", "Duplicate article ID in the export."));
        }
        let title = bounded(&row["title"], "title", 16_384)?;
        let url = match valid_url(&row["url"]) {
            Some(u) => bounded(&json!(u), "url", 8192)?,
            None => None,
        };
        if title.is_none() && url.is_none() {
            return Err(skip(
                "missingTitleAndUrl",
                "An article needs a title or a valid URL.",
            ));
        }
        let creator = bounded(&row["author"], "author", 1024)?;
        let Some(status) = status(&row["status"]) else {
            return Err(skip("invalidStatus", "Unknown Reader article status."));
        };

        let html = row["content_html"].as_str().unwrap_or("");
        let markdown = row["content_md"].as_str().unwrap_or("");
        let mut article: Map<String, Value> = fields.clone();
        for k in ["notes", "content_html", "content_md"] {
            article.remove(k);
        }
        let original = if html.is_empty() && markdown.is_empty() {
            None
        } else {
            let (body, mt) = if html.is_empty() {
                (markdown, "text/plain")
            } else {
                (html, "text/html")
            };
            Some(Blob::new(
                body.as_bytes().to_vec(),
                mt,
                128_000_000,
                "articleBodyTooLarge",
            )?)
        };
        // The blob keeps Reader's source fields verbatim, including Markdown when HTML is the
        // original.
        if !html.is_empty() && !markdown.is_empty() {
            article.insert("content_md".into(), json!(markdown));
        }
        let metadata = Blob::new(
            // Sorted, so one article is one blob however its export ordered the fields.
            colophon_core::v05::encoding::canonical(&Value::Object(article))?,
            "application/json",
            if original.is_some() {
                16 * 1024 * 1024
            } else {
                128_000_000
            },
            "articleMetadataTooLarge",
        )?;
        let source = match &original {
            Some(o) => sha256(
                &serde_json::to_vec(&json!([
                    "colophon/reading.saved/source/1",
                    o.digest,
                    metadata.digest
                ]))
                .map_err(json_error)?,
            ),
            None => format!("reader-metadata:{document}"),
        };
        let source_name = if original.is_some() {
            None
        } else {
            bounded(&row["site_name"], "siteName", 1024)?
        };

        let mut detail = self.query("item", json!({"id": id, "includeDeleted": true}))?;
        if detail["item"]["deleted"] == json!(true) {
            return Err(skip("deleted", "The saved item was deleted."));
        }
        let mut changed = false;
        if !detail["item"].is_object() {
            let mut capture = json!({"id": id, "title": title, "url": url});
            if let (Some(c), Some(st)) = (capture.as_object_mut(), status.as_object()) {
                c.extend(st.clone());
            }
            self.write("capture", capture)?;
            changed = true;
            if !self.dry_run {
                detail = self.query("item", json!({"id": id}))?;
            }
        }
        if let Some(c) = &creator {
            if detail["item"]["creator"].is_null() {
                self.write("editMetadata", json!({"id": id, "creator": c}))?;
                changed = true;
            }
        }

        let sources = self.query(
            "sources",
            json!({"item": id, "kind": "versions", "source": source}),
        )?;
        if sources["rows"].as_array().is_none_or(Vec::is_empty) {
            let capture_time = detail["item"]["added"]
                .as_str()
                .map_or_else(|| now.to_string(), str::to_string);
            let captured_at = instant(&row["added_at"]).unwrap_or_else(|| capture_time.clone());
            if let Some(o) = &original {
                let original_ref = self.store(o, &format!("{id}:original"))?;
                let metadata_ref = self.store(&metadata, &format!("{id}:metadata"))?;
                let manifest = json!({
                    "id": source, "original": original_ref, "metadata": metadata_ref,
                    "mediaType": o.media_type, "origin": {"kind": "reader", "documentID": document},
                    "capturedAt": captured_at, "extractionVersion": 1, "coverage": "readerExport",
                });
                let mut payload = json!({"id": source, "item": id, "manifest": manifest});
                if detail["selectedSource"].is_null() {
                    payload["select"] = json!(true);
                    payload["expect"] = detail["heads"]["source"].clone();
                }
                self.write("retainSource", payload)?;
            } else {
                let raw = self.store(&metadata, &format!("{id}:metadata"))?;
                let mut provenance = json!({
                    "version": 1, "documentID": document, "sourceRecordDigest": raw["digest"],
                    "rawExport": raw, "importedAt": capture_time,
                });
                if let Some(t) = instant(&row["added_at"]) {
                    provenance["sourceSavedAt"] = json!(t);
                }
                let mut values = json!({
                    "title": title.clone().or_else(|| url.clone()), "author": creator.clone().unwrap_or_default(),
                    "summary": "", "sourceName": source_name.unwrap_or_default(), "url": url, "tags": [],
                });
                if let Some(t) = instant(&row["published_at"]) {
                    values["published"] = json!(t);
                }
                if let Some(t) = instant(&row["read_at"]) {
                    values["lastOpened"] = json!(t);
                }
                self.write(
                    "retainSourceMetadata",
                    json!({"id": source, "item": id, "kind": "readerMetadata", "raw": raw,
                        "value": {"version": 1, "provenance": provenance, "values": values}}),
                )?;
            }
            changed = true;
        }

        for note in notes {
            match self.note(note, &id, &source, seen_notes) {
                Ok(true) => notes_count.imported += 1,
                Ok(false) => notes_count.unchanged += 1,
                Err(e) => notes_count.skip(&e),
            }
        }
        Ok(changed)
    }

    fn note(
        &mut self,
        note: &Value,
        item: &str,
        source: &str,
        seen: &mut HashSet<String>,
    ) -> CliResult<bool> {
        let Some(text) = note["note_md"].as_str() else {
            return Err(skip("invalidNote", "Expected a Reader note."));
        };
        let thread = format!("reader-note:{}", source_id(&note["id"])?);
        if !seen.insert(thread.clone()) {
            return Err(skip("duplicateId", "Duplicate note ID in the export."));
        }
        let found = self.query("annotation", json!({"thread": thread}))?;
        if found["outcome"] != json!("notFound") {
            return Ok(false);
        }
        let text = bounded(&json!(text), "note", 262_144)?.unwrap_or_default();
        let anchor = match note["page_number"].as_i64() {
            Some(p) => {
                json!({"kind": "unresolved", "quote": "", "location": p.to_string(), "reason": "Reader page number"})
            }
            None => json!({"kind": "item"}),
        };
        self.write(
            "reviseAnnotation",
            json!({"id": thread, "thread": thread, "item": item, "source": source,
                "parents": [], "action": "create", "anchor": anchor, "text": text}),
        )?;
        Ok(true)
    }
}

/// Import the Reader export at `path` as the session's member.
pub fn run(env: &mut Env, s: &mut Session, path: &str, dry_run: bool) -> CliResult<Reply> {
    let input: Value = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| CliError::Usage("could not read the Reader export as JSON".into()))?;
    let Some(articles) = input["articles"].as_array() else {
        return Err(CliError::Usage(
            "expected an object with an articles array".into(),
        ));
    };
    if let Some(d) = s.engine.account().write_denial(SAVED) {
        return Err(CliError::refused(&d.reason, &d.detail));
    }
    let now = instant(&json!(env.now())).unwrap_or_default();
    let mut items = Counts::default();
    let mut notes = Counts::default();
    let (mut seen, mut seen_notes) = (HashSet::new(), HashSet::new());
    let mut run = Import {
        s,
        dry_run,
        wrote: false,
    };
    for row in articles {
        match run.article(row, &mut seen, &mut seen_notes, &mut notes, &now) {
            Ok(true) => items.imported += 1,
            Ok(false) => items.unchanged += 1,
            Err(e) => items.skip(&e),
        }
    }
    let wrote = run.wrote;
    let published = if wrote {
        match s.sync_active(env) {
            Ok(_) => true,
            Err(e) => {
                env.say(&format!(
                    "imported on this machine, not yet published: {}",
                    e.detail()
                ));
                false
            }
        }
    } else {
        false
    };
    let skipped: u64 = items.skipped.values().chain(notes.skipped.values()).sum();
    let text = format!(
        "{}{} articles imported, {} unchanged; {} notes imported, {} unchanged{}{}.",
        if dry_run { "Dry run: " } else { "" },
        items.imported,
        items.unchanged,
        notes.imported,
        notes.unchanged,
        if skipped > 0 {
            format!("; {skipped} skipped")
        } else {
            String::new()
        },
        if wrote && !published {
            " (not yet published)"
        } else {
            ""
        },
    );
    let mut summary = items.json();
    summary["dryRun"] = json!(dry_run);
    summary["notes"] = notes.json();
    Ok(Reply {
        value: json!({"ok": skipped == 0, "summary": summary, "published": published}),
        text: Some(text),
        exit: i32::from(skipped > 0),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn reader_values_are_checked_like_the_javascript_import() {
        assert_eq!(source_id(&json!(42)).unwrap(), "42");
        assert!(source_id(&json!("")).is_err());
        assert!(source_id(&json!("a\nb")).is_err());
        assert_eq!(
            valid_url(&json!("https://example.com/a")),
            Some("https://example.com/a")
        );
        assert_eq!(valid_url(&json!("https://user@example.com/")), None);
        assert_eq!(valid_url(&json!("ftp://example.com/")), None);
        assert_eq!(valid_url(&json!("https://exa mple.com/")), None);
        assert_eq!(
            instant(&json!(0)).as_deref(),
            Some("1970-01-01T00:00:00.000Z")
        );
        assert_eq!(
            instant(&json!(1_700_000_000_123_i64)).as_deref(),
            Some("2023-11-14T22:13:20.123Z")
        );
        assert_eq!(instant(&json!(-62_135_596_800_001_i64)), None);
        assert!(status(&json!("archived")).is_some());
        assert!(status(&json!("later")).is_none());
    }
}
