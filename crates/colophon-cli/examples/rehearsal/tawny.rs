//! A synthetic Tawny writer for the agent parity rehearsal. Only the example device signs.
use super::*;
use colophon_core::blobs::BlobDescriptor;
use colophon_core::model::Outcome;
use colophon_core::v05::records::Level;

const NS: &str = "reading.saved";
const ITEM: &str = "tawny-unread";
const DATE: &str = "2026-01-01T12:00:00Z";
const URL: &str = "https://reading.example/tawny-unread";
const PASSAGE: &str = "A saved passage for the reader.";

fn write(s: &mut Session, kind: &str, payload: Value) -> CliResult<()> {
    let action = s
        .engine
        .begin_write(NS, kind, payload, Level::Write, fresh()?)?
        .map_err(|d| CliError::refused(&d.reason, &d.detail))?;
    s.act(action)?;
    Ok(())
}

fn blob(s: &mut Session, suffix: &str, media: &str, bytes: &[u8]) -> CliResult<BlobDescriptor> {
    let mut writer = match s.engine.begin_blob(NS, media.into(), fresh()?)? {
        Outcome::Success { value, .. } => value,
        Outcome::Failure { reason, detail, .. } => return Err(CliError::refused(&reason, &detail)),
    };
    let replica = Replica::open(&s.dir)?;
    for chunk in bytes.chunks(colophon_core::blobs::CHUNK_BYTES) {
        let stored = writer
            .push(chunk)
            .map_err(|e| CliError::local(e.to_string()))?;
        replica.store(&[stored])?;
    }
    let manifest = writer
        .finish()
        .map_err(|e| CliError::local(e.to_string()))?;
    write(
        s,
        "colophon.blobPublish",
        json!({"manifest":manifest,"reference":format!("{ITEM}/{suffix}"),"required":true}),
    )?;
    Ok(manifest.descriptor)
}

pub(super) fn seed(env: &mut Env, dir: MemberDir) -> CliResult<Reply> {
    let mut s = Session::open(env, dir)?;
    s.sync(env)?;
    for (id, title, consumption, retention) in [
        (ITEM, "Unread example", "notStarted", "saved"),
        ("tawny-read", "Read example", "completed", "saved"),
        (
            "tawny-archived",
            "Archived example",
            "notStarted",
            "released",
        ),
    ] {
        write(
            &mut s,
            "capture",
            json!({"id":id, "title":title, "url":format!("https://reading.example/{id}"), "consumption":consumption, "retention":retention}),
        )?;
    }
    // TawnyReaderCore.ArticlePassage.identifier derives the first occurrence from this frame.
    let passage_id = colophon_core::records::digest(format!("{PASSAGE}|-1.0").as_bytes());
    let metadata = json!({
        "format":"tawny.article","version":1,"item":ITEM,"capturedAt":DATE,"charset":"utf-8",
        "requestedURL":URL,"redirects":[],"finalURL":URL,"metadata":{"title":"Unread example"},
        "body":{"passages":[{"id":passage_id,"text":PASSAGE}],"sections":[{"id":passage_id,"level":0,"passageRange":[0,1]}]},
        "images":[]
    });
    let original = blob(
        &mut s,
        "original",
        "text/html",
        format!("<article><p>{PASSAGE}</p></article>").as_bytes(),
    )?;
    let extraction = blob(
        &mut s,
        "metadata",
        "application/json",
        metadata.to_string().as_bytes(),
    )?;
    let mut manifest = json!({"original":original,"metadata":extraction,"origin":{"kind":"web","url":URL},
        "mediaType":"text/html","capturedAt":DATE,"extractionVersion":1,"coverage":"complete"});
    let source = colophon_core::domains::saved::source_id(&manifest)
        .map_err(|e| CliError::local(e.to_string()))?;
    manifest["id"] = json!(source);
    write(
        &mut s,
        "retainSource",
        json!({"id":source,"item":ITEM,"manifest":manifest,"select":true,"expect":null}),
    )?;
    write(
        &mut s,
        "reviseAnnotation",
        json!({"id":"tawny-revision","thread":"tawny-highlight","item":ITEM,"source":source,
        "action":"create","parents":[],"anchor":{"kind":"text","passageID":passage_id,"startUTF16":2,"lengthUTF16":13,"quote":"saved passage"},
        "text":"Return to this."}),
    )?;
    s.sync(env)?;
    Ok(ok(
        json!({"ok":true,"item":ITEM,"source":source,"thread":"tawny-highlight"}),
    ))
}
