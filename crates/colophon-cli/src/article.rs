//! Read the selected immutable extraction through the member's saved-reading grant.
use crate::error::{CliError, CliResult};
use crate::host::Session;
use colophon_core::blobs::{BlobDescriptor, BlobRead};
use colophon_core::domain::{Effect, Spec};
use colophon_core::model::Outcome;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

pub(crate) const TOOL: &str = "reading.saved__articleText";
const NS: &str = "reading.saved";
const MAX_METADATA: usize = 16 * 1024 * 1024;
const PAGE_BYTES: usize = 32 * 1024;
const PAGE_PASSAGES: usize = 64;

pub(crate) fn spec() -> Spec {
    Spec {
        name: TOOL.into(),
        description: "Read the retained article in passage order. Submit next as the next call's arguments. Offsets within passages are UTF-16.".into(),
        input_schema: json!({"type":"object","additionalProperties":false,"required":["id"],
            "properties":{
                "id":{"type":"string","minLength":1,"maxLength":1024},
                "source":{"type":"string","minLength":1,"maxLength":1024},
                "offset":{"type":"integer","minimum":0,"maximum":MAX_METADATA},
                "limit":{"description":"Maximum UTF-8 text bytes per page","type":"integer","minimum":4,"maximum":PAGE_BYTES}
            }}),
        effect: Some(Effect::Read),
    }
}

fn available<T>(outcome: Outcome<T>) -> CliResult<T> {
    match outcome {
        Outcome::Success { value, .. } => Ok(value),
        Outcome::Failure { reason, detail, .. } => Err(CliError::refused(&reason, &detail)),
    }
}

fn invalid(detail: &str) -> CliError {
    CliError::refused("invalidPayload", detail)
}

fn unavailable(detail: &str) -> CliError {
    CliError::refused("unavailable", detail)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: String,
    source: Option<String>,
    #[serde(default)]
    offset: usize,
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct Extraction {
    format: String,
    version: u32,
    item: String,
    metadata: ArticleMetadata,
    #[serde(rename = "finalURL")]
    final_url: String,
    body: Body,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ArticleMetadata {
    title: String,
    author: Option<String>,
    site_name: Option<String>,
    excerpt: Option<String>,
    published_at: Option<String>,
    language: Option<String>,
}

#[derive(Deserialize)]
struct Section {
    id: String,
    level: usize,
}

#[derive(Deserialize)]
struct Body {
    passages: Vec<Passage>,
    sections: Vec<Section>,
}
#[derive(Deserialize)]
struct Passage {
    id: String,
    text: String,
}

pub(crate) fn read(session: &Session, input: Value) -> CliResult<Value> {
    if !colophon_core::domain::validate_input(&spec().input_schema, &input) {
        return Err(invalid("Expected an article ID and valid paging arguments"));
    }
    let request: Request =
        serde_json::from_value(input).map_err(|_| invalid("Invalid article request"))?;
    if request.id.is_empty()
        || request.id.len() > 1024
        || request
            .source
            .as_ref()
            .is_some_and(|s| s.is_empty() || s.len() > 1024)
    {
        return Err(invalid("Article and source IDs must be 1 to 1024 bytes"));
    }
    if request.offset > 0 && request.source.is_none() {
        return Err(invalid(
            "Continue with the source and offset from the previous page",
        ));
    }
    let detail = available(session.engine.query(NS, "item", json!({"id":request.id}))?)?;
    let item = &detail["value"];
    if let Some(outcome) = item["outcome"].as_str() {
        return Err(CliError::refused(outcome, "The saved item is unavailable"));
    }
    let selected = item["selectedSource"].as_str();
    if request
        .source
        .as_deref()
        .is_some_and(|source| Some(source) != selected)
    {
        return Err(CliError::refused(
            "conflict",
            "The selected source changed; restart with the article ID",
        ));
    }
    let Some(source) = selected else {
        return Err(unavailable("This item has no selected saved copy"));
    };
    let versions = available(session.engine.query(
        NS,
        "sources",
        json!({
            "item":request.id, "kind":"versions", "source":source
        }),
    )?)?;
    let manifest = &versions["value"]["rows"][0];
    if manifest["id"] != source || manifest["mediaType"] != "text/html" {
        return Err(unavailable(
            "The selected source has no supported article extraction",
        ));
    }
    let descriptor: BlobDescriptor = serde_json::from_value(manifest["metadata"].clone())
        .map_err(|_| unavailable("The extraction descriptor is unavailable"))?;
    let published = available(session.engine.blob_manifest(NS, &descriptor.digest)?)?;
    if descriptor != published.descriptor
        || descriptor.size > MAX_METADATA as u64
        || descriptor.media_type != "application/json"
    {
        return Err(unavailable(
            "The extraction descriptor does not match a supported metadata blob",
        ));
    }
    let bytes = match session.engine.read_blob(NS, &descriptor.digest)? {
        BlobRead::Available(bytes) => bytes,
        BlobRead::Missing => {
            return Err(unavailable(
                "The saved extraction has not synced to this member",
            ))
        }
        BlobRead::Inaccessible(reason) => return Err(CliError::refused("notReadable", &reason)),
        BlobRead::Invalid(reason) => return Err(CliError::refused("invalidBlob", &reason)),
    };
    let extraction: Extraction = serde_json::from_slice(&bytes)
        .map_err(|_| unavailable("The saved extraction is unreadable"))?;
    if extraction.format != "tawny.article"
        || extraction.version != 1
        || extraction.item != request.id
    {
        return Err(unavailable(
            "The saved extraction has an unsupported format or belongs to another item",
        ));
    }
    let mut result = page(&request, source, &extraction.body.passages)?;
    // Attach only TOC markers on this page. Heading text is already part of the passage.
    let levels: HashMap<_, _> = extraction
        .body
        .sections
        .iter()
        .map(|section| (section.id.as_str(), section.level))
        .collect();
    if let Some(rows) = result["passages"].as_array_mut() {
        for row in rows {
            if row["startUTF16"] == 0 {
                if let Some(level) = row["id"].as_str().and_then(|id| levels.get(id)) {
                    row["sectionLevel"] = json!(level);
                }
            }
        }
    }
    let header = json!({"metadata":extraction.metadata, "finalURL":extraction.final_url});
    if header.to_string().len() > PAGE_BYTES {
        return Err(unavailable(
            "The extraction's article metadata exceeds the reader header limit",
        ));
    }
    result["article"] = header;
    Ok(result)
}

fn page(request: &Request, source: &str, passages: &[Passage]) -> CliResult<Value> {
    let limit = request.limit.unwrap_or(PAGE_BYTES);
    let mut remaining = limit;
    let mut scanned = 0;
    let mut consumed = request.offset;
    let mut rows = Vec::new();
    let mut more = false;
    for passage in passages {
        if passage.id.is_empty() || passage.id.len() > 1024 || passage.text.is_empty() {
            return Err(unavailable(
                "The saved extraction contains an invalid passage",
            ));
        }
        let base = scanned;
        scanned += passage.text.len();
        if scanned <= request.offset {
            continue;
        }
        let start = request.offset.saturating_sub(base);
        if !passage.text.is_char_boundary(start) {
            return Err(invalid("Offset must fall on a UTF-8 character boundary"));
        }
        let mut end = (start + remaining).min(passage.text.len());
        while !passage.text.is_char_boundary(end) {
            end -= 1;
        }
        if end == start || rows.len() == PAGE_PASSAGES {
            more = true;
            break;
        }
        rows.push(json!({"id":passage.id, "text":&passage.text[start..end],
            "startUTF16":passage.text[..start].encode_utf16().count()}));
        consumed += end - start;
        remaining -= end - start;
        if end < passage.text.len() {
            more = true;
            break;
        }
    }
    if rows.is_empty() {
        return Err(if passages.is_empty() {
            unavailable("The saved copy has no readable passages")
        } else {
            invalid("Offset is past the end of the article")
        });
    }
    let next =
        more.then(|| json!({"id":request.id,"source":source,"offset":consumed,"limit":limit}));
    Ok(json!({"id":request.id,"source":source,"passages":rows,"next":next}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_unicode_preserves_highlight_positions_and_passage_boundaries() -> CliResult<()> {
        let passages = [
            Passage {
                id: "first".into(),
                text: "a🦊b".into(),
            },
            Passage {
                id: "next".into(),
                text: "end".into(),
            },
        ];
        let mut req = Request {
            id: "item".into(),
            source: Some("source".into()),
            offset: 0,
            limit: Some(4),
        };
        let first = page(&req, "source", &passages)?;
        assert_eq!(first["passages"][0]["text"], "a");
        req.offset = 1;
        let second = page(&req, "source", &passages)?;
        assert_eq!(
            second["passages"][0],
            json!({"id":"first","text":"🦊","startUTF16":1})
        );
        req.offset = 5;
        let last = page(&req, "source", &passages)?;
        assert_eq!(
            last["passages"][0],
            json!({"id":"first","text":"b","startUTF16":3})
        );
        assert_eq!(
            last["passages"][1],
            json!({"id":"next","text":"end","startUTF16":0})
        );
        assert!(last["next"].is_null());
        req.offset = 2;
        assert!(page(&req, "source", &passages).is_err());
        Ok(())
    }
}
