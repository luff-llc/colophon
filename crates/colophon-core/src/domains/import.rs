//! Import a current-format operation using the ordinary encrypted import sidecar.
use crate::imports::{ImportBatch, ImportChild};
use crate::v05::records::Level;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// One authenticated source operation. Only the account reader constructs this value.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedOperation {
    pub(crate) source_library: String,
    pub(crate) namespace: String,
    pub(crate) author_id: String,
    pub(crate) operation_id: String,
    pub(crate) signed_body_digest: String,
    pub(crate) level: Level,
    pub(crate) kind: String,
    pub(crate) version: u64,
    pub(crate) payload: Value,
    pub(crate) clock: u64,
    pub(crate) declared: bool,
    pub(crate) original: Option<Value>,
    pub(crate) omission: Option<&'static str>,
    pub(crate) order: Option<(u64, String, String)>,
}

/// Attribution used by the current importer and the legacy payload translators.
pub(crate) fn source_tuple(
    library: &str,
    namespace: &str,
    author: &str,
    id: &str,
    digest: &str,
) -> Value {
    json!({"sourceLibrary": library, "namespace": namespace, "authorID": author,
           "operationID": id, "signedBodyDigest": digest})
}

pub(crate) fn evidence_key(evidence: &Value, namespace: &str) -> Option<String> {
    use crate::v05::encoding::is_lower_hex;
    let library = evidence["sourceLibrary"].as_str()?;
    let author = evidence["authorID"].as_str()?;
    let id = evidence["operationID"].as_str()?;
    let digest = evidence["signedBodyDigest"].as_str()?;
    if !is_lower_hex(library, 64)
        || !is_lower_hex(author, 32)
        || !is_lower_hex(id, 32)
        || !is_lower_hex(digest, 64)
        || evidence["namespace"] != namespace
    {
        return None;
    }
    let mut key = json!(["colophon/combine/1", library, id, digest]);
    if let Some(output) = evidence["sourceOutput"].as_str() {
        key.as_array_mut()?.push(json!(output));
    }
    Some(key.to_string())
}

pub(crate) fn is_display_name(namespace: &str, kind: &str) -> bool {
    namespace == crate::v05::names::NAMESPACE && kind == crate::v05::names::RECORD
}

pub(crate) fn blob_kind(kind: &str) -> bool {
    matches!(kind, "colophon.blobPublish" | "colophon.blobReference")
}

/// Current imports preserve an object's identity across libraries. Legacy imports still
/// reserve fresh occurrences in the destination. Both require the same authenticated grant.
pub(crate) fn preserves_identity(batch: &ImportBatch, ns: &str) -> bool {
    let evidence = &batch.evidence;
    if let Some(token) = evidence["copy"].as_str() {
        return crate::v05::encoding::is_lower_hex(token, 64)
            && batch.key == format!("copy-{token}")
            && batch.identities.is_empty()
            && batch.blobs.is_empty()
            && batch.alternatives.is_empty()
            && matches!(batch.children.as_slice(), [child] if !child.baseline && child.key == "0" && evidence["kind"] == child.kind);
    }
    batch.identities.is_empty()
        && batch.blobs.is_empty()
        && batch.alternatives.is_empty()
        && evidence_key(evidence, ns).as_deref() == Some(&batch.key)
        && matches!(batch.children.as_slice(), [child] if !child.baseline && child.key == "0" && evidence["kind"] == child.kind)
}

impl VerifiedOperation {
    pub(crate) fn position(&self) -> (u64, &str, &str) {
        self.order.as_ref().map_or(
            (self.clock, &self.author_id, &self.operation_id),
            |(clock, author, id)| (*clock, author.as_str(), id.as_str()),
        )
    }

    /// Namespace in which to publish this operation and track its translated revisions.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Stable within every destination, including after an interrupted run.
    pub fn import_key(&self) -> String {
        evidence_key(&self.evidence(), &self.namespace).unwrap_or_default()
    }

    fn evidence(&self) -> Value {
        if let Some(evidence) = &self.original {
            return evidence.clone();
        }
        let mut evidence = source_tuple(
            &self.source_library,
            &self.namespace,
            &self.author_id,
            &self.operation_id,
            &self.signed_body_digest,
        );
        evidence["kind"] = json!(self.kind);
        evidence["payload"] = self.payload.clone();
        if self.kind == "colophon.blobPublish" {
            evidence["payload"]["manifest"] = self.payload["manifest"]["descriptor"].clone();
        }
        evidence["version"] = json!(self.version);
        if self.level == Level::Propose {
            evidence["proposal"] = json!("accepted");
        }
        evidence
    }

    /// A single destination write binds its projected operation and source evidence.
    pub fn import_batch(
        &self,
        revisions: &BTreeMap<String, String>,
    ) -> crate::v05::Result<ImportBatch> {
        crate::v05::require(self.omission.is_none(), "operation has no copyable effect")?;
        let evidence = self.evidence();
        let mut payload = self.payload.clone();
        if !self.declared {
            translate_revisions(&mut payload, &self.namespace, revisions);
        }
        Ok(ImportBatch {
            key: self.import_key(),
            evidence,
            children: vec![ImportChild {
                key: "0".into(),
                kind: self.kind.clone(),
                payload,
                baseline: false,
            }],
            alternatives: vec![],
            identities: Default::default(),
            blobs: vec![],
        })
    }
}

fn translate_revisions(payload: &mut Value, namespace: &str, revisions: &BTreeMap<String, String>) {
    fn map_revision(value: &mut Value, revisions: &BTreeMap<String, String>) {
        match value {
            Value::String(id) => {
                if let Some(mapped) = revisions.get(id) {
                    *id = mapped.clone();
                }
            }
            Value::Array(list) => list.iter_mut().for_each(|v| map_revision(v, revisions)),
            Value::Object(map) => map.values_mut().for_each(|v| map_revision(v, revisions)),
            _ => {}
        }
    }
    for field in [
        "expect",
        "expectActivity",
        "expectedPosition",
        "expectedState",
        "resolves",
    ] {
        if let Some(value) = payload.get_mut(field) {
            map_revision(value, revisions);
        }
    }
    if namespace == "listening.podcasts" {
        for event in payload
            .get_mut("events")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            for field in ["expectedPosition", "expectedState"] {
                if let Some(value) = event.get_mut(field) {
                    map_revision(value, revisions);
                }
            }
        }
    }
}
