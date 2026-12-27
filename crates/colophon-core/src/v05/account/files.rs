//! Which of a namespace's files something still uses.
use super::Account;
use crate::blobs::BlobManifest;
use crate::domain::ProjectionState;
use crate::v05::records::{Level, Outcome, ProposalState};
use std::collections::{BTreeMap, BTreeSet};

/// Add to `into` each of `files` whose digest is written anywhere in `json`.
fn named_in(json: &str, files: &BTreeMap<String, BlobManifest>, into: &mut BTreeSet<String>) {
    for run in json.split(|c: char| !matches!(c, '0'..='9' | 'a'..='f')) {
        for at in 0..(run.len() + 1).saturating_sub(64) {
            if let Some((digest, _)) = files.get_key_value(&run[at..at + 64]) {
                into.insert(digest.clone());
            }
        }
    }
}

impl Account {
    /// The files published in `namespace`, by content digest; none when it is not open.
    pub(crate) fn published_files(
        &self,
        namespace: &str,
    ) -> impl Iterator<Item = (&String, &BlobManifest)> {
        self.d
            .folded
            .get(namespace)
            .into_iter()
            .flat_map(|f| f.fold.state.blobs())
    }

    /// The digests of the files in use in `namespace`: those with a live reference, and those
    /// named by a record it keeps or by an operation this build does not apply (refused, of a
    /// kind it does not know, or a proposal nobody answered). `None` when this replica cannot
    /// tell: the namespace is not open, no installed module reads it, or an operation is held,
    /// unreadable, damaged or of a newer format that hides what it says. Live slots hold positions only, never a file.
    pub(crate) fn files_in_use(&self, namespace: &str) -> Option<BTreeSet<String>> {
        let state = &self.d.folded.get(namespace)?.fold.state;
        let mut used = BTreeSet::new();
        for digest in state.blobs().keys() {
            if state.blob_references(digest) > 0 {
                used.insert(digest.clone());
            }
        }
        named_in(&state.records_text().ok()?, state.blobs(), &mut used);

        let refused = state.refused();
        let pending: BTreeSet<&str> = self
            .d
            .judgement
            .proposals
            .iter()
            .filter(|p| p.namespace == namespace && p.state == ProposalState::Pending)
            .map(|p| p.id.as_str())
            .collect();
        let module = match &state.projection {
            ProjectionState::Module(_) => Some(self.modules().module(namespace)?),
            ProjectionState::Kinds { .. } => None,
            ProjectionState::Unknown => return None,
        };
        for record in &self.d.judgement.records {
            if record.path.split('/').nth(2) != Some(namespace) {
                continue;
            }
            match record.outcome {
                // It may yet be judged anew; what can't be read says nothing.
                Outcome::Refused(_) if record.plaintext.is_none() => continue,
                Outcome::Refused(_) | Outcome::Admitted => {}
                Outcome::NewerFormat if record.plaintext.is_some() => {}
                _ => return None,
            }
            let operation = record.plaintext.as_ref()?;
            let id = record.id.as_deref()?;
            let kind = operation["kind"].as_str()?;
            let applied = matches!(record.outcome, Outcome::Admitted)
                && record.folded
                && !refused.contains(id)
                && module.is_none_or(|m| {
                    // What a module makes of each child of a suggestion is not known here.
                    (kind.starts_with("colophon.") && kind != crate::v05::suggest::KIND) || m.operation_spec(kind).is_some()
                })
                && (record.level != Some(Level::Propose) || !pending.contains(id));
            if !applied {
                named_in(&operation.to_string(), state.blobs(), &mut used);
            }
        }
        Some(used)
    }
}
