//! Signed authority changes for combine and test copies.
use super::{Account, LawChange, LawEvidence, PendingAction};
use crate::v05::history::CombinedLibrary;
use crate::v05::ids::AccountId;
use crate::v05::write::{authority::prepare_signed, format_date, Kind};
use crate::v05::{malformed, require, Result};
use colophon_law::{Law, Validator};
use serde_json::json;
use std::collections::BTreeSet;

/// Preserve joint-signature requirements when carrying over selected keys.
fn selected(rule: &Validator, keys: &BTreeSet<String>) -> Validator {
    use Validator::*;
    match rule {
        Key(k) if keys.contains(k) => rule.clone(),
        Both(a, b) => match (selected(a, keys), selected(b, keys)) {
            (Nobody, _) | (_, Nobody) => Nobody,
            (a, b) => Validator::both(a, b),
        },
        Either(a, b) => match (selected(a, keys), selected(b, keys)) {
            (Nobody, rule) | (rule, Nobody) => rule,
            (a, b) => Validator::either(a, b),
        },
        AtLeast(n, of) if *n > 0 => {
            let mut left: Vec<_> = of.iter().map(|r| selected(r, keys)).filter(|r| *r != Nobody).collect();
            match (*n, left.len() as u64) {
                (n, count) if n > count => Nobody,
                (1, 1) => left.remove(0),
                _ => AtLeast(*n, left),
            }
        }
        _ => Nobody,
    }
}

// A retry may find a selected rule already added as one arm of an earlier amendment.
fn has_alternative(existing: &Validator, wanted: &Validator) -> bool {
    existing == wanted
        || match existing {
            Validator::Either(a, b) => has_alternative(a, wanted) || has_alternative(b, wanted),
            _ => false,
        }
}

impl Account {
    /// The library's display label, or the label in the verified genesis entry.
    pub fn library_label(&self) -> Option<String> {
        self.library_display_label()
            .or_else(|| self.genesis_label())
    }

    pub(crate) fn library_display_label(&self) -> Option<String> {
        crate::v05::names::verified_label(&self.display_names()?, self.id().as_str())
    }

    /// The record of the names a person gave here, when there is one.
    pub(crate) fn display_names(&self) -> Option<serde_json::Value> {
        use crate::v05::names;
        match self
            .query(names::NAMESPACE, "get", names::record_args())
            .ok()?
        {
            crate::model::Outcome::Success { value, .. } => {
                Some(value).filter(|value| value["value"]["labels"].is_object())
            }
            _ => None,
        }
    }

    pub(crate) fn genesis_label(&self) -> Option<String> {
        let genesis = self.branch_digests().first()?;
        self.objects().entries.iter().find_map(|bytes| {
            let entry = crate::v05::history::parse_entry(bytes).ok()?;
            if &entry.env.digest != genesis {
                return None;
            }
            entry.env.value["label"]
                .as_str()
                .filter(|label| !label.trim().is_empty())
                .map(str::to_owned)
        })
    }

    /// A marker in the copy's signed law. Its empty grant conveys no authority.
    pub fn test_copy_law(&self, expires_ms: u64) -> Result<Law> {
        require(
            self.test_copy_expiry().is_none(),
            "library already marked as a copy",
        )?;
        let mut law = self.d.auth.state().law_in_force().clone();
        law.grants.push(colophon_law::Grant {
            id: "library.test-copy".into(),
            holder: Validator::Nobody,
            acts: vec![],
            pass_on: false,
            expires: Some(expires_ms / 1000),
            reach: colophon_law::Level::Use,
            since: 0,
            cap: None,
            budget: None,
        });
        Ok(law)
    }

    /// Expiry in milliseconds since the Unix epoch, read from the adopted law.
    pub fn test_copy_expiry(&self) -> Option<u64> {
        self.d.auth.state().test_copy_expiry()
    }

    /// The unique home whose slot this temporary library can release.
    pub fn test_copy_release_home(&self) -> Option<&str> {
        self.d.auth.state().test_copy_release_home()
    }

    pub(super) fn combine_draft(&self, into: &Account, labels: &[String]) -> Result<Law> {
        let left = self.d.auth.state().standing_law();
        let mut draft = into.d.auth.state().law_in_force().clone();
        let mut names = self.key_labels();
        names.extend(self.controllers().into_iter().map(|c| (c.id, c.label)));
        let mut keys = BTreeSet::new();
        for label in labels {
            let mut matches = names.iter().filter(|(_, name)| *name == label);
            let (id, _) = matches
                .next()
                .ok_or_else(|| malformed(format!("unknown key label: {label}")))?;
            require(matches.next().is_none(), "key label is ambiguous")?;
            keys.insert(id.clone());
        }
        for (before, after) in [
            (&left.use_, &mut draft.use_),
            (&left.sensitive, &mut draft.sensitive),
            (&left.amend, &mut draft.amend),
            (&left.veto, &mut draft.veto),
            (&left.recovery, &mut draft.recovery),
        ] {
            let rule = selected(before, &keys);
            if !rule.closed() && !has_alternative(after, &rule) {
                *after = Validator::either(after.clone(), rule);
            }
        }
        let apps: BTreeSet<_> = self
            .members()
            .into_iter()
            .filter(|m| {
                m.member.kind == crate::model::MemberKind::App
                    && m.member.revoked_at.is_none()
                    && m.expires_ms.is_none_or(|end| end >= self.now_ms)
            })
            .map(|m| m.member.id)
            .collect();
        for grant in &left.grants {
            let app = matches!(&grant.holder, Validator::Key(id) if apps.contains(id));
            let holder = if app {
                grant.holder.clone()
            } else {
                selected(&grant.holder, &keys)
            };
            if holder.closed() {
                continue;
            }
            let mut carried = grant.clone();
            carried.holder = holder;
            carried.since = 0;
            if let Some(existing) = draft.grants.iter_mut().find(|g| g.id == carried.id) {
                carried.since = existing.since;
                let holder = carried.holder;
                carried.holder = existing.holder.clone();
                require(
                    existing == &carried,
                    "a grant ID has different access in the two libraries",
                )?;
                if !has_alternative(&existing.holder, &holder) {
                    existing.holder = Validator::either(existing.holder.clone(), holder);
                }
            } else {
                draft.grants.push(carried);
            }
        }
        Ok(draft)
    }

    /// Prepare the kept library's device signature over the law shown in the preview.
    /// The normal begin_law and finish methods check the evidence under the prior law.
    pub fn begin_combine_law_evidence(
        from: &Account,
        into: &Account,
        labels: &[String],
        signer: &str,
    ) -> Result<Option<LawEvidence>> {
        require(from.id() != into.id(), "choose two different libraries")?;
        let draft = from.combine_draft(into, labels)?;
        if &draft == into.d.auth.state().law_in_force() {
            return Ok(None);
        }
        let directory = into.d.auth.state().signer_directory();
        require(
            directory
                .get(signer)
                .is_some_and(|c| c.key().webauthn().is_none()),
            "a device key in the kept library must sign the change",
        )?;
        let mut descriptors = Vec::new();
        for c in from
            .controllers()
            .into_iter()
            .filter(|c| labels.contains(&c.label) && !directory.contains_key(&c.id))
        {
            use crate::v05::encoding::encode_base64;
            let mut key = json!({"form":c.form, "signing":encode_base64(c.key.signing())});
            if let Some(a) = c.key.agreement() {
                key["agreement"] = json!(encode_base64(a));
            }
            if let Some(w) = c.key.webauthn() {
                key["rp"] = json!(w.rp());
                key["credential"] = json!(encode_base64(w.credential()));
                if !w.origins().is_empty() {
                    key["origins"] = json!(w.origins());
                }
                if let Some(origins) = w.authority_origins() {
                    key["authorityOrigins"] = json!(origins);
                }
            }
            let mut value = json!({"label":c.label,"roles":c.roles,"key":key});
            if c.verification {
                value["verification"] = json!(true);
            }
            if let Some(holder) = c.holder {
                value["holder"] = json!(holder);
            }
            if let Some(audiences) = from.d.auth.state().signer_directory()[&c.id].audiences() {
                value["audiences"] = json!(audiences);
            }
            descriptors.push(value);
        }
        into.begin_law_evidence(LawChange::Amend(draft), descriptors, &[signer.to_owned()])
            .map(Some)
    }

    /// The successor from this replica's verified authority history.
    pub fn combined_into(&self) -> Option<&CombinedLibrary> {
        self.d.auth.state().combined_into.as_ref()
    }

    /// Whether its homes take no more records, as it names the library that keeps them.
    pub fn is_closing(&self) -> bool {
        self.d.auth.state().closing()
    }
    /// Whether the signed successor and the freeze are both in its history.
    pub fn is_combined_frozen(&self) -> bool {
        self.d.auth.state().combined_frozen()
    }

    pub(super) fn combine_address(&self) -> Result<String> {
        let mut homes = self.homes();
        homes.retain(|h| h.status == "home");
        homes.sort_by_key(|h| !h.primary);
        homes
            .into_iter()
            .flat_map(|h| h.endpoints)
            .find(|e| CombinedLibrary::check_address(e).is_ok())
            .ok_or_else(|| malformed("the kept library needs an HTTPS home address"))
    }

    /// Prepare a successor entry under this library's current amend rule.
    pub fn begin_library_combined(
        &self,
        into: AccountId,
        address: String,
        label: Option<String>,
        signers: &[String],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        require(
            self.combined_into().is_none(),
            "the library already has a successor",
        )?;
        require(self.id() != &into, "the successor must be another library")?;
        CombinedLibrary::check_address(&address)?;
        CombinedLibrary::check_label(label.as_deref(), self.d.auth.state().is_v1())?;
        let issued = self.now_ms.max(self.d.auth.state().last_issued_ms());
        let kind = Kind::LibraryCombined(CombinedLibrary {
            into,
            address,
            at: format_date(issued),
            label,
        });
        let batch = prepare_signed(&self.writable_objects(), self.now_ms, kind, issued, signers)?;
        Ok(self.batch_action(CombinedLibrary::KIND, batch))
    }

    pub(super) fn check_combine_amend(&self, signer: &str) -> Result<()> {
        self.require_writable()?;
        let state = self.d.auth.state();
        state.check_combined_signers(
            &[signer.to_owned()],
            self.now_ms.max(state.last_issued_ms()),
        )?;
        require(
            state.law_in_force().amend_delay == 0,
            "the law requires a delayed amendment",
        )?;
        require(
            state
                .signer_directory()
                .get(signer)
                .is_some_and(|c| c.key().webauthn().is_none()),
            "a raw device key must sign the amendment",
        )
    }

    /// Check whether this session's key can sign an immediate combine close.
    pub fn check_combine_close(&self) -> Result<()> {
        self.check_combine_amend(self.identity().id())
    }
}

/// Which additional authority would permit the irreversible close.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CloseAsideReason {
    /// A registered passkey can complete this device's signatures.
    NeedsPasskey,
    /// Other keys of the source library must participate.
    NeedsOtherDevice,
    /// This library cannot be closed immediately under its current rule.
    NotAllowed,
}

/// The subset of this device's keys needed for the source library's amend rule.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloseAsideKeys {
    /// Signers in signing order. An already frozen library needs no more signatures.
    pub signers: Vec<String>,
    /// Present when the supplied keys cannot close the library.
    pub reason: Option<CloseAsideReason>,
    /// The signed successor and freeze are already in verified history.
    pub already_closed: bool,
}

/// The source signing, storage and home operations for a close. The destination is read-only.
pub trait CloseAsideHost {
    /// A host refusal can carry the core's reason.
    type Error: From<crate::v05::Failure>;
    /// Borrow the current source and kept snapshots between effects.
    fn libraries<T>(
        &self,
        read: impl FnOnce(&Account, &Account) -> Result<T>,
    ) -> std::result::Result<T, Self::Error>;
    /// Commit the source library's signed successor.
    fn successor(&mut self, action: PendingAction) -> std::result::Result<(), Self::Error>;
    /// Publish the successor and read all that the source's homes have. Once frozen, a source is
    /// never read again, so what another device sent meanwhile is found here or not at all.
    fn settle(&mut self) -> std::result::Result<(), Self::Error>;
    /// Sign the source's law amendment, have its homes accept it ([`Account::sign_ahead`]), and
    /// only then commit it: one kept first would close the library later, unread.
    fn freeze_source(&mut self, evidence: LawEvidence) -> std::result::Result<(), Self::Error>;
    /// Publish the committed source entries.
    fn publish_close(&mut self) -> std::result::Result<(), Self::Error>;
}

impl<H: super::CombineHost> CloseAsideHost for H {
    type Error = H::Error;
    fn libraries<T>(
        &self,
        read: impl FnOnce(&Account, &Account) -> Result<T>,
    ) -> std::result::Result<T, Self::Error> {
        self.inspect(|from, _, into, _| read(from, into))
    }
    fn successor(&mut self, action: PendingAction) -> std::result::Result<(), Self::Error> {
        self.record_successor(action)
    }
    /// The combine planned its imports before this read: what arrived since must be in them too.
    fn settle(&mut self) -> std::result::Result<(), Self::Error> {
        self.settle_source()?;
        self.inspect(|from, readers, into, _| {
            if from.is_combined_frozen() {
                return Ok(());
            }
            from.check_combined_copies(readers, into)
        })
    }
    fn freeze_source(&mut self, evidence: LawEvidence) -> std::result::Result<(), Self::Error> {
        self.freeze(evidence)
    }
    fn publish_close(&mut self) -> std::result::Result<(), Self::Error> {
        self.publish_source()
    }
}

impl Account {
    /// Classify a close against this source's verified directory and amend rule.
    pub fn close_aside_keys(&self, held: &[String]) -> CloseAsideKeys {
        let mut plan = CloseAsideKeys {
            signers: Vec::new(),
            reason: None,
            already_closed: self.is_combined_frozen(),
        };
        if plan.already_closed {
            return plan;
        }
        let state = self.d.auth.state();
        if self.require_writable().is_err() || state.law_in_force().amend_delay != 0 {
            plan.reason = Some(CloseAsideReason::NotAllowed);
            return plan;
        }
        let now = self.now_ms.max(state.last_issued_ms());
        let mut here = Vec::new();
        let mut passkeys = Vec::new();
        let mut all = Vec::new();
        for (id, key) in state.signer_directory() {
            if state.controller_provisional(id).is_some() || state.suspended(id, now) {
                continue;
            }
            if held.contains(id) {
                here.push(id.clone());
            }
            if key.key().webauthn().is_some() && !held.contains(id) {
                passkeys.push(id.clone());
            }
            all.push(id.clone());
        }
        let enough = |ids: &[String]| state.check_combined_signers(ids, now).is_ok();
        if enough(&here) {
            // Remove optional keys, preferring a device key over an optional passkey.
            here.sort_by_key(|id| state.signer_directory()[id].key().webauthn().is_some());
            for i in (0..here.len()).rev() {
                let key = here.remove(i);
                if !enough(&here) {
                    here.insert(i, key);
                }
            }
            plan.signers = here;
        } else {
            here.extend(passkeys);
            plan.reason = Some(if enough(&here) {
                CloseAsideReason::NeedsPasskey
            } else if enough(&all) {
                CloseAsideReason::NeedsOtherDevice
            } else {
                CloseAsideReason::NotAllowed
            });
        }
        plan
    }

    /// Whether this library can keep another one's records. The homes of one that is closing take none,
    /// so they would stay on this computer.
    pub(crate) fn require_keeping(&self) -> Result<()> {
        self.require_writable()?;
        require(!self.is_closing(), "the library that would keep the records is closing itself: finish that, and choose the one it closes into")
    }

    /// Validate the requested destination, including on retries after the successor was stored.
    pub fn check_close_destination(&self, into: &Account) -> Result<()> {
        require(self.id() != into.id(), "choose two different libraries")?;
        if let Some(successor) = self.combined_into() {
            require(
                &successor.into == into.id(),
                "the source names a different kept library",
            )?;
            // What the source still holds could no longer reach the library it names.
            return require(
                self.is_combined_frozen() || into.require_keeping().is_ok(),
                "the source can't finish closing: the library it names to keep its records takes no more changes itself",
            );
        }
        into.require_keeping()?;
        self.require_writable()?;
        require(
            self.test_copy_expiry().is_some() || into.test_copy_expiry().is_none(),
            "the kept library has an end date and this one has none",
        )?;
        into.combine_address().map(|_| ())
    }

    /// Record the successor, freeze the source under its own law, and publish. Each
    /// completed entry is recognized after a crash. This never changes the kept library.
    pub fn close_aside_run<H: CloseAsideHost>(
        host: &mut H,
        held: &[String],
    ) -> std::result::Result<(), H::Error> {
        Self::close_aside_to(host, held, None)
    }

    pub(super) fn close_aside_to<H: CloseAsideHost>(
        host: &mut H,
        held: &[String],
        expected: Option<&AccountId>,
    ) -> std::result::Result<(), H::Error> {
        let (destination, signers, action) = host.libraries(|from, into| {
            require(
                expected.is_none_or(|id| id == into.id()),
                "the kept library changed during import",
            )?;
            // The full combine has already used all its readers and published its
            // checked imports. A standalone close needs its own complete proof.
            if expected.is_none() && !from.is_combined_frozen() {
                from.check_aside_copies(into)?;
            } else {
                from.check_close_destination(into)?;
            }
            let keys = from.close_aside_keys(held);
            if let Some(reason) = keys.reason {
                let message = match reason {
                    CloseAsideReason::NeedsPasskey => "Closing this library needs a passkey.",
                    CloseAsideReason::NeedsOtherDevice => {
                        "Closing this library needs another device."
                    }
                    CloseAsideReason::NotAllowed => "This library does not allow closing now.",
                };
                return Err(crate::v05::Failure::Unavailable(message.into()));
            }
            let action = if from.combined_into().is_none() {
                Some(from.begin_library_combined(
                    into.id().clone(),
                    into.combine_address()?,
                    into.library_label(),
                    &keys.signers,
                )?)
            } else {
                None
            };
            Ok((into.id().clone(), keys.signers, action))
        })?;
        if let Some(action) = action {
            host.successor(action)?;
        }
        let alone = expected.is_none();
        if !host.libraries(|from, _| Ok(from.is_combined_frozen()))? {
            host.settle()?;
        }
        let freeze = host.libraries(|from, into| {
            require(
                from.combined_into().is_some_and(|s| s.into == destination),
                "the source must name the kept library before closing",
            )?;
            if from.is_combined_frozen() {
                return Ok(None);
            }
            if alone {
                from.check_aside_copies(into)?;
            }
            let change = LawChange::Amend(Law::single(Validator::Nobody));
            from.begin_law_evidence(change, vec![], &signers).map(Some)
        })?;
        if let Some(evidence) = freeze {
            host.freeze_source(evidence)?;
        }
        host.publish_close()
    }
}
