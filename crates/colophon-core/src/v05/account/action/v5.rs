//! Writers of the authority entries 1.0 libraries no longer have: `grant`, `renew` with an end,
//! `widen`, `revoke`, `member.link`, additions to the keyring and pending transitions. Every one
//! of these is a change of law now ([`Account::begin_acts`], [`Account::begin_approve`]).
//!
//! The reader of 0.5 to 0.8 libraries stays until every library is upgraded, and its tests need
//! histories to read. That is all this is for: the `v5-writers` feature is off in every build
//! that ships.
use super::{Account, ActionInfo, PendingAction, Plan, SlotBuild, Stage};
use crate::crypto::Entropy;
use crate::v05::descriptor::{Controller, Role};
use crate::v05::encoding::bounds;
use crate::v05::history::envelope::AuthEnvelope;
use crate::v05::history::keyring::Keyring;
use crate::v05::members::Request;
use crate::v05::pairing::ConfirmedPairing;
use crate::v05::slots::{plan_rotation, Slot, SlotTarget};
use crate::v05::vault::VaultSeed;
use crate::v05::write::authority::{
    prepare_signed, prepare_suspend, prepare_transition, TransitionParams, TransitionRule,
};
use crate::v05::write::records::{
    prepare_grant, prepare_renew, prepare_revoke, Keep, NamespaceDeclaration,
};
use crate::v05::write::{format_date, KeptHead, Kind};
use crate::v05::{malformed, require, Failure, Reason, Result};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

/// Which of a revoked member's records the revocation keeps (§9.5).
#[derive(Clone, Debug)]
pub enum RevokeKeep {
    /// Every header this host holds (every fork head, at most 16 per namespace).
    Everything,
    /// Nothing.
    Nothing,
    /// Exactly these `kept` digests and `(namespace, digest)` heads.
    Explicit {
        /// Digests kept by name.
        kept: Vec<String>,
        /// Walk starting points.
        heads: Vec<(String, String)>,
    },
}

/// A `change` object of a pending transition (§8.7): a JSON object of components. The
/// constructors build the common ones; the verifier judges the result at finish.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Change(pub Map<String, Value>);
impl Change {
    /// Thresholds: any of `threshold`, `recoverThreshold`, `addThreshold`.
    pub fn thresholds(threshold: Option<u64>, recover: Option<u64>, add: Option<u64>) -> Self {
        let mut k = Map::new();
        if let Some(v) = threshold {
            k.insert("threshold".into(), json!(v));
        }
        if let Some(v) = recover {
            k.insert("recoverThreshold".into(), json!(v));
        }
        if let Some(v) = add {
            k.insert("addThreshold".into(), json!(v));
        }
        Self(Map::from_iter([("keyring".to_string(), Value::Object(k))]))
    }
    /// `policy` fields to set (a `null` `primaryHome` clears it).
    pub fn policy(fields: Value) -> Self {
        Self(Map::from_iter([("policy".to_string(), fields)]))
    }
    /// Add controllers (their protocol JSON).
    pub fn add_controllers(controllers: Vec<Value>) -> Self {
        Self(Map::from_iter([(
            "keyring".to_string(),
            json!({"add": controllers}),
        )]))
    }
    /// Replace controllers by their changed protocol JSON, for example one with fewer roles
    /// (a demotion, §8.3: a slot naming a demoted controller is dropped at activation).
    pub fn update_controllers(controllers: Vec<Value>) -> Self {
        Self(Map::from_iter([(
            "keyring".to_string(),
            json!({"update": controllers}),
        )]))
    }
    /// Remove controllers, optionally keeping some a removed key planted (§8.3).
    pub fn remove_controllers(ids: Vec<String>, keep: Vec<String>) -> Self {
        let mut k = Map::new();
        k.insert("remove".into(), json!(ids));
        if !keep.is_empty() {
            k.insert("keep".into(), json!(keep));
        }
        Self(Map::from_iter([("keyring".to_string(), Value::Object(k))]))
    }
    /// Appoint or revoke homes (`appoint` takes grant-like objects; `revoke` member IDs).
    pub fn homes(fields: Value) -> Self {
        Self(Map::from_iter([("homes".to_string(), fields)]))
    }
    /// Grant a member by a transition (§8.7, §9.2): the embedded request and the granted
    /// terms. An import grant (§9.3: `terms.import`) and a home's are transitions. A transition's
    /// `grant` carries no shares: once it is final, [`Account::begin_renew_shares`] seals the
    /// epochs the member is owed.
    pub fn grant(request: &[u8], terms: Value) -> Self {
        Self(Map::from_iter([(
            "grant".to_string(),
            json!({"request": crate::v05::encoding::encode_base64(request), "terms": terms}),
        )]))
    }
    /// Add another component set to this one (components of the same name merge their
    /// members, the right-hand side winning).
    pub fn and(mut self, other: Change) -> Self {
        for (k, v) in other.0 {
            match (self.0.get_mut(&k), v) {
                (Some(Value::Object(a)), Value::Object(b)) => a.extend(b),
                (_, v) => {
                    self.0.insert(k, v);
                }
            }
        }
        self
    }
}

/// An immediate `keyring` entry (§8.4): what to add or tighten.
#[derive(Clone, Debug, Default)]
pub struct KeyringEdit {
    /// Controllers to add (`approve` and `sign` only), by their protocol JSON.
    pub add_controllers: Vec<Value>,
    /// Slots to append (already built, naming only controllers of the new keyring).
    pub add_slots: Vec<Value>,
    /// Policy fields to set (lowering windows, tightening `history` or `memberRule`).
    pub policy: Option<Value>,
}

/// How a controller is added (§8.4, §17.3).
#[derive(Clone, Debug)]
pub enum AddMode {
    /// At once by an immediate `keyring` entry: `approve` and `sign` roles only.
    Immediate {
        /// The signers.
        signers: Vec<String>,
    },
    /// As a pending transition under `rule`, for `control` and `recover` roles.
    Transition {
        /// The signers.
        signers: Vec<String>,
        /// The rule they are counted under.
        rule: TransitionRule,
    },
}

/// A controller to add, as its protocol JSON, and how.
#[derive(Clone, Debug)]
pub struct AddController {
    /// The controller object (§6.1). The new key signs a possession proof (a step).
    pub controller: Value,
    /// How it is added.
    pub mode: AddMode,
}

/// What [`Account::begin_remove_controller`] does once its slots are built.
pub(super) struct RemoveRotate {
    pub new_seed: VaultSeed,
    seal: [u8; 32],
    signers: Vec<String>,
    rule: TransitionRule,
    remove: Vec<String>,
    keep: Vec<String>,
}

impl Account {
    /// Extend a member's expiry (§9.4), sealing the epochs no earlier object sealed to it.
    pub fn begin_renew(
        &self,
        member: &str,
        expires_ms: i64,
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        crate::v05::write::check_issued(expires_ms)?;
        let batch = prepare_renew(
            &self.writable_objects(),
            self.now_ms,
            signers,
            self.now_ms,
            member,
            &format_date(expires_ms),
            &self.d.keys,
            seed,
        )?;
        Ok(self.batch_action("renew", batch))
    }

    /// Widen a current member's record access with the control rule.
    pub fn begin_widen(
        &self,
        member: &str,
        records: &[Value],
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let batch = crate::v05::write::records::prepare_widen(
            &self.writable_objects(),
            self.now_ms,
            signers,
            member,
            records,
            &self.d.keys,
            seed,
        )?;
        Ok(self.batch_action("widen", batch))
    }

    /// End a member (§9.5): `kept` and `heads` from the headers this account holds, and, unless
    /// the vault is retiring, a new epoch sealed without the member. While the vault is
    /// retiring the entry carries no epochs and the action's [`ActionInfo`] says a `rekey` is
    /// owed.
    pub fn begin_revoke(
        &self,
        member: &str,
        keep: &RevokeKeep,
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let keep = match keep {
            RevokeKeep::Everything => Keep::Everything,
            RevokeKeep::Nothing => Keep::Nothing,
            RevokeKeep::Explicit { kept, heads } => Keep::Explicit {
                kept: kept.clone(),
                heads: heads
                    .iter()
                    .map(|(n, d)| KeptHead {
                        namespace: n.clone(),
                        digest: d.clone(),
                    })
                    .collect(),
            },
        };
        let prepared = prepare_revoke(
            &self.writable_objects(),
            &self.records,
            self.now_ms,
            signers,
            self.now_ms,
            member,
            &keep,
            seed,
        )?;
        let info = ActionInfo {
            rekey_owed: prepared.rekey_owed(),
            owed_namespaces: prepared.owed_namespaces().to_vec(),
            walk_incomplete: prepared.walk_incomplete(),
            kept: prepared.kept().to_vec(),
            heads: prepared
                .heads()
                .iter()
                .map(|h| (h.namespace.clone(), h.digest.clone()))
                .collect(),
            name: "revoke".into(),
            ..ActionInfo::default()
        };
        let (batch, keys) = prepared.into_parts();
        let mut a = self.batch_action("revoke", batch);
        a.info = info;
        if let Stage::Sign(s) = &mut a.stage {
            s.keys = keys;
        }
        Ok(a)
    }

    /// Store a person's attestation under the project control rule.
    pub fn begin_link_member(&self, proof: Value, signers: &[String]) -> Result<PendingAction> {
        self.require_writable()?;
        let batch = prepare_signed(
            &self.writable_objects(),
            self.now_ms,
            Kind::LinkMember { proof },
            self.now_ms,
            signers,
        )?;
        Ok(self.batch_action("member.link", batch))
    }

    /// An immediate `keyring` entry (§8.4): add a controller (`approve` or `sign` only), append
    /// slots, tighten policy. `edit` names the changes; the verifier judges that they only add
    /// or tighten.
    pub fn begin_keyring(&self, edit: &KeyringEdit, signers: &[String]) -> Result<PendingAction> {
        self.require_writable()?;
        let new = self.raw_keyring_edit(|m| {
            if !edit.add_controllers.is_empty() {
                let list = m
                    .get_mut("controllers")
                    .and_then(Value::as_array_mut)
                    .ok_or_else(|| malformed("controllers"))?;
                list.extend(edit.add_controllers.iter().cloned());
            }
            if !edit.add_slots.is_empty() {
                let list = m
                    .get_mut("slots")
                    .and_then(Value::as_array_mut)
                    .ok_or_else(|| malformed("slots"))?;
                list.extend(edit.add_slots.iter().cloned());
            }
            if let Some(Value::Object(p)) = &edit.policy {
                let policy = m
                    .get_mut("policy")
                    .and_then(Value::as_object_mut)
                    .ok_or_else(|| malformed("policy"))?;
                for (k, v) in p {
                    policy.insert(k.clone(), v.clone());
                }
            }
            Ok(())
        })?;
        let batch = prepare_signed(
            &self.writable_objects(),
            self.now_ms,
            Kind::Keyring { keyring: new },
            self.now_ms,
            signers,
        )?;
        Ok(self.batch_action("keyring", batch))
    }

    /// Add a controller (§8.4, §17.3): at once as `approve` or `sign` by an immediate entry, or
    /// as a pending transition (an `approve`-only add may also be proposed as `control`
    /// later). The new key signs a possession proof; its slot is a self-slot entry it signs
    /// after it is in the keyring ([`Account::begin_add_slot`]), on a device that holds the
    /// seed ([`Account::transfer_seed`], [`Account::accept_seed_transfer`]).
    pub fn begin_add_controller(&self, add: &AddController) -> Result<PendingAction> {
        self.refuse_if_stopped()?;
        match &add.mode {
            AddMode::Immediate { signers } => self.begin_keyring(
                &KeyringEdit {
                    add_controllers: vec![add.controller.clone()],
                    ..KeyringEdit::default()
                },
                signers,
            ),
            AddMode::Transition { signers, rule } => self.begin_transition(
                &Change::add_controllers(vec![add.controller.clone()]),
                signers,
                *rule,
            ),
        }
    }

    /// Remove controllers by a pending transition (§8.3, §8.7). Where a removed controller was
    /// named by a slot and `rotate` carries a new seed's entropy, the transition rotates the
    /// vault at once: slots are rebuilt for the controllers that remain
    /// ([`plan_rotation`](crate::v05::slots::plan_rotation)) and `previousVault` carries the
    /// old seed. Without `rotate` the vault retires at activation and a `vault` entry follows
    /// ([`Account::begin_rotate_vault`]).
    pub fn begin_remove_controller(
        &self,
        remove: &[String],
        keep: &[String],
        signers: &[String],
        rule: TransitionRule,
        rotate: Option<([u8; 32], [u8; 32])>,
    ) -> Result<PendingAction> {
        self.require_writable()?;
        self.control_remains(&Change::remove_controllers(remove.to_vec(), keep.to_vec()))?;
        let Some((new_seed, entropy)) = rotate else {
            return self.begin_transition(
                &Change::remove_controllers(remove.to_vec(), keep.to_vec()),
                signers,
                rule,
            );
        };
        let st = self.d.auth.state();
        let before = st.keyring();
        // The keyring the activation yields, as far as slots go (§8.3).
        let after = Keyring::parse(
            {
                let mut raw = before.raw.clone();
                let m = raw.as_object_mut().ok_or_else(|| malformed("keyring"))?;
                if let Some(list) = m.get_mut("controllers").and_then(Value::as_array_mut) {
                    list.retain(|c| {
                        Controller::parse(c.clone(), "c")
                            .map(|c| !remove.contains(&c.id()))
                            .unwrap_or(true)
                    });
                }
                if let Some(list) = m.get_mut("slots").and_then(Value::as_array_mut) {
                    list.retain(|s| {
                        Slot::from_value(s)
                            .map(|s| !s.controllers().iter().any(|c| remove.contains(c)))
                            .unwrap_or(true)
                    });
                }
                raw
            },
            0,
        )?;
        let plan = plan_rotation(before, &after, &[])?;
        if plan.lost.is_empty() {
            // No slotted controller is removed: nothing to rotate.
            return self.begin_transition(
                &Change::remove_controllers(remove.to_vec(), keep.to_vec()),
                signers,
                rule,
            );
        }
        let old = self.current_seed()?;
        let new = VaultSeed::from_host_random(new_seed);
        let target = SlotTarget::rotation(st, &new, old)?;
        let mut e = Entropy::new(entropy);
        let mut builds = Vec::new();
        for p in &plan.rebuild {
            builds.push(SlotBuild::begin(
                p,
                &target,
                e.take::<32>().map_err(|e| malformed(e.to_string()))?,
            )?);
        }
        let seal = e.take::<32>().map_err(|e| malformed(e.to_string()))?;
        self.start_prf(
            "removeController",
            builds,
            Plan::RemoveRotate(RemoveRotate {
                new_seed: new,
                seal,
                signers: signers.to_vec(),
                rule,
                remove: remove.to_vec(),
                keep: keep.to_vec(),
            }),
        )
    }

    /// Propose a pending transition (§8.7) anchored on the head: thresholds, policy, homes,
    /// controllers, a vault change. A possession proof is a step for every controller it adds.
    /// A change with a `grant` component is refused here (`refused:outOfScope`): it spends a
    /// confirmed pairing, through [`Account::begin_grant_transition`] (§9.1).
    pub fn begin_transition(
        &self,
        change: &Change,
        signers: &[String],
        rule: TransitionRule,
    ) -> Result<PendingAction> {
        if change.0.contains_key("grant") {
            return Err(Failure::Refused(Reason::OutOfScope));
        }
        self.transition_inner(change, signers, rule)
    }

    /// Propose a pending transition whose change carries a `grant` component (an import grant,
    /// §9.3), spending `pairing` on the granted request exactly as [`Account::begin_approve`]
    /// does (§9.1, §17.1). A change without a `grant` with a request is `malformed` here and no
    /// signature is asked for.
    pub fn begin_grant_transition(
        &self,
        change: &Change,
        signers: &[String],
        rule: TransitionRule,
        pairing: ConfirmedPairing,
    ) -> Result<PendingAction> {
        self.require_writable()?;
        let request = change
            .0
            .get("grant")
            .and_then(|g| g.get("request"))
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("the change has no grant with a request"))?;
        // The envelope is bounded by its body (16 KiB) and a signature, in base64.
        let request = crate::v05::encoding::decode_base64(request, 2 * bounds::REQUEST_BODY)?;
        self.spend_pairing(&request, pairing)?;
        self.transition_inner(change, signers, rule)
    }

    fn transition_inner(
        &self,
        change: &Change,
        signers: &[String],
        rule: TransitionRule,
    ) -> Result<PendingAction> {
        self.require_writable()?;
        self.control_remains(change)?;
        self.check_grant_component(change)?;
        self.check_members_against_change_keys(change)?;
        let batch = prepare_transition(
            &self.writable_objects(),
            self.now_ms,
            &TransitionParams {
                anchor: None,
                issued_ms: self.now_ms,
                signers: signers.to_vec(),
                rule,
                change: Value::Object(change.0.clone()),
            },
        )?;
        Ok(self.batch_action("transition", batch))
    }

    /// A `grant` component and each `homes.appoint` item follow every rule of an immediate
    /// grant (§9.2, §9.3), by the same function the verifier applies at activation: refused at
    /// prepare, not found void later.
    fn check_grant_component(&self, change: &Change) -> Result<()> {
        crate::v05::history::check_transition_members(self.d.auth.state(), &change.0, self.now_ms)
    }

    /// L2 (§17.1): each member the change adds (its `grant`, each `homes.appoint`) is judged
    /// against the state the change's other components produce, not only the old state. A
    /// member key that is a key of a controller the same change adds or updates, or of the vault
    /// it puts in place, is void at activation (§3.3), so it is refused here, before any
    /// signature is asked for. Key IDs are compared as well as points (§3.3).
    fn check_members_against_change_keys(&self, change: &Change) -> Result<()> {
        let mut keys: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut add = |p: &[u8]| {
            keys.insert(p.to_vec());
            keys.insert(crate::v05::ids::key_id(p).into_bytes());
        };
        if let Some(k) = change.0.get("keyring") {
            for field in ["add", "update"] {
                for v in k.get(field).and_then(Value::as_array).into_iter().flatten() {
                    let c = Controller::parse(v.clone(), field)?;
                    add(c.key().signing());
                    if let Some(a) = c.key().agreement() {
                        add(a);
                    }
                }
            }
        }
        if let Some(v) = change.0.get("vault").and_then(|v| v.get("vault")) {
            for field in ["signing", "agreement"] {
                if let Some(s) = v.get(field).and_then(Value::as_str) {
                    add(&crate::v05::encoding::decode_base64(s, 65)?);
                }
            }
        }
        if keys.is_empty() {
            return Ok(());
        }
        let appointed = change
            .0
            .get("homes")
            .and_then(|h| h.get("appoint"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten();
        for item in appointed.chain(change.0.get("grant")) {
            let Some(text) = item.get("request").and_then(Value::as_str) else {
                continue;
            };
            let raw = crate::v05::encoding::decode_base64(text, 2 * bounds::REQUEST_BODY)?;
            let req = Request::parse(&raw, true)?;
            for p in [&req.signing, &req.agreement] {
                require(
                    !keys.contains(p.as_slice())
                        && !keys.contains(crate::v05::ids::key_id(p).as_bytes()),
                    "a member the change adds uses a key the same change puts in the keyring (§3.3)",
                )?;
            }
        }
        Ok(())
    }

    /// §6.2: some controller holds `control`. Refused at prepare when a change removes or
    /// demotes every one that does (and adds none).
    fn control_remains(&self, change: &Change) -> Result<()> {
        let Some(k) = change.0.get("keyring") else {
            return Ok(());
        };
        let mut now: std::collections::BTreeMap<String, bool> = self
            .d
            .auth
            .state()
            .keyring()
            .controllers
            .iter()
            .map(|(id, c)| (id.clone(), c.has(&Role::Control)))
            .collect();
        for id in k
            .get("remove")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(id) = id.as_str() {
                now.remove(id);
            }
        }
        for field in ["update", "add"] {
            for v in k.get(field).and_then(Value::as_array).into_iter().flatten() {
                if let Ok(c) = Controller::parse(v.clone(), field) {
                    now.insert(c.id(), c.has(&Role::Control));
                }
            }
        }
        require(
            now.values().any(|c| *c),
            "the change leaves no controller holding control (§6.2)",
        )
    }

    /// Suspend `key` while the held transition that removes it is pending (§8.7).
    pub fn begin_suspend(
        &self,
        key: &str,
        transition: &str,
        signer: &str,
    ) -> Result<PendingAction> {
        self.require_writable()?;
        // §8.7: T removes or demotes K. Refused here when it certainly does not.
        let bytes = self.pending_bytes(transition)?;
        let env = AuthEnvelope::parse(
            &bytes,
            bounds::TRANSITION_ENVELOPE,
            bounds::TRANSITION_ENVELOPE,
            true,
        )?;
        let kc = env.value.get("change").and_then(|c| c.get("keyring"));
        let named = |field: &str| -> bool {
            kc.and_then(|k| k.get(field))
                .and_then(Value::as_array)
                .is_some_and(|l| {
                    l.iter().any(|x| {
                        x.as_str() == Some(key)
                            || Controller::parse(x.clone(), field).is_ok_and(|c| c.id() == key)
                    })
                })
        };
        require(
            named("remove") || named("update"),
            "the transition does not remove or demote that key",
        )?;
        let batch = prepare_suspend(
            &self.writable_objects(),
            self.now_ms,
            key,
            transition,
            self.now_ms,
            signer,
        )?;
        Ok(self.batch_action("suspend", batch))
    }

    /// `namespace.add.v2`: a declaration that also opens the namespace to members.
    pub fn begin_add_namespaces_with_members(
        &self,
        declarations: &[NamespaceDeclaration],
        signers: &[String],
        seed: [u8; 32],
    ) -> Result<PendingAction> {
        self.add_namespaces(declarations, signers, seed)
    }

    /// `grant`: admit a member, spending a confirmed pairing.
    pub fn begin_grant(
        &self,
        request: &[u8],
        terms: Value,
        signers: &[String],
        seed: [u8; 32],
        pairing: ConfirmedPairing,
    ) -> Result<PendingAction> {
        self.require_writable()?;
        self.spend_pairing(request, pairing)?;
        let batch = prepare_grant(
            &self.writable_objects(),
            self.now_ms,
            signers,
            self.now_ms,
            request,
            terms,
            &self.d.keys,
            seed,
        )?;
        Ok(self.batch_action("approve", batch))
    }

    pub(super) fn finish_remove_rotate(
        &self,
        plan: RemoveRotate,
        slots: Vec<Slot>,
    ) -> Result<PendingAction> {
        let RemoveRotate {
            new_seed,
            seal,
            signers,
            rule,
            remove,
            keep,
        } = plan;
        let old = self.current_seed()?;
        let previous = old.seal_previous(&new_seed, &mut Entropy::new(seal))?;
        let mut change = Change::remove_controllers(remove, keep).0;
        change.insert(
            "vault".into(),
            json!({
                "vault": new_seed.public()?.to_value(),
                "slots": slots
                    .iter()
                    .map(Slot::to_value)
                    .collect::<std::result::Result<Vec<_>, _>>()?,
                "previousVault": previous.to_value(),
            }),
        );
        let batch = prepare_transition(
            &self.writable_objects(),
            self.now_ms,
            &TransitionParams {
                anchor: None,
                issued_ms: self.now_ms,
                signers,
                rule,
                change: Value::Object(change),
            },
        )?;
        let mut a = self.batch_action("removeController", batch);
        if let Stage::Sign(s) = &mut a.stage {
            s.seed = Some(new_seed);
        }
        Ok(a)
    }
}
