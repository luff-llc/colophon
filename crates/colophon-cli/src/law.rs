//! `colophon law`: the constitution's drafting tools over this library's law in force (galley
//! `docs/constitution/`, colophon `docs/colophon-0.7-acts.md`). Show it, draw its graph, check a
//! draft for warnings and preview what a draft would newly allow and refuse, for every key this
//! library knows. `law adopt|propose <file>`, `law cancel` and `law enact <proposal>` are the
//! law acts. Enactment applies the proposal the owner already signed.
use crate::commands::{ok, Reply};
use crate::cosign::LATE;
use crate::dir::MemberDir;
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, Env, Session};
use colophon_core::v05::account::{
    admitted_request, Account, Admission, HomeRequestFetched, LawChange, LawEvidence, LawView, PendingAction,
};
use colophon_core::v05::encoding::encode_base64;
use colophon_core::v05::readers::{self, LeftBehind};
use colophon_core::v05::write::SignatureResult;
use colophon_law::file::{parse_json, parse_law};
use colophon_law::Law;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// `colophon law show|graph|check|preview`: the views the core draws (`Account::law_*`).
pub fn run(env: &mut Env, session: Session, rest: &[String]) -> CliResult<Reply> {
    let _ = env;
    let account = session.engine.account();
    let view = match rest {
        [cmd] if cmd == "show" => account.law_show()?,
        [cmd] if cmd == "graph" => account.law_graph()?,
        [cmd] if cmd == "acts" => {
            let acts = colophon_law::modules::named::ACTS;
            return Ok(ok(json!({"acts": acts}), acts.join("\n") + "\n"));
        }
        [cmd, file] if cmd == "check" => account.law_check(&read_draft(file)?)?,
        [cmd, file] if cmd == "preview" => account.law_preview(&read_draft(file)?)?,
        [cmd, act, args] if cmd == "try" => {
            let args = read_args(args)?;
            let mut view = account.act_preview(act, &args)?;
            if let Some(ends) = view.value["endsReading"]
                .as_array()
                .filter(|v| !v.is_empty())
            {
                view.text.push_str(&format!(
                    "\nReaders leave {}. Each namespace gets a new key afterwards, from an owner's key that may make one.\n",
                    ends.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            view
        }
        _ => return Err(usage(USE)),
    };
    Ok(ok(view.value, view.text))
}

const USE: &str = "law show | law graph | law check <file> | law preview <file> | \
                   law adopt <file> [--yes] | law propose <file> [--yes] | law cancel | \
                   law enact <proposal> [--drop-late-writes] [--yes] | law acts | law try <act> <json> | law do <act> <json> [--yes]";

/// The read binding for a law that takes effect, also the receipt of a named act.
#[derive(Default)]
pub struct Done {
    /// The signed change that must wait out the law's delay, if any.
    pub proposal: Option<String>,
    /// The law's revision afterwards.
    pub revision: u64,
    /// The namespaces a reader left.
    pub ends: Vec<String>,
    /// Those namespaces got a new key.
    pub rekeyed: bool,
    /// The members that were sealed keys they were owed with this change. A later sync gives
    /// the others theirs.
    pub shared: BTreeSet<String>,
}

impl Session {
    fn sign_and_install(
        &mut self,
        env: &mut Env,
        mut evidence: LawEvidence,
        approval: Option<&FinalSync>,
        binding: Option<&mut Done>,
    ) -> CliResult<()> {
        // The core compares every scope with the actual change after sync. Even
        // an empty approval must still be empty before the owner key signs.
        if let Some(sync) = approval {
            evidence = evidence.approve_final_sync(&sync.approved)?;
        }
        if evidence.left_out() > 0 {
            eprintln!(
                "{} records are not kept: dated in the future, or more than one change can list.",
                evidence.left_out()
            );
        }
        let signature = SignatureResult {
            signature: self.sign_raw(&evidence.statement_bytes()),
            assertion: None,
        };
        // Where owners decide together, this key's signature starts the change and another
        // owner's completes it: nothing is stored in the library until then.
        let account = self.engine.account();
        if !account.law_votes_suffice(evidence.change(), evidence.signers())? {
            crate::behind::settle(&self.evidence_leaves(&evidence))?;
            return Err(crate::cosign::ask(self, &evidence, &signature.signature)?);
        }
        let action = account.begin_law(evidence, vec![signature])?;
        self.install_law(env, action, &[], binding)
    }

    /// Sign and save one named act, before or without a sync: a link, or another that lets nobody
    /// in and ends nobody's access. The waiting change's ID when the law holds it.
    pub(crate) fn act_by_law(&mut self, env: &mut Env, act: &str, args: &Value) -> CliResult<Option<String>> {
        let evidence = self.act_evidence(act, args)?;
        self.adopt_or_wait(env, evidence)
    }

    /// The change this key just made, by its entry's digest: the library's latest, or one that
    /// waits for the home to record it.
    pub(crate) fn latest_change(&self) -> String {
        self.engine.awaits_recording().unwrap_or_else(|| self.engine.account().head().1)
    }

    /// [`Self::adopt`], with the waiting change's ID when the law holds it.
    pub(crate) fn adopt_or_wait(&mut self, env: &mut Env, evidence: LawEvidence) -> CliResult<Option<String>> {
        let waits = matches!(evidence.change(), LawChange::Propose(_));
        self.adopt(env, evidence)?;
        Ok(waits.then(|| self.latest_change()))
    }

    /// Whom a change of law would leave behind, before anyone signs it. What it asks of its
    /// readers is read off the change as the entry will carry it.
    fn evidence_leaves(&self, evidence: &LawEvidence) -> Vec<LeftBehind> {
        let account = self.engine.account();
        let operation = match evidence.change() {
            LawChange::Admit(_) => "admit",
            LawChange::End => "end",
            LawChange::Leave { .. } => "leave",
            LawChange::Settle { .. } => "settle",
            _ => "amend",
        };
        let mut body = json!({"kind": "law", "operation": operation});
        let carried = account.law_change_json(evidence).unwrap_or_default();
        for field in ["law", "accounts", "members", "access", "removed", "retained", "founded", "links", "proofs", "rules"] {
            let empty = match &carried[field] {
                Value::Null => true,
                Value::Array(a) => a.is_empty(),
                Value::Object(o) => o.is_empty(),
                _ => false,
            };
            if !empty {
                body[field] = carried[field].clone();
            }
        }
        let rows = self.engine.listed_readers().unwrap_or_default().readers;
        readers::left_behind(account, &rows, self.app(), readers::needs(&body))
    }

    /// Show a dry run whom the named act would leave behind.
    pub(crate) fn foresee(&self, act: &str, args: &Value) {
        // What stops the act itself is said when it is made.
        if let Ok(evidence) = self.act_evidence(act, args) {
            crate::behind::show(&self.evidence_leaves(&evidence));
        }
    }

    /// A named act that lets nobody in. Giving a member more is also open to a key that may do
    /// only that.
    pub(crate) fn act_evidence(&self, act: &str, args: &Value) -> CliResult<LawEvidence> {
        let account = self.engine.account();
        let me = [self.id().to_owned()];
        Ok(match act {
            "member.access" => account.begin_admit(act, args, &me, Some(fresh()?))?,
            _ => account.begin_act(act, args, vec![], &me, Some(fresh()?))?,
        })
    }

    /// Let in the home at `address`, by the `request` it answered with there.
    pub(crate) fn home_evidence(&self, address: &str, request: &[u8]) -> CliResult<LawEvidence> {
        let account = self.engine.account();
        let home = HomeRequestFetched::from_home(account.id(), address, request)?;
        let args = json!({"request": encode_base64(request), "terms": {"serves": ["home"]}});
        Ok(account.begin_acts_admitting(
            &[("home.add".to_owned(), args)],
            vec![Admission::Home(home)],
            vec![],
            &[self.id().to_owned()],
            Some(fresh()?),
        )?)
    }

    /// Put a held change in force: the law's delay is over.
    pub(crate) fn enact(&mut self, env: &mut Env, proposal: &str, done: &mut Done) -> CliResult<()> {
        let action = self.engine.account().begin_law_enact(proposal)?;
        self.install_law(env, action, &[], Some(done))
    }

    /// Internal member admission and combine steps handle their own shares.
    /// Only an interactive law change may close a continuing writer's grant.
    pub(crate) fn adopt(&mut self, env: &mut Env, evidence: LawEvidence) -> CliResult<()> {
        self.sign_and_install(env, evidence, None, None)
    }

    /// Prepare the change and the new keys it needs on the locked session before the first file
    /// write, and store them together, with the keys members are owed as far as the library takes
    /// them now. A proposal has no follow-up until it takes effect.
    pub(crate) fn install_law(
        &mut self,
        env: &mut Env,
        action: PendingAction,
        others: &[(String, Vec<u8>)],
        binding: Option<&mut Done>,
    ) -> CliResult<()> {
        let already_retiring = self.engine.account().retiring_vault_namespaces().is_some();
        // What a member is owed that this key can't give.
        let beyond = |s: &Self| -> BTreeSet<_> {
            let owed = s.engine.account().owed_shares().into_iter().filter(|o| !o.provisional && !o.held);
            owed.map(|o| (o.member, o.namespace, o.epoch)).collect()
        };
        let beyond_before = beyond(self);
        let keys: BTreeSet<_> =
            self.engine.account().controllers().into_iter().map(|c| c.id).collect();
        let mut stores = self.stage_action_with(action, others)?;
        // Nothing follows a change that counts once the home has recorded it: an owner's next
        // sync makes the keys it leaves owed.
        if self.engine.awaits_recording().is_some() {
            return self.commit_actions(&stores);
        }
        let me = self.id().to_owned();
        let signers = std::slice::from_ref(&me);
        let account = self.engine.account();
        let rotation = account
            .retiring_vault_namespaces()
            .filter(|_| !already_retiring);
        let mut ends = rotation.unwrap_or_default().to_vec();
        ends.extend(account.namespaces_to_rekey());
        ends.sort();
        ends.dedup();
        if rotation.is_some() {
            // The default plan keeps sealed slots only. Never discard a passkey.
            if account.slots()?.iter().any(|slot| slot.kind != "sealed") {
                return Err(CliError::refused(
                    "unavailable",
                    "use a device that can confirm the surviving passkey slots to remove this key",
                ));
            }
            let rotate = account.begin_rotate_vault(&me, fresh()?, None, fresh()?)?;
            stores.extend(self.stage_action(rotate)?);
        }
        // New keys come first: a day holds only so many entries. A removal does not wait for them, and an
        // owner's next sync makes what the library does not take now.
        let mut rekeyed = !ends.is_empty() && self.engine.account().keys_may("rekey", signers).unwrap_or(false);
        if rekeyed {
            for part in self.engine.account().rekey_parts(&ends) {
                let rekey = self.engine.account().begin_rekey(&part, signers, fresh()?);
                match self.stage_or_later(rekey)? {
                    Ok(more) => stores.extend(more),
                    Err(_) => {
                        rekeyed = false;
                        break;
                    }
                }
            }
        }
        // A device key that may now change the library opens it alone from the start. Where this key
        // can't give it that by itself, it gets its slot later.
        for key in self.engine.account().controllers() {
            let owns = key.roles.iter().any(|r| r == "control") && key.form == "raw";
            if !owns || key.has_slot || keys.contains(&key.id) {
                continue;
            }
            if let Ok(slot) = crate::owner::own_slot(self, &me, &key.id, &key.label) {
                stores.extend(self.stage_action(slot)?);
            }
        }
        if let Some(done) = binding {
            // Only a key that can also hand out what a change gives makes it. Nothing is stored yet.
            if !beyond(self).is_subset(&beyond_before) {
                return Err(CliError::refused(
                    "unavailable",
                    "this key can't open everything the change gives: put it in force with a key that can",
                ));
            }
            let owed = self.engine.account().owed_shares().into_iter().filter(|o| !o.provisional && o.held);
            let members: BTreeSet<String> = owed.map(|o| o.member).collect();
            for member in members {
                // The newest that fit in an entry. The day's limit leaves the rest to a later sync.
                let share = self.engine.account().begin_renew_shares(&member, signers, fresh()?);
                if let Ok(more) = self.stage_or_later(share)? {
                    stores.extend(more);
                    done.shared.insert(member);
                }
            }
            done.rekeyed = rekeyed;
            done.ends = ends;
        }
        // Store each retained operation before the authority that names it.
        // Keep the original order within each group, including dependent entries.
        stores.sort_by_key(|(path, _)| !path.starts_with("ops/"));
        self.commit_change(env, stores).map_err(|e| {
            if matches!(e, CliError::Refused { .. }) {
                return e;
            }
            e.with_detail(|d| {
                format!(
                    "{d}. Look at the library before repeating this change: a save that began is finished by the next command."
                )
            })
        })
    }
}

/// The action that puts a held change in force. A member being removed can't hold that off by
/// writing: with `drop_late` it goes in exactly as it was signed, without what came later.
fn enact_action(account: &Account, proposal: &str, drop_late: bool) -> CliResult<PendingAction> {
    if drop_late {
        return Ok(account.begin_law_enact_as_signed(proposal)?);
    }
    account.begin_law_enact(proposal).map_err(|refused| {
        let refused = CliError::from(refused);
        // The option is named only where it helps, not while the delay still runs.
        if account.begin_law_enact_as_signed(proposal).is_err() {
            return refused;
        }
        refused.with_detail(|d| format!("{d}. Or enact it as it was signed, without that, with {LATE}"))
    })
}

/// Internal grants and member removals have no approval to close other permissions.
pub fn do_act(env: &mut Env, s: &mut Session, act: &str, args: &Value) -> CliResult<Done> {
    let seen = s.engine.account().head();
    do_act_seen(env, s, act, args, &seen)
}

/// [`do_act`] for letting in the home at `address`, by the `request` it answered with there.
pub(crate) fn add_home(env: &mut Env, s: &mut Session, address: &str, request: &[u8]) -> CliResult<Done> {
    let evidence = s.home_evidence(address, request)?;
    signed(env, s, evidence, Vec::new(), None)
}

/// [`do_act`] for a decision made at the head `seen`, with a sync since.
pub(crate) fn do_act_seen(env: &mut Env, s: &mut Session, act: &str, args: &Value, seen: &(u64, String)) -> CliResult<Done> {
    named(env, s, act, args, seen, None)
}

/// [`do_act`] for acts signed as one change that may end someone's writing (holding a member to
/// less): what they end is shown, this computer's device syncs first (asked, or `yes`), and the
/// change is signed with the edits received so far, as `law do` does.
pub fn do_acts_after_final_sync(
    env: &mut Env,
    s: &mut Session,
    device: MemberDir,
    acts: &[(String, Value)],
    yes: bool,
) -> CliResult<Done> {
    let seen = s.engine.account().head();
    let plan = s.engine.account().acts_preview(acts)?;
    let sync = sync_before_change(env, s, device, yes, plan)?;
    let ends = s.engine.account().acts_end_reading(acts)?;
    let evidence = send_last_positions(env, s, Some(&seen), |s| {
        let me = [s.id().to_owned()];
        Ok(s.engine.account().begin_acts(acts, vec![], &me, Some(fresh()?))?)
    })?;
    signed(env, s, evidence, ends, Some(&sync))
}

/// Complete a named act and its read binding before one publication attempt. `seen` is the head the person decided at.
pub(crate) fn named(
    env: &mut Env,
    s: &mut Session,
    act: &str,
    args: &Value,
    seen: &(u64, String),
    approval: Option<&FinalSync>,
) -> CliResult<Done> {
    let account = s.engine.account();
    let ends = account.act_ends_reading(act, args)?;
    let evidence = send_last_positions(env, s, Some(seen), |s| s.act_evidence(act, args))?;
    signed(env, s, evidence, ends, approval)
}

/// The change `make` prepares, once every home holds the last live positions it keeps of whoever it
/// takes writing from: a home that has no room for them is found out before anything is signed.
/// With `seen`, the head the change was shown at, it is refused once the library has moved on: the same words may then do
/// something else (at once instead of after a wait, or with another end), or put out someone who was not there.
pub(crate) fn send_last_positions(
    env: &mut Env,
    s: &mut Session,
    seen: Option<&(u64, String)>,
    make: impl Fn(&Session) -> CliResult<LawEvidence>,
) -> CliResult<LawEvidence> {
    for _ in 0..16 {
        if seen.is_some_and(|head| *head != s.engine.account().head()) {
            return Err(CliError::refused(
                "conflict",
                "the library changed while this was prepared. Nothing was signed: look at it again, then repeat this",
            ));
        }
        let evidence = make(s)?;
        if evidence.copies().is_empty() {
            return Ok(evidence);
        }
        let copies: Vec<_> = evidence.copies().iter().map(|r| (r.path.clone(), r.bytes.clone())).collect();
        s.commit_actions(&copies)?;
        s.sync_required(env)
            .map_err(|e| e.with_detail(|d| format!("{d}. Nothing was signed: their last playback positions must reach every home first")))?;
    }
    Err(CliError::refused(
        "unavailable",
        "a playback position keeps changing: try again once it has stopped. Nothing was signed",
    ))
}

fn signed(
    env: &mut Env,
    s: &mut Session,
    evidence: LawEvidence,
    ends: Vec<String>,
    approval: Option<&FinalSync>,
) -> CliResult<Done> {
    let held = matches!(evidence.change(), LawChange::Propose(_));
    let mut done = Done {
        ends,
        ..Done::default()
    };
    s.sign_and_install(env, evidence, approval, (!held).then_some(&mut done))?;
    done.proposal = held.then(|| s.latest_change());
    done.revision = publish_law(env, s)?;
    Ok(done)
}

pub(crate) fn publish_law(env: &mut Env, s: &mut Session) -> CliResult<u64> {
    let (seq, digest) = s.engine.account().head();
    s.sync_required(env).map_err(|e| {
        e.with_detail(|d| format!("{d}. Saved locally. Publication is unconfirmed. Run `colophon --as {}/owner sync`, review any warnings and check `law show` before repeating this change.", s.dir.account))
    })?;
    let account = s.engine.account();
    if seq == 0 || account.branch_digests().get(seq as usize - 1) != Some(&digest) {
        return Err(CliError::refused(
            "unavailable",
            "the signed change is no longer on the verified branch",
        ));
    }
    Ok(account.law_revision())
}

pub(crate) struct FinalSync {
    approved: Vec<Value>,
    _writer: Option<Session>,
}

/// What a change of the rules takes from the person signing it, or from everyone: a person agrees
/// to each before it is signed.
fn control_lost(owner: &Session, plan: &LawView) -> Vec<String> {
    let mut out = Vec::new();
    if plan.value["losesControl"].as_array().is_some_and(|keys| keys.contains(&json!(owner.id()))) {
        out.push("You give up control: after this, this computer's key can't change the library's rules by itself.".into());
    }
    if plan.value["nobodyControls"] == true {
        out.push("After this nobody can change the library's rules, so it can't be undone. Only a recovery key could, if the library has one.".into());
    }
    out
}

/// Preview from the locked owner replica before either session contacts a home. Keep
/// the device lock through publication so a local write cannot slip past its last pass.
pub(crate) fn sync_before_change(
    env: &mut Env,
    owner: &mut Session,
    device: MemberDir,
    yes: bool,
    mut plan: LawView,
) -> CliResult<FinalSync> {
    let Value::Array(approved) = plan.value["endsWriting"].take() else {
        return Err(CliError::local(
            "the law preview omitted writing permissions",
        ));
    };
    let costs = control_lost(owner, &plan);
    let device = if approved.is_empty() {
        if !costs.is_empty() {
            env.say(&plan.text);
            costs.iter().for_each(|cost| env.say(cost));
            crate::owner::agree(env, owner, yes, "Sign this change? [y/N] ", "nothing changed")?;
        }
        owner.sync_required(env)?;
        None
    } else {
        env.say(&plan.text);
        for scope in &approved {
            let [id, level, ns] =
                ["member", "level", "namespace"].map(|k| scope[k].as_str().unwrap_or("?"));
            env.say(&format!("{id} loses permission to {level} in {ns}."));
        }
        costs.iter().for_each(|cost| env.say(cost));
        env.say("Sync other devices first. Edits still offline there will be excluded.");
        if plan.value["held"] == true {
            env.say("This proposal fixes the approved edits now. If any change during the delay, cancel it and propose again.");
        }
        crate::owner::agree(
            env,
            owner,
            yes,
            "Sync this device and sign the change with the work received so far? [y/N] ",
            "nothing changed",
        )?;
        Some(sync_writer(env, owner, device)?)
    };
    Ok(FinalSync {
        approved,
        _writer: device,
    })
}

/// Sync this computer's own device, then the owner, so that its latest edits are seen. The device
/// stays locked for as long as the answer is kept.
pub(crate) fn sync_writer(env: &mut Env, owner: &mut Session, device: MemberDir) -> CliResult<Session> {
    let head = owner.engine.account().head();
    let mut writer = Session::open(env, device)?;
    writer.sync_required(env)?;
    owner.sync_required(env)?;
    writer.engine.check_final_sync_reads()?;
    owner.engine.check_final_sync_reads()?;
    if owner.engine.account().head() != head || writer.engine.account().head() != head {
        return Err(CliError::refused(
            "conflict",
            "the library changed during sync. Preview the change again before signing",
        ));
    }
    Ok(writer)
}

/// Sign the approved law, store it and sync. A held proposal binds the decision now.
pub fn write(
    env: &mut Env,
    mut s: Session,
    device: MemberDir,
    rest: &[String],
    yes: bool,
    drop_late: bool,
) -> CliResult<Reply> {
    if drop_late && rest.first().is_none_or(|cmd| cmd != "enact") {
        return Err(usage(format!("{LATE} goes with `law enact <proposal>`")));
    }
    if let [cmd, act, args] = rest {
        if cmd == "do" {
            let args = read_args(args)?;
            if admitted_request(act, &args)?.is_some() {
                return Err(usage(
                    "letting someone in starts from their own request: `colophon approve <the line it shows>` \
                     for a device or an agent, `colophon home add <https://host>` for a home",
                ));
            }
            let seen = s.engine.account().head();
            let plan = s.engine.account().act_preview(act, &args)?;
            let sync = sync_before_change(env, &mut s, device, yes, plan)?;
            let before = s.engine.account().law_revision();
            let done = named(env, &mut s, act, &args, &seen, Some(&sync))?;
            let Done {
                proposal,
                revision: rev,
                ends,
                rekeyed,
                shared: owed,
            } = done;
            let mut text = if let Some(id) = &proposal {
                format!(
                    "{act} is waiting out the law's delay. Run `colophon law enact {id}` after it."
                )
            } else {
                format!("Done: {act}. The law is at revision {rev} (was {before}).")
            };
            if rekeyed {
                text.push_str(&format!(
                    "\nA reader left {}: what is written there next has a new key.",
                    ends.join(", ")
                ));
            } else if !ends.is_empty() && proposal.is_none() {
                text.push_str(&format!(
                    "\nA reader left {}. No new key is there yet: sync with an owner's key that may start one.",
                    ends.join(", ")
                ));
            } else if !ends.is_empty() {
                text.push_str(&format!(
                    "\nA reader leaves {} when this takes effect. A new key starts there then, if the key that puts it in force may start one.",
                    ends.join(", ")
                ));
            }
            return Ok(ok(
                json!({"ok": true, "act": act, "held": proposal.is_some(), "proposal": proposal, "revision": rev, "was": before, "endsReading": ends, "endsWriting": sync.approved, "rekeyed": rekeyed, "shared": owed}),
                text,
            ));
        }
    }
    // A whole set of rules replaces what is there: someone let in after it was looked at would be put out unseen.
    let seen = s.engine.account().head();
    let (action, done, approval) = match rest {
        [cmd, file] if cmd == "adopt" || cmd == "propose" => {
            let draft = read_draft(file)?;
            let mut plan = s.engine.account().law_preview(&draft)?;
            plan.value["held"] = json!(cmd == "propose");
            let sync = sync_before_change(env, &mut s, device, yes, plan)?;
            let change = if cmd == "adopt" {
                LawChange::Amend(draft)
            } else {
                LawChange::Propose(draft)
            };
            (change, cmd.as_str(), Some(sync))
        }
        [cmd] if cmd == "cancel" && !yes => {
            s.sync_required(env)?;
            (LawChange::Cancel, "cancel", None)
        }
        [cmd, proposal] if cmd == "enact" => {
            s.sync_required(env)?;
            let (ends, check_writes) = s.engine.account().proposal_effects(proposal)?;
            let newcomers = s.engine.account().newcomers_ended(proposal)?;
            // Named now: who goes with it may have changed while it waited.
            let names = s.engine.account().key_names();
            for id in s.engine.account().members_it_ends(proposal)? {
                let name = names.get(&id).unwrap_or(&id);
                let since = if newcomers.contains(&id) { " It was let in after this change was signed." } else { "" };
                env.say(&format!("\"{name}\" loses access.{since}"));
            }
            for id in s.engine.account().newer_access_cut(proposal)?.iter().filter(|id| !newcomers.contains(id)) {
                let name = names.get(id).unwrap_or(id);
                env.say(&format!("\"{name}\" was given access after this change was signed, and loses some of it."));
            }
            // Always asked: what it leaves out may be work of someone whose access has ended meanwhile, who is not named.
            if drop_late {
                env.say("Where this change ends someone's writing, work it does not list can be left out, even what was written before it was signed.");
                crate::owner::agree(env, &mut s, yes, "Sync this device if needed, and put it in force exactly as it was signed? [y/N] ", "proposal remains pending")?;
            }
            // The proposal already fixes the approved records. Check this device
            // for any later writing before installing that decision.
            let _writer = if check_writes {
                if !drop_late {
                    crate::owner::agree(
                        env,
                        &mut s,
                        yes,
                        "Sync this device before enacting? New writing requires a new proposal. [y/N] ",
                        "proposal remains pending",
                    )?;
                }
                // An owner's computer without a device of its own has no writing to take in. A damaged one says so.
                let kept = [crate::dir::MEMBER_FILE, crate::dir::KEY_FILE, crate::dir::STATE_FILE];
                if drop_late && !kept.iter().any(|name| device.path.join(name).try_exists().unwrap_or(true)) {
                    s.engine.check_final_sync_reads()?;
                    None
                } else {
                    Some(sync_writer(env, &mut s, device)?)
                }
            } else {
                None
            };
            let account = s.engine.account();
            let before = account.law_revision();
            let added: Vec<(String, String)> = account
                .law_waiting()
                .into_iter()
                .find(|w| w.id == *proposal)
                .map(|w| w.adds_keys)
                .unwrap_or_default();
            let mut binding = Done {
                ends,
                ..Done::default()
            };
            let action = enact_action(account, proposal, drop_late)?;
            s.install_law(env, action, &[], Some(&mut binding))?;
            let rev = publish_law(env, &mut s)?;
            if rev <= before || s.engine.account().retiring_vault_namespaces().is_some() {
                return Err(CliError::refused(
                    "unavailable",
                    "the change or its vault rotation is still pending",
                ));
            }
            // Any other key that is in now gets its own way to open the library, as `keys add` gives
            // it when nothing waits. A passkey's comes from the device that holds it.
            let me = s.id().to_owned();
            for (id, label) in added {
                let lacks = s.engine.account().controllers().into_iter().any(|c| {
                    c.id == id && !c.has_slot && c.form == "raw"
                });
                if lacks {
                    crate::owner::give_key_slot(env, &mut s, &me, &id, &label)?;
                }
            }
            return Ok(ok(
                json!({"ok": true, "revision": rev}),
                format!("Enacted the held change. The law is at revision {rev}."),
            ));
        }
        _ => return Err(usage(USE)),
    };
    let me = [s.id().to_owned()];
    let pinned = (!matches!(action, LawChange::Cancel)).then_some(&seen);
    let evidence = send_last_positions(env, &mut s, pinned, |s| {
        Ok(s.engine.account().begin_law_evidence(action.clone(), vec![], &me)?)
    })?;
    let account = s.engine.account();
    let before = account.law_revision();
    // An empty list still needs the share pass when a reader gains access.
    let mut binding = match &action {
        LawChange::Amend(draft) => Some(Done {
            ends: account.law_ends_reading(draft),
            ..Done::default()
        }),
        _ => None,
    };
    s.sign_and_install(env, evidence, approval.as_ref(), binding.as_mut())?;
    let proposal = (done == "propose").then(|| s.latest_change());
    let rev = publish_law(env, &mut s)?;
    if let Some(id) = proposal {
        return Ok(ok(
            json!({"ok": true, "revision": rev, "was": before, "proposal": id}),
            format!("Proposed the new law. After the delay, run `colophon law enact {id}`."),
        ));
    }
    let text = match done {
        "adopt" => format!("Adopted the new law. It is at revision {rev} (was {before})."),
        _ => "Cancelled the changes that were waiting.".to_owned(),
    };
    Ok(ok(
        json!({"ok": true, "revision": rev, "was": before}),
        text,
    ))
}

/// The arguments of a named act: one JSON object.
fn read_args(text: &str) -> CliResult<serde_json::Value> {
    crate::args::parse_json(text)
        .map_err(|e| CliError::local(format!("the act's arguments are one JSON object: {e}")))
}

fn read_draft(file: &str) -> CliResult<Law> {
    let text = if file == "-" {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
            .map_err(|e| CliError::local(format!("reading standard input: {e}")))?;
        s
    } else {
        std::fs::read_to_string(file)
            .map_err(|e| CliError::local(format!("reading {file}: {e}")))?
    };
    let v =
        parse_json(&text).map_err(|e| usage(format!("the draft is not a law file: {}", e.0)))?;
    parse_law(&v).map_err(|e| usage(format!("the draft is not a law file: {}", e.0)))
}
