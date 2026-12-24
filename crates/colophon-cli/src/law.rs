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
use colophon_core::v05::account::{Account, LawChange, LawEvidence, LawView, PendingAction};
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
                    "\nReaders leave {}. Each namespace gets a new key afterwards.\n",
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
        if !account.law_votes_suffice(evidence.change(), evidence.signers()) {
            return Err(crate::cosign::ask(self, &evidence, &signature.signature)?);
        }
        let action = account.begin_law(evidence, vec![signature])?;
        self.install_law(action, &[], binding)
    }

    /// Sign and save one named act, before or without a sync: a member, a home or a link that
    /// ends nobody's access. The waiting change's ID when the law holds it.
    pub(crate) fn act_by_law(&mut self, act: &str, args: &Value) -> CliResult<Option<String>> {
        let evidence = self.act_evidence(act, args)?;
        let waits = matches!(evidence.change(), LawChange::Propose(_));
        self.adopt(evidence)?;
        Ok(waits.then(|| self.engine.account().head().1))
    }

    /// Letting someone in, or giving them more, is also open to a key that may do only that.
    fn act_evidence(&self, act: &str, args: &Value) -> CliResult<LawEvidence> {
        let account = self.engine.account();
        let me = [self.id().to_owned()];
        Ok(match act {
            "member.add" | "member.access" => account.begin_admit(act, args, &me, Some(fresh()?))?,
            _ => account.begin_act(act, args, vec![], &me, Some(fresh()?))?,
        })
    }

    /// Put a held change in force: the law's delay is over.
    pub(crate) fn enact(&mut self, proposal: &str, done: &mut Done) -> CliResult<()> {
        let action = self.engine.account().begin_law_enact(proposal)?;
        self.install_law(action, &[], Some(done))
    }

    /// Internal member admission and combine steps handle their own shares.
    /// Only an interactive law change may close a continuing writer's grant.
    pub(crate) fn adopt(&mut self, evidence: LawEvidence) -> CliResult<()> {
        self.sign_and_install(evidence, None, None)
    }

    /// Prepare the change and the new keys it needs on the locked session before the first file
    /// write, and store them together. The keys members are owed follow, as far as the library
    /// takes them now. A proposal has no follow-up until it takes effect.
    pub(crate) fn install_law(
        &mut self,
        action: PendingAction,
        others: &[(String, Vec<u8>)],
        binding: Option<&mut Done>,
    ) -> CliResult<()> {
        let already_retiring = self.engine.account().retiring_vault_namespaces().is_some();
        let mut stores = self.stage_action_with(action, others)?;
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
        if !ends.is_empty() {
            for part in self.engine.account().rekey_parts(&ends) {
                let rekey = self.engine.account().begin_rekey(&part, signers, fresh()?)?;
                stores.extend(self.stage_action(rekey)?);
            }
        }
        // Store each retained operation before the authority that names it.
        // Keep the original order within each group, including dependent entries.
        stores.sort_by_key(|(path, _)| !path.starts_with("ops/"));
        self.commit_actions(&stores).map_err(|e| {
            e.with_detail(|d| {
                format!(
                    "{d}. Local save incomplete. Review the library before repeating this change."
                )
            })
        })?;
        if let Some(done) = binding {
            done.rekeyed = !ends.is_empty();
            done.ends = ends;
            done.shared = self.share_owed().map_err(|e| {
                e.with_detail(|d| format!("{d}. The change itself is saved here. Run `colophon sync`"))
            })?;
        }
        Ok(())
    }

    /// Seal the keys each member is owed. The answer is who got some: a refusal, as past the
    /// day's limit, leaves that member's to a later sync.
    fn share_owed(&mut self) -> CliResult<BTreeSet<String>> {
        let me = [self.id().to_owned()];
        let owed: BTreeSet<String> = self
            .engine
            .account()
            .owed_shares()
            .into_iter()
            .filter(|o| !o.provisional)
            .map(|o| o.member)
            .collect();
        let mut shared = BTreeSet::new();
        for member in owed {
            let share = self.engine.account().begin_renew_shares(&member, &me, fresh()?);
            if self.act_or_later(share)?.is_none() {
                shared.insert(member);
            }
        }
        Ok(shared)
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
    named(env, s, act, args, None)
}

/// [`do_act`] for an act that may end someone's writing (holding a member to less): what it
/// ends is shown, this computer's device syncs first (asked, or `yes`), and the change is
/// signed with the edits received so far, as `law do` does.
pub fn do_act_after_final_sync(
    env: &mut Env,
    s: &mut Session,
    device: MemberDir,
    act: &str,
    args: &Value,
    yes: bool,
) -> CliResult<Done> {
    let plan = s.engine.account().act_preview(act, args)?;
    let sync = sync_before_change(env, s, device, yes, plan)?;
    named(env, s, act, args, Some(&sync))
}

/// Complete a named act and its read binding before one publication attempt.
fn named(
    env: &mut Env,
    s: &mut Session,
    act: &str,
    args: &Value,
    approval: Option<&FinalSync>,
) -> CliResult<Done> {
    let account = s.engine.account();
    let ends = account.act_ends_reading(act, args)?;
    let evidence = s.act_evidence(act, args)?;
    let held = matches!(evidence.change(), LawChange::Propose(_));
    let mut done = Done {
        ends,
        ..Done::default()
    };
    s.sign_and_install(evidence, approval, (!held).then_some(&mut done))?;
    done.proposal = held.then(|| s.engine.account().head().1);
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

struct FinalSync {
    approved: Vec<Value>,
    _writer: Option<Session>,
}

/// Preview from the locked owner replica before either session contacts a home. Keep
/// the device lock through publication so a local write cannot slip past its last pass.
fn sync_before_change(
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
    let device = if approved.is_empty() {
        owner.sync_required(env)?;
        None
    } else {
        env.say(&plan.text);
        for scope in &approved {
            let [id, level, ns] =
                ["member", "level", "namespace"].map(|k| scope[k].as_str().unwrap_or("?"));
            env.say(&format!("{id} loses permission to {level} in {ns}."));
        }
        env.say("Sync other devices first. Edits still offline there will be excluded.");
        if plan.value["held"] == true {
            env.say("This proposal fixes the approved edits now. If any change during the delay, cancel it and propose again.");
        }
        crate::owner::agree(
            env,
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
            let plan = s.engine.account().act_preview(act, &args)?;
            let sync = sync_before_change(env, &mut s, device, yes, plan)?;
            let before = s.engine.account().law_revision();
            let done = named(env, &mut s, act, &args, Some(&sync))?;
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
            } else if !ends.is_empty() {
                text.push_str(&format!(
                    "\nA reader leaves {} when this takes effect; a new key starts there then.",
                    ends.join(", ")
                ));
            }
            return Ok(ok(
                json!({"ok": true, "act": act, "held": proposal.is_some(), "proposal": proposal, "revision": rev, "was": before, "endsReading": ends, "endsWriting": sync.approved, "rekeyed": rekeyed, "shared": owed}),
                text,
            ));
        }
    }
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
            // The proposal already fixes the approved records. Check this device
            // for any later writing before installing that decision.
            let _writer = if check_writes {
                crate::owner::agree(
                    env,
                    yes,
                    "Sync this device before enacting? New writing requires a new proposal. [y/N] ",
                    "proposal remains pending",
                )?;
                Some(sync_writer(env, &mut s, device)?)
            } else {
                None
            };
            let account = s.engine.account();
            let before = account.law_revision();
            let mut binding = Done {
                ends,
                ..Done::default()
            };
            let action = enact_action(account, proposal, drop_late)?;
            s.install_law(action, &[], Some(&mut binding))?;
            let rev = publish_law(env, &mut s)?;
            if rev <= before || s.engine.account().retiring_vault_namespaces().is_some() {
                return Err(CliError::refused(
                    "unavailable",
                    "the change or its vault rotation is still pending",
                ));
            }
            return Ok(ok(
                json!({"ok": true, "revision": rev}),
                format!("Enacted the held change. The law is at revision {rev}."),
            ));
        }
        _ => return Err(usage(USE)),
    };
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
    let evidence = account.begin_law_evidence(action, vec![], &[s.id().to_owned()])?;
    s.sign_and_install(evidence, approval.as_ref(), binding.as_mut())?;
    let proposal = (done == "propose").then(|| s.engine.account().head().1);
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
