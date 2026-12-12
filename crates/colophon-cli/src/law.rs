//! `colophon law`: the constitution's drafting tools over this library's law in force (galley
//! `docs/constitution/`, colophon `docs/colophon-0.7-acts.md`). Show it, draw its graph, check a
//! draft for warnings and preview what a draft would newly allow and refuse, for every key this
//! library knows. `law adopt|propose <file>`, `law cancel` and `law enact <proposal>` are the
//! law acts. Enactment applies the proposal the owner already signed.
use crate::commands::{ok, Reply};
use crate::dir::MemberDir;
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, Env, Session};
use colophon_core::v05::account::{LawChange, LawEvidence, LawView, PendingAction};
use colophon_core::v05::write::SignatureResult;
use colophon_law::file::{parse_json, parse_law};
use colophon_law::Law;
use serde_json::{json, Value};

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
                   law enact <proposal> | law acts | law try <act> <json> | law do <act> <json> [--yes]";

/// What one named act did.
pub struct Done {
    /// The law has a delay: the act waits it out and nothing else was done yet.
    pub held: bool,
    /// The law's revision afterwards.
    pub revision: u64,
    /// The namespaces a reader left.
    pub ends: Vec<String>,
    /// Those namespaces got a new key.
    pub rekeyed: bool,
    /// The members that were sealed keys they were owed.
    pub shared: std::collections::BTreeSet<String>,
}

impl Session {
    fn sign_and_install(
        &mut self,
        mut evidence: LawEvidence,
        approval: Option<&FinalSync>,
        named: Option<&mut Done>,
    ) -> CliResult<()> {
        // The core compares every scope with the actual change after sync. Even
        // an empty approval must still be empty before the owner key signs.
        if let Some(sync) = approval {
            evidence = evidence.approve_final_sync(&sync.approved)?;
        }
        let signature = SignatureResult {
            signature: self.sign_raw(&evidence.statement_bytes()),
            assertion: None,
        };
        let action = self.engine.account().begin_law(evidence, vec![signature])?;
        self.install_law(action, named)
    }

    pub(crate) fn adopt(&mut self, evidence: LawEvidence) -> CliResult<()> {
        self.sign_and_install(evidence, None, None)
    }

    /// Prepare every dependent action on the locked session before the first file write.
    /// A proposal has no follow-up until it takes effect.
    fn install_law(
        &mut self,
        action: PendingAction,
        mut named: Option<&mut Done>,
    ) -> CliResult<()> {
        let already_retiring = self.engine.account().retiring_vault_namespaces().is_some();
        let mut stores = self.stage_action(action)?;
        let me = self.id().to_owned();
        let signers = std::slice::from_ref(&me);
        let account = self.engine.account();
        let rotation = account
            .retiring_vault_namespaces()
            .filter(|_| !already_retiring);
        let ends = rotation
            .or_else(|| named.as_ref().map(|d| d.ends.as_slice()))
            .unwrap_or_default()
            .to_vec();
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
        if let Some(done) = &mut named {
            done.shared = self
                .engine
                .account()
                .owed_shares()
                .into_iter()
                .filter(|o| !o.provisional)
                .map(|o| o.member)
                .collect();
            for member in &done.shared {
                let share = self
                    .engine
                    .account()
                    .begin_renew_shares(member, signers, fresh()?)?;
                stores.extend(self.stage_action(share)?);
            }
        }
        if !ends.is_empty() {
            let rekey = self
                .engine
                .account()
                .begin_rekey(&ends, signers, fresh()?)?;
            stores.extend(self.stage_action(rekey)?);
        }
        if let Some(done) = named {
            done.rekeyed = !ends.is_empty();
            done.ends = ends;
        }
        self.commit_actions(&stores).map_err(|e| {
            e.with_detail(|d| {
                format!(
                    "{d}. Local save incomplete. Review the library before repeating this change."
                )
            })
        })
    }
}

/// Internal grants and member removals have no approval to close other permissions.
pub fn do_act(env: &mut Env, s: &mut Session, act: &str, args: &Value) -> CliResult<Done> {
    named(env, s, act, args, None)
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
    let evidence = account.begin_act(act, args, vec![], &[s.id().to_owned()], Some(fresh()?))?;
    let held = matches!(evidence.change(), LawChange::Propose(_));
    let mut done = Done {
        held,
        revision: account.law_revision(),
        ends,
        rekeyed: false,
        shared: Default::default(),
    };
    s.sign_and_install(evidence, approval, (!held).then_some(&mut done))?;
    done.revision = publish_law(env, s)?;
    Ok(done)
}

fn publish_law(env: &mut Env, s: &mut Session) -> CliResult<u64> {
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
    let head = owner.engine.account().head();
    let Value::Array(approved) = plan.value["endsWriting"].take() else {
        return Err(CliError::local(
            "the law preview omitted writing permissions",
        ));
    };
    let device = if approved.is_empty() {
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
        let mut writer = Session::open(env, device)?;
        writer.sync_required(env)?;
        Some(writer)
    };
    owner.sync_required(env)?;
    if device.as_ref().is_some_and(|writer| {
        owner.engine.account().head() != head || writer.engine.account().head() != head
    }) {
        return Err(CliError::refused(
            "conflict",
            "the library changed during sync. Preview the change again before signing",
        ));
    }
    Ok(FinalSync {
        approved,
        _writer: device,
    })
}

/// Sign the approved law, store it and sync. A held proposal binds the decision now.
pub fn write(
    env: &mut Env,
    mut s: Session,
    device: MemberDir,
    rest: &[String],
    yes: bool,
) -> CliResult<Reply> {
    if let [cmd, act, args] = rest {
        if cmd == "do" {
            let args = read_args(args)?;
            let plan = s.engine.account().act_preview(act, &args)?;
            let sync = sync_before_change(env, &mut s, device, yes, plan)?;
            let before = s.engine.account().law_revision();
            let done = named(env, &mut s, act, &args, Some(&sync))?;
            let Done {
                held,
                revision: rev,
                ends,
                rekeyed,
                shared: owed,
            } = done;
            let mut text = if held {
                format!("{act} is waiting out the law's delay. Run `colophon law enact <proposal>` after it.")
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
                json!({"ok": true, "act": act, "held": held, "revision": rev, "was": before, "endsReading": ends, "endsWriting": sync.approved, "rekeyed": rekeyed, "shared": owed}),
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
        [cmd, proposal] if cmd == "enact" && !yes => {
            s.sync_required(env)?;
            let account = s.engine.account();
            let before = account.law_revision();
            let action = account.begin_law_enact(proposal)?;
            s.install_law(action, None)?;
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
    let evidence = account.begin_law_evidence(action, vec![], &[s.id().to_owned()])?;
    s.sign_and_install(evidence, approval.as_ref(), None)?;
    let rev = publish_law(env, &mut s)?;
    let text = match done {
        "adopt" => format!("Adopted the new law. It is at revision {rev} (was {before})."),
        "propose" => "Proposed the new law. Unless cancelled, it can be enacted after the delay \
                      with `colophon law enact <proposal>`."
            .to_owned(),
        _ => "Cancelled the changes that were waiting.".to_owned(),
    };
    Ok(ok(
        json!({"ok": true, "revision": rev, "was": before}),
        text,
    ))
}

/// The arguments of a named act: one JSON object.
fn read_args(text: &str) -> CliResult<serde_json::Value> {
    serde_json::from_str(text)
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
