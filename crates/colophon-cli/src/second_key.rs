//! A second computer that asks to be a key of the library, and what it is let in as.
//!
//! `keys request <address> --label <name>` makes a key here and prints one line; the library's
//! keeper runs `keys add <line>` where a key already is. From then on this directory holds
//! `<account>/owner` for that library, as the directory that made it does, and the owner
//! commands work from both. With `--approver` the key asks only to let others in, and the
//! keeper says how far (`keys add --service … --purposes … --expires …`).
use crate::commands::{ok, Reply};
use crate::dir::{list_members, MemberDir, Replica};
use crate::error::{usage, CliError, CliResult};
use crate::host::{identity_of, Env, Reading, Session};
use crate::join::{fetch_head, parse_invite, read_history};
use crate::owner::{make_device, DEVICE, OWNER};
use colophon_core::v05::account::new_key_statement;
use crate::state::{KeyFile, MemberFile};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use colophon_core::v05::account::Account;
use colophon_core::v05::encoding::encode_base64url;
use colophon_core::v05::ids::AccountId;
use colophon_core::v05::descriptor::Controller;
use colophon_core::v05::pairing::request_check;
use colophon_core::v05::join::{verify_with_key, AtHead};
use colophon_core::v05::Failure;
use colophon_law::Grant;
use serde_json::{json, Value};

/// The state of a key the library let in that nothing here took up yet.
pub(crate) const LET_IN: &str = "letIn";

/// The grant that limits what `key` may hand out, when it is a limited approver.
pub fn approver_grant(account: &Account, key: &str) -> Option<Grant> {
    approver_grants(account).into_iter().find(|(id, _)| id == key).map(|(_, g)| g)
}

/// Every limited approver: its key and its grant.
pub fn approver_grants(account: &Account) -> Vec<(String, Grant)> {
    let (id, world) = account.law_world();
    let grants = world.accounts.get(&id).map(|law| law.grants.clone()).unwrap_or_default();
    grants
        .into_iter()
        .filter_map(|g| Some((g.id.strip_prefix("approver:")?.to_owned(), g)))
        .collect()
}

/// What an approver may hand out, in words: "read reading.books, sign for https://… (deploy)".
pub fn grant_words(g: &Grant) -> String {
    let mut parts = Vec::new();
    for act in &g.acts {
        if let Some((audience, purpose)) = act.rsplit_once('#') {
            let what = if purpose == "*" { "anything".to_owned() } else { purpose.to_owned() };
            parts.push(format!("{what} at {audience}"));
        } else if let Some((level, ns)) = act.split_once(':') {
            parts.push(format!("{level} {ns}"));
        }
    }
    let mut out = crate::words::and_list(&parts);
    if let Some(cap) = g.cap {
        out.push_str(&format!(", for at most {} at a time", span(cap)));
    }
    if let Some(end) = g.expires {
        out.push_str(&format!(", until {}", crate::words::when((end as i64).saturating_mul(1_000))));
    }
    out
}

fn span(seconds: u64) -> String {
    let (n, unit) = match seconds {
        s if s % 86_400 == 0 => (s / 86_400, "day"),
        s if s % 3_600 == 0 => (s / 3_600, "hour"),
        s if s % 60 == 0 => (s / 60, "minute"),
        s => (s, "second"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// What a key asks to be.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Asks {
    /// Another computer of an owner who is in: it decides as that owner's keys do.
    SameOwner,
    /// Another person: the owners decide together from then on.
    Owner,
    /// Only to let others in, within limits.
    Approver,
}

/// The device beside a key called `label`: at most the 200 bytes a label may have.
pub(crate) fn device_name(label: &str) -> String {
    const OF: &str = "'s device";
    let mut end = label.len().min(200 - OF.len());
    while !label.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{OF}", &label[..end])
}

/// `keys request <address> --label <name> [--owner | --approver]`. Running it again prints the same line.
pub fn request(env: &mut Env, address: &str, label: &str, asks: Asks) -> CliResult<Reply> {
    let (approver, together) = (asks == Asks::Approver, asks == Asks::Owner);
    if label.is_empty() || label.len() > 200 || colophon_core::v05::names::check_label(label).is_err() {
        return Err(usage("a label is 1 to 200 bytes, without control characters"));
    }
    let invite = parse_invite(address)?;
    let account = invite.account.ok_or_else(|| {
        usage("a key is asked for with the library's address, `<library id> <home>`: `colophon address` prints it")
    })?;
    let mut roles = vec!["approve"];
    if !approver {
        roles.extend(["control", "recover"]);
    }
    let existing = list_members(&env.root)?
        .into_iter()
        .find(|m| m.account == account && m.name == OWNER);
    let file = match existing {
        Some(dir) => {
            let m = MemberFile::load(&dir)?;
            if m.joined {
                return Ok(ok(
                    json!({"ok": true, "account": account, "key": m.member, "joined": true}),
                    "This computer already has a key of that library. For another one here, give it a folder of its \
                     own: `colophon --dir <new folder> keys request …`.".into(),
                ));
            }
            let asked: Value = serde_json::from_slice(&m.request_bytes()?).unwrap_or_default();
            if m.label != label
                || m.terms["roles"] != json!(roles)
                || crate::owner::asks_to_share(&asked["controller"]) != together
            {
                return Err(usage(
                    "this computer already asked that library for another key: \
                     `colophon --as owner leave` first",
                ));
            }
            m
        }
        None => {
            let (served, ..) = fetch_head(env, &invite.home)?;
            if served != account {
                return Err(CliError::refused(
                    "fork",
                    "that home keeps another library than the address names",
                ));
            }
            let dir = MemberDir::new(&env.root, &account, OWNER)?;
            dir.open(true)?;
            let _held = crate::dir::lock(&dir)?;
            let key = KeyFile::generate()?;
            let identity = identity_of(&key)?;
            let p = identity.public();
            let mut controller = json!({
                "key": {"form": "raw", "signing": STANDARD.encode(&p.signing),
                        "agreement": STANDARD.encode(&p.agreement)},
                "label": label, "roles": roles,
            });
            if together {
                controller["holder"] = json!(identity.id());
            }
            let proof = identity.sign(&new_key_statement(&account, &controller)?);
            let line = json!({"keyRequest": 1, "account": account, "controller": controller,
                                  "proof": STANDARD.encode(proof)});
            key.create(&dir)?;
            // The library's ID is the digest of its first entry, which every copy of its
            // history holds: the one head this computer can name before it has read any.
            let file = MemberFile {
                pinned: true,
                controller: true,
                ..MemberFile::new(
                    OWNER,
                    &account,
                    &invite.home,
                    (1, &account),
                    label,
                    &identity.id(),
                    json!({"roles": roles}),
                    line.to_string().as_bytes(),
                    env.now(),
                )
            };
            file.store(&dir)?;
            file
        }
    };
    let raw = file.request_bytes()?;
    let check = check_of(&account, &raw)?;
    let line = encode_base64url(&raw);
    env.say(&format!("Its check: {check}. Whoever adds this key should see the same one."));
    env.say(&format!(
        "Give the line below to the person who keeps the library. {}\nThen run `colophon sync` \
         here: it takes the key up.",
        where_to_add(approver, "<line>")
    ));
    Ok(ok(
        json!({"ok": true, "account": file.account, "home": file.home, "key": file.member,
               "label": file.label, "roles": roles, "request": line, "check": check, "joined": false}),
        line,
    ))
}

/// `keys request <address> --label <name> --security-key`: only a browser or an app can reach a
/// security key, so this says what to do there. Nothing is made or sent.
pub fn security_key_steps(address: &str, label: &str) -> CliResult<Reply> {
    let account = parse_invite(address)?.account.ok_or_else(|| {
        usage("a key is asked for with the library's address, `<library id> <home>`: `colophon address` prints it")
    })?;
    let steps = [
        "On an iPhone, iPad or Mac with an app that has this library open: Library > Keys > Make This Device a Key, \
         and Copy Request (skip this if the device is a key already)."
            .to_owned(),
        "On the computer that keeps the library's key: `colophon keys add <request>`.".to_owned(),
        format!("On that device again: Library > Keys > Add a Key > Security Key, with the name \"{label}\". The key needs a PIN or a fingerprint. Touch it each time the app asks."),
        "Here: `colophon keys` lists it.".to_owned(),
    ];
    let text = steps.iter().enumerate().map(|(i, s)| format!("{}. {s}", i + 1)).collect::<Vec<_>>().join("\n");
    Ok(ok(
        json!({"ok": true, "account": account, "label": label, "registered": false, "steps": steps}),
        format!(
            "Nothing is registered yet: this program can't reach a security key, an app can.\n{text}\n\
             An app or page that prints a key request for the security key instead: `colophon keys add <request>`."
        ),
    ))
}

/// The check of a key request: what the computer that asks and the one that adds the key both show.
fn check_of(account: &str, request: &[u8]) -> CliResult<String> {
    let bad = || CliError::local("this computer's own key request can't be read");
    let asked: Value = serde_json::from_slice(request).map_err(|_| bad())?;
    let controller = Controller::parse(asked["controller"].clone(), "controller").map_err(|_| bad())?;
    let account = AccountId::parse(account).map_err(|_| bad())?;
    request_check(&account, controller.key().signing()).map_err(|_| bad())
}

fn where_to_add(approver: bool, line: &str) -> String {
    let limits = if approver { " --service <audience> --purposes <a,b> --expires 30d" } else { "" };
    format!("On a computer that keeps the library's key: `colophon keys add {line}{limits}`.")
}

/// What a key that is not in yet says while it waits.
pub fn awaiting_text(m: &MemberFile) -> String {
    let line = m.request_bytes().map(|raw| encode_base64url(&raw)).unwrap_or_default();
    let approver = !m.terms["roles"].as_array().is_some_and(|r| r.iter().any(|x| x == "control"));
    format!(
        "Waiting since {} for \"{}\" to become a key of the library.\n{}\n\nOnce it is added, run \
         `colophon sync` here. To stop asking: `colophon --as owner leave`.",
        crate::words::when(m.created_ms),
        m.label,
        where_to_add(approver, &line)
    )
}

/// Read the history with this computer's own key and open the library once the history names
/// it; none while it does not. An owner's computer also gets its own device, as the computer
/// that made the library has, so it reads and writes from here.
pub fn admit(env: &mut Env, dir: &MemberDir) -> CliResult<Option<Session>> {
    let held = crate::dir::lock(dir)?;
    let mut file = MemberFile::load(dir)?;
    if file.joined {
        drop(held);
        return Session::open(env, dir.clone()).map(Some);
    }
    let identity = identity_of(&KeyFile::load(dir)?)?;
    let account = AccountId::parse(&file.account)?;
    let mut retries = 2;
    let files = loop {
        let (served, _, _, signed_head) = fetch_head(env, &file.home)?;
        if served != file.account {
            return Err(CliError::refused("fork", "that home now keeps another library"));
        }
        let Some(entries) = read_history(env, &file, &identity)? else {
            return Ok(None);
        };
        match verify_with_key(
            &account,
            file.seq,
            &file.head,
            &identity.public().signing,
            &file.home,
            &signed_head,
            entries,
            env.now(),
        ) {
            Ok(AtHead::NotAdmitted) => return Ok(None),
            Ok(AtHead::Admitted(files)) => break files,
            Err(Failure::Unavailable(_)) if retries > 0 => retries -= 1,
            Err(e) => return Err(e.into()),
        }
    };
    // Taking the key up makes this computer a device of the library, which a command that only
    // reads never does.
    if Reading::active() {
        return Err(CliError::standing(
            LET_IN,
            &format!(
                "\"{}\" is a key of the library now. Run `colophon sync` here to start using it: that opens \
                 the library on this computer and gives this computer a device of its own.",
                file.label
            ),
        ));
    }
    Replica::open(dir)?.store(&files)?;
    file.joined = true;
    file.store(dir)?;
    drop(held);
    let opened = Session::open(env, dir.clone());
    let mut owner = match opened {
        Ok(s) => s,
        Err(e) => {
            // A key added without its way in waits for it: nothing here is settled yet.
            file.joined = false;
            file.store(dir)?;
            return Err(e);
        }
    };
    if approver_grant(owner.engine.account(), owner.id()).is_some() {
        return Ok(Some(owner));
    }
    // The owner's key reads every part the library declares.
    let spaces: Vec<String> = owner
        .engine
        .account()
        .declared_namespaces()
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| d["namespace"].as_str().map(str::to_string))
        .collect();
    drop(owner);
    file.namespaces = spaces.clone();
    file.store(dir)?;
    owner = Session::open(env, dir.clone())?;
    owner.sync(env)?;
    let device = MemberDir::new(&env.root, &file.account, DEVICE)?;
    let (id, world) = owner.engine.account().law_world();
    let waits = world.accounts.get(&id).is_some_and(|law| law.amend_delay > 0);
    if waits {
        env.say(
            "This library holds changes for a while, so this computer has its key but no device of \
             its own yet: ask for one with `colophon request --role device`.",
        );
    } else if !device.exists() {
        let now = env.now();
        // Nobody asked for this device just now: it is left out rather than leave someone behind.
        let _unasked = crate::behind::Consent::never();
        let made = make_device(
            &env.root, &mut owner, &file.account, &file.home,
            &device_name(&file.label), &spaces, DEVICE, None, now,
        );
        match made {
            // This computer's device comes in as anyone does where owners decide together.
            Err(CliError::NeedsOwner { detail, .. }) => env.say(&detail),
            Err(CliError::LeavesBehind { left, .. }) => env.say(&format!(
                "This computer has its key but no device of its own yet. {}\nTo have one anyway: `colophon request \
                 --role device`, then `colophon approve` with --leave-behind.",
                crate::behind::text(&left)
            )),
            made => {
                made?;
                owner.sync(env)?;
            }
        }
    }
    Ok(Some(owner))
}

/// An approver in the list of keys.
pub fn approver_row(account: &Account, key: &str, g: &Grant, me: &str) -> (Value, String) {
    let label = account.key_labels().get(key).cloned().unwrap_or_else(|| "a key".into());
    let words = grant_words(g);
    let mut line = format!("{}  {label} (device key)", &key[..key.len().min(8)]);
    if key == me {
        line.push_str(", this computer");
    }
    let let_in = account.members_through(&g.id);
    line.push_str(&format!(", may let others in, only to: {words}; {} in through it now", let_in.len()));
    (
        json!({"key": key, "label": label, "approver": true, "acts": g.acts,
               "expires": g.expires, "longest": g.cap, "thisComputer": key == me,
               "changesKeys": false, "hasSlot": false, "letIn": let_in}),
        line,
    )
}
