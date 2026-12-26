//! Keys a person has to touch before they sign: this Mac's Touch ID, or a USB security key.
//!
//! `keys request --touch` makes one and prints a line; the library's keeper adds it with
//! `keys add <line> --signs <purposes> --expires <when>`. `sign --touch` then says what is being
//! signed, waits for the touch and prints the call, and `check --touch` accepts no other. The key
//! holds a grant for its purposes and nothing else ([`colophon_law::modules::signers`]).
//!
//! The library keeps what finds the key again (its credential), so nothing is stored here. A
//! touch shows that someone was at the key and agreed to a signature. It can't show that they
//! read what the computer said it was for. Nor does a request show that its key is one of these:
//! a program could make a key that claims a touch. Whoever adds the key vouches for it, and a gate
//! can name the keys it takes (`check --touch --key`).
use crate::commands::{ok, Reply};
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, Env, Session};
use crate::join::{fetch_head, parse_invite};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use colophon_core::v05::account::{new_key_statement, proven_key, Account};
use colophon_core::v05::descriptor::Controller;
use colophon_core::v05::ids::AccountId;
use colophon_core::v05::pairing::request_check;
use colophon_core::v05::replay::MemoryReplayStore;
use colophon_core::v05::signature::challenge;
use colophon_core::v05::write::calls::{finish_call_unjudged, prepare_call, CallSignerSpec, CallSpec};
use colophon_core::v05::write::{format_date, SignatureResult};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Where these signatures say they come from. No browser says this, so no page can make one.
pub const ORIGIN: &str = "colophon:sign";

/// The kinds of key a person touches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A key in this Mac's Secure Enclave that signs only after Touch ID.
    TouchId,
    /// A USB security key. A touch shows that someone is there, not who.
    SecurityKey,
}

impl Kind {
    const ALL: [Kind; 2] = [Kind::TouchId, Kind::SecurityKey];

    /// As `--touch` takes it.
    pub fn name(self) -> &'static str {
        match self {
            Kind::TouchId => "touch-id",
            Kind::SecurityKey => "security-key",
        }
    }
    /// As a person reads it.
    pub fn words(self) -> &'static str {
        match self {
            Kind::TouchId => "Touch ID",
            Kind::SecurityKey => "security key",
        }
    }
    /// The name its keys are made for. `.invalid` is no one's domain, so no website can ask for them.
    pub fn rp(self) -> &'static str {
        match self {
            Kind::TouchId => "touch-id.colophon.invalid",
            Kind::SecurityKey => "security-key.colophon.invalid",
        }
    }
    /// The kind `--touch` names.
    pub fn parse(name: &str) -> CliResult<Kind> {
        Self::ALL.into_iter().find(|k| k.name() == name).ok_or_else(|| usage("--touch is touch-id or security-key"))
    }
    /// The kind a key is, when it was made to sign by a touch here.
    pub fn of(key: &Controller) -> Option<Kind> {
        Self::of_rp(key.key().webauthn()?.rp())
    }
    fn of_rp(rp: &str) -> Option<Kind> {
        Self::ALL.into_iter().find(|k| k.rp() == rp)
    }
}

/// Where a service takes calls signed by a touch from, for [`Account::check_call`].
pub fn call_origins() -> BTreeMap<String, Vec<String>> {
    Kind::ALL.into_iter().map(|k| (k.rp().to_owned(), vec![ORIGIN.to_owned()])).collect()
}

/// The keys here that a person touches. Tests replace it.
pub trait Touch {
    /// Which of `credentials` is a key at hand, asking nothing of anyone.
    fn find(&mut self, kind: Kind, credentials: &[Vec<u8>]) -> CliResult<Option<usize>>;
    /// Make a key: its credential and its public point (65 bytes).
    fn create(&mut self, kind: Kind) -> CliResult<(Vec<u8>, Vec<u8>)>;
    /// Wait for the touch, then sign `client_data` as WebAuthn does: the authenticator data and
    /// the DER signature. `reason` is what the person is shown where the key can show it.
    fn assert(&mut self, kind: Kind, credential: &[u8], client_data: &[u8], reason: &str) -> CliResult<(Vec<u8>, Vec<u8>)>;
}

fn signed(touch: &mut dyn Touch, kind: Kind, credential: &[u8], body: &[u8], reason: &str) -> CliResult<SignatureResult> {
    let client_data = colophon_core::records::canonical(&json!({
        "type": "webauthn.get", "challenge": challenge(body), "origin": ORIGIN, "crossOrigin": false,
    }))
    .map_err(|e| CliError::local(e.to_string()))?;
    let (data, signature) = touch.assert(kind, credential, &client_data, reason)?;
    Ok(SignatureResult { signature, assertion: Some((data, client_data)) })
}

/// `keys request <address> --label <name> --touch <kind>`: make the key and print its line.
pub fn request(env: &mut Env, address: &str, label: &str, kind: Kind) -> CliResult<Reply> {
    if label.is_empty() || label.len() > 200 || colophon_core::v05::names::check_label(label).is_err() {
        return Err(usage("a label is 1 to 200 bytes, without control characters"));
    }
    let invite = parse_invite(address)?;
    let account = invite.account.ok_or_else(|| {
        usage("a key is asked for with the library's address, `<library id> <home>`: `colophon address` prints it")
    })?;
    let (served, ..) = fetch_head(env, &invite.home)?;
    if served != account {
        return Err(CliError::refused("fork", "that home keeps another library than the address names"));
    }
    if kind == Kind::SecurityKey {
        env.say("Touch the security key twice: once to make the key, and once to show it is held here.");
    }
    let (credential, point) = env.touch.create(kind)?;
    let mut controller = json!({
        "key": {"form": "webauthn", "signing": STANDARD.encode(&point), "rp": kind.rp(),
                "credential": STANDARD.encode(&credential), "origins": [ORIGIN]},
        // Every descriptor has a role. Only the law's grants say what this key may do.
        "label": label, "roles": ["approve"],
    });
    // Touch ID says whose finger it was; a security key without a PIN can't.
    if kind == Kind::TouchId {
        controller["verification"] = json!(true);
    }
    let statement = new_key_statement(&account, &controller)?;
    let touch = signed(env.touch.as_mut(), kind, &credential, &statement, &format!("offer the key \"{label}\" to a library"))?;
    let proven = proven_key(&account, &controller, &touch)?;
    let line = URL_SAFE_NO_PAD.encode(
        json!({"keyRequest": 1, "account": account, "controller": controller, "proof": proven["proof"]}).to_string(),
    );
    let key = Controller::parse(controller, "controller")?;
    let check = request_check(&AccountId::parse(&account)?, &point)
        .map_err(|_| CliError::local("the new key can't be read"))?;
    env.say(&format!("Its check: {check}. Whoever adds this key should see the same one."));
    env.say(
        "On a computer that keeps the library's key, say what it may sign for: \
         `colophon keys add <line> --signs production.deploy --expires 365d`.",
    );
    Ok(ok(
        json!({"ok": true, "account": account, "key": key.id(), "label": label, "touch": kind.name(),
               "request": line, "check": check}),
        line,
    ))
}

/// A key that signs by a touch, as the library has it.
pub struct Signer {
    /// Its key ID.
    pub id: String,
    label: String,
    kind: Kind,
    credential: Vec<u8>,
    signs: Vec<String>,
    /// Milliseconds since the Unix epoch.
    expires: Option<i64>,
}

impl Signer {
    /// Its row and its line in `keys`.
    pub fn row(&self) -> (Value, String) {
        let until = self.expires.map(|at| format!(", until {}", crate::words::when(at))).unwrap_or_default();
        (
            json!({"key": self.id, "label": self.label, "signer": true, "touch": self.kind.name(), "signs": self.signs,
                   "expires": self.expires.map(format_date), "thisComputer": false, "changesKeys": false, "hasSlot": false}),
            format!(
                "{}  {} ({}), signs by a touch for {}{until}, and does nothing else",
                &self.id[..self.id.len().min(8)], self.label, self.kind.words(), crate::words::and_list(&self.signs)
            ),
        )
    }
}

/// Every key of the library that signs by a touch.
pub fn signers(account: &Account) -> Vec<Signer> {
    let (lib, world) = account.law_world();
    let labels = account.key_labels();
    let grants = world.accounts.get(&lib).map(|law| law.grants.clone()).unwrap_or_default();
    grants
        .into_iter()
        .filter_map(|g| {
            let id = g.id.strip_prefix("signer:")?.to_owned();
            let key = account.law_key(&id)?.webauthn()?;
            Some(Signer {
                label: labels.get(&id).cloned().unwrap_or_else(|| "a key".into()),
                kind: Kind::of_rp(key.rp())?,
                credential: key.credential().to_vec(),
                signs: g.acts,
                expires: g.expires.map(|at| i64::try_from(at).unwrap_or(i64::MAX).saturating_mul(1_000)),
                id,
            })
        })
        .collect()
}

/// `sign --touch`: say what is being signed, wait for the touch, and print the call.
pub fn sign(env: &mut Env, mut s: Session, audience: &str, purpose: &str, args: Value) -> CliResult<Reply> {
    s.engine.advance(env.now())?;
    let account = s.engine.account();
    let now = account.now_ms();
    let mut may = signers(account);
    may.retain(|k| k.signs.iter().any(|p| p == purpose) && k.expires.is_none_or(|end| now <= end));
    if may.is_empty() {
        return Err(CliError::refused(
            "notGranted",
            &format!(
                "no key of this library may sign for {purpose} by a touch. Make one here with `colophon keys request \
                 <address> --label <name> --touch <touch-id|security-key>`, and add it with `keys add <line> --signs {purpose}`"
            ),
        ));
    }
    let mut key = None;
    let mut trouble = None;
    for kind in Kind::ALL {
        let of: Vec<&Signer> = may.iter().filter(|k| k.kind == kind).collect();
        if of.is_empty() || key.is_some() {
            continue;
        }
        let credentials: Vec<Vec<u8>> = of.iter().map(|k| k.credential.clone()).collect();
        match env.touch.find(kind, &credentials) {
            Ok(found) => key = found.and_then(|i| of.get(i).copied()),
            Err(e) => trouble = Some(e),
        }
    }
    let Some(key) = key else {
        let names: Vec<String> = may.iter().map(|k| format!("\"{}\" ({})", k.label, k.kind.words())).collect();
        return Err(trouble.unwrap_or_else(|| {
            CliError::refused(
                "noKeyHere",
                &format!("none of the keys that may sign for {purpose} is at this computer: {}", crate::words::and_list(&names)),
            )
        }));
    };
    let library = account.id().clone();
    let (seq, head) = account.head();
    let point = account.law_key(&key.id).map(|k| k.signing().to_vec()).unwrap_or_default();
    let shown = if args == json!({}) { String::new() } else { format!(" with {args}") };
    let prepared = prepare_call(&CallSpec {
        account: &library,
        as_of: (seq, &head),
        signer: CallSignerSpec::Controller(key.id.clone()),
        key: &point,
        links: &[],
        audience,
        purpose,
        args,
        request_id: fresh()?,
        created: &format_date(env.now()),
        webauthn: true,
    })?;
    env.say(&format!("Signing {purpose} at {audience}{shown}.\nTouch \"{}\" ({}) to agree.", key.label, key.kind.words()));
    let reason = format!("sign {purpose} at {audience}{shown}");
    let touch = signed(env.touch.as_mut(), key.kind, &key.credential, prepared.step().body(), &reason)?;
    let envelope = finish_call_unjudged(&prepared, &touch)?;
    // What a service will say is said here first.
    s.engine.advance(env.now())?;
    s.engine.account().check_call(&envelope, audience, purpose, &call_origins(), &mut MemoryReplayStore::new())?;
    let call = URL_SAFE_NO_PAD.encode(envelope);
    Ok(ok(json!({"ok": true, "call": call, "touch": true, "key": key.id, "label": key.label}), call))
}

// ---------------------------------------------------------------------------------------------
// This computer's keys

/// The keys of this computer: Touch ID through the `colophon-touch-id` helper beside this
/// program, security keys through libfido2's own tools.
pub struct ThisComputer {
    /// The Touch ID helper.
    pub helper: PathBuf,
    /// The folder of `fido2-token`, `fido2-cred` and `fido2-assert`; none looks on the `PATH`.
    pub fido: Option<PathBuf>,
}

impl Default for ThisComputer {
    fn default() -> Self {
        let here = std::env::current_exe().and_then(std::fs::canonicalize).unwrap_or_default();
        Self { helper: here.with_file_name("colophon-touch-id"), fido: None }
    }
}

fn unreadable(tool: &Path) -> CliError {
    CliError::local(format!("{} answered something this version can't read", tool.display()))
}

/// Run a tool with `input`. What it says on standard error goes to the person, unless `quiet`.
fn run(tool: &Path, args: &[&str], input: &str, quiet: bool, missing: &str) -> CliResult<Option<String>> {
    let mut child = Command::new(tool)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(if quiet { Stdio::null() } else { Stdio::inherit() })
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => CliError::local(missing),
            _ => CliError::local(format!("{}: {e}", tool.display())),
        })?;
    // A tool that stops early closes its input: its exit code says so.
    let _ = child.stdin.take().map(|mut to| to.write_all(input.as_bytes()));
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Ok(None);
    }
    String::from_utf8(out.stdout).map(Some).map_err(|_| unreadable(tool))
}

const NO_FIDO: &str = "a security key needs libfido2's tools on this computer: `brew install libfido2`, or `apt install fido2-tools`";
const NO_HELPER: &str = "this copy of colophon came without its Touch ID helper (colophon-touch-id), which is made for Macs only: \
                         use a security key, or a copy packaged for this Mac";

impl ThisComputer {
    fn touch_id(&self, verb: &str, input: &Value) -> CliResult<Value> {
        let said = run(&self.helper, &[verb], &input.to_string(), false, NO_HELPER)?
            .ok_or_else(|| match verb {
                "sign" => CliError::refused("notTouched", "Touch ID gave no signature: nothing was signed"),
                "create" => CliError::local("Touch ID made no key: nothing was registered"),
                _ => CliError::local("the Touch ID keys here could not be looked up"),
            })?;
        serde_json::from_str(&said).map_err(|_| unreadable(&self.helper))
    }
    fn fido(&self, tool: &str, args: &[&str], input: &str, quiet: bool) -> CliResult<Option<String>> {
        let path = self.fido.as_ref().map_or_else(|| PathBuf::from(tool), |dir| dir.join(tool));
        run(&path, args, input, quiet, NO_FIDO)
    }
    /// The security keys plugged in, as the tools name them.
    fn devices(&self) -> CliResult<Vec<String>> {
        let list = self.fido("fido2-token", &["-L"], "", false)?
            .ok_or_else(|| CliError::local("the security keys here could not be listed"))?;
        Ok(list.lines().filter_map(|l| Some(l.split_once(": vendor=")?.0.to_owned())).collect())
    }
    /// One assertion: `None` when that key does not hold the credential, or nobody touched it.
    fn fido_assert(&self, device: &str, credential: &[u8], hash: &[u8], up: bool) -> CliResult<Option<(Vec<u8>, Vec<u8>)>> {
        let input = format!("{}\n{}\n{}\n", STANDARD.encode(hash), Kind::SecurityKey.rp(), STANDARD.encode(credential));
        let up_option = if up { "up=true" } else { "up=false" };
        let Some(said) = self.fido("fido2-assert", &["-G", "-t", up_option, device], &input, !up)? else { return Ok(None) };
        let tool = Path::new("fido2-assert");
        let lines: Vec<&str> = said.lines().collect();
        let [_, _, data, signature, ..] = lines.as_slice() else { return Err(unreadable(tool)) };
        let read = |line: &str| STANDARD.decode(line).map_err(|_| unreadable(tool));
        Ok(Some((unwrapped(&read(data)?).ok_or_else(|| unreadable(tool))?.to_vec(), read(signature)?)))
    }
}

/// The bytes in one CBOR byte string that is the whole of `raw`: how the tools print
/// authenticator data.
fn unwrapped(raw: &[u8]) -> Option<&[u8]> {
    let (len, rest) = match raw {
        [head @ 0x40..=0x57, rest @ ..] => (usize::from(head - 0x40), rest),
        [0x58, len, rest @ ..] => (usize::from(*len), rest),
        [0x59, high, low, rest @ ..] => (usize::from(u16::from_be_bytes([*high, *low])), rest),
        _ => return None,
    };
    (rest.len() == len).then_some(rest)
}

/// The credential and the P-256 point a new key's authenticator data carries.
fn new_credential(data: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    // RP hash 32, flags 1, counter 4, AAGUID 16, then the credential's length.
    if data.get(32)? & 0x40 == 0 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([*data.get(53)?, *data.get(54)?]));
    let credential = data.get(55..55 + len)?;
    // COSE: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}.
    let key = data.get(55 + len..)?.strip_prefix(&[0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32])?;
    let (x, key) = key.split_at_checked(32)?;
    let y = key.strip_prefix(&[0x22, 0x58, 32])?.get(..32)?;
    Some((credential.to_vec(), [&[4], x, y].concat()))
}

impl Touch for ThisComputer {
    fn find(&mut self, kind: Kind, credentials: &[Vec<u8>]) -> CliResult<Option<usize>> {
        match kind {
            Kind::TouchId => {
                let all: Vec<String> = credentials.iter().map(|c| STANDARD.encode(c)).collect();
                let found = self.touch_id("find", &json!({"credentials": all}))?;
                Ok(found["found"].as_u64().and_then(|i| usize::try_from(i).ok()))
            }
            Kind::SecurityKey => {
                let devices = self.devices()?;
                for (i, credential) in credentials.iter().enumerate() {
                    for device in &devices {
                        if self.fido_assert(device, credential, &fresh()?, false)?.is_some() {
                            return Ok(Some(i));
                        }
                    }
                }
                Ok(None)
            }
        }
    }

    fn create(&mut self, kind: Kind) -> CliResult<(Vec<u8>, Vec<u8>)> {
        if kind == Kind::TouchId {
            let made = self.touch_id("create", &json!({}))?;
            let read = |name: &str| made[name].as_str().and_then(|v| STANDARD.decode(v).ok()).ok_or_else(|| unreadable(&self.helper));
            return Ok((read("credential")?, read("signing")?));
        }
        let devices = self.devices()?;
        let [device] = devices.as_slice() else {
            return Err(usage(if devices.is_empty() {
                "no security key is plugged in"
            } else {
                "more than one security key is plugged in: leave in only the one to use"
            }));
        };
        // The key itself stores nothing, so its user has no name to show.
        let input = format!("{}\n{}\ncolophon\n{}\n", STANDARD.encode(fresh()?), kind.rp(), STANDARD.encode(fresh()?));
        let said = self.fido("fido2-cred", &["-M", device, "es256"], &input, false)?
            .ok_or_else(|| CliError::refused("notTouched", "the security key made no key: nothing was registered"))?;
        said.lines().nth(3)
            .and_then(|line| STANDARD.decode(line).ok())
            .and_then(|raw| new_credential(unwrapped(&raw)?))
            .ok_or_else(|| unreadable(Path::new("fido2-cred")))
    }

    fn assert(&mut self, kind: Kind, credential: &[u8], client_data: &[u8], reason: &str) -> CliResult<(Vec<u8>, Vec<u8>)> {
        let hash = Sha256::digest(client_data);
        if kind == Kind::TouchId {
            // As WebAuthn has it: whose key, that a person was there and was checked (0x05), no counter.
            let mut data = Sha256::digest(kind.rp()).to_vec();
            data.extend([0x05, 0, 0, 0, 0]);
            let message = STANDARD.encode([data.as_slice(), hash.as_slice()].concat());
            let said = self.touch_id("sign", &json!({
                "credential": STANDARD.encode(credential), "message": message, "reason": crate::words::plain(reason),
            }))?;
            let signature = said["signature"].as_str().and_then(|v| STANDARD.decode(v).ok()).ok_or_else(|| unreadable(&self.helper))?;
            return Ok((data, signature));
        }
        for device in self.devices()? {
            // Only the key that holds it is asked to blink.
            if self.fido_assert(&device, credential, &fresh()?, false)?.is_some() {
                return self.fido_assert(&device, credential, &hash, true)?.ok_or_else(|| {
                    CliError::refused("notTouched", "the security key gave no signature: nothing was signed")
                });
            }
        }
        Err(CliError::refused("noKeyHere", "that security key is not plugged in any more: nothing was signed"))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn no_purpose_a_home_serves_is_given_to_a_key_that_only_signs() {
        use colophon_core::v05::calls::HOME_PURPOSES;
        use colophon_law::modules::signers::check_purpose;
        for purpose in HOME_PURPOSES.into_iter().chain(["kind:later", "kind.later", "module.install"]) {
            assert!(check_purpose(purpose).is_err(), "{purpose}");
        }
    }
}
