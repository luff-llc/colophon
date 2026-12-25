//! A person's controller attests to a member key in a particular project account.
use super::encoding::{canonical, encode_base64, Obj};
use super::history::envelope::AuthEnvelope;
use super::history::{Claim, Principal, State};
use super::ids::AccountId;
use super::signature::{verify_authority_signature, AuthorityRule, Checked};
use super::write::{SignatureResult, SigningStep, StepRole};
use super::{bad_signature, malformed, require, Failure, Result};
use serde_json::{json, Value};

const PROTOCOL: &str = "colophon/member.link/1";
const BODY_BYTES: usize = 2_048;
const ENVELOPE_BYTES: usize = 20_480;

/// The destination-bound statement in an attestation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberLink {
    /// Account whose controller signed.
    pub person: AccountId,
    /// Home endpoint named by that controller; empty where a library links its own member, which needs none.
    pub home: String,
    /// Project account whose member is linked.
    pub project: AccountId,
    /// ID derived from the project member's signing key.
    pub member: String,
    /// The signing controller of the person's account.
    pub controller: String,
    seq: u64,
    head: String,
}

fn read(proof: &Value) -> Result<(MemberLink, AuthEnvelope)> {
    let env = AuthEnvelope::parse(&canonical(proof)?, BODY_BYTES, ENVELOPE_BYTES, true)?;
    require(
        env.primary.is_some() && env.cosignatures.is_empty() && env.additions.is_empty(),
        "member.link: exactly one controller signs the proof",
    )?;
    let mut body = Obj::new(env.value.clone(), "member.link")?;
    require(
        body.string("protocol")? == PROTOCOL,
        "member.link: unknown proof protocol",
    )?;
    let person = AccountId::parse(&body.digest("person")?)?;
    let project = AccountId::parse(&body.digest("project")?)?;
    let member = body.key_id("member")?;
    let controller = body.key_id("by")?;
    let home = body.string("home")?;
    require(
        valid_home(&home) || (home.is_empty() && person == project),
        "member.link: invalid home endpoint",
    )?;
    let seq = body.uint("seq")?;
    require(seq >= 1, "member.link: authority sequence starts at 1")?;
    let head = body.digest("head")?;
    body.finish_closed()?;
    Ok((
        MemberLink {
            person,
            home,
            project,
            member,
            controller,
            seq,
            head,
        },
        env,
    ))
}

fn valid_home(home: &str) -> bool {
    home.starts_with("https://") && super::terms::valid_audience(home) && !home.ends_with('/')
}

impl MemberLink {
    /// Parses the claimed identity and destination. Verification requires the person's history.
    pub fn parse(proof: &Value) -> Result<Self> {
        read(proof).map(|(link, _)| link)
    }
}

fn controller<'a>(
    state: &'a State,
    id: &str,
    at: i64,
) -> Result<&'a super::descriptor::Controller> {
    let claim = Claim::Controller {
        roles: &[],
        suspended_ok: false,
    };
    match state.current_principal(id, claim, at) {
        Ok(Principal::Controller(c)) => Ok(c),
        _ => Err(bad_signature("member.link: the signer is not a controller")),
    }
}

fn verify(proof: &Value, state: &State, now_ms: i64) -> Result<MemberLink> {
    let (link, envelope) = read(proof)?;
    require(
        &link.person == state.account(),
        "member.link: foreign person history",
    )?;
    require(
        crate::v05::encoding::nth(state.history(), link.seq) == Some(&link.head),
        "member.link: the proof does not cite this history",
    )?;
    let signer = controller(state, &link.controller, now_ms)?;
    require(
        state
            .controller_added_seq(&link.controller)
            .is_some_and(|seq| seq <= link.seq),
        "member.link: the controller was not present at the cited entry",
    )?;
    let signature = envelope
        .primary
        .as_ref()
        .ok_or_else(|| bad_signature("member.link: no signature"))?;
    match verify_authority_signature(
        signer,
        &envelope.body,
        &signature.signature,
        signature.assertion_bytes(),
        AuthorityRule::Control,
    )? {
        Checked::Verified => Ok(link),
        Checked::UndecidableForm => Err(Failure::NewerFormat(
            "member.link: unknown signature form".into(),
        )),
    }
}

/// Verify a link within the same account. Used to bind a separate member key to that account's
/// controller for a kind whose writer rule names controllers.
pub(crate) fn verify_local(proof: &Value, state: &State, issued_ms: i64) -> Result<MemberLink> {
    verify(proof, state, issued_ms)
}

/// Check a proof against a fresh signed head and the verified history fetched from its home.
pub fn verify_at_home(
    proof: &Value,
    signed_head: &[u8],
    entries: Vec<Vec<u8>>,
    now_ms: i64,
) -> Result<MemberLink> {
    let link = MemberLink::parse(proof)?;
    let accepted = super::join::accept_at_head(
        &link.person,
        link.seq,
        &link.head,
        &link.home,
        signed_head,
        entries,
        now_ms,
        false,
    )?;
    verify(proof, accepted.state()?, now_ms)
}

/// An attestation prepared for the person's controller to sign.
#[derive(Debug)]
pub(crate) struct PreparedMemberLink(SigningStep);

impl PreparedMemberLink {
    pub(crate) fn new(
        state: &State,
        by: &str,
        project: &str,
        member: &str,
        home: &str,
        now_ms: i64,
    ) -> Result<Self> {
        let signer = controller(state, by, now_ms)?;
        AccountId::parse(project)?;
        require(
            super::ids::is_key_id(member),
            "member.link: invalid member key ID",
        )?;
        // An app from before 1.0 refuses a link without an address, and stops at its entry.
        let nameless = home.is_empty() && project == state.account().as_str();
        let own = nameless && state.is_v1();
        require(
            own || !nameless,
            "member.link: this library is from before 1.0 and has no home, so a device can't be marked as its \
             owner's. Give it a home, or move it to 1.0 first (colophon upgrade)",
        )?;
        require(own || valid_home(home), "member.link: invalid home endpoint")?;
        let head = state
            .history()
            .last()
            .ok_or_else(|| malformed("member.link: empty history"))?;
        let body = canonical(&json!({
            "protocol": PROTOCOL, "person": state.account().as_str(), "project": project,
            "member": member, "home": home, "by": by, "seq": state.history().len(), "head": head
        }))?;
        Ok(Self(super::write::authority::step(
            "",
            &body,
            signer,
            StepRole::Primary,
            AuthorityRule::Control,
        )))
    }

    pub(crate) fn step(&self) -> &SigningStep {
        &self.0
    }

    pub(crate) fn finish(
        self,
        signatures: Vec<SignatureResult>,
        state: &State,
        now_ms: i64,
    ) -> Result<Vec<u8>> {
        require(signatures.len() == 1, "member.link: one signature per step")?;
        let signature = signatures
            .into_iter()
            .next()
            .ok_or_else(|| malformed("member.link: missing signature"))?;
        let mut proof = json!({"body": encode_base64(self.0.body()), "signature": encode_base64(&signature.signature)});
        if let Some((auth_data, client_data)) = signature.assertion {
            proof["assertion"] = json!({"authenticatorData": encode_base64(&auth_data), "clientData": encode_base64(&client_data)});
        }
        verify(&proof, state, now_ms)?;
        canonical(&proof)
    }
}
