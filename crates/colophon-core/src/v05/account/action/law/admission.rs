//! Who a change of law lets in, and what was checked of each (§9.1).
//!
//! An act that carries a `request` lets a key in. It takes one [`Admission`] for each request, in
//! the order of the acts, and spends it: a pairing the person confirmed, or a home's request
//! fetched from the home itself. The calls that take none refuse such an act. A
//! [`LawStatement`] needs none, because nothing can be written from it.
use super::{Account, LawChange, LawEvidence};
use crate::v05::account::action::home_request::HomeRequestFetched;
use crate::v05::encoding::decode_base64;
use crate::v05::pairing::ConfirmedPairing;
use crate::v05::records::HeldRecord;
use crate::v05::{malformed, Failure, Reason, Result};
use serde_json::Value;

/// What was checked of a request before a change lets its key in. It is spent on that request:
/// it is taken by value and is not `Clone`.
#[derive(Debug)]
pub enum Admission {
    /// The person compared the code, or scanned the request, on this device.
    Paired(ConfirmedPairing),
    /// The request came from the home itself. It lets in a home, and nothing else.
    Home(HomeRequestFetched),
}

/// How the requests in some acts were checked.
pub(crate) enum Admitted {
    /// By these, one for each request in order.
    By(Vec<Admission>),
    /// Not at all: only a [`LawStatement`] may come of it.
    StatementOnly,
}

impl Admitted {
    /// For acts that let nobody in.
    pub(super) fn nobody() -> Self {
        Self::By(Vec::new())
    }
}

/// What the signers of a change sign first, made before anyone is let in: a host can collect the
/// signatures, or show the change. No entry can be made from it.
///
/// ```compile_fail
/// use colophon_core::v05::account::{Account, LawStatement};
/// fn write(account: &Account, statement: LawStatement) {
///     let _ = account.begin_law(statement, vec![]);
/// }
/// ```
#[derive(Clone, Debug)]
pub struct LawStatement(LawEvidence);

impl From<LawEvidence> for LawStatement {
    fn from(evidence: LawEvidence) -> Self {
        Self(evidence)
    }
}

impl LawStatement {
    /// See [`LawEvidence::statement_bytes`].
    pub fn statement_bytes(&self) -> Vec<u8> {
        self.0.statement_bytes()
    }
    /// See [`LawEvidence::copies`].
    pub fn copies(&self) -> &[HeldRecord] {
        self.0.copies()
    }
    /// See [`LawEvidence::change`].
    pub fn change(&self) -> &LawChange {
        self.0.change()
    }
    /// See [`LawEvidence::approve_final_sync`].
    pub fn approve_final_sync(self, approved: &[Value]) -> Result<Self> {
        self.0.approve_final_sync(approved).map(Self)
    }
}

/// The signed request an act lets a key in by, if it lets one in.
pub fn admitted_request(act: &str, args: &Value) -> Result<Option<Vec<u8>>> {
    if act != "member.add" && !(act == "home.add" && args.get("request").is_some()) {
        return Ok(None);
    }
    args["request"]
        .as_str()
        .and_then(|text| decode_base64(text, 1 << 20).ok())
        .map(Some)
        .ok_or_else(|| malformed(format!("{act}: \"request\" is the key's signed request")))
}

impl Account {
    /// [`Self::begin_acts`] for acts that let someone in, spending `admissions`: one for each
    /// request, in the order of the acts. A missing one, one too many, or one for another request
    /// is `refused:outOfScope`; an old pairing is `refused:expired`.
    pub fn begin_acts_admitting(
        &self,
        acts: &[(String, Value)],
        admissions: Vec<Admission>,
        keys: Vec<Value>,
        signers: &[String],
        seed: Option<[u8; 32]>,
    ) -> Result<LawEvidence> {
        self.acts_evidence(acts, keys, signers, seed, false, Admitted::By(admissions))
    }

    /// [`Self::begin_recovery_acts`] for acts that let someone in, spending `admissions` as
    /// [`Self::begin_acts_admitting`] does.
    pub fn begin_recovery_acts_admitting(
        &self,
        acts: &[(String, Value)],
        admissions: Vec<Admission>,
        keys: Vec<Value>,
        signers: &[String],
        seed: Option<[u8; 32]>,
    ) -> Result<LawEvidence> {
        self.acts_evidence(acts, keys, signers, seed, true, Admitted::By(admissions))
    }

    /// What the signers of [`Self::begin_acts`] (or [`Self::begin_acts_admitting`]) sign first.
    pub fn acts_statement(
        &self,
        acts: &[(String, Value)],
        keys: Vec<Value>,
        signers: &[String],
    ) -> Result<LawStatement> {
        self.acts_evidence(acts, keys, signers, None, false, Admitted::StatementOnly)
            .map(LawStatement)
    }

    /// What the signers of [`Self::begin_recovery_acts`] (or
    /// [`Self::begin_recovery_acts_admitting`]) sign first.
    pub fn recovery_acts_statement(
        &self,
        acts: &[(String, Value)],
        keys: Vec<Value>,
        signers: &[String],
    ) -> Result<LawStatement> {
        self.acts_evidence(acts, keys, signers, None, true, Admitted::StatementOnly)
            .map(LawStatement)
    }

    /// What the signers of [`Self::begin_admit`] or [`Self::begin_approve`] sign first.
    pub fn admit_statement(
        &self,
        act: &str,
        args: &Value,
        signers: &[String],
    ) -> Result<LawStatement> {
        self.admit_evidence(act, args, signers, None, Admitted::StatementOnly)
            .map(LawStatement)
    }

    /// Spend what was checked of each request `acts` carry, before anything is sealed to its key.
    /// Returns how many they let in, for the caller to compare with what it built; none for a
    /// statement.
    pub(super) fn spend_admissions(
        &self,
        acts: &[(String, Value)],
        admitted: Admitted,
    ) -> Result<Option<usize>> {
        let Admitted::By(admissions) = admitted else {
            return Ok(None);
        };
        let unchecked = || Failure::Refused(Reason::OutOfScope);
        let count = admissions.len();
        let mut admissions = admissions.into_iter();
        for (act, args) in acts {
            let Some(request) = admitted_request(act, args)? else {
                continue;
            };
            match admissions.next().ok_or_else(unchecked)? {
                Admission::Paired(pairing) => self.spend_pairing(&request, pairing)?,
                Admission::Home(home) if act == "home.add" => {
                    home.spend(self.d.auth.account(), &request, &args["terms"])?;
                }
                Admission::Home(_) => return Err(unchecked()),
            }
        }
        if admissions.next().is_some() {
            return Err(unchecked());
        }
        Ok(Some(count))
    }
}
