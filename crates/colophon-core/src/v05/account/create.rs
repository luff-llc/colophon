//! Creating an account (§7.2, §8.2, §8.4): the genesis with its keyring, policy, homes and
//! first slots, then the first `rekey` that introduces epoch 1 in every declared namespace
//! (§8.2: seq 2 must be a `rekey` when the account declares namespaces).
//!
//! 0.4's `begin_create` / `advance_create` shape, in as many rounds as the ceremonies need:
//! PRF slots need an assertion over a fresh core challenge **before** the genesis body exists
//! (§7.2: the slot is built, opened again and checked before it is published), then the host
//! signs the genesis (the control rule, plus a possession proof for every other controller),
//! then signs the `rekey`. The new seed is made from the host's bytes and lives inside the
//! [`Creation`] and, afterwards, the [`Account`]; it is never returned.
use super::{Account, Identity, LawChange, LawEvidence, PendingAction};
use crate::crypto::Entropy;
use crate::v05::descriptor::{Controller, Role};
use crate::v05::history::Objects;
use crate::v05::records::EpochKeys;
use crate::v05::slots::{PrfRequest, PrfResult, SlotBuild, SlotPlan, SlotTarget};
use crate::v05::vault::VaultSeed;
use crate::v05::write::authority::{prepare_genesis, GenesisParams, PendingBatch};
use crate::v05::write::records::prepare_rekey;
use crate::v05::write::AUTHORITY_PROTOCOL;
use crate::v05::write::{SignatureResult, SigningStep, StepRole};
use crate::v05::{malformed, require, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// A signed test-library deadline and the home it is intended for.
#[derive(Clone, Debug)]
pub struct LibraryExpiry {
    expires_ms: u64,
    origin: String,
}

fn home_origin(home: &str) -> Option<&str> {
    let (scheme, rest) = home.split_once("://")?;
    let authority = rest.split('/').next()?;
    if !matches!(scheme, "http" | "https")
        || authority.is_empty()
        || home.contains(['?', '#', '@', '\\'])
        || home.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    Some(&home[..scheme.len() + 3 + authority.len()])
}

/// Return the origin if the address is the configured staging home or a loopback home.
pub fn check_expiring_home<'a>(home: &'a str, staging_prefix: Option<&str>) -> Result<&'a str> {
    let allowed = home_origin(home).filter(|origin| {
        let (scheme, authority) = origin.split_once("://").unwrap_or_default();
        let local = authority.eq_ignore_ascii_case("localhost")
            || authority.rsplit_once(':').is_some_and(|(host, port)| {
                host.eq_ignore_ascii_case("localhost") && port.parse::<u16>().is_ok()
            })
            || authority
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
            || authority
                .parse::<std::net::SocketAddr>()
                .is_ok_and(|addr| addr.ip().is_loopback());
        let staging = staging_prefix.is_some_and(|prefix| {
            let prefix = prefix.trim_end_matches('/');
            prefix.strip_suffix("/v1/libraries").unwrap_or(prefix) == *origin
        });
        local || (scheme == "https" && staging && crate::v05::terms::valid_audience(home))
    });
    allowed.ok_or_else(|| malformed(
        "library expiry requires a loopback home or the HTTPS staging home set by COLOPHON_STAGING_PREFIX",
    ))
}

impl LibraryExpiry {
    /// Validate the home and a future deadline, using the signed law's second precision.
    pub fn new(
        home: &str,
        staging_prefix: Option<&str>,
        expires_ms: u64,
        now_ms: i64,
    ) -> Result<Self> {
        let origin = check_expiring_home(home, staging_prefix)?.to_owned();
        let expiry = Self {
            expires_ms: expires_ms / 1000 * 1000,
            origin,
        };
        expiry.check_time(now_ms)?;
        Ok(expiry)
    }

    /// The validated deadline in milliseconds since the Unix epoch.
    pub fn expires_ms(&self) -> u64 {
        self.expires_ms
    }

    pub(crate) fn check_time(&self, now_ms: i64) -> Result<()> {
        require(
            self.expires_ms > now_ms.max(0) as u64 && self.expires_ms <= 253_402_300_799_000,
            "the library expiry must be a future date",
        )
    }

    pub(crate) fn check_destination(&self, into: &Account) -> Result<()> {
        self.check_time(into.now_ms)?;
        require(
            into.test_copy_expiry() == Some(self.expires_ms)
                && matches!(into.homes().as_slice(), [home]
                    if matches!(home.endpoints.as_slice(), [endpoint]
                        if home_origin(endpoint) == Some(self.origin.as_str()))),
            "the kept library needs the requested expiry and home",
        )
    }
}

/// What to create. Everything here is public except the vault seed and the two entropy seeds,
/// which the host draws fresh for this one action; `Debug` prints none of them.
#[derive(Clone)]
pub struct CreateParams {
    /// 1–200 bytes.
    pub label: String,
    /// Declared namespaces, sorted and distinct.
    pub namespaces: Vec<String>,
    /// The controllers, as protocol JSON (§6.1). They are sorted by ID here.
    pub controllers: Vec<Value>,
    /// The first slots (§7.2): at least one, each naming only non-`sign` controllers.
    pub slots: Vec<SlotPlan>,
    /// `threshold` (default 1).
    pub threshold: Option<u64>,
    /// `recoverThreshold` (default 1 when any controller has `recover`, else 0).
    pub recover_threshold: Option<u64>,
    /// `addThreshold` (default 1).
    pub add_threshold: Option<u64>,
    /// `countBy: holders` (default false: `keys`).
    pub count_by_holders: bool,
    /// The policy (§6.3) as protocol JSON; `None` is the §18 person default.
    pub policy: Option<Value>,
    /// The signers of the genesis: the first is `by`; together they meet the control rule.
    pub signers: Vec<String>,
    /// The signers of the first `rekey`.
    pub rekey_signers: Vec<String>,
    /// The new vault seed's bytes: 32 fresh random bytes (§7.1).
    pub vault_seed: [u8; 32],
    /// Fresh entropy for the slots (§7.2).
    pub entropy: [u8; 32],
    /// Fresh entropy for the first epochs (§11.1).
    pub epoch_seed: [u8; 32],
}

impl Drop for CreateParams {
    /// The three seeds are secrets the host drew for this one creation: overwrite them with
    /// zeros when the parameters (or a clone of them) are dropped, on every path.
    fn drop(&mut self) {
        for s in [
            &mut self.vault_seed,
            &mut self.entropy,
            &mut self.epoch_seed,
        ] {
            s.fill(0);
        }
        std::hint::black_box(&self.vault_seed);
        std::hint::black_box(&self.entropy);
        std::hint::black_box(&self.epoch_seed);
    }
}

impl std::fmt::Debug for CreateParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CreateParams({:?}, {} controllers, {} slots, ..)",
            self.label,
            self.controllers.len(),
            self.slots.len()
        )
    }
}

/// The §18 person policy defaults, as protocol JSON.
pub fn default_policy() -> Value {
    json!({
        "callWindow": 300, "headMaxAge": 300, "headQuorum": 1, "history": "members",
        "linkMaxAge": 86400, "memberRule": "single",
        "rate": {"account": {"bytes": 16777216, "entries": 256},
                 "signer": {"bytes": 4194304, "entries": 64}},
        "recoveryDelay": 259200
    })
}

/// A creation in progress.
pub struct Creation {
    modules: crate::domain::ModuleRegistry,
    params: CreateParams,
    me: Identity,
    now_ms: i64,
    seed: Option<VaultSeed>,
    stage: CStage,
    expires: Option<LibraryExpiry>,
}
enum CStage {
    ExpiryEvidence {
        account: Box<Account>,
        evidence: Box<LawEvidence>,
        steps: Vec<SigningStep>,
    },
    ExpiryLaw {
        account: Box<Account>,
        action: Box<PendingAction>,
    },
    Prf {
        builds: Vec<SlotBuild>,
        requests: Vec<PrfRequest>,
        controllers: BTreeMap<String, Controller>,
        /// The marker of the genesis, which the library keeps.
        protocol: &'static str,
    },
    Genesis {
        batch: PendingBatch,
        steps: Vec<SigningStep>,
    },
    Rekey {
        objects: Objects,
        batch: PendingBatch,
        keys: EpochKeys,
        steps: Vec<SigningStep>,
    },
}

/// Where a creation stands after a round.
pub enum CreateProgress {
    /// Another round: read [`Creation::steps`] (or [`Creation::prf_requests`]) again.
    Continue(Box<Creation>),
    /// The account exists, opened as the identity the creation named, with its seed held.
    Done(Box<Account>),
}

impl std::fmt::Debug for Creation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Creation({})",
            match &self.stage {
                CStage::Prf { .. } => "awaiting PRF",
                CStage::ExpiryEvidence { .. } | CStage::ExpiryLaw { .. } =>
                    "awaiting expiry signatures",
                CStage::Genesis { .. } => "awaiting the genesis signatures",
                CStage::Rekey { .. } => "awaiting the rekey signatures",
            }
        )
    }
}

impl Creation {
    /// Start a creation at the clock `now_ms`, to be opened as `me` (a controller of the new
    /// keyring, or a member the account will have). The new account has no data modules.
    pub fn begin(params: CreateParams, me: Identity, now_ms: i64) -> Result<Self> {
        Self::begin_with_modules(params, me, now_ms, crate::domain::ModuleRegistry::default())
    }

    /// Start a creation with the registry the new account will use.
    pub fn begin_with_modules(
        params: CreateParams,
        me: Identity,
        now_ms: i64,
        modules: crate::domain::ModuleRegistry,
    ) -> Result<Self> {
        Self::begin_at_home(params, me, now_ms, modules, None)
    }

    /// Start creation, optionally signing the same expiry law as a test copy before returning.
    pub fn begin_at_home(
        params: CreateParams,
        me: Identity,
        now_ms: i64,
        modules: crate::domain::ModuleRegistry,
        expires: Option<LibraryExpiry>,
    ) -> Result<Self> {
        Self::begin_marked(params, me, now_ms, modules, expires, AUTHORITY_PROTOCOL)
    }

    /// Start a library as one founded before 1.0, so that tests have such histories to read.
    #[cfg(feature = "v5-writers")]
    pub fn begin_before_v1(
        params: CreateParams,
        me: Identity,
        now_ms: i64,
        modules: crate::domain::ModuleRegistry,
    ) -> Result<Self> {
        Self::begin_marked(
            params,
            me,
            now_ms,
            modules,
            None,
            crate::v05::history::BEFORE_V1,
        )
    }

    fn begin_marked(
        params: CreateParams,
        me: Identity,
        now_ms: i64,
        modules: crate::domain::ModuleRegistry,
        expires: Option<LibraryExpiry>,
        protocol: &'static str,
    ) -> Result<Self> {
        crate::v05::write::check_issued(now_ms)?;
        if let Some(expiry) = &expires {
            expiry.check_time(now_ms)?;
        }
        require(
            (1..=200).contains(&params.label.len()),
            "the label is 1 to 200 bytes",
        )?;
        crate::v05::names::check_label(&params.label)?;
        require(
            !params.slots.is_empty(),
            "an account is created with a slot",
        )?;
        require(
            params.controllers.len() <= 64
                && params.slots.len() <= 256
                && params.signers.len() <= 64
                && params.rekey_signers.len() <= 64,
            "more controllers, slots or signers than §6.2 allows",
        )?;
        // The verifier's genesis cap (§8.2): never create an account it would refuse.
        crate::v05::history::check_namespace_count(params.namespaces.len())?;
        require(
            params.namespaces.windows(2).all(|w| w[0] < w[1])
                && params
                    .namespaces
                    .iter()
                    .all(|n| crate::v05::terms::valid_namespace(n)),
            "namespaces are sorted, distinct and valid",
        )?;
        let mut controllers = BTreeMap::new();
        for c in &params.controllers {
            let c = Controller::parse(c.clone(), "controller")?;
            crate::v05::names::check_label(c.label())?;
            require(
                controllers.insert(c.id(), c).is_none(),
                "a controller appears twice",
            )?;
        }
        let seed = VaultSeed::from_host_random(params.vault_seed);
        let target = SlotTarget::genesis(&seed, &controllers)?;
        let mut e = Entropy::new(params.entropy);
        let mut builds = Vec::new();
        for plan in &params.slots {
            builds.push(SlotBuild::begin(
                plan,
                &target,
                e.take::<32>().map_err(|e| malformed(e.to_string()))?,
            )?);
        }
        let requests = builds
            .iter()
            .flat_map(|b| b.prf_requests().iter().cloned())
            .collect();
        let c = Self {
            modules,
            params,
            me,
            now_ms,
            seed: Some(seed),
            expires,
            stage: CStage::Prf {
                builds,
                requests,
                controllers,
                protocol,
            },
        };
        if c.prf_requests().is_empty() {
            return c.provide_prf(Vec::new());
        }
        Ok(c)
    }

    /// The PRF assertions to make, in order (§7.2). Empty once none are needed.
    pub fn prf_requests(&self) -> &[PrfRequest] {
        match &self.stage {
            CStage::Prf { requests, .. } => requests,
            _ => &[],
        }
    }

    /// The exact bodies to sign now: the genesis with its possession proofs, then the `rekey`.
    pub fn steps(&self) -> &[SigningStep] {
        match &self.stage {
            CStage::Genesis { steps, .. }
            | CStage::Rekey { steps, .. }
            | CStage::ExpiryEvidence { steps, .. } => steps,
            CStage::ExpiryLaw { action, .. } => action.steps(),
            CStage::Prf { .. } => &[],
        }
    }

    /// Whether the remaining signatures are for the test-library law.
    pub fn signing_expiry(&self) -> bool {
        matches!(
            self.stage,
            CStage::ExpiryEvidence { .. } | CStage::ExpiryLaw { .. }
        )
    }

    /// Give the PRF assertions and outputs, one per request in order: the slots are built,
    /// opened again and checked, and the genesis body is made.
    pub fn provide_prf(self, mut results: Vec<PrfResult>) -> Result<Self> {
        let Self {
            modules,
            params,
            me,
            now_ms,
            seed,
            expires,
            stage,
        } = self;
        let CStage::Prf {
            builds,
            requests,
            controllers,
            protocol,
        } = stage
        else {
            return Err(malformed("this creation needs no PRF assertions"));
        };
        require(
            results.len() == requests.len(),
            "one assertion and output per PRF request",
        )?;
        let seed_ref = seed
            .as_ref()
            .ok_or_else(|| malformed("missing creation seed"))?;
        let mut slots = Vec::new();
        for b in builds {
            let n = b.prf_requests().len();
            let mine: Vec<PrfResult> = results.drain(..n).collect();
            slots.push(b.finish(seed_ref, &mine)?.to_value()?);
        }
        let any_recover = controllers.values().any(|c| c.has(&Role::Recover));
        let mut keyed: Vec<(String, Value)> = Vec::new();
        for c in &params.controllers {
            keyed.push((Controller::parse(c.clone(), "controller")?.id(), c.clone()));
        }
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        let keyring = json!({
            "controllers": keyed.into_iter().map(|(_, c)| c).collect::<Vec<_>>(),
            "threshold": params.threshold.unwrap_or(1),
            "recoverThreshold": params.recover_threshold.unwrap_or(u64::from(any_recover)),
            "addThreshold": params.add_threshold.unwrap_or(1),
            "countBy": if params.count_by_holders { "holders" } else { "keys" },
            "policy": params.policy.clone().unwrap_or_else(default_policy),
            "vault": seed_ref.public()?.to_value(),
            "slots": slots,
        });
        let batch = prepare_genesis(
            &GenesisParams {
                protocol: protocol.into(),
                label: params.label.clone(),
                namespaces: params.namespaces.clone(),
                keyring,
                issued_ms: now_ms,
                signers: params.signers.clone(),
            },
            now_ms,
        )?;
        Ok(Self {
            modules,
            params,
            me,
            now_ms,
            seed,
            expires,
            stage: CStage::Genesis {
                steps: batch.steps().to_vec(),
                batch,
            },
        })
    }

    /// Give the signatures for [`Creation::steps`], in order. After the genesis there is a
    /// second round (the first `rekey`) when namespaces are declared; then the account.
    pub fn provide_signatures(self, signatures: Vec<SignatureResult>) -> Result<CreateProgress> {
        let Self {
            modules,
            params,
            me,
            now_ms,
            seed,
            expires,
            stage,
        } = self;
        match stage {
            CStage::ExpiryEvidence {
                account, evidence, ..
            } => {
                let action = account.begin_law(*evidence, signatures)?;
                Ok(CreateProgress::Continue(Box::new(Self {
                    modules,
                    params,
                    me,
                    now_ms,
                    seed,
                    expires,
                    stage: CStage::ExpiryLaw {
                        account,
                        action: Box::new(action),
                    },
                })))
            }
            CStage::ExpiryLaw {
                mut account,
                action,
            } => {
                account.finish(*action, signatures)?;
                Ok(CreateProgress::Done(account))
            }
            CStage::Prf { .. } => Err(malformed("the PRF assertions have not been provided")),
            CStage::Genesis { batch, .. } => {
                let records = batch.finish(signatures)?;
                let objects = Objects {
                    entries: records.entries.iter().map(|(_, e)| e.clone()).collect(),
                    ..Objects::default()
                };
                if params.namespaces.is_empty() {
                    return Self::after_initial_signatures(
                        objects, modules, params, me, now_ms, seed, expires,
                    );
                }
                let (batch, keys) = prepare_rekey(
                    &objects,
                    now_ms,
                    &params.rekey_signers,
                    now_ms,
                    &params.namespaces,
                    params.epoch_seed,
                )?;
                let steps = batch.steps().to_vec();
                Ok(CreateProgress::Continue(Box::new(Self {
                    modules,
                    params,
                    me,
                    now_ms,
                    seed,
                    expires,
                    stage: CStage::Rekey {
                        objects,
                        batch,
                        keys,
                        steps,
                    },
                })))
            }
            CStage::Rekey {
                mut objects,
                batch,
                keys,
                ..
            } => {
                let records = batch.finish(signatures)?;
                objects
                    .entries
                    .extend(records.entries.iter().map(|(_, e)| e.clone()));
                drop(keys);
                Self::after_initial_signatures(objects, modules, params, me, now_ms, seed, expires)
            }
        }
    }

    fn after_initial_signatures(
        objects: Objects,
        modules: crate::domain::ModuleRegistry,
        params: CreateParams,
        me: Identity,
        now_ms: i64,
        seed: Option<VaultSeed>,
        expires: Option<LibraryExpiry>,
    ) -> Result<CreateProgress> {
        let account = Box::new(open_created(
            objects,
            me.clone(),
            now_ms,
            seed.ok_or_else(|| malformed("missing creation seed"))?,
            &modules,
        )?);
        let Some(expiry) = &expires else {
            return Ok(CreateProgress::Done(account));
        };
        let evidence = account.begin_law_evidence(
            LawChange::Amend(account.test_copy_law(expiry.expires_ms())?),
            vec![],
            &params.signers,
        )?;
        let body = evidence.statement_bytes();
        let steps = evidence
            .signers()
            .iter()
            .enumerate()
            .map(|(i, id)| {
                let descriptor = account
                    .d
                    .auth
                    .state()
                    .signer_directory()
                    .get(id)
                    .ok_or_else(|| {
                        malformed("library expiry needs a key that can change the library")
                    })?
                    .key();
                require(
                    descriptor.webauthn().is_none(),
                    "library expiry needs a device key",
                )?;
                let role = if i == 0 {
                    StepRole::Primary
                } else {
                    StepRole::Cosignature
                };
                Ok(SigningStep::new(
                    "".into(),
                    body.clone(),
                    id.clone(),
                    role,
                    descriptor.clone(),
                    false,
                ))
            })
            .collect::<Result<_>>()?;
        Ok(CreateProgress::Continue(Box::new(Self {
            modules,
            params,
            me,
            now_ms,
            seed: None,
            expires,
            stage: CStage::ExpiryEvidence {
                account,
                evidence: Box::new(evidence),
                steps,
            },
        })))
    }
}

fn open_created(
    objects: Objects,
    me: Identity,
    now_ms: i64,
    seed: VaultSeed,
    modules: &crate::domain::ModuleRegistry,
) -> Result<Account> {
    let mut account = Account::open_with_modules(objects, Vec::new(), None, me, now_ms, modules)?;
    let id = account.id().clone();
    account.adopt_seed(seed, &id)?;
    Ok(account)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::v05::history::{MAX_NAMESPACES, TOO_MANY_NAMESPACES};

    fn params(namespaces: usize) -> CreateParams {
        CreateParams {
            label: "Account".into(),
            namespaces: (0..namespaces).map(|i| format!("n{i:03}")).collect(),
            controllers: Vec::new(),
            slots: vec![SlotPlan {
                controllers: vec!["x".into()],
                label: "Slot".into(),
            }],
            threshold: None,
            recover_threshold: None,
            add_threshold: None,
            count_by_holders: false,
            policy: None,
            signers: Vec::new(),
            rekey_signers: Vec::new(),
            vault_seed: [1; 32],
            entropy: [2; 32],
            epoch_seed: [3; 32],
        }
    }

    /// Creation refuses more namespaces than the verifier's genesis cap (§8.2), with the
    /// verifier's own diagnostic, before it reads anything else: 65 is refused for the count,
    /// 64 passes the count and fails later (here, for having no controller).
    #[test]
    fn creation_refuses_more_namespaces_than_the_verifier_accepts() {
        let me = || Identity::Controller("x".into());
        let e = Creation::begin(params(MAX_NAMESPACES + 1), me(), 0)
            .err()
            .unwrap();
        assert_eq!(e.detail(), TOO_MANY_NAMESPACES);
        let e = Creation::begin(params(MAX_NAMESPACES), me(), 0)
            .err()
            .unwrap();
        assert_ne!(e.detail(), TOO_MANY_NAMESPACES);
    }
}
