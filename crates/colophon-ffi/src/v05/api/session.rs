//! Account lifecycle, pairing transfer, links and calls.
use super::action::AccountAction;
use super::convert as cv;
use super::engine::{seeds32, AccountEngine};
use super::fault::AccountError;
use super::guard;
use super::pairing::{AccountPairing, PairingTransferKey};
use super::tools::{ToolList, ToolProposal};
use super::types::*;
use colophon_core::v05::account::{CallTarget as CoreTarget, ToolCall};
use colophon_core::v05::vault::SealedBox;
#[cfg(feature = "native05")]
use std::sync::Arc;

type R<T> = Result<T, AccountError>;

pub(crate) fn target_of(t: CallTarget) -> R<CoreTarget> {
    let mut out = CoreTarget {
        audiences: names(t.audiences, "audiences")?,
        controller_purposes: names(t.controller_purposes, "controller purposes")?,
        home_endpoints: names(t.home_endpoints, "home endpoints")?,
        ..CoreTarget::default()
    };
    if t.call_origins.len() > MAX_NAMES {
        return Err(AccountError::bound("too many call origins"));
    }
    for o in t.call_origins {
        out.call_origins.insert(o.rp, names(o.origins, "origins")?);
    }
    Ok(out)
}
impl AccountEngine {
    fn written(&self, w: colophon_core::v05::engine::Written) -> Written {
        Written {
            stores: cv::store_list(&w.stores),
            changes: cv::changes(&w.changes),
            artifact: w.artifact,
        }
    }
}

#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
impl AccountEngine {
    /// Record every transition that is due, in the account's order, all or none. Each recording
    /// is a write: its bytes and paths to store.
    pub fn record_due(&self) -> Result<Vec<Written>, AccountError> {
        self.run(|e| {
            Ok(e.record_due()?
                .into_iter()
                .map(|w| self.written(w))
                .collect())
        })
    }
    /// Restrict the namespaces this engine reads (empty: all); those newly in scope are read now.
    pub fn set_read_scope(&self, namespaces: Vec<String>) -> Result<Changes, AccountError> {
        let n = names(namespaces, "namespaces")?;
        self.run(|e| Ok(cv::changes(&e.set_read_scope(n)?)))
    }
    /// Forget the vault seed, every epoch key and the device key, and the opened plaintext the
    /// account keeps. The engine then refuses to unlock, load or save: open a new one.
    pub fn lock(&self) -> Result<Changes, AccountError> {
        self.run(|e| Ok(cv::changes(&e.lock()?)))
    }
    /// Whether `lock` was called.
    pub fn is_locked(&self) -> Result<bool, AccountError> {
        self.run(|e| Ok(e.is_locked()))
    }
    /// Abort a pass with `home`: the outstanding request is forgotten and a late answer refused.
    pub fn exchange_abort(&self, home: String) -> Result<Report, AccountError> {
        self.run(|e| {
            let r = e.exchange_abort(&home)?;
            Ok(Report {
                store: cv::store_list(&r.store),
                changes: cv::changes(&r.changes),
                faults: r.faults.iter().map(super::engine::fault_of).collect(),
            })
        })
    }
    /// Whether this pass read the history `home` showed: its head was accepted and is covered here.
    /// Ask when a pass is done, before the next one starts.
    pub fn exchange_history_read(&self, home: String) -> Result<bool, AccountError> {
        self.run(|e| Ok(e.exchange_history_read(&home)))
    }
    /// Faults of the record source the host must show (it changed bytes it must never change).
    pub fn source_faults(&self) -> Result<Vec<SourceFault>, AccountError> {
        self.run(|e| {
            Ok(e.source_faults()
                .iter()
                .map(|f| SourceFault {
                    path: f.path.clone(),
                    what: f.what.clone(),
                })
                .collect())
        })
    }
    /// The paths whose provider versions the next `refresh` wants, for one batched provider call.
    pub fn version_paths(&self, listing: Vec<String>) -> Result<Vec<String>, AccountError> {
        list_len(&listing, "the listing")?;
        self.run(|e| Ok(e.version_paths(&listing)))
    }
}

/// Methods with object arguments or results: one body, two signatures (UniFFI passes and returns
/// `Arc`, wasm-bindgen a reference and a value).
macro_rules! object_methods {
    ($(
        $(#[$m:meta])*
        fn $name:ident($s:ident; objs [$($o:ident : $ot:ident),*]; args [$($a:ident : $t:ty),*]) -> $ret:ty $body:block
    )*) => {
        #[cfg(feature = "native05")]
        #[uniffi::export]
        impl AccountEngine {
            $(
                $(#[$m])*
                pub fn $name(&$s $(, $o: Arc<$ot>)* $(, $a: $t)*) -> Result<$ret, AccountError> {
                    $(let $o: &$ot = &$o;)*
                    $body
                }
            )*
        }
        #[cfg(feature = "web05")]
        #[wasm_bindgen::prelude::wasm_bindgen]
        impl AccountEngine {
            $(
                $(#[$m])*
                pub fn $name(&$s $(, $o: &$ot)* $(, $a: $t)*) -> Result<$ret, AccountError> {
                    $body
                }
            )*
        }
    };
}

object_methods! {
    /// Finish a paired suggestion once, with the engine that prepared it.
    fn finish_tool_proposal(self; objs [proposal: ToolProposal]; args [signatures: Vec<Signature>]) -> Written {
        guard(|| {
            if proposal.owner != self.owner {
                return Err(AccountError::wrong_object("a proposal belongs to its original session"));
            }
            let signatures = cv::signatures(signatures)?;
            self.run(|e| {
                if e.is_locked() { return Err(AccountError::locked()); }
                let mut call = proposal.call.lock()?;
                let pending = match call.take() {
                    Some(ToolCall::Sign(p)) => p,
                    other => {
                        *call = other;
                        return Err(AccountError::consumed("proposal already finished"));
                    }
                };
                let (written, result) = e.finish_tool_call(pending, signatures)?;
                *call = Some(ToolCall::Done(result));
                Ok(self.written(written))
            })
        })
    }
    /// Prepare the next missing group of a list. Sign its steps and pass them to `finish_list_group`. No steps: nothing
    /// is missing, or the list is refused, and `ToolList.answer` is ready.
    fn begin_list_group(self; objs [list: ToolList]; args [entropy: Vec<u8>]) -> Vec<AccountSigningStep> {
        let mut entropy = entropy;
        let steps = guard(|| {
            if list.owner != self.owner {
                return Err(AccountError::wrong_object("a list belongs to its original session"));
            }
            let seed = fixed::<32>(&entropy, "entropy")?;
            self.run(|e| {
                if e.is_locked() { return Err(AccountError::locked()); }
                list.state.lock()?.next(e, seed)
            })
        });
        wipe(&mut entropy);
        steps
    }
    /// Finish the group begun last. Store what it returns, then say so with `ToolList.kept`, before the next.
    fn finish_list_group(self; objs [list: ToolList]; args [signatures: Vec<Signature>]) -> Written {
        guard(|| {
            if list.owner != self.owner {
                return Err(AccountError::wrong_object("a list belongs to its original session"));
            }
            let signatures = cv::signatures(signatures)?;
            self.run(|e| {
                let mut state = list.state.lock()?;
                let action = state.signed()?;
                match e.finish_write(action, signatures) {
                    Ok(written) => Ok(self.written(written)),
                    Err(error) => {
                        state.failed();
                        Err(error.into())
                    }
                }
            })
        })
    }
    /// Seal the opened vault seed to the confirmed pairing's device.
    fn transfer_seed(self; objs [pairing: AccountPairing]; args [entropy: Vec<u8>]) -> SealedSeed {
        let mut entropy = entropy;
        let r = guard(|| {
            let seed = fixed::<32>(&entropy, "entropy")?;
            self.ensure_live()?;
            pairing.with_confirmed(|p| {
                let b = self.run(|e| Ok(e.transfer_seed(p, seed)?))?;
                Ok(SealedSeed { enc: b.enc, ciphertext: b.ciphertext })
            })
        });
        wipe(&mut entropy);
        r
    }
    /// Open a sealed seed on the new device with its transfer key and the confirmed pairing; the
    /// engine then holds the seed and reads the records it reaches.
    fn accept_seed_transfer(self; objs [key: PairingTransferKey, pairing: AccountPairing]; args [sealed: SealedSeed]) -> Changes {
        guard(|| {
            bytes_ok(&sealed.enc, 65, "a point")?;
            bytes_ok(&sealed.ciphertext, 64, "a ciphertext")?;
            let b = SealedBox { enc: sealed.enc, ciphertext: sealed.ciphertext };
            b.validate_secret_box()?;
            pairing.with_confirmed(|p| {
                self.run(|e| Ok(cv::changes(&e.accept_seed_transfer(&key.k, &b, p)?)))
            })
        })
    }
}

// Links and calls: `begin_link` and `begin_call` prepare, `finish` returns the artifact.
impl AccountEngine {
    pub(crate) fn link_inner(
        &self,
        prior: Vec<ByteString>,
        to_signing: Vec<u8>,
        terms_json: String,
        not_before_ms: i64,
        expires_ms: i64,
    ) -> R<AccountAction> {
        guard(|| {
            list_len(&prior, "prior links")?;
            let prior: Vec<Vec<u8>> = prior.into_iter().map(|b| b.bytes).collect();
            let terms = auth_json(&terms_json, "terms")?;
            self.ensure_live()?;
            let p = self.run(|e| {
                Ok(e.account()
                    .begin_link(&prior, &to_signing, terms, not_before_ms, expires_ms)?)
            })?;
            Ok(AccountAction::ready(p, self.owner, ActionKind::Link))
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn call_inner(
        &self,
        key: Vec<u8>,
        links: Vec<ByteString>,
        audience: String,
        purpose: String,
        args_json: String,
        target: CallTarget,
        entropy: Vec<u8>,
    ) -> R<AccountAction> {
        let mut entropy = entropy;
        let r = guard(|| {
            let sd = seeds32(&entropy, 1)?;
            list_len(&links, "links")?;
            let links: Vec<Vec<u8>> = links.into_iter().map(|b| b.bytes).collect();
            let args = json_or_null(&args_json, "args")?;
            let t = target_of(target)?;
            self.ensure_live()?;
            let p = self.run(|e| {
                Ok(e.account()
                    .begin_call(&key, &links, &audience, &purpose, args, sd[0], t)?)
            })?;
            Ok(AccountAction::ready(p, self.owner, ActionKind::Call))
        });
        wipe(&mut entropy);
        r
    }
    pub(crate) fn exchange_call_inner(
        &self,
        home: String,
        ticket: u64,
        key: Vec<u8>,
        entropy: Vec<u8>,
    ) -> R<AccountAction> {
        let mut entropy = entropy;
        let r = guard(|| {
            let sd = seeds32(&entropy, 1)?;
            self.ensure_live()?;
            let p = self.run(|e| Ok(e.exchange_begin_call(&home, ticket, &key, sd[0])?))?;
            Ok(AccountAction::ready(p, self.owner, ActionKind::Call))
        });
        wipe(&mut entropy);
        r
    }
    pub(crate) fn home_call_inner(
        &self,
        audience: String,
        method: String,
        path: String,
        body: Vec<u8>,
        key: Vec<u8>,
        entropy: Vec<u8>,
    ) -> R<AccountAction> {
        let mut entropy = entropy;
        let r = guard(|| {
            let sd = seeds32(&entropy, 1)?;
            self.ensure_live()?;
            let p = self.run(|e| Ok(e.begin_home_call(&audience, &method, &path, &body, &key, sd[0])?))?;
            Ok(AccountAction::ready(p, self.owner, ActionKind::Call))
        });
        wipe(&mut entropy);
        r
    }
}
#[cfg(feature = "native05")]
#[uniffi::export]
impl AccountEngine {
    /// Prepare the call a `NeedCall` step asked for (`ticket` of `home`), signed by this
    /// session's own `key`: audience, purpose and `args` are read from the request the engine
    /// built. 32 bytes of entropy (the request ID). `finish` judges it by the home's own rule over
    /// what this account holds and returns the envelope as `artifact`, for
    /// `exchange_provide_call`.
    pub fn exchange_begin_call(
        &self,
        home: String,
        ticket: u64,
        key: Vec<u8>,
        entropy: Vec<u8>,
    ) -> Result<Arc<AccountAction>, AccountError> {
        self.exchange_call_inner(home, ticket, key, entropy)
            .map(Arc::new)
    }
    /// Prepare the call for a request the host itself makes, outside a pass, to the home at base
    /// URL `audience`: `method`, `path` (relative to the base, as sent; empty for the base itself)
    /// and exactly `body`, signed by this session's own `key`. 32 bytes of entropy (the request
    /// ID). `finish` judges it by the home's own rule and returns the envelope as `artifact`.
    pub fn begin_home_call(
        &self,
        audience: String,
        method: String,
        path: String,
        body: Vec<u8>,
        key: Vec<u8>,
        entropy: Vec<u8>,
    ) -> Result<Arc<AccountAction>, AccountError> {
        self.home_call_inner(audience, method, path, body, key, entropy).map(Arc::new)
    }
    /// Prepare a link (§12): `prior` the chain so far, `to_signing` the next key, `terms_json`
    /// the narrowed terms. No entropy. `finish` returns the link envelope as `artifact`.
    pub fn begin_link(
        &self,
        prior: Vec<ByteString>,
        to_signing: Vec<u8>,
        terms_json: String,
        not_before_ms: i64,
        expires_ms: i64,
    ) -> Result<Arc<AccountAction>, AccountError> {
        self.link_inner(prior, to_signing, terms_json, not_before_ms, expires_ms)
            .map(Arc::new)
    }
    /// Prepare a call (§12) with `key` over `links` for `audience` and `purpose`; the verifier's
    /// configuration is `target`. 32 bytes of entropy (the request ID). `finish` returns the call
    /// envelope as `artifact`.
    pub fn begin_call(
        &self,
        key: Vec<u8>,
        links: Vec<ByteString>,
        audience: String,
        purpose: String,
        args_json: String,
        target: CallTarget,
        entropy: Vec<u8>,
    ) -> Result<Arc<AccountAction>, AccountError> {
        self.call_inner(key, links, audience, purpose, args_json, target, entropy)
            .map(Arc::new)
    }
}
#[cfg(feature = "web05")]
#[wasm_bindgen::prelude::wasm_bindgen]
impl AccountEngine {
    /// Prepare the call a `NeedCall` step asked for, signed by this session's own `key`. 32
    /// bytes of entropy. `finish` returns the envelope as `artifact`.
    pub fn exchange_begin_call(
        &self,
        home: String,
        ticket: u64,
        key: Vec<u8>,
        entropy: Vec<u8>,
    ) -> Result<AccountAction, AccountError> {
        self.exchange_call_inner(home, ticket, key, entropy)
    }
    /// Prepare the call for a request the host itself makes, outside a pass, to the home at base
    /// URL `audience`: `method`, `path` (relative to the base, as sent; empty for the base itself)
    /// and exactly `body`, signed by this session's own `key`. 32 bytes of entropy (the request
    /// ID). `finish` judges it by the home's own rule and returns the envelope as `artifact`.
    pub fn begin_home_call(
        &self,
        audience: String,
        method: String,
        path: String,
        body: Vec<u8>,
        key: Vec<u8>,
        entropy: Vec<u8>,
    ) -> Result<AccountAction, AccountError> {
        self.home_call_inner(audience, method, path, body, key, entropy)
    }
    /// Prepare a link (§12). No entropy. `finish` returns the link envelope as `artifact`.
    pub fn begin_link(
        &self,
        prior: Vec<ByteString>,
        to_signing: Vec<u8>,
        terms_json: String,
        not_before_ms: i64,
        expires_ms: i64,
    ) -> Result<AccountAction, AccountError> {
        self.link_inner(prior, to_signing, terms_json, not_before_ms, expires_ms)
    }
    /// Prepare a call (§12). 32 bytes of entropy. `finish` returns the call envelope as `artifact`.
    pub fn begin_call(
        &self,
        key: Vec<u8>,
        links: Vec<ByteString>,
        audience: String,
        purpose: String,
        args_json: String,
        target: CallTarget,
        entropy: Vec<u8>,
    ) -> Result<AccountAction, AccountError> {
        self.call_inner(key, links, audience, purpose, args_json, target, entropy)
    }
}
