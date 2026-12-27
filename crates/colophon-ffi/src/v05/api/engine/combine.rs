use super::*;
use colophon_core::imports::ImportBatch;
use colophon_core::v05::account::{CombineHost, LawEvidence, PendingAction};
use colophon_core::v05::write::SignatureResult;

/// The host supplies the two libraries' keys, storage and home exchanges. Calls are made
/// without holding any engine locks so the host can use the ordinary session operations.
#[uniffi::export(callback_interface)]
pub trait CombineSessionHost: Send + Sync {
    fn sign(
        &self,
        kept: bool,
        steps: Vec<AccountSigningStep>,
    ) -> Result<Vec<Signature>, AccountError>;
    fn sign_law(&self, kept: bool, body: Vec<u8>) -> Result<Vec<u8>, AccountError>;
    /// The signature of a key of the closing library that the kept one takes over, by that key
    /// itself, over `statement`: it proves the key is held.
    fn prove_key(
        &self,
        key: String,
        label: String,
        statement: Vec<u8>,
    ) -> Result<Signature, AccountError>;
    fn import_batches(&self, batches_json: String) -> Result<(), AccountError>;
    fn store(&self, kept: bool, stores: Vec<Store>) -> Result<(), AccountError>;
    /// Sync one library with all its homes. For the closing library, bring its signer and every
    /// reader up to date with the storage afterwards.
    fn publish(&self, kept: bool) -> Result<(), AccountError>;
    /// Send this upload to the closing library's home as it is and return the answer. Nothing is
    /// stored before each home has accepted it.
    fn send_close(&self, request: HttpRequest) -> Result<HttpAnswer, AccountError>;
}

impl AccountEngine {
    /// The homes have a freeze before this device keeps it: a frozen library is not read again, so
    /// one kept first would close it later without what other devices sent until then.
    fn close_at_homes(
        &self,
        action: PendingAction,
        signatures: Vec<SignatureResult>,
        send: impl Fn(HttpRequest) -> R<HttpAnswer>,
    ) -> R<Vec<Store>> {
        let (action, requests) = self.run(|engine| {
            let action = engine.account().sign_ahead(action, signatures)?;
            let requests = engine.send_ahead(&action)?;
            Ok((action, requests))
        })?;
        for request in requests {
            if send(http_request(request))?.status != 200 {
                return Err(AccountError::Unavailable {
                    code: "unavailable".into(),
                    detail: "a home did not accept the close. Sync and try again".into(),
                });
            }
        }
        let written = self.run(|engine| Ok(engine.finish_write(action, vec![])?))?;
        Ok(cv::store_list(&written.stores))
    }
}

struct NativeCombine<'a> {
    from: &'a AccountEngine,
    readers: Vec<Arc<AccountEngine>>,
    into: &'a AccountEngine,
    into_owner: &'a AccountEngine,
    host: Box<dyn CombineSessionHost>,
}

impl NativeCombine<'_> {
    fn signer(&self, kept: bool) -> &AccountEngine {
        if kept {
            self.into_owner
        } else {
            self.from
        }
    }

    fn write(&self, kept: bool, action: PendingAction) -> R<()> {
        let signer = self.signer(kept);
        let signatures = self.host.sign(kept, cv::steps(action.steps()))?;
        let signatures = cv::signatures(signatures)?;
        let written = signer.run(|engine| Ok(engine.finish_write(action, signatures)?))?;
        self.host.store(kept, cv::store_list(&written.stores))
    }

    fn law(&self, kept: bool, evidence: LawEvidence) -> R<PendingAction> {
        let signature = self.host.sign_law(kept, evidence.statement_bytes())?;
        let proof = SignatureResult {
            signature,
            assertion: None,
        };
        self.signer(kept)
            .acct(|account| Ok(account.begin_law(evidence, vec![proof])?))
    }
}

impl CombineHost for NativeCombine<'_> {
    type Error = AccountError;

    fn inspect<T>(
        &self,
        f: impl FnOnce(&Account, &[&Account], &Account, &Account) -> colophon_core::v05::Result<T>,
    ) -> R<T> {
        self.from.with_combine(
            self.into,
            &self.readers,
            self.into_owner,
            |from, readers, into, owner| Ok(f(from, readers, into, owner)?),
        )
    }

    fn import(&mut self, batches: Vec<(String, ImportBatch)>) -> R<()> {
        self.host.import_batches(
            serde_json::to_string(&batches).map_err(|e| AccountError::internal(&e.to_string()))?,
        )
    }

    fn prove(
        &mut self,
        key: &colophon_core::v05::account::UnprovenKey,
    ) -> R<SignatureResult> {
        let signature =
            self.host
                .prove_key(key.id.clone(), key.label.clone(), key.statement.clone())?;
        Ok(cv::signatures(vec![signature])?.remove(0))
    }

    fn adopt(&mut self, evidence: LawEvidence) -> R<()> {
        let action = self.law(true, evidence)?;
        self.write(true, action)
    }

    fn publish_destination(&mut self) -> R<()> {
        self.host.publish(true)
    }

    fn record_successor(&mut self, action: PendingAction) -> R<()> {
        self.write(false, action)
    }

    fn settle_source(&mut self) -> R<()> {
        self.host.publish(false)?;
        for engine in self.readers.iter().map(|reader| &**reader).chain([self.from]) {
            engine.run(|e| Ok(e.check_final_sync_reads()?))?;
        }
        Ok(())
    }

    fn freeze(&mut self, evidence: LawEvidence) -> R<()> {
        let action = self.law(false, evidence)?;
        let signatures = cv::signatures(self.host.sign(false, cv::steps(action.steps()))?)?;
        let stores = self
            .from
            .close_at_homes(action, signatures, |request| self.host.send_close(request))?;
        self.host.store(false, stores)
    }

    fn publish_source(&mut self) -> R<()> {
        self.host.publish(false)
    }
}

#[cfg_attr(feature = "native05", uniffi::export)]
impl AccountEngine {
    /// Run the shared combine using the host's signing, import and publication sessions.
    pub fn combine_run(
        &self,
        readers: Vec<Arc<AccountEngine>>,
        into: &AccountEngine,
        into_owner: &AccountEngine,
        keep_keys: Vec<String>,
        host: Box<dyn CombineSessionHost>,
        expires: Option<LibraryExpirySpec>,
    ) -> Result<String, AccountError> {
        guard(|| {
            let mut run = NativeCombine {
                from: self,
                readers,
                into,
                into_owner,
                host,
            };
            let expires = self.acct(|from| {
                Ok(expires
                    .map(|expiry| expiry.checked(from.now_ms()))
                    .transpose()?)
            })?;
            Account::combine_run_at_home(&mut run, &keep_keys, expires.as_ref())?;
            self.acct(|from| {
                let successor = from
                    .combined_into()
                    .filter(|_| from.is_combined_frozen())
                    .ok_or_else(|| {
                        AccountError::internal("the library did not finish combining")
                    })?;
                serde_json::to_string(successor).map_err(|e| AccountError::internal(&e.to_string()))
            })
        })
    }
}

/// The source device signs using the keys selected by the source library's amend rule.
#[uniffi::export(callback_interface)]
pub trait CloseAsideSessionHost: Send + Sync {
    fn sign(&self, steps: Vec<AccountSigningStep>) -> Result<Vec<Signature>, AccountError>;
    fn sign_law(&self, signers: Vec<String>, body: Vec<u8>)
        -> Result<Vec<Signature>, AccountError>;
    fn store(&self, stores: Vec<Store>) -> Result<(), AccountError>;
    /// Sync the closing library with all its homes, and bring its engine up to date with the storage.
    fn publish(&self) -> Result<(), AccountError>;
    /// Send this upload to the library's home as it is and return the answer. Nothing is stored
    /// before each home has accepted it.
    fn send_close(&self, request: HttpRequest) -> Result<HttpAnswer, AccountError>;
}

struct NativeClose<'a> {
    from: &'a AccountEngine,
    into: &'a AccountEngine,
    host: Box<dyn CloseAsideSessionHost>,
}

impl colophon_core::v05::account::CloseAsideHost for NativeClose<'_> {
    type Error = AccountError;

    fn libraries<T>(
        &self,
        read: impl FnOnce(&Account, &Account) -> colophon_core::v05::Result<T>,
    ) -> R<T> {
        self.from
            .with_destination(self.into, |from, into| Ok(read(from, into)?))
    }

    fn successor(&mut self, action: PendingAction) -> R<()> {
        let signatures = cv::signatures(self.host.sign(cv::steps(action.steps()))?)?;
        let written = self.from.run(|e| Ok(e.finish_write(action, signatures)?))?;
        self.host.store(cv::store_list(&written.stores))
    }

    fn settle(&mut self) -> R<()> {
        self.host.publish()?;
        self.from.run(|e| Ok(e.check_final_sync_reads()?))
    }

    fn freeze_source(&mut self, evidence: LawEvidence) -> R<()> {
        let signatures = self
            .host
            .sign_law(evidence.signers().to_vec(), evidence.statement_bytes())?;
        let proofs = cv::signatures(signatures)?;
        let action = self.from.acct(|a| Ok(a.begin_law(evidence, proofs)?))?;
        let signatures = cv::signatures(self.host.sign(cv::steps(action.steps()))?)?;
        let stores = self
            .from
            .close_at_homes(action, signatures, |request| self.host.send_close(request))?;
        self.host.store(stores)
    }

    fn publish_close(&mut self) -> R<()> {
        self.host.publish()
    }
}

#[cfg_attr(feature = "native05", uniffi::export)]
impl AccountEngine {
    /// Freeze this source separately from bringing in its records.
    pub fn close_aside_run(
        &self,
        into: &AccountEngine,
        held: Vec<String>,
        host: Box<dyn CloseAsideSessionHost>,
    ) -> Result<(), AccountError> {
        guard(|| {
            self.run(|e| Ok(e.check_final_sync_reads()?))?;
            into.run(|e| Ok(e.check_final_sync_reads()?))?;
            Account::close_aside_run(
                &mut NativeClose {
                    from: self,
                    into,
                    host,
                },
                &held,
            )
        })
    }
}
