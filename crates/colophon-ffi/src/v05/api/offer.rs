//! A change of the library goes to its homes before the host keeps it (§17.5 "Homes first").
use super::convert as cv;
use super::engine::{http_request, response, AccountEngine};
use super::fault::AccountError;
use super::types::*;
use super::{guard, Cell};
use colophon_core::v05::engine::offer::{
    HomeHolds as CoreHolds, Offer, OfferEnd, RefusedChange as CoreRefused,
};

fn changes(of: Vec<CoreRefused>) -> Vec<RefusedChange> {
    of.into_iter().map(|c| RefusedChange { seq: c.seq, digest: c.digest }).collect()
}
fn result(end: OfferEnd) -> OfferResult {
    match end {
        OfferEnd::Keep(stores) => {
            OfferResult { refused: None, stores: cv::store_list(&stores), dropped: Vec::new() }
        }
        OfferEnd::Refused { code, keep, dropped } => OfferResult {
            refused: Some(code),
            stores: cv::store_list(&keep),
            dropped: changes(dropped),
        },
    }
}

/// New entries on their way to the homes. Send what `next` gives, one after another, and give each
/// answer to `answered`; `end` then says what to store.
#[cfg_attr(feature = "native05", derive(uniffi::Object))]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub struct ChangeOffer {
    offer: Cell<Option<Offer>>,
}
impl ChangeOffer {
    fn with<T>(&self, f: impl FnOnce(&mut Offer) -> T) -> Result<T, AccountError> {
        guard(|| {
            let mut offer = self.offer.lock()?;
            Ok(f(offer.as_mut().ok_or_else(|| AccountError::consumed("this offer has ended"))?))
        })
    }
}

#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
impl ChangeOffer {
    /// The changes it offers. Note them before the first request is sent, and drop the note once the outcome is
    /// stored: if the app stops in between, `refused_stands` still tells what became of them.
    pub fn changes(&self) -> Result<Vec<RefusedChange>, AccountError> {
        self.with(|offer| changes(offer.changes()))
    }
    /// The next request to send, or none when `end` can be called.
    pub fn next(&self) -> Result<Option<HttpRequest>, AccountError> {
        self.with(|offer| offer.next().map(http_request))
    }
    /// The answer to the request `next` gave last, or none where it was lost. One past the limits says nothing either.
    pub fn answered(&self, answer: Option<HttpAnswer>) -> Result<(), AccountError> {
        let answer = answer.and_then(|answer| response(answer).ok());
        self.with(|offer| offer.answered(answer.as_ref()))
    }
    /// What to store now, and what the homes refused. The offer is over.
    pub fn end(&self) -> Result<OfferResult, AccountError> {
        guard(|| {
            let offer = self.offer.lock()?.take();
            let offer = offer.ok_or_else(|| AccountError::consumed("this offer has ended"))?;
            Ok(result(offer.end()))
        })
    }
}

impl AccountEngine {
    fn offer_inner(&self, stores: Vec<Store>, known: Vec<HomeHolds>) -> Result<ChangeOffer, AccountError> {
        let stores = stores.into_iter().map(|s| (s.path, s.bytes)).collect();
        let known: Vec<_> = known.into_iter().map(|h| CoreHolds { home: h.home, seq: h.seq }).collect();
        let offer = self.run(|e| Ok(e.offer_from(stores, &known)?))?;
        Ok(ChangeOffer { offer: Cell::new(Some(offer)) })
    }
}

#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
impl AccountEngine {
    /// How much of the library's history each home is known to hold.
    pub fn homes_hold(&self) -> Result<Vec<HomeHolds>, AccountError> {
        self.run(|e| {
            Ok(e.homes_hold().into_iter().map(|h| HomeHolds { home: h.home, seq: h.seq }).collect())
        })
    }
    /// After every `finish`: the upload of a change that counts only once the library's home has recorded it. It
    /// has not happened yet, and what the finish gave to store holds only copies it relies on: store those first. Send this, give the answer to `recorded`, and ask again until
    /// there is none.
    pub fn recording_request(&self) -> Result<Option<HttpRequest>, AccountError> {
        self.run(|e| Ok(e.recording_request()?.map(http_request)))
    }
    /// Up to where `home` signed, in its answer to a request of an offer or of `recording_request`, that it holds the
    /// history. None where it only said so.
    pub fn signed_up_to(&self, home: String, answer: HttpAnswer) -> Result<Option<u64>, AccountError> {
        let answer = response(answer)?;
        self.run(|e| Ok(e.signed_up_to(&home, &answer)))
    }
    /// The changes that wait for `recording_request`, to note as `ChangeOffer.changes`.
    pub fn recording_changes(&self) -> Result<Vec<RefusedChange>, AccountError> {
        self.run(|e| Ok(changes(e.recording_changes())))
    }
    /// The answer to `recording_request`, or none where it was lost. Store `stores`. With `refused` the change did not
    /// happen here (`noAnswer`: the home may have it all the same), and this engine goes on without it.
    pub fn recorded(&self, answer: Option<HttpAnswer>) -> Result<OfferResult, AccountError> {
        let answer = answer.and_then(|answer| response(answer).ok());
        self.run(|e| Ok(result(e.recorded(answer.as_ref())?)))
    }
    /// The change that the homes refused (`OfferResult.dropped`), where it stands in the library after all.
    pub fn refused_stands(&self, change: RefusedChange) -> Result<Option<LostChange>, AccountError> {
        let change = CoreRefused { seq: change.seq, digest: change.digest };
        self.run(|e| Ok(e.refused_stands(&change).as_ref().map(cv::lost_change)))
    }
}

#[cfg(feature = "native05")]
#[uniffi::export]
impl AccountEngine {
    /// Offer the homes the changes of the library in what a finish or a due write gave to store,
    /// before any of it is stored. `known` is `homes_hold` of the engine that syncs.
    pub fn offer_change(
        &self,
        stores: Vec<Store>,
        known: Vec<HomeHolds>,
    ) -> Result<std::sync::Arc<ChangeOffer>, AccountError> {
        self.offer_inner(stores, known).map(std::sync::Arc::new)
    }
}
#[cfg(feature = "web05")]
#[wasm_bindgen::prelude::wasm_bindgen]
impl AccountEngine {
    /// Offer the homes the changes of the library in what a finish or a due write gave to store,
    /// before any of it is stored. `known` is `homes_hold` of the engine that syncs.
    pub fn offer_change(&self, stores: Vec<Store>, known: Vec<HomeHolds>) -> Result<ChangeOffer, AccountError> {
        self.offer_inner(stores, known)
    }
}
