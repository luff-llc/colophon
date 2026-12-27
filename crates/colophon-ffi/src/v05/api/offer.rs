//! A change of the library goes to its homes before the host keeps it (§17.5 "Homes first").
use super::convert as cv;
use super::engine::{http_request, response, AccountEngine};
use super::fault::AccountError;
use super::types::*;
use super::{guard, Cell};
use colophon_core::v05::engine::offer::{
    HomeHolds as CoreHolds, Offer, OfferEnd, RefusedChange as CoreRefused,
};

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
            Ok(match offer.end() {
                OfferEnd::Keep(stores) => OfferResult {
                    refused: None,
                    stores: cv::store_list(&stores),
                    dropped: Vec::new(),
                },
                OfferEnd::Refused { code, keep, dropped } => OfferResult {
                    refused: Some(code),
                    stores: cv::store_list(&keep),
                    dropped: dropped.into_iter().map(|d| RefusedChange { seq: d.seq, digest: d.digest }).collect(),
                },
            })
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
