//! Application domains with independent reducer implementations.
#[cfg(feature = "domain-books")]
pub mod books;
#[cfg(feature = "domain-podcasts")]
pub mod listening;
#[cfg(feature = "domain-notes")]
pub mod notes;
#[cfg(feature = "domain-saved")]
pub mod saved;
