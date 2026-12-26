//! Reads records of one kind as records of another, so that two apps can work on the same thing and
//! each keep its own definition of it.
//!
//! A translation is a document a library installs. Records stay as they were signed: whoever reads
//! them applies it, to what that member can already read. What is written through it is a write to
//! the original record. `conformance/translation/README.md` says what every reader has to answer,
//! and `conformance/translation/cases.json` holds examples.

mod brought;
mod document;
mod part;
mod row;

use std::fmt;

pub use brought::check_brought;
pub use document::{KindName, Translation, ENGINE, FORMAT};
pub use part::{parts, Part};
pub use row::{way, Installed, Read, Record, Removal, Row, View, Way, MOST_STEPS};

/// Why something was not done, as the cases name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// Not a translation.
    Malformed,
    /// The document, or a kind, is for a newer reader. Nothing is wrong with it.
    Later,
    /// It names a field its kind does not have.
    Field,
    /// A value of one field cannot be a value of the other.
    Type,
    /// A value written in the document is not one its field takes.
    Value,
    /// It does not give a field that is required.
    Required,
    /// A record cannot be written like that.
    Refused,
}

impl Code {
    pub fn name(self) -> &'static str {
        match self {
            Code::Malformed => "malformed",
            Code::Later => "later",
            Code::Field => "field",
            Code::Type => "type",
            Code::Value => "value",
            Code::Required => "required",
            Code::Refused => "refused",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: Code,
    /// For a person.
    pub why: String,
}

impl Refused {
    fn new(code: Code, why: impl Into<String>) -> Refused {
        Refused {
            code,
            why: why.into(),
        }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for Refused {}

fn refuse<T>(code: Code, why: impl Into<String>) -> Result<T, Refused> {
    Err(Refused::new(code, why))
}
