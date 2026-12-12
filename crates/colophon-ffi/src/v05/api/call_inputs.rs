// The argument records, error enums and conversions needed to verify signed calls.
use super::fault::AccountError;
use colophon_core::v05::account::CallTarget as CoreTarget;

record! {
    /// One byte string (a list of them cannot be a field on every platform).
    pub struct ByteString { pub bytes: Vec<u8> }
}
record! {
    /// The authority objects of an account, for the history verifier.
    pub struct AuthorityObjects {
        pub entries: Vec<ByteString>,
        pub pending: Vec<ByteString>,
        pub heads: Vec<ByteString>,
    }
}
record! {
    /// The origins a call-ceremony `rp` may use.
    pub struct CallOrigin { pub rp: String, pub origins: Vec<String> }
}
record! {
    /// What the verifier of a call is configured with (§12.3).
    pub struct CallTarget {
        pub audiences: Vec<String>,
        pub call_origins: Vec<CallOrigin>,
        pub controller_purposes: Vec<String>,
        pub home_endpoints: Vec<String>,
    }
}

cenum! {
    /// Why access was refused (§19 access reasons). `Unknown` is a reason a newer writer made;
    /// the raw text is in `reason_raw`.
    pub enum AccountDenialReason { NotGranted, Revoked, Expired, BudgetSpent, NotReadable, Unavailable, Unknown }
}
cenum! {
    /// The check of §4.3 that failed in a WebAuthn assertion, in the order of the spec's steps.
    pub enum SignatureCheck {
        Point, RawLength, Scalar, Der, Verify, ClientData, ClientDataBound, UnknownForm, Type,
        Challenge, Origin, CrossOrigin, RelyingParty, UserPresence, UserVerification, Form,
        CallOrigin
    }
}

/// Most items in any list argument.
pub const MAX_LIST: usize = 262_144;
/// Most items in a list of names (signers, namespaces, controllers).
pub const MAX_NAMES: usize = 256;
/// Largest binary argument: 40 MiB.
pub const MAX_BYTES: usize = 40 << 20;

pub(crate) type R<T> = Result<T, AccountError>;

pub(crate) fn names(v: Vec<String>, what: &str) -> R<Vec<String>> {
    if v.len() > MAX_NAMES {
        return Err(AccountError::bound(&format!("{what} names too many")));
    }
    Ok(v)
}
pub(crate) fn list_len<T>(v: &[T], what: &str) -> R<()> {
    if v.len() > MAX_LIST {
        return Err(AccountError::bound(&format!("{what} is too long")));
    }
    Ok(())
}
pub(crate) fn bytes_ok(b: &[u8], max: usize, what: &str) -> R<()> {
    if b.len() > max {
        Err(AccountError::bound(&format!("{what} is too large")))
    } else {
        Ok(())
    }
}

/// The authority objects of one attempt (genesis, entries, receipts, heads), as the core holds
/// them. Every list and the total are bounded before anything is copied.
pub(crate) fn authority_objects(
    o: AuthorityObjects,
) -> Result<colophon_core::v05::history::Objects, AccountError> {
    let mut total = 0usize;
    let mut take = |v: Vec<ByteString>, what: &str| -> Result<Vec<Vec<u8>>, AccountError> {
        list_len(&v, what)?;
        v.into_iter()
            .map(|b| {
                bytes_ok(&b.bytes, MAX_BYTES, what)?;
                total = total.saturating_add(b.bytes.len());
                if total > MAX_BYTES {
                    return Err(AccountError::bound("the objects are over 40 MiB in all"));
                }
                Ok(b.bytes)
            })
            .collect()
    };
    Ok(colophon_core::v05::history::Objects {
        entries: take(o.entries, "an entry")?,
        pending: take(o.pending, "a pending object")?,
        heads: take(o.heads, "a head")?,
    })
}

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
