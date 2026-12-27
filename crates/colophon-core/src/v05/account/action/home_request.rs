//! A home's own request, as the home gave it.
use crate::v05::encoding::strict_parse;
use crate::v05::ids::AccountId;
use crate::v05::members::{MemberKind, Request};
use crate::v05::{require, Failure, Reason, Result};
use serde_json::{json, Value};

/// A request fetched from the home that made it, at an address the owner gave. A home shows no
/// code to compare: what says the key is that home's is that the home itself answered with it
/// there, over TLS. Like a scan, the core cannot see the fetch: the host states it by making
/// this, only with bytes the home at `address` answered.
///
/// It lets in a home and nothing else: the request is a server's, asks only to serve as a home,
/// and names `address` or a place under it. It is spent on that request and is not `Clone`.
///
/// ```compile_fail
/// fn twice(h: colophon_core::v05::account::HomeRequestFetched) {
///     let _ = h.clone();
/// }
/// ```
#[derive(Debug)]
pub struct HomeRequestFetched {
    account: AccountId,
    request: Vec<u8>,
}

fn home_terms() -> Value {
    json!({"serves": ["home"]})
}

impl HomeRequestFetched {
    /// The home at `address` answered with `request`, for the library `account`.
    pub fn from_home(account: &AccountId, address: &str, request: &[u8]) -> Result<Self> {
        let parsed = Request::parse(request, true)?;
        require(&parsed.account == account, "the home's request names another library")?;
        let body = strict_parse(&parsed.body)?;
        require(
            parsed.kind == MemberKind::Server && body["terms"] == home_terms(),
            "that is not a home's request: it asks for more than to serve as a home",
        )?;
        let asked = address.trim_end_matches('/');
        let there = |endpoint: &String| {
            endpoint
                .strip_prefix(asked)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        // An endpoint is always https. An address with no host in it would match any home.
        require(
            asked.strip_prefix("https://").is_some_and(|host| !host.is_empty())
                && parsed.endpoints.iter().flatten().any(there),
            "the home's request names another address than the one asked",
        )?;
        Ok(Self {
            account: account.clone(),
            request: request.to_vec(),
        })
    }

    /// Spend it on letting in the home that made `request`, with `terms`, in `account`.
    pub(super) fn spend(self, account: &AccountId, request: &[u8], terms: &Value) -> Result<()> {
        if &self.account == account && self.request == request && *terms == home_terms() {
            Ok(())
        } else {
            Err(Failure::Refused(Reason::OutOfScope))
        }
    }
}
