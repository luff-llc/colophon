//! Access tiers: from where a page can be opened. A tier is reach, never a right.
//!
//! The four tiers are ordered, each reaching further than the one before. The owner declares one
//! for each part of a library in the catalog namespace `library.tiers`; a part with no readable
//! declaration is [`Tier::Local`]. A server says which tier each of its listeners is for, and
//! this module answers two questions about a request: did it really come from no further than
//! that ([`arrival`]), and does what it asks for reach that far ([`Tier::reaches`]).
//!
//! Every answer here can only refuse. Nothing takes a member, a grant or a namespace's access as
//! input or gives one as output, so arriving from nearby never stands in for being let in.

use serde_json::{json, Value};
use std::net::IpAddr;

/// The namespace that holds the declarations (`kinds/library.tiers.kinds.json`).
pub const NAMESPACE: &str = crate::catalog::TIERS.namespace;
/// Its one kind. The record ID is the name of the namespace the tier is about.
pub const KIND: &str = "tier";

/// From where something can be opened, nearest first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Only on the computer that serves it.
    #[default]
    Local,
    /// From devices on the owner's private network (Tailscale).
    Tailnet,
    /// Over the internet, through a tunnel, by people who signed in.
    Tunnel,
    /// By anyone who has the address.
    Public,
}

impl Tier {
    /// Every tier, nearest first.
    pub const ALL: [Tier; 4] = [Tier::Local, Tier::Tailnet, Tier::Tunnel, Tier::Public];

    /// The value a record, a command and a page's markup hold.
    pub fn code(self) -> &'static str {
        match self {
            Tier::Local => "local",
            Tier::Tailnet => "tailnet",
            Tier::Tunnel => "tunnel",
            Tier::Public => "public",
        }
    }

    /// The tier a code names.
    pub fn parse(code: &str) -> Option<Tier> {
        Tier::ALL.into_iter().find(|t| t.code() == code)
    }

    /// What a person calls it.
    pub fn name(self) -> &'static str {
        match self {
            Tier::Local => "This computer",
            Tier::Tailnet => "Tailscale",
            Tier::Tunnel => "Tunnel",
            Tier::Public => "Public",
        }
    }

    /// Who can open a page of this tier, in one line.
    pub fn about(self) -> &'static str {
        match self {
            Tier::Local => "Opens only on the computer that serves it",
            Tier::Tailnet => "Opens only on your Tailscale network",
            Tier::Tunnel => "Opens over the internet after signing in",
            Tier::Public => "Anyone with the address can open this",
        }
    }

    /// Whether something of this tier may be shown to a request that arrived from `arrived`.
    pub fn reaches(self, arrived: Tier) -> bool {
        arrived <= self
    }

    /// The tier of a page that shows several parts: the nearest of them. A page that shows
    /// nothing declared is local.
    pub fn nearest(tiers: impl IntoIterator<Item = Tier>) -> Tier {
        tiers.into_iter().min().unwrap_or_default()
    }
}

/// The tier a folded `library.tiers` record declares. Missing, unreadable and unknown are local.
pub fn declared(record: &Value) -> Tier {
    record["value"]["tier"]
        .as_str()
        .and_then(Tier::parse)
        .unwrap_or_default()
}

/// The payload that declares `namespace` to be of `tier`.
pub fn payload(namespace: &str, tier: Tier) -> Value {
    json!({"id": namespace, "tier": tier.code()})
}

/// Why a listener will not answer. The words are for the person who runs the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Misplaced(pub &'static str);

impl std::fmt::Display for Misplaced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Misplaced {}

fn canonical(address: IpAddr) -> IpAddr {
    address.to_canonical()
}

/// An address Tailscale gives a device: 100.64.0.0/10, or fd7a:115c:a1e0::/48.
fn tailnet(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(a) => a.octets()[0] == 100 && a.octets()[1] & 0b1100_0000 == 64,
        IpAddr::V6(a) => a.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

/// Whether a listener of `tier` may bind `address`.
pub fn may_bind(tier: Tier, address: IpAddr) -> Result<(), Misplaced> {
    let address = canonical(address);
    match tier {
        Tier::Local | Tier::Tunnel if !address.is_loopback() => Err(Misplaced(
            "a listener for this computer or a tunnel binds a loopback address",
        )),
        Tier::Tailnet if !address.is_loopback() && !tailnet(address) => Err(Misplaced(
            "a Tailscale listener binds a loopback address or this computer's Tailscale address",
        )),
        _ => Ok(()),
    }
}

/// How far a proxy's own request headers show that a request came from. A proxy on the same
/// computer (`tailscale serve`, a tunnel's connector) hides the visitor's address behind
/// loopback; the headers it adds are what is left. A visitor can add them too, which only makes
/// the request look further away than it is, so they are safe to believe. What `tailscale serve`
/// never adds came from some other proxy.
fn carried(header: &str) -> Option<Tier> {
    match header.to_ascii_lowercase().as_str() {
        "tailscale-user-login" | "tailscale-headers-info" | "x-forwarded-for" | "x-forwarded-host"
        | "x-forwarded-proto" => Some(Tier::Tailnet),
        "cf-ray" | "cf-connecting-ip" | "cf-visitor" | "cdn-loop" | "tailscale-funnel-request"
        | "forwarded" | "via" | "x-real-ip" | "true-client-ip" | "x-original-forwarded-for" => {
            Some(Tier::Tunnel)
        }
        other if other.starts_with("x-forwarded-") => Some(Tier::Tunnel),
        _ => None,
    }
}

/// The tier a request on a listener arrived from: the listener's own, once nothing shows that
/// the request came from further away. `peer` is the socket's address and `headers` the names of
/// the request's headers. A refusal means the listener is reachable from where it should not be.
///
/// This catches a proxy that says what it is. One that adds nothing known here (`ssh -R`, a raw
/// TCP forward), or on a Tailscale listener only the `X-Forwarded-For`, `-Host` or `-Proto` that
/// `tailscale serve` adds too, looks like the listener's own network. So a listener must sit
/// behind no such proxy, and a tier never stands in for checking who is asking.
pub fn arrival<'a>(
    listener: Tier,
    peer: IpAddr,
    headers: impl IntoIterator<Item = &'a str>,
) -> Result<Tier, Misplaced> {
    let peer = canonical(peer);
    let near = match listener {
        Tier::Local | Tier::Tunnel => peer.is_loopback(),
        Tier::Tailnet => peer.is_loopback() || tailnet(peer),
        Tier::Public => true,
    };
    if !near {
        return Err(Misplaced("this address does not answer that network"));
    }
    if headers.into_iter().filter_map(carried).any(|from| from > listener) {
        return Err(Misplaced(
            "this request came through a proxy that reaches further than this address is meant to",
        ));
    }
    Ok(listener)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn only_a_known_code_reaches_past_this_computer() {
        for tier in Tier::ALL {
            assert_eq!(declared(&json!({"value": payload("notes", tier)})), tier);
        }
        for record in [
            Value::Null,
            json!({"value": {}}),
            json!({"value": {"tier": "Public"}}),
            json!({"value": {"tier": 3}}),
            json!({"ok": false, "reason": "notGranted"}),
        ] {
            assert_eq!(declared(&record), Tier::Local, "{record}");
        }
    }

    #[test]
    fn a_page_reaches_no_further_than_its_nearest_part() {
        assert_eq!(Tier::nearest([Tier::Public, Tier::Tailnet, Tier::Tunnel]), Tier::Tailnet);
        assert_eq!(Tier::nearest([]), Tier::Local);
        for (page, from) in Tier::ALL.iter().flat_map(|p| Tier::ALL.map(|f| (*p, f))) {
            assert_eq!(page.reaches(from), from as u8 <= page as u8);
        }
    }

    #[test]
    fn a_listener_answers_only_its_own_network() {
        let (here, tail, lan) = (ip("127.0.0.1"), ip("100.101.102.103"), ip("192.168.1.9"));
        assert_eq!(arrival(Tier::Local, here, []), Ok(Tier::Local));
        assert_eq!(arrival(Tier::Local, ip("::ffff:127.0.0.1"), []), Ok(Tier::Local));
        assert!(arrival(Tier::Local, tail, []).is_err());
        assert_eq!(arrival(Tier::Tailnet, tail, []), Ok(Tier::Tailnet));
        assert_eq!(arrival(Tier::Tailnet, ip("fd7a:115c:a1e0::5"), []), Ok(Tier::Tailnet));
        assert!(arrival(Tier::Tailnet, ip("100.128.0.1"), []).is_err());
        assert!(arrival(Tier::Tailnet, lan, []).is_err());
        assert!(arrival(Tier::Tunnel, lan, []).is_err());
        assert_eq!(arrival(Tier::Public, lan, []), Ok(Tier::Public));
        assert!(may_bind(Tier::Local, ip("0.0.0.0")).is_err());
        assert!(may_bind(Tier::Tailnet, ip("0.0.0.0")).is_err());
        assert!(may_bind(Tier::Tailnet, tail).is_ok());
        assert!(may_bind(Tier::Public, ip("0.0.0.0")).is_ok());
    }

    #[test]
    fn a_proxy_cannot_pass_a_far_request_off_as_near() {
        let here = ip("127.0.0.1");
        // A tunnel pointed at a listener meant for this computer, or for Tailscale.
        assert!(arrival(Tier::Local, here, ["Host", "CF-Ray"]).is_err());
        assert!(arrival(Tier::Tailnet, here, ["Tailscale-Funnel-Request"]).is_err());
        assert!(arrival(Tier::Local, here, ["Tailscale-User-Login"]).is_err());
        // The proxies each tier is meant to sit behind.
        assert!(arrival(Tier::Tailnet, here, ["Tailscale-User-Login", "X-Forwarded-For"]).is_ok());
        assert!(arrival(Tier::Tunnel, here, ["CF-Ray", "CF-Connecting-IP"]).is_ok());
        // Any other proxy in front of a Tailscale listener that names itself.
        for header in ["CF-Visitor", "Forwarded", "Via", "X-Real-IP", "True-Client-IP", "X-Forwarded-Server"] {
            assert!(arrival(Tier::Tailnet, here, [header]).is_err(), "{header}");
        }
        assert!(arrival(Tier::Local, here, ["X-Forwarded-Proto"]).is_err());
        // Adding or repeating headers never brings a request nearer.
        assert!(arrival(Tier::Tailnet, here, ["CF-Ray", "CF-Ray", "X-Forwarded-For"]).is_err());
        assert!(arrival(Tier::Tailnet, here, ["Tailscale-User-Login", "CF-Ray"]).is_err());
    }
}
