//! The inbox and the meeting place refuse what they must: requests not signed by their own
//! key, for another library, from an agent, ended or replayed over a
//! "Don't Allow"; and they stay bounded in entries, bytes and rate.
use super::*;
use crate::v05::encoding::digest;
use crate::v05::write::calls::{finish_request, prepare_request, RequestSpec};
use crate::v05::write::{format_date, SignatureResult};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::json;

const DAY: i64 = 86_400_000;
const NOW: i64 = 1_800_000_000_000;

fn key(seed: &str) -> SigningKey {
    SigningKey::from_slice(&sha2_32(seed)).expect("fixture key")
}
fn sha2_32(seed: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(seed.as_bytes()).to_vec()
}
fn point(sk: &SigningKey) -> Vec<u8> {
    sk.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}
fn library() -> String {
    digest(b"a library")
}

/// A request envelope signed by `signer` for the key `sk` (normally the same key).
fn request_signed(
    account: &str,
    sk: &SigningKey,
    signer: &SigningKey,
    kind: &str,
    created_ms: i64,
) -> Vec<u8> {
    let agreement = key(&format!("agreement of {:?}", point(sk)));
    let created = format_date(created_ms);
    let p = prepare_request(&RequestSpec {
        account: &crate::v05::ids::AccountId::parse(account).expect("fixture library"),
        signing: &point(sk),
        agreement: &point(&agreement),
        label: "iPhone",
        kind,
        terms: json!({"records": [{"namespace": "notes", "access": "write"}]}),
        created: &created,
        custody: None,
        operator: None,
        endpoints: None,
    })
    .expect("prepare request");
    let own: Signature = sk.sign(p.step().body());
    let raw = finish_request(
        &p,
        &SignatureResult {
            signature: own.to_bytes().to_vec(),
            assertion: None,
        },
    )
    .expect("sign request");
    if point(signer) == point(sk) {
        return raw;
    }
    // The same body under another key's signature: what a forger without the asking key sends.
    let mut envelope: serde_json::Value = serde_json::from_slice(&raw).expect("read request");
    let theirs: Signature = signer.sign(p.step().body());
    envelope["signature"] = json!(crate::v05::encoding::encode_base64(&theirs.to_bytes()));
    serde_json::to_vec(&envelope).expect("encode request")
}
fn request(account: &str, sk: &SigningKey, created_ms: i64) -> Vec<u8> {
    request_signed(account, sk, sk, "device", created_ms)
}

#[test]
fn takes_a_device_request_and_tells_the_device_it_waits() {
    let mut inbox = Inbox::parse(None).expect("empty inbox");
    let sk = key("phone");
    let raw = request(&library(), &sk, NOW - 1000);
    assert_eq!(inbox.post(&library(), &raw, "here", NOW), Ok(Posted::New));
    let id = crate::v05::ids::key_id(&point(&sk));
    let entry = inbox.entry(&id, NOW).expect("inbox entry");
    assert_eq!(entry.request_bytes(), raw);
    assert_eq!(entry.ends_ms, NOW - 1000 + 7 * DAY);
    assert_eq!(entry.status()["state"], "waiting");
    // The status carries no label, terms or key.
    assert!(entry.status().get("request").is_none());
    let stored = Inbox::parse(Some(&inbox.to_json())).expect("restore inbox");
    assert_eq!(stored, inbox);
}

#[test]
fn an_apps_request_waits_a_week_and_hears_a_decline_but_keeps_no_end_when_scanned() {
    let mut inbox = Inbox::parse(None).expect("empty inbox");
    let sk = key("browser");
    let raw = request_signed(&library(), &sk, &sk, "app", NOW);
    assert_eq!(inbox.post(&library(), &raw, "here", NOW), Ok(Posted::New));
    let id = crate::v05::ids::key_id(&point(&sk));
    assert_eq!(
        inbox.entry(&id, NOW).map(|e| e.ends_ms),
        Some(NOW + 7 * DAY)
    );
    assert_eq!(
        inbox.decline(&id, NOW + 5).map(|e| e.declined_ms),
        Ok(Some(NOW + 5))
    );
    assert!(inbox.entry(&id, NOW + 7 * DAY).is_none());
    let request = Request::parse(&raw, false).expect("read request");
    assert_eq!(request.join_ends_ms(), None);
    assert!(!request.join_ended(NOW + 30 * DAY));
}

#[test]
fn refuses_a_request_not_signed_by_its_own_key() {
    let mut inbox = Inbox::parse(None).expect("empty inbox");
    let raw = request_signed(
        &library(),
        &key("phone"),
        &key("someone else"),
        "device",
        NOW,
    );
    assert!(matches!(
        inbox.post(&library(), &raw, "here", NOW),
        Err(InboxRefusal::NotARequest(_))
    ));
    // Unsigned, or signed by a key it does not name.
    assert!(matches!(
        inbox.post(&library(), b"{}", "here", NOW),
        Err(InboxRefusal::NotARequest(_))
    ));
    // A byte changed after signing.
    let mut raw = request(&library(), &key("phone"), NOW);
    let at = raw.len() / 2;
    raw[at] ^= 1;
    assert!(inbox.post(&library(), &raw, "here", NOW).is_err());
    assert!(inbox.entries().is_empty());
}

#[test]
fn refuses_another_library_an_agent_an_ended_request_and_one_from_the_future() {
    let mut inbox = Inbox::parse(None).expect("empty inbox");
    let other = digest(b"another library");
    let sk = key("phone");
    assert_eq!(
        inbox.post(&library(), &request(&other, &sk, NOW), "here", NOW),
        Err(InboxRefusal::OtherLibrary)
    );
    assert_eq!(
        inbox.post(
            &library(),
            &request_signed(&library(), &sk, &sk, "agent", NOW),
            "here",
            NOW
        ),
        Err(InboxRefusal::NotADevice)
    );
    assert!(inbox
        .post(
            &library(),
            &request_signed(&library(), &sk, &sk, "app", NOW - 7 * DAY),
            "here",
            NOW
        )
        .is_err_and(|e| e == InboxRefusal::Ended));
    assert_eq!(
        inbox.post(&library(), &request(&library(), &sk, NOW - 7 * DAY), "here", NOW),
        Err(InboxRefusal::Ended)
    );
    assert_eq!(
        inbox.post(
            &library(),
            &request(&library(), &sk, NOW + INBOX_CLOCK_SKEW_MS + 60_000),
            "here",
            NOW
        ),
        Err(InboxRefusal::FromTheFuture)
    );
    assert_eq!(
        inbox.post(&library(), &vec![b' '; INBOX_REQUEST_BYTES + 1], "here", NOW),
        Err(InboxRefusal::TooLarge)
    );
    assert!(inbox.entries().is_empty());
}

#[test]
fn a_decline_stays_until_a_newer_request_of_the_same_key() {
    let mut inbox = Inbox::parse(None).expect("empty inbox");
    let sk = key("phone");
    let id = crate::v05::ids::key_id(&point(&sk));
    let first = request(&library(), &sk, NOW - 5000);
    inbox.post(&library(), &first, "here", NOW).expect("post request");
    assert_eq!(
        inbox
            .decline(&id, NOW + 1)
            .expect("decline request")
            .declined_ms,
        Some(NOW + 1)
    );
    // Declining again keeps the first date.
    assert_eq!(
        inbox
            .decline(&id, NOW + 9)
            .expect("decline request")
            .declined_ms,
        Some(NOW + 1)
    );
    assert_eq!(inbox.waiting(NOW + 10).count(), 0);
    assert_eq!(
        inbox.entry(&id, NOW + 10).expect("inbox entry").status()["state"],
        "declined"
    );
    // The same request sent again (by anyone) takes nothing back.
    assert_eq!(inbox.post(&library(), &first, "here", NOW + 20), Ok(Posted::Same));
    assert_eq!(
        inbox.entry(&id, NOW + 20).expect("inbox entry").declined_ms,
        Some(NOW + 1)
    );
    // An older request of the same key cannot replace it either.
    let older = request(&library(), &sk, NOW - 9000);
    assert_eq!(
        inbox.post(&library(), &older, "here", NOW + 30),
        Err(InboxRefusal::Stale)
    );
    // Ask Again: a newer request of the same key waits again.
    let again = request(&library(), &sk, NOW + 40);
    assert_eq!(
        inbox.post(&library(), &again, "here", NOW + 50),
        Ok(Posted::Replaced)
    );
    assert_eq!(
        inbox.entry(&id, NOW + 50).expect("inbox entry").declined_ms,
        None
    );
    assert_eq!(inbox.waiting(NOW + 50).count(), 1);
    assert_eq!(
        inbox.decline("0".repeat(32).as_str(), NOW),
        Err(InboxRefusal::NotFound)
    );
}

#[test]
fn entries_end_with_their_request_declined_or_not() {
    let mut inbox = Inbox::parse(None).expect("empty inbox");
    let a = key("a");
    let b = key("b");
    inbox
        .post(&library(), &request(&library(), &a, NOW), "here", NOW)
        .expect("post request");
    inbox
        .post(&library(), &request(&library(), &b, NOW), "here", NOW)
        .expect("post request");
    inbox
        .decline(&crate::v05::ids::key_id(&point(&b)), NOW)
        .expect("decline request");
    let end = NOW + 7 * DAY;
    assert!(inbox
        .entry(&crate::v05::ids::key_id(&point(&a)), end - 1)
        .is_some());
    assert!(inbox
        .entry(&crate::v05::ids::key_id(&point(&a)), end)
        .is_none());
    assert!(inbox.prune(end));
    assert!(inbox.entries().is_empty());
}

#[test]
fn the_inbox_is_capped_in_entries_and_posts_per_hour() {
    let mut inbox = Inbox::parse(None).expect("empty inbox");
    // Everyone has one: a new caller waits until the oldest has been there a while.
    let ask = |inbox: &mut Inbox, i: usize, at: i64| {
        let raw = request(&library(), &key(&format!("d{i}")), NOW);
        inbox.post(&library(), &raw, &format!("192.0.2.{i}"), at)
    };
    for i in 0..INBOX_ENTRIES {
        assert_eq!(ask(&mut inbox, i, NOW), Ok(Posted::New));
    }
    assert_eq!(ask(&mut inbox, INBOX_ENTRIES, NOW + 1), Err(InboxRefusal::Full));
    assert_eq!(ask(&mut inbox, INBOX_ENTRIES, NOW + INBOX_KEPT_MS), Ok(Posted::New));
    assert_eq!(inbox.entries().len(), INBOX_ENTRIES);
    // Room in the inbox, but the hour's new requests are spent.
    let mut inbox = Inbox::parse(None).expect("empty inbox");
    for i in 0..INBOX_POSTS_PER_HOUR {
        let sk = key(&format!("e{i}"));
        inbox
            .post(&library(), &request(&library(), &sk, NOW), "here", NOW)
            .expect("post request");
        inbox.forget(|_| true);
    }
    let late = inbox.post(
        &library(),
        &request(&library(), &key("late"), NOW),
        "here",
        NOW + 1000,
    );
    assert!(matches!(late, Err(InboxRefusal::TooMany { retry_after_ms }) if retry_after_ms > 0));
    assert_eq!(
        inbox.post(
            &library(),
            &request(&library(), &key("late"), NOW),
            "here",
            NOW + HOUR_MS + 1
        ),
        Ok(Posted::New)
    );
}

#[test]
fn a_meeting_is_answered_once_then_takes_one_request_for_that_library() {
    let mut meetings = Meetings::parse(None).expect("empty meeting list");
    let id = meeting_id("K7Q4-MP2X").expect("meeting code");
    assert_eq!(meeting_id("k7q4mp2x"), Some(id.clone()));
    assert_eq!(meeting_id("K7Q4"), None);
    meetings.open(&id, "iPhone", "here", NOW).expect("open meeting");
    assert_eq!(
        meetings
            .open(&id, "iPhone", "here", NOW)
            .expect_err("meeting already open"),
        InboxRefusal::Taken
    );
    let sk = key("phone");
    // No answer yet: no request.
    assert_eq!(
        meetings
            .deliver(&id, &request(&library(), &sk, NOW), NOW)
            .expect_err("no answer to receive the request"),
        InboxRefusal::NotAnswered
    );
    // An address no reader takes answers nothing, and the meeting is still open.
    for bad in ["https://home.example:443/x", "https://home.example:0", "https://HOME.example", "https://home.example/%2e", "http://home.example"] {
        let refused = meetings.answer(&id, &library(), bad, "iPad", NOW + 1).expect_err(bad);
        assert!(matches!(refused, InboxRefusal::Malformed(_)), "{bad}: {refused:?}");
    }
    meetings
        .answer(
            &id,
            &library(),
            "https://home.example:8443/v1/libraries/x",
            "iPad",
            NOW + 1,
        )
        .expect("answer meeting");
    // The first answer is the only one.
    assert_eq!(
        meetings
            .answer(
                &id,
                &digest(b"another library"),
                "https://evil.example",
                "iPad",
                NOW + 2
            )
            .expect_err("meeting already answered"),
        InboxRefusal::Taken
    );
    assert!(meetings
        .answer(&id, &library(), "http://plain.example", "iPad", NOW)
        .is_err());
    // A request for another library than the answer is refused.
    assert_eq!(
        meetings
            .deliver(&id, &request(&digest(b"another library"), &sk, NOW), NOW)
            .expect_err("wrong library"),
        InboxRefusal::NotAnswered
    );
    let raw = request(&library(), &sk, NOW);
    meetings.deliver(&id, &raw, NOW + 3).expect("deliver reply");
    meetings.deliver(&id, &raw, NOW + 4).expect("deliver reply");
    assert_eq!(
        meetings
            .deliver(&id, &request(&library(), &key("other"), NOW), NOW)
            .expect_err("request already delivered"),
        InboxRefusal::Taken
    );
    let stored = Meetings::parse(Some(&meetings.to_json())).expect("restore meetings");
    assert_eq!(
        stored.get(&id, NOW).expect("saved meeting").view()["answer"]["from"],
        "iPad"
    );
    // Ten minutes later it is gone.
    assert!(stored.get(&id, NOW + MEETING_LIFETIME_MS).is_none());
    meetings.close(&id);
    assert!(meetings.get(&id, NOW).is_none());
}

#[test]
fn the_meeting_place_is_bounded() {
    let mut meetings = Meetings::parse(None).expect("empty meeting list");
    assert!(meetings.open("not hex", "iPhone", "here", NOW).is_err());
    assert!(meetings.open(&digest(b"x"), "", "here", NOW).is_err());
    assert!(meetings.open(&digest(b"x"), &"a".repeat(201), "here", NOW).is_err());
    for i in 0..MEETINGS_PER_MINUTE {
        meetings
            .open(&digest(format!("m{i}").as_bytes()), "iPhone", "here", NOW)
            .expect("open meeting");
    }
    assert!(matches!(
        meetings.open(&digest(b"one more"), "iPhone", "here", NOW),
        Err(InboxRefusal::TooMany { .. })
    ));
    meetings
        .open(&digest(b"one more"), "iPhone", "here", NOW + MINUTE_MS + 1)
        .expect("open meeting");
}

#[test]
fn one_caller_cannot_keep_the_others_out() {
    let lib = library();
    let mut inbox = Inbox::parse(None).expect("empty inbox");
    // One address fills the inbox, over a little more than an hour.
    for i in 0..INBOX_ENTRIES {
        let raw = request(&lib, &key(&format!("flood{i}")), NOW);
        inbox.post(&lib, &raw, "flood", NOW + i as i64 * 3 * 60_000).expect("post request");
    }
    let now = NOW + 2 * HOUR_MS;
    let phone = key("phone");
    assert_eq!(inbox.post(&lib, &request(&lib, &phone, now), "home", now), Ok(Posted::New));
    // It goes on, and only takes its own places from then on.
    for i in 0..INBOX_POSTS_PER_HOUR {
        let raw = request(&lib, &key(&format!("more{i}")), now);
        let at = now + i as i64 * 60_000;
        let _ = inbox.post(&lib, &raw, "flood", at);
    }
    let late = now + HOUR_MS / 2;
    let id = crate::v05::ids::key_id(&point(&phone));
    assert_eq!(inbox.entry(&id, late).expect("still waiting").status()["state"], "waiting");
    assert!(inbox.entries().len() <= INBOX_ENTRIES);

    let mut meetings = Meetings::parse(None).expect("empty meeting list");
    let code = |s: String| digest(s.as_bytes());
    let mut refused = 0;
    for minute in 0..9 {
        for i in 0..500 {
            let at = NOW + minute * (MINUTE_MS + 1);
            let by = format!("flood{}", i % 7);
            refused += usize::from(meetings.open(&code(format!("{minute}-{i}")), "x", &by, at).is_err());
        }
    }
    assert!(refused > 0);
    let at = NOW + 9 * (MINUTE_MS + 1);
    let mine = code("mine".into());
    meetings.open(&mine, "iPhone", "home", at).expect("open meeting");
    for i in 0..500 {
        let _ = meetings.open(&code(format!("last-{i}")), "x", &format!("flood{}", i % 7), at);
    }
    assert!(meetings.get(&mine, at).is_some());
}

#[test]
fn one_customer_with_many_networks_counts_once_when_there_is_no_room() {
    let lib = library();
    let mut inbox = Inbox::parse(None).expect("empty inbox");
    // Every other one from the same IPv4 /24.
    let net = |i: usize| match i % 2 {
        0 => format!("2001:0db8:0001:{i:04x}::/64"),
        _ => format!("203.0.113.{}", i % 256),
    };
    for i in 0..40 {
        let raw = request(&lib, &key(&format!("flood{i}")), NOW);
        let _ = inbox.post(&lib, &raw, &net(i), NOW + i as i64);
    }
    let phone = key("phone");
    let raw = request(&lib, &phone, NOW);
    assert_eq!(inbox.post(&lib, &raw, "2001:0db8:0002:0000::/64", NOW + 100), Ok(Posted::New));
    for i in 40..80 {
        let raw = request(&lib, &key(&format!("flood{i}")), NOW);
        let _ = inbox.post(&lib, &raw, &net(i), NOW + 100 + i as i64);
    }
    let id = crate::v05::ids::key_id(&point(&phone));
    assert!(inbox.entry(&id, NOW + 200).is_some(), "and the phone keeps its place");

    let mut meetings = Meetings::parse(None).expect("empty meeting list");
    let code = |s: String| digest(s.as_bytes());
    for i in 0..MEETINGS + 40 {
        let _ = meetings.open(&code(format!("m{i}")), "x", &net(i), NOW + i as i64);
    }
    let mine = code("mine".into());
    meetings.open(&mine, "iPhone", "198.51.100.1", NOW + 2_000).expect("open meeting");
    for i in 0..40 {
        let _ = meetings.open(&code(format!("n{i}")), "x", &net(i + 2_000), NOW + 2_001);
    }
    assert!(meetings.get(&mine, NOW + 2_002).is_some());
}

#[test]
fn asking_again_does_not_make_a_request_younger() {
    let lib = library();
    let mut inbox = Inbox::parse(None).expect("empty inbox");
    for i in 0..INBOX_ENTRIES {
        let raw = request(&lib, &key(&format!("old{i}")), NOW);
        inbox.post(&lib, &raw, &format!("by{i}"), NOW).expect("post request");
    }
    let again = NOW + INBOX_KEPT_MS - 60_000;
    for i in 0..INBOX_ENTRIES {
        let raw = request(&lib, &key(&format!("old{i}")), again);
        assert_eq!(inbox.post(&lib, &raw, &format!("by{i}"), again), Ok(Posted::Replaced));
    }
    let late = NOW + INBOX_KEPT_MS;
    let raw = request(&lib, &key("phone"), late);
    assert_eq!(inbox.post(&lib, &raw, "home", late), Ok(Posted::New));
}
