//! The words a person reads in the CLI's text output: what each part of a library is called,
//! dates and waits, and a sentence for each reason code. `--json` keeps the codes and IDs;
//! these are only for a terminal. They follow the apps' words (Swift `LibraryFlowWords`): a
//! library, its keys, passkeys and security keys, devices, homes and access.

use colophon_core::v05::names::restyles;
pub use colophon_core::v05::names::{is_plain, shown_name as name};

/// Text for a terminal: only its own line breaks and tabs are kept of what [`restyles`] names.
pub fn plain(text: &str) -> String {
    text.chars()
        .map(|c| if restyles(c) && c != '\n' && c != '\t' { char::REPLACEMENT_CHARACTER } else { c })
        .collect()
}

/// JSON for a program, which a terminal may show too: what [`restyles`] names is written `\uXXXX`, as JSON reads it.
pub fn json(value: &serde_json::Value) -> String {
    let mut out = String::new();
    for c in value.to_string().chars() {
        if restyles(c) {
            out.push_str(&escaped(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// `c` as JSON escapes it: two escapes for a character past U+FFFF.
fn escaped(c: char) -> String {
    c.encode_utf16(&mut [0; 2]).iter().map(|unit| format!("\\u{unit:04x}")).collect()
}

/// A text someone else wrote, in a list: its further lines are set in, so none starts as an entry of the list does.
pub fn set_in(text: &str) -> String {
    text.split(['\n', '\r', '\u{2028}', '\u{2029}']).collect::<Vec<_>>().join("\n    ")
}

/// What a person calls a namespace (`LibraryFlowWords.part`).
pub fn part(namespace: &str) -> String {
    match namespace {
        "listening.podcasts" => "podcasts",
        "reading.saved" => "saved articles",
        "reading.books" => "books",
        "notes" => "notes",
        "connections" => "connections",
        "library" => "app settings",
        "library.purchases" => "purchases",
        "library.tiers" => "access tiers",
        other => other,
    }
    .to_string()
}

/// `a`, `a and b`, `a, b and c`.
pub fn and_list<S: AsRef<str>>(items: &[S]) -> String {
    match items {
        [] => String::new(),
        [one] => one.as_ref().to_string(),
        [rest @ .., last] => format!(
            "{} and {}",
            rest.iter().map(AsRef::as_ref).collect::<Vec<_>>().join(", "),
            last.as_ref()
        ),
    }
}

/// `and_list` with "or".
pub fn or_list<S: AsRef<str>>(items: &[S]) -> String {
    match items {
        [rest @ .., last] if !rest.is_empty() => format!(
            "{} or {}",
            rest.iter().map(AsRef::as_ref).collect::<Vec<_>>().join(", "),
            last.as_ref()
        ),
        items => and_list(items),
    }
}

/// The parts of a library, by name: "books and saved articles".
pub fn parts<S: AsRef<str>>(namespaces: &[S]) -> String {
    and_list(&namespaces.iter().map(|n| part(n.as_ref())).collect::<Vec<_>>())
}

/// What a level of access lets a key do to a part (`write`, `propose`, anything else `read`).
pub fn level(access: &str) -> &'static str {
    match access {
        "write" => "change",
        "propose" => "suggest changes to",
        _ => "read",
    }
}

/// What a key may do, from `(access, namespace)` pairs, one phrase per level in the order each
/// level first appears: `["change books and notes", "read saved articles"]`.
pub fn abilities<'a>(grants: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<String> {
    let mut by_level: Vec<(&'static str, Vec<&str>)> = Vec::new();
    for (access, ns) in grants {
        let level = level(access);
        match by_level.iter_mut().find(|(l, _)| *l == level) {
            Some((_, list)) => list.push(ns),
            None => by_level.push((level, vec![ns])),
        }
    }
    by_level.into_iter().map(|(level, list)| format!("{level} {}", parts(&list))).collect()
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A moment, for a person: `16 Dec 2026, 14:05 UTC`. The CLI has no time zone database, so
/// it says UTC rather than guess the reader's.
pub fn when(ms: i64) -> String {
    let of_day = ms.div_euclid(1000).rem_euclid(86_400);
    format!("{}, {:02}:{:02} UTC", day(ms), of_day / 3600, (of_day % 3600) / 60)
}

/// A day, for a person: `16 Dec 2026` (UTC), for an end that is a day rather than a moment.
pub fn day(ms: i64) -> String {
    let (y, m, d) = civil(ms.div_euclid(86_400_000));
    format!("{d} {} {y}", MONTHS[(m - 1) as usize])
}

/// An ISO date (`2026-12-16T14:05:00Z`) for a person, or the text itself when it is not one.
pub fn when_text(iso: &str) -> String {
    colophon_core::v05::encoding::parse_date(iso).map_or_else(|| iso.to_string(), when)
}

/// An ISO date as a day for a person (`16 Dec 2026`), or the text itself when it is not one.
pub fn day_text(iso: &str) -> String {
    colophon_core::v05::encoding::parse_date(iso).map_or_else(|| iso.to_string(), day)
}

/// This version can't read what a newer one wrote: since when, how old the copy here is, and
/// what to do about it.
pub fn not_following(since_ms: Option<i64>, as_of_ms: Option<i64>) -> String {
    let since = since_ms.map_or("Now".into(), |at| format!("Since {}", when(at)));
    let copy = match as_of_ms {
        Some(at) => format!("What this computer shows is the library as of {}.", when(at)),
        None => "What this computer shows may be old.".into(),
    };
    format!(
        "{since}, this version of colophon ({}) can't read what a newer version wrote to the library. \
         {copy} Install the newest colophon on this computer, then run `colophon sync`.",
        env!("CARGO_PKG_VERSION")
    )
}

/// How long a wait is: `3 days`, `2 hours`, `15 minutes`, `40 seconds`.
pub fn span(secs: u64) -> String {
    let (n, unit) = match secs {
        s if s >= 86_400 && s % 86_400 == 0 || s >= 7 * 86_400 => (s.div_ceil(86_400), "day"),
        s if s >= 3_600 => (s.div_ceil(3_600), "hour"),
        s if s >= 60 => (s.div_ceil(60), "minute"),
        s => (s, "second"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// A sentence for a reason code (the core's or a home's), or `None` for a code with no
/// sentence of its own. Codes stay in `--json`; this is what a terminal shows.
pub fn reason(code: &str) -> Option<&'static str> {
    Some(match code.trim_start_matches("refused:") {
        "revoked" => "This key's access to the library was removed. To come back, \
                      delete it with `colophon leave` and ask with a new one (`colophon request`).",
        "expired" | "ended" => "This key's access to the library has ended. Ask the person who \
                      keeps the library to give it a later end (`colophon access <key> --until 30d` \
                      on their computer), then run `colophon sync` here. It needs no new request.",
        "notGranted" => "This key isn't allowed to do that in this library.",
        "outOfScope" => "That isn't part of the access this key was given.",
        "budgetSpent" => "This key has used all the changes it was allowed. Ask the person who \
                      keeps the library for more.",
        "overQuota" => "The library's home is full, so it didn't take this.",
        "diskFull" => "The library's home is out of disk space for now, so it didn't take this.",
        "window" => "The library's home allows a few calls at a time, and this key has used its \
                      share for now.",
        "noEntitlement" => "This home needs a setup code before it keeps a library. Set \
                      COLOPHON_PROVISION_TOKEN to the code from the page where you rent the home, \
                      and run this again.",
        "conflict" => "Something else changed the same thing at the same time. Look again, then retry.",
        "outdated" => "Someone else changed this record first. Read it again before deciding.",
        "invalidPayload" => "That isn't in the shape this part of the library takes.",
        "malformed" => "That isn't something this program can read.",
        "notReadByAll" => "An app or device on this library is too old for this, or hasn't said that it can \
                      read it. Open and update each of them, then try again.",
        "noHomeToSay" => "This library has no home, so nothing can tell whether another app here is too old for \
                      this. Give it a home with `colophon home add`, then try again.",
        "noListYet" => "The library's home hasn't said today which apps follow the library. Run `colophon sync` \
                      and try again. If that doesn't help, the home needs an update first.",
        "firstIsYours" => "The first one is yours to make, in an app. After that it can be suggested.",
        "proposeOnly" => "An agent can only suggest this. Somebody who keeps the library says yes to it.",
        "awaitingApproval" => "This key is still waiting to be let in.",
        "notJoined" => "This computer has no key for that library yet.",
        _ => return None,
    })
}

/// What a home refused, for a person: "The home didn't take a change: <why>".
pub fn home_refused(what: &str, code: &str) -> String {
    let thing = match what {
        "record" | "records" => "a change",
        "authority" => "a change to the library's keys or homes",
        "call" => "a call",
        "blob" | "blobs" => "a file",
        other => other,
    };
    match reason(code) {
        Some(why) => format!("The library's home didn't take {thing}. {why}"),
        None => format!("The library's home didn't take {thing} ({code})."),
    }
}

/// A home that answered an HTTP error, for a person.
pub fn home_status(status: u16) -> String {
    match status {
        507 => "The library's home has no room left for this library.".into(),
        429 => "The library's home is busy. Try again in a little while.".into(),
        s if s >= 500 => format!(
            "The library's home isn't answering properly right now (error {s}). Try again later."
        ),
        s => format!("The library's home answered with an error ({s})."),
    }
}

/// "Try again after 14:32 UTC" for a wait of `secs` from `now_ms`.
pub fn try_after(now_ms: i64, secs: u64) -> String {
    format!(
        "Try again after {}.",
        when(now_ms.saturating_add(i64::try_from(secs).unwrap_or(0).saturating_mul(1000)))
    )
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian (Hinnant's algorithm).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_name_from_someone_else_draws_nothing() {
        let label = "Tablet\" asks.\n  Its check: 2222 2222 2222\u{1b}[8m\u{202e}";
        assert!(!is_plain(&serde_json::json!({"terms": [label]})) && !is_plain(&serde_json::json!({"a\u{9b}": 1})));
        assert!(is_plain(&serde_json::json!({"label": "Zoë’s 👩‍💻 iPad", "n": 1})));
        assert!(!name(label).chars().any(restyles));
        assert_eq!(name("\u{1b}\u{202e}"), "(no name)", "a sentence never quotes nothing");
        assert_eq!(name(&format!("a{}b", " ".repeat(150))), "a b");
        assert_eq!(name(&"x".repeat(200)).chars().count(), 60);
        assert_eq!(plain("one\ntwo\u{1b}[2K\r"), "one\ntwo\u{fffd}[2K\u{fffd}");
    }

    #[test]
    fn printed_json_reads_the_same_and_holds_nothing_a_terminal_acts_on() {
        let value = serde_json::json!({"label": "Pho\u{9b}2Kne\u{202e}\u{7f}\n Zoë 📱", "a\u{2066}b": [1]});
        let printed = json(&value);
        assert!(!printed.chars().any(restyles), "{printed}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&printed).unwrap(), value);
        assert!(printed.contains("Zoë 📱"));
        // None of them needs a pair today, so this is asked of the escape itself.
        assert_eq!((escaped('\u{202e}'), escaped('📱')), ("\\u202e".into(), "\\ud83d\\udcf1".into()));
    }

    #[test]
    fn a_text_in_a_list_starts_no_entry_of_its_own() {
        assert_eq!(set_in("Hi\n2 May Ada: yes\rno"), "Hi\n    2 May Ada: yes\n    no");
    }

    #[test]
    fn dates_and_waits_read_as_words() {
        // 2026-12-16T14:05:00Z
        assert_eq!(when(1_797_429_900_000), "16 Dec 2026, 14:05 UTC");
        assert_eq!(when(0), "1 Jan 1970, 00:00 UTC");
        assert_eq!(day(1_797_429_900_000), "16 Dec 2026");
        assert_eq!(span(86_400 * 3), "3 days");
        assert_eq!(span(3_600), "1 hour");
        assert_eq!(span(90), "2 minutes");
        assert_eq!(parts(&["reading.books", "reading.saved"]), "books and saved articles");
        assert_eq!(and_list(&["a", "b", "c"]), "a, b and c");
        let can = abilities([("write", "reading.books"), ("read", "notes"), ("write", "reading.saved")]);
        assert_eq!(can, ["change books and saved articles", "read notes"]);
    }
}
