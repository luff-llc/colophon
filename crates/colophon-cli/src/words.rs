//! The words a person reads in the CLI's text output: what each part of a library is called,
//! dates and waits, and a sentence for each reason code. `--json` keeps the codes and IDs;
//! these are only for a terminal. They follow the apps' words (Swift `LibraryFlowWords`): a
//! library, its keys, passkeys and security keys, devices, homes and access.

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

/// The parts of a library, by name: "books and saved articles".
pub fn parts<S: AsRef<str>>(namespaces: &[S]) -> String {
    and_list(&namespaces.iter().map(|n| part(n.as_ref())).collect::<Vec<_>>())
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A moment, for a person: `16 Dec 2026, 14:05 UTC`. The CLI has no time zone database, so
/// it says UTC rather than guess the reader's.
pub fn when(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let of_day = secs.rem_euclid(86_400);
    let (y, m, d) = civil(days);
    format!(
        "{d} {} {y}, {:02}:{:02} UTC",
        MONTHS[(m - 1) as usize],
        of_day / 3600,
        (of_day % 3600) / 60
    )
}

/// An ISO date (`2026-12-16T14:05:00Z`) for a person, or the text itself when it is not one.
pub fn when_text(iso: &str) -> String {
    colophon_core::v05::encoding::parse_date(iso).map_or_else(|| iso.to_string(), when)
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
mod tests {
    use super::*;

    #[test]
    fn dates_and_waits_read_as_words() {
        // 2026-12-16T14:05:00Z
        assert_eq!(when(1_797_429_900_000), "16 Dec 2026, 14:05 UTC");
        assert_eq!(when(0), "1 Jan 1970, 00:00 UTC");
        assert_eq!(span(86_400 * 3), "3 days");
        assert_eq!(span(3_600), "1 hour");
        assert_eq!(span(90), "2 minutes");
        assert_eq!(parts(&["reading.books", "reading.saved"]), "books and saved articles");
        assert_eq!(and_list(&["a", "b", "c"]), "a, b and c");
    }
}
