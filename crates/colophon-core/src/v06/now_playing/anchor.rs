//! The anchor and presence values of `listening.podcasts/now-playing` (§S12) and their strict,
//! canonical coding.
use super::json::{self, Value};
use super::{MAXIMUM_BYTES, MAXIMUM_INTEGER};

/// Why bytes are not an anchor or a presence value, or why a value cannot be made. The checks
/// run in the order of [`CodingError::ORDER`]; the first that fails is the verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CodingError {
    /// More than `maxPayload` bytes (judged before parsing).
    TooLarge,
    /// Not one JSON value in UTF-8, a lone surrogate escape, nesting beyond 64, or anything after
    /// the value.
    Syntax,
    /// A member name repeats, at any depth.
    DuplicateField,
    /// The value is not an object.
    NotObject,
    /// A field outside the closed set.
    UnknownField,
    /// A required field is absent.
    MissingField,
    /// A field of the wrong type (an integer with a fraction or an exponent included).
    WrongType,
    /// An integer outside 0 … 2^53 − 1.
    OutOfRange,
    /// Text that breaks the §S12 text rule.
    BadText,
    /// Valid values, but not their canonical bytes.
    NotCanonical,
}
impl CodingError {
    /// Every verdict, in the order the checks run (the vector file's `rules.errorOrder`).
    pub const ORDER: [CodingError; 10] = [
        CodingError::TooLarge,
        CodingError::Syntax,
        CodingError::DuplicateField,
        CodingError::NotObject,
        CodingError::UnknownField,
        CodingError::MissingField,
        CodingError::WrongType,
        CodingError::OutOfRange,
        CodingError::BadText,
        CodingError::NotCanonical,
    ];
    /// The stable code (`tooLarge`, `syntax`, …), as in the vector file.
    pub fn code(self) -> &'static str {
        match self {
            CodingError::TooLarge => "tooLarge",
            CodingError::Syntax => "syntax",
            CodingError::DuplicateField => "duplicateField",
            CodingError::NotObject => "notObject",
            CodingError::UnknownField => "unknownField",
            CodingError::MissingField => "missingField",
            CodingError::WrongType => "wrongType",
            CodingError::OutOfRange => "outOfRange",
            CodingError::BadText => "badText",
            CodingError::NotCanonical => "notCanonical",
        }
    }
}
impl std::fmt::Display for CodingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for CodingError {}

/// Unicode `White_Space`, spelled out so every language applies the same set (§S12).
fn white_space(c: char) -> bool {
    matches!(
        c as u32,
        0x09..=0x0d | 0x20 | 0x85 | 0xa0 | 0x1680 | 0x2000..=0x200a | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000
    )
}
/// A `Cc` control character: U+0000–U+001F and U+007F–U+009F.
fn control(c: char) -> bool {
    matches!(c as u32, 0x00..=0x1f | 0x7f..=0x9f)
}

/// The §S12 text rule: 1 … 1,024 bytes of UTF-8, not only `White_Space`, no control character.
pub fn valid_text(s: &str) -> bool {
    (1..=1_024).contains(&s.len()) && !s.chars().any(control) && !s.chars().all(white_space)
}

/// The cell's anchor (§S12): where playback was, on the publisher's clock. Every value is valid
/// by construction; [`Anchor::encode`] gives its canonical bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Anchor {
    at: u64,
    episode: String,
    playing: bool,
    position_ms: u64,
    rate_permille: u64,
    show: String,
}

/// The six fields of an anchor, in canonical order.
pub const ANCHOR_FIELDS: [&str; 6] = ["at", "episode", "playing", "positionMs", "ratePermille", "show"];
/// The two fields of a presence value, in canonical order.
pub const PRESENCE_FIELDS: [&str; 2] = ["label", "playing"];

impl Anchor {
    /// An anchor from its values: `OutOfRange` for an integer above 2^53 − 1, `BadText` for an ID
    /// that breaks the text rule.
    pub fn new(
        episode: &str,
        show: &str,
        position_ms: u64,
        rate_permille: u64,
        playing: bool,
        at: u64,
    ) -> Result<Self, CodingError> {
        if [at, position_ms, rate_permille].iter().any(|v| *v > MAXIMUM_INTEGER) {
            return Err(CodingError::OutOfRange);
        }
        if !valid_text(episode) || !valid_text(show) {
            return Err(CodingError::BadText);
        }
        Ok(Self {
            at,
            episode: episode.to_owned(),
            playing,
            position_ms,
            rate_permille,
            show: show.to_owned(),
        })
    }
    /// The publisher's clock (§S7), ms, when `position_ms` was true.
    pub fn at(&self) -> u64 {
        self.at
    }
    /// The episode's ID.
    pub fn episode(&self) -> &str {
        &self.episode
    }
    /// The show's ID.
    pub fn show(&self) -> &str {
        &self.show
    }
    /// Whether audio was playing at `at`.
    pub fn playing(&self) -> bool {
        self.playing
    }
    /// The position, ms, at `at`.
    pub fn position_ms(&self) -> u64 {
        self.position_ms
    }
    /// The rate in thousandths (1,000 is normal speed, 0 does not move).
    pub fn rate_permille(&self) -> u64 {
        self.rate_permille
    }

    /// The same anchor at another position and clock (both clamped to 2^53 − 1).
    pub fn at_position(&self, position_ms: u64, at: u64) -> Self {
        Self {
            position_ms: position_ms.min(MAXIMUM_INTEGER),
            at: at.min(MAXIMUM_INTEGER),
            ..self.clone()
        }
    }
    /// The same anchor with `playing` set.
    pub fn with_playing(&self, playing: bool) -> Self {
        Self {
            playing,
            ..self.clone()
        }
    }

    /// The canonical text (0.5 §2.1).
    pub fn text(&self) -> String {
        let mut s = String::with_capacity(96 + self.episode.len() + self.show.len());
        s.push_str("{\"at\":");
        s.push_str(&self.at.to_string());
        s.push_str(",\"episode\":");
        json::quoted(&self.episode, &mut s);
        s.push_str(",\"playing\":");
        s.push_str(if self.playing { "true" } else { "false" });
        s.push_str(",\"positionMs\":");
        s.push_str(&self.position_ms.to_string());
        s.push_str(",\"ratePermille\":");
        s.push_str(&self.rate_permille.to_string());
        s.push_str(",\"show\":");
        json::quoted(&self.show, &mut s);
        s.push('}');
        s
    }
    /// The canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        self.text().into_bytes()
    }

    /// Read an anchor from exactly its canonical bytes; anything else is the first failing check.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodingError> {
        let object = strict_object(bytes, &ANCHOR_FIELDS)?;
        let get = |k: &str| object.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        // Types, in canonical order.
        for k in ANCHOR_FIELDS {
            let ok = match (k, get(k)) {
                ("at" | "positionMs" | "ratePermille", Some(Value::Number(t))) => {
                    json::is_integer_token(t)
                }
                ("episode" | "show", Some(Value::String(_))) => true,
                ("playing", Some(Value::Bool(_))) => true,
                _ => false,
            };
            if !ok {
                return Err(CodingError::WrongType);
            }
        }
        // Ranges.
        let integer = |k: &str| match get(k) {
            Some(Value::Number(t)) => json::small_integer(t).ok_or(CodingError::OutOfRange),
            _ => Err(CodingError::WrongType),
        };
        let at = integer("at")?;
        let position_ms = integer("positionMs")?;
        let rate_permille = integer("ratePermille")?;
        // Text.
        let text = |k: &str| match get(k) {
            Some(Value::String(s)) if valid_text(s) => Ok(s.clone()),
            Some(Value::String(_)) => Err(CodingError::BadText),
            _ => Err(CodingError::WrongType),
        };
        let episode = text("episode")?;
        let show = text("show")?;
        let playing = matches!(get("playing"), Some(Value::Bool(true)));
        let anchor = Anchor::new(&episode, &show, position_ms, rate_permille, playing, at)?;
        if anchor.encode() != bytes {
            return Err(CodingError::NotCanonical);
        }
        Ok(anchor)
    }
}

/// A member's presence in the cell (§S12): `{"label":…,"playing":…}`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Presence {
    label: String,
    playing: bool,
}
impl Presence {
    /// A presence value: `BadText` for a label that breaks the text rule.
    pub fn new(label: &str, playing: bool) -> Result<Self, CodingError> {
        if !valid_text(label) {
            return Err(CodingError::BadText);
        }
        Ok(Self {
            label: label.to_owned(),
            playing,
        })
    }
    /// The member's label.
    pub fn label(&self) -> &str {
        &self.label
    }
    /// Whether the member plays as holder.
    pub fn playing(&self) -> bool {
        self.playing
    }
    /// The canonical text.
    pub fn text(&self) -> String {
        let mut s = String::from("{\"label\":");
        json::quoted(&self.label, &mut s);
        s.push_str(",\"playing\":");
        s.push_str(if self.playing { "true" } else { "false" });
        s.push('}');
        s
    }
    /// The canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        self.text().into_bytes()
    }
    /// Read a presence value from exactly its canonical bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodingError> {
        let object = strict_object(bytes, &PRESENCE_FIELDS)?;
        let get = |k: &str| object.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        let (label, playing) = match (get("label"), get("playing")) {
            (Some(Value::String(l)), Some(Value::Bool(p))) => (l.clone(), *p),
            _ => return Err(CodingError::WrongType),
        };
        let p = Presence::new(&label, playing)?;
        if p.encode() != bytes {
            return Err(CodingError::NotCanonical);
        }
        Ok(p)
    }
}

/// The members of one flat object after the size, syntax, duplicate, object and field-set
/// checks, in that order.
fn strict_object(bytes: &[u8], fields: &[&str]) -> Result<Vec<(String, Value)>, CodingError> {
    if bytes.len() > MAXIMUM_BYTES {
        return Err(CodingError::TooLarge);
    }
    let value = json::parse(bytes).map_err(|f| match f {
        json::Failure::Syntax => CodingError::Syntax,
        json::Failure::Duplicate => CodingError::DuplicateField,
    })?;
    let Value::Object(members) = value else {
        return Err(CodingError::NotObject);
    };
    if members.iter().any(|(k, _)| !fields.contains(&k.as_str())) {
        return Err(CodingError::UnknownField);
    }
    if fields.iter().any(|f| !members.iter().any(|(k, _)| k == f)) {
        return Err(CodingError::MissingField);
    }
    Ok(members)
}
