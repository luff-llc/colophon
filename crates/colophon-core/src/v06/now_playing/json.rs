//! The strict JSON reader behind the `now-playing` payloads (§S12, 0.5 §2.3).
//!
//! It reads the whole RFC 8259 grammar so that every input gets one well-defined verdict. It
//! refuses what 0.5 §2.3 refuses (a lone surrogate escape, nesting deeper than 64, anything after
//! the value, bytes that are not UTF-8), and it keeps each number as the token written, so that
//! integers are judged exactly. A duplicate member name at any depth is reported only when the
//! whole input is otherwise well formed: §S12 judges syntax over the whole input first.

/// A parsed value. Numbers keep their token as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Object(Vec<(String, Value)>),
    Array(Vec<Value>),
    String(String),
    Number(String),
    Bool(bool),
    Null,
}

/// Why bytes are not one JSON value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// Not one JSON value in UTF-8 (anywhere in the input, trailing bytes included).
    Syntax,
    /// Well formed, but a member name repeats inside one object.
    Duplicate,
}

/// The deepest nesting of containers accepted (0.5 §2.3).
const MAXIMUM_DEPTH: usize = 64;

/// Exactly one JSON value from `bytes`.
pub(crate) fn parse(bytes: &[u8]) -> Result<Value, Failure> {
    if std::str::from_utf8(bytes).is_err() {
        return Err(Failure::Syntax);
    }
    let mut r = Reader {
        b: bytes,
        at: 0,
        duplicate: false,
    };
    let v = r.value(0)?;
    r.whitespace();
    if r.at != bytes.len() {
        return Err(Failure::Syntax);
    }
    if r.duplicate {
        return Err(Failure::Duplicate);
    }
    Ok(v)
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
    duplicate: bool,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.at).copied()
    }
    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }
    fn value(&mut self, depth: usize) -> Result<Value, Failure> {
        self.whitespace();
        match self.peek() {
            None => Err(Failure::Syntax),
            Some(b'{') => {
                if depth >= MAXIMUM_DEPTH {
                    return Err(Failure::Syntax);
                }
                self.object(depth + 1)
            }
            Some(b'[') => {
                if depth >= MAXIMUM_DEPTH {
                    return Err(Failure::Syntax);
                }
                self.array(depth + 1)
            }
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b't') => self.literal(b"true").map(|_| Value::Bool(true)),
            Some(b'f') => self.literal(b"false").map(|_| Value::Bool(false)),
            Some(b'n') => self.literal(b"null").map(|_| Value::Null),
            Some(_) => Ok(Value::Number(self.number()?)),
        }
    }
    fn literal(&mut self, word: &[u8]) -> Result<(), Failure> {
        if self.b.get(self.at..self.at + word.len()) != Some(word) {
            return Err(Failure::Syntax);
        }
        self.at += word.len();
        Ok(())
    }
    fn object(&mut self, depth: usize) -> Result<Value, Failure> {
        self.at += 1;
        let mut members: Vec<(String, Value)> = Vec::new();
        self.whitespace();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.whitespace();
            if self.peek() != Some(b'"') {
                return Err(Failure::Syntax);
            }
            let name = self.string()?;
            if members.iter().any(|(k, _)| *k == name) {
                self.duplicate = true;
            }
            self.whitespace();
            if self.peek() != Some(b':') {
                return Err(Failure::Syntax);
            }
            self.at += 1;
            let v = self.value(depth)?;
            members.push((name, v));
            self.whitespace();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(Value::Object(members));
                }
                _ => return Err(Failure::Syntax),
            }
        }
    }
    fn array(&mut self, depth: usize) -> Result<Value, Failure> {
        self.at += 1;
        let mut items = Vec::new();
        self.whitespace();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.value(depth)?);
            self.whitespace();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(Failure::Syntax),
            }
        }
    }
    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - start
    }
    fn number(&mut self) -> Result<String, Failure> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(Failure::Syntax),
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            if self.digits() == 0 {
                return Err(Failure::Syntax);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return Err(Failure::Syntax);
            }
        }
        // Every byte of a number token is ASCII.
        Ok(self.b[start..self.at].iter().map(|&c| char::from(c)).collect())
    }
    fn hex4(&mut self) -> Result<u32, Failure> {
        let Some(digits) = self.b.get(self.at..self.at + 4) else {
            return Err(Failure::Syntax);
        };
        let mut v = 0u32;
        for &d in digits {
            let n = match d {
                b'0'..=b'9' => d - b'0',
                b'a'..=b'f' => d - b'a' + 10,
                b'A'..=b'F' => d - b'A' + 10,
                _ => return Err(Failure::Syntax),
            };
            v = v * 16 + u32::from(n);
        }
        self.at += 4;
        Ok(v)
    }
    /// A string token: no raw control character, valid escapes, no lone surrogate.
    fn string(&mut self) -> Result<String, Failure> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let Some(c) = self.peek() else {
                return Err(Failure::Syntax);
            };
            match c {
                b'"' => {
                    self.at += 1;
                    return Ok(out);
                }
                0x00..=0x1f => return Err(Failure::Syntax),
                b'\\' => {
                    self.at += 1;
                    let Some(e) = self.peek() else {
                        return Err(Failure::Syntax);
                    };
                    self.at += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let mut scalar = self.hex4()?;
                            if (0xd800..=0xdbff).contains(&scalar) {
                                if self.b.get(self.at..self.at + 2) != Some(&b"\\u"[..]) {
                                    return Err(Failure::Syntax);
                                }
                                self.at += 2;
                                let low = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err(Failure::Syntax);
                                }
                                scalar = 0x10000 + ((scalar - 0xd800) << 10) + (low - 0xdc00);
                            } else if (0xdc00..=0xdfff).contains(&scalar) {
                                return Err(Failure::Syntax);
                            }
                            out.push(char::from_u32(scalar).ok_or(Failure::Syntax)?);
                        }
                        _ => return Err(Failure::Syntax),
                    }
                }
                _ => {
                    // The input is valid UTF-8 (checked first), so a character starts here.
                    let len = utf8_len(c);
                    let Some(chunk) = self.b.get(self.at..self.at + len) else {
                        return Err(Failure::Syntax);
                    };
                    let s = std::str::from_utf8(chunk).map_err(|_| Failure::Syntax)?;
                    out.push_str(s);
                    self.at += len;
                }
            }
        }
    }
}

/// The length of the UTF-8 sequence that starts with `lead`.
fn utf8_len(lead: u8) -> usize {
    match lead {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

/// `s` as a canonical JSON string (0.5 §2.1): the escapes JSON requires and no others,
/// lowercase hex, every other character as itself.
pub(crate) fn quoted(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Whether a number token is an integer token (no fraction, no exponent).
pub(crate) fn is_integer_token(token: &str) -> bool {
    !token.bytes().any(|b| matches!(b, b'.' | b'e' | b'E'))
}

/// The value of an integer token when it lies in 0 … 2^53 − 1 (`-0` reads as 0; the canonical
/// check refuses its spelling later).
pub(crate) fn small_integer(token: &str) -> Option<u64> {
    if !is_integer_token(token) {
        return None;
    }
    let (negative, digits) = match token.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, token),
    };
    if negative {
        return digits.bytes().all(|b| b == b'0').then_some(0);
    }
    // 2^53 − 1 has 16 digits.
    if digits.len() > 16 {
        return None;
    }
    let v: u64 = digits.parse().ok()?;
    (v <= super::MAXIMUM_INTEGER).then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nesting_is_counted_in_containers() {
        let ok = format!("{}{}", "[".repeat(64), "]".repeat(64));
        assert!(parse(ok.as_bytes()).is_ok());
        let deep = format!("{}{}", "[".repeat(65), "]".repeat(65));
        assert_eq!(parse(deep.as_bytes()), Err(Failure::Syntax));
    }

    #[test]
    fn a_syntax_error_after_a_duplicate_wins() {
        assert_eq!(parse(br#"{"a":1,"a":1}"#), Err(Failure::Duplicate));
        assert_eq!(parse(br#"{"a":1,"a":1} x"#), Err(Failure::Syntax));
    }

    #[test]
    fn surrogate_pairs_decode_and_lone_ones_do_not() {
        assert_eq!(parse(br#""\ud83c\udfa7""#), Ok(Value::String("\u{1f3a7}".into())));
        assert_eq!(parse(br#""\ud800""#), Err(Failure::Syntax));
        assert_eq!(parse(br#""\udc00""#), Err(Failure::Syntax));
    }
}
