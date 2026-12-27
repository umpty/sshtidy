//! Reads the options of a line in `authorized_keys` as sshd does, which refuses
//! the whole line for one option that it does not know.

use jiff::civil::{Date, DateTime, Time};
use jiff::tz::Offset;
use jiff::{SignedDuration, Timestamp};

/// What `restrict` takes away and what can be given back by name.
pub const PERMITS: [&str; 5] = [
    "port-forwarding",
    "agent-forwarding",
    "x11-forwarding",
    "pty",
    "user-rc",
];
/// The furthest that the zone of a server can be behind UTC.
const FURTHEST_WEST: SignedDuration = SignedDuration::from_hours(12);
const LONGEST_NAME: usize = 32;

/// The moment from which a line or a certificate is of no use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct End {
    pub day: Date,
    /// Late enough for every zone that the server can be in.
    pub surely: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub is_authority: bool,
    pub is_restricted: bool,
    /// In the order of `PERMITS`.
    pub permits: [bool; 5],
    pub is_touchless: bool,
    /// The names of the options that limit a key. Their values can hold a
    /// secret.
    pub limits: Vec<&'static str>,
    /// Only compared, never shown.
    pub command: Option<Vec<u8>>,
    pub principals: Option<Vec<String>>,
    pub end: Option<End>,
    /// Why sshd refuses the line, whoever comes.
    pub refused: Option<Refusal>,
}

/// Why sshd does not let a key in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: String,
    /// Whether it is for an option that is not known here, which a later version
    /// of sshd could know.
    pub is_unknown: bool,
}

impl Refusal {
    fn known(reason: String) -> Self {
        Self {
            reason,
            is_unknown: false,
        }
    }

    pub fn unknown(reason: &str) -> Self {
        Self {
            reason: reason.to_owned(),
            is_unknown: true,
        }
    }
}

impl Default for Options {
    fn default() -> Self {
        Self {
            is_authority: false,
            is_restricted: false,
            permits: [true; 5],
            is_touchless: false,
            limits: Vec::new(),
            command: None,
            principals: None,
            end: None,
            refused: None,
        }
    }
}

/// Splits the options from the key behind them. Quotes hold spaces, and `\"` is
/// a quote inside of them.
pub fn split(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = outside_quotes(line, |byte| matches!(byte, b' ' | b'\t'))?;
    Some((&line[..end], line[end..].trim_ascii_start()))
}

/// The first place outside of quotes where `is_end` holds.
fn outside_quotes(text: &[u8], is_end: impl Fn(u8) -> bool) -> Option<usize> {
    let (mut at, mut is_quoted) = (0, false);
    while let Some(byte) = text.get(at) {
        match byte {
            b'\\' if text.get(at + 1) == Some(&b'"') => at += 1,
            b'"' => is_quoted = !is_quoted,
            byte if !is_quoted && is_end(*byte) => return Some(at),
            _ => {}
        }
        at += 1;
    }
    None
}

pub fn parse(mut text: &[u8]) -> Options {
    let mut options = Options::default();
    while !text.is_empty() {
        let end = outside_quotes(text, |byte| byte == b',').unwrap_or(text.len());
        if let Err(refusal) = options.read(&text[..end]) {
            options.refused.get_or_insert(refusal);
        }
        text = text.get(end + 1..).unwrap_or_default();
    }
    if options.principals.is_some() && !options.is_authority {
        let refusal = Refusal::known("principals without cert-authority".to_owned());
        options.refused.get_or_insert(refusal);
    }
    options
}

impl Options {
    fn read(&mut self, option: &[u8]) -> Result<(), Refusal> {
        let end = option.iter().position(|byte| *byte == b'=');
        let (name, value) = option.split_at(end.unwrap_or(option.len()));
        let name = String::from_utf8_lossy(name).to_ascii_lowercase();
        if value.is_empty() {
            return if self.flag(&name) {
                Ok(())
            } else {
                Err(unknown(&name))
            };
        }
        let known = [
            "command",
            "principals",
            "from",
            "expiry-time",
            "environment",
            "permitopen",
            "permitlisten",
            "tunnel",
        ];
        let Some(name) = known.into_iter().find(|known| **known == name) else {
            return Err(unknown(&name));
        };
        let value = dequote(&value[1..])
            .ok_or_else(|| Refusal::known(format!("{name} without right quotes")))?;
        let is_right = match name {
            "command" => self.command.replace(value).is_none(),
            "from" => !self.limits.contains(&name),
            "principals" => {
                let names = String::from_utf8_lossy(&value);
                let names = names.split(',').map(str::to_owned).collect();
                self.principals.replace(names).is_none()
            }
            "expiry-time" => match end_of(&value) {
                Some(end) => {
                    let earlier = self.end.filter(|before| before.surely < end.surely);
                    self.end = Some(earlier.unwrap_or(end));
                    true
                }
                None => false,
            },
            "environment" => is_environment(&value),
            "tunnel" => {
                value == b"any" || (!value.is_empty() && value.iter().all(u8::is_ascii_digit))
            }
            _ => is_permit(&value, name == "permitlisten"),
        };
        if matches!(name, "command" | "from" | "permitopen" | "permitlisten")
            && !self.limits.contains(&name)
        {
            self.limits.push(name);
        }
        if is_right {
            Ok(())
        } else {
            Err(Refusal::known(format!("wrong {name}")))
        }
    }

    /// Reads an option without a value, and tells whether it is one.
    fn flag(&mut self, name: &str) -> bool {
        let (is_given, plain) = match name.strip_prefix("no-") {
            Some(plain) => (false, plain),
            None => (true, name),
        };
        if let Some(index) = PERMITS.iter().position(|permit| *permit == plain) {
            self.permits[index] = is_given;
            return true;
        }
        match name {
            "" => {}
            "restrict" => {
                self.is_restricted = true;
                self.permits = [false; 5];
            }
            "cert-authority" => self.is_authority = true,
            "touch-required" => self.is_touchless = false,
            "no-touch-required" => self.is_touchless = true,
            "verify-required" | "no-verify-required" => {
                self.limits.retain(|limit| *limit != "verify-required");
                if is_given {
                    self.limits.push("verify-required");
                }
            }
            _ => return false,
        }
        true
    }
}

/// The name is only repeated when it cannot be a part of a value.
fn unknown(name: &str) -> Refusal {
    let is_name = (1..=LONGEST_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'-');
    if is_name {
        Refusal::unknown(&format!("unknown option {name}"))
    } else {
        Refusal::unknown("unknown option")
    }
}

/// The value between quotes, with nothing behind them.
fn dequote(value: &[u8]) -> Option<Vec<u8>> {
    let mut rest = value.strip_prefix(b"\"")?;
    let mut plain = Vec::new();
    loop {
        rest = match rest {
            [b'\\', b'"', rest @ ..] => {
                plain.push(b'"');
                rest
            }
            [b'"'] => return Some(plain),
            [b'"', ..] | [] => return None,
            [byte, rest @ ..] => {
                plain.push(*byte);
                rest
            }
        };
    }
}

fn is_environment(value: &[u8]) -> bool {
    let end = value.iter().position(|byte| *byte == b'=').unwrap_or(0);
    let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    end > 0 && value[..end].iter().all(is_name)
}

/// `host:port`, and for listening also a port alone.
fn is_permit(value: &[u8], is_listening: bool) -> bool {
    let value = String::from_utf8_lossy(value);
    let port = match value.rsplit_once(':') {
        Some((_, port)) => port,
        None if is_listening => &value,
        None => return false,
    };
    port == "*" || port.parse::<u16>().is_ok_and(|port| port > 0)
}

/// `20261231`, `202612312359` or `20261231235959`, with `Z` for UTC.
fn end_of(value: &[u8]) -> Option<End> {
    let text = std::str::from_utf8(value).ok()?.to_ascii_uppercase();
    let digits = text.strip_suffix('Z').or_else(|| text.strip_suffix("UTC"));
    let is_universal = digits.is_some();
    let digits = digits.unwrap_or(&text);
    if !matches!(digits.len(), 8 | 12 | 14) || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let part = |at: usize| {
        digits
            .get(at..at + 2)
            .map_or(Some(0), |part| part.parse().ok())
    };
    let day = Date::new(digits[..4].parse().ok()?, part(4)?, part(6)?).ok()?;
    let time = Time::new(part(8)?, part(10)?, part(12)?.min(59), 0).ok()?;
    if day.year() < 1970 {
        return None;
    }
    let moment = Offset::UTC
        .to_timestamp(DateTime::from_parts(day, time))
        .ok()?;
    let surely = if is_universal {
        moment
    } else {
        moment.checked_add(FURTHEST_WEST).ok()?
    };
    Some(End { day, surely })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn refused(text: &str) -> Option<String> {
        parse(text.as_bytes()).refused.map(|refusal| refusal.reason)
    }

    #[test]
    fn refuses_what_sshd_refuses() {
        for (text, expected) in [
            ("no-ptty", "unknown option no-ptty"),
            ("restricted", "unknown option restricted"),
            ("command", "unknown option command"),
            ("pty=\"x\"", "unknown option pty"),
            ("Secret0word=\"x\"", "unknown option"),
            ("command=x", "command without right quotes"),
            ("command=\"x\"y", "command without right quotes"),
            ("command=\"x\",command=\"x\"", "wrong command"),
            ("from=\"a\",from=\"b\"", "wrong from"),
            ("principals=\"a\"", "principals without cert-authority"),
            ("expiry-time=\"ZZZZZZZZ\"", "wrong expiry-time"),
            ("expiry-time=\"20261331\"", "wrong expiry-time"),
            ("environment=\"A\"", "wrong environment"),
            ("permitopen=\"host\"", "wrong permitopen"),
            ("permitlisten=\"host:0\"", "wrong permitlisten"),
            ("tunnel=\"x\"", "wrong tunnel"),
        ] {
            assert_eq!(refused(text).as_deref(), Some(expected), "{text}");
        }
    }

    #[test]
    fn takes_what_sshd_takes() {
        for text in [
            "",
            "pty,",
            "pty,,restrict",
            "No-PTY,RESTRICT",
            "command=\"say \\\"a, b\\\"\",no-user-rc",
            "cert-authority,principals=\"a,b\"",
            "expiry-time=\"20261231\",expiry-time=\"202612312359Z\"",
            "environment=\"A_1=b\",tunnel=\"0\",tunnel=\"any\"",
            "permitopen=\"[::1]:22\",permitopen=\"h:*\",permitlisten=\"8080\"",
            "touch-required,no-verify-required",
        ] {
            assert_eq!(refused(text), None, "{text}");
        }
    }

    #[test]
    fn the_last_word_on_a_permission_counts() {
        let permits = |text: &str| parse(text.as_bytes()).permits;
        assert_eq!(permits("restrict,pty"), [false, false, false, true, false]);
        assert_eq!(permits("pty,restrict"), [false; 5]);
        assert_eq!(permits("no-pty,pty"), [true; 5]);
    }

    #[test]
    fn a_day_ends_later_in_the_west() {
        let end = |text: &str| end_of(text.as_bytes()).unwrap().surely.to_string();
        assert_eq!(end("20260102"), "2026-01-02T12:00:00Z");
        assert_eq!(end("202601020304Z"), "2026-01-02T03:04:00Z");
        let both = parse(b"expiry-time=\"20270101\",expiry-time=\"20260101\"");
        assert_eq!(both.end.unwrap().day.to_string(), "2026-01-01");
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_without_a_crash(bytes: Vec<u8>, value in "[ -~]{0,20}") {
            _ = parse(&bytes);
            _ = split(&bytes);
            for name in ["expiry-time", "permitopen", "environment", "tunnel"] {
                _ = parse(format!("{name}=\"{value}\"").as_bytes());
            }
        }
    }
}
