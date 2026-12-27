//! Reads `authorized_keys`, the list of keys that open an account.

use crate::public::{Certificate, Parsed, PublicKey, parse_line};

/// The options that say how far a key gets. Their values can hold a secret, so
/// only the names are kept.
const LIMITS: [&str; 8] = [
    "command",
    "from",
    "permitlisten",
    "permitopen",
    "restrict",
    "no-pty",
    "no-port-forwarding",
    "verify-required",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub line: u64,
    pub key: PublicKey,
    pub comment: String,
    pub limits: Vec<&'static str>,
    /// The value of `expiry-time`, when it is a time.
    pub until: Option<String>,
    /// Set when the key does not open the account itself but signs the keys that
    /// do.
    pub authority: Option<Authority>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Authority {
    /// The names of which a certificate has to hold one. Without them it is the
    /// name of the user.
    pub principals: Option<Vec<String>>,
}

impl Authority {
    /// Whether a certificate opens the account of `user`. An account whose name
    /// is not known gets the benefit of the doubt.
    pub fn accepts(&self, certificate: &Certificate, user: Option<&str>) -> bool {
        let is_named = |name: &str| certificate.principals.iter().any(|known| known == name);
        match (&self.principals, user) {
            // Servers before OpenSSH 10.3 take a certificate without names.
            _ if certificate.principals.is_empty() => true,
            (Some(names), _) => names.iter().any(|name| is_named(name)),
            (None, Some(user)) => is_named(user),
            (None, None) => true,
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Authorized {
    pub entries: Vec<Entry>,
    /// The lines that sshd passes over as well.
    pub wrong: Vec<u64>,
}

pub fn parse(content: &[u8]) -> Authorized {
    let mut authorized = Authorized::default();
    for (number, line) in (1..).zip(content.split(|byte| *byte == b'\n')) {
        let line = line.trim_ascii();
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        match entry(line, number) {
            Some(entry) => authorized.entries.push(entry),
            None => authorized.wrong.push(number),
        }
    }
    authorized
}

fn entry(line: &[u8], number: u64) -> Option<Entry> {
    let (parsed, options) = if let Some(parsed) = parse_line(line) {
        (parsed, Vec::new())
    } else {
        let (options, rest) = options(line)?;
        (parse_line(rest)?, options)
    };
    let (
        Parsed {
            key,
            certificate: None,
        },
        comment,
    ) = parsed
    else {
        return None;
    };
    let mut entry = Entry {
        line: number,
        key,
        comment,
        limits: Vec::new(),
        until: None,
        authority: None,
    };
    let mut principals = None;
    for (name, value) in options {
        if let Some(limit) = LIMITS.iter().find(|limit| **limit == name)
            && !entry.limits.contains(limit)
        {
            entry.limits.push(limit);
        }
        match name.as_str() {
            "cert-authority" => entry.authority = Some(Authority::default()),
            "principals" => principals = value,
            "expiry-time" => entry.until = value.as_deref().and_then(expiry),
            _ => {}
        }
    }
    if let Some(authority) = &mut entry.authority {
        authority.principals =
            principals.map(|names| names.split(',').map(str::to_owned).collect());
    }
    Some(entry)
}

/// `20261231` or `202612312359`, as a day.
fn expiry(value: &str) -> Option<String> {
    let is_time = value.len() >= 8
        && value
            .trim_end_matches('Z')
            .bytes()
            .all(|b| b.is_ascii_digit());
    is_time.then(|| format!("{}-{}-{}", &value[..4], &value[4..6], &value[6..8]))
}

type Options = Vec<(String, Option<String>)>;

/// Splits the options from the key. Quotes hold spaces and commas, and `\"` is a
/// quote inside of them.
fn options(line: &[u8]) -> Option<(Options, &[u8])> {
    let mut options = Vec::new();
    let (mut name, mut value, mut has_value) = (Vec::new(), Vec::new(), false);
    let mut is_quoted = false;
    let mut at = 0;
    loop {
        let byte = *line.get(at)?;
        match byte {
            b'\\' if line.get(at + 1) == Some(&b'"') => {
                value.push(b'"');
                at += 1;
            }
            b'"' => is_quoted = !is_quoted,
            b' ' | b'\t' | b',' if !is_quoted => {
                let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
                options.push((
                    text(&name).to_ascii_lowercase(),
                    has_value.then(|| text(&value)),
                ));
                (name, value, has_value) = (Vec::new(), Vec::new(), false);
                if byte != b',' {
                    return Some((options, line[at..].trim_ascii_start()));
                }
            }
            b'=' if !has_value => has_value = true,
            _ if has_value => value.push(byte),
            _ => name.push(byte),
        }
        at += 1;
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::public::tests::ed25519;

    fn one(line: &str) -> Entry {
        let mut authorized = parse(line.as_bytes());
        assert_eq!(
            (authorized.entries.len(), &authorized.wrong[..]),
            (1, &[][..]),
            "{line}"
        );
        authorized.entries.remove(0)
    }

    #[test]
    fn options_hold_quotes_commas_and_spaces() {
        let key = ed25519(1);
        let entry = one(&format!(
            "command=\"say \\\"a, b\\\" ssh-ed25519 AAAA\",no-pty,From=\"*.example.com,!x\",expiry-time=\"202612312359Z\" {key} me@home"
        ));
        assert_eq!(entry.limits, ["command", "no-pty", "from"]);
        assert_eq!(entry.until.as_deref(), Some("2026-12-31"));
        assert_eq!(entry.comment, "me@home");
        assert_eq!(entry.authority, None);
    }

    #[test]
    fn an_authority_accepts_by_name() {
        let entry = one(&format!(
            "cert-authority,principals=\"ops,dev\" {}",
            ed25519(1)
        ));
        let certificate = |names: &[&str]| Certificate {
            id: String::new(),
            principals: names.iter().map(ToString::to_string).collect(),
            until: None,
            authority: entry.key.fingerprint,
        };
        let authority = entry.authority.unwrap();
        assert!(authority.accepts(&certificate(&["dev"]), Some("root")));
        assert!(!authority.accepts(&certificate(&["root"]), Some("root")));
        assert!(authority.accepts(&certificate(&[]), Some("root")));
        let any = Authority::default();
        assert!(any.accepts(&certificate(&["root"]), Some("root")));
        assert!(!any.accepts(&certificate(&["dev"]), Some("root")));
        assert!(any.accepts(&certificate(&["dev"]), None));
    }

    #[test]
    fn names_the_lines_that_are_no_key() {
        let key = ed25519(1);
        let content =
            format!("# {key}\n\n{key}\r\nssh-ed25519 AAAA\nno-pty\ncommand=\"open {key}\n");
        let authorized = parse(content.as_bytes());
        assert_eq!(authorized.entries.len(), 1);
        assert_eq!(authorized.wrong, [4, 5, 6]);
    }

    proptest! {
        #[test]
        fn options_never_hide_the_key(command in "[ -~&&[^\\\\\"]]{0,40}", names in "[a-z-]{1,9}(,[a-z-]{1,9}){0,3}") {
            let key = ed25519(1);
            let entry = one(&format!("{names},command=\"{command}\" {key} me"));
            prop_assert_eq!(entry.comment, "me");
        }

        #[test]
        fn any_bytes_are_read_without_a_crash(bytes: Vec<u8>) {
            _ = parse(&bytes);
        }
    }
}
