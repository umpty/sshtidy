//! Reads `authorized_keys`, the list of keys that open an account.

use crate::options::{self, Options};
use crate::public::{Certificate, Parsed, PublicKey, parse_line};

/// Older versions of sshd pass over a longer line.
const LONGEST_LINE: usize = 8000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub line: u64,
    pub key: PublicKey,
    pub comment: String,
    pub options: Options,
}

impl Entry {
    /// Whether a line for certificates takes this one for the account of `user`.
    pub fn accepts(&self, certificate: &Certificate, user: &str) -> bool {
        let is_named = |name: &str| certificate.principals.iter().any(|known| known == name);
        match &self.options.principals {
            Some(names) => names.iter().any(|name| is_named(name)),
            // Servers before OpenSSH 10.3 take a certificate without names.
            None => certificate.principals.is_empty() || is_named(user),
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Authorized {
    pub entries: Vec<Entry>,
    /// Lines without anything like a key, which sshd passes over.
    pub empty: Vec<u64>,
    /// Lines with something like a key that is not understood.
    pub strange: Vec<u64>,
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
            None if is_like_a_key(line) => authorized.strange.push(number),
            None => authorized.empty.push(number),
        }
    }
    authorized
}

/// Every key starts with the length of its name, which is `AAAA` in base64.
fn is_like_a_key(line: &[u8]) -> bool {
    line.windows(4).any(|part| part == b"AAAA")
}

fn entry(line: &[u8], number: u64) -> Option<Entry> {
    let (parsed, options) = if let Some(parsed) = parse_line(line) {
        (parsed, Options::default())
    } else {
        let (options, rest) = options::split(line)?;
        (parse_line(rest)?, options::parse(options))
    };
    let mut options = options;
    if line.len() > LONGEST_LINE {
        let reason = "the line is longer than some versions take";
        options.unclear = Some(reason.to_owned());
    }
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
    Some(Entry {
        line: number,
        key,
        comment,
        options,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::public::tests::ed25519;

    fn one(line: &str) -> Entry {
        let mut authorized = parse(line.as_bytes());
        assert_eq!(
            (authorized.entries.len(), &authorized.strange[..]),
            (1, &[][..]),
            "{line}"
        );
        authorized.entries.remove(0)
    }

    #[test]
    fn options_hold_quotes_commas_and_spaces() {
        let key = ed25519(1);
        let entry = one(&format!(
            "command=\"say \\\"a, b\\\" ssh-ed25519 AAAA\",no-pty,From=\"*.example.com,!x\" {key} me@home"
        ));
        assert_eq!(entry.options.limits, ["command", "from"]);
        assert_eq!(entry.options.refused, None);
        assert_eq!(entry.comment, "me@home");
    }

    #[test]
    fn an_authority_accepts_by_name() {
        let named = one(&format!(
            "cert-authority,principals=\"ops,dev\" {}",
            ed25519(1)
        ));
        let certificate = |names: &[&str]| Certificate {
            principals: names.iter().map(ToString::to_string).collect(),
            ..Certificate::by(named.key.fingerprint)
        };
        assert!(named.accepts(&certificate(&["dev"]), "root"));
        assert!(!named.accepts(&certificate(&["root"]), "root"));
        assert!(!named.accepts(&certificate(&[]), "root"));
        let any = one(&format!("cert-authority {}", ed25519(1)));
        assert!(any.accepts(&certificate(&["root"]), "root"));
        assert!(any.accepts(&certificate(&[]), "root"));
        assert!(!any.accepts(&certificate(&["dev"]), "root"));
    }

    #[test]
    fn names_the_lines_that_are_no_key() {
        let key = ed25519(1);
        let content = format!(
            "# {key}\n\n{key}\r\nssh-ed25519 AAAA\nno-pty\ncommand=\"open {key}\nssh-rsa {}\n",
            &key[12..]
        );
        let authorized = parse(content.as_bytes());
        assert_eq!(authorized.entries.len(), 1);
        assert_eq!(authorized.empty, [5]);
        assert_eq!(authorized.strange, [4, 6, 7]);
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
