//! Reads what a private key file says in the open: the public key and whether
//! there is a passphrase. The private part is stepped over.

use crate::der::{self, Public};
use crate::public::{Parsed, base64, parse_blob};
use crate::wire::Reader;

const MAGIC: &[u8] = b"openssh-key-v1\0";
const MAGIC_IN_BASE64: &[u8] = b"b3BlbnNzaC1rZXktdjEA";
const PUTTY: &[u8] = b"PuTTY-User-Key-File-";
const SSH1: &[u8] = b"SSH PRIVATE KEY FILE FORMAT 1.1";

#[derive(Debug, PartialEq, Eq)]
pub struct Private {
    /// `None` when only a `.pub` file can tell.
    pub key: Option<Parsed>,
    pub has_passphrase: bool,
    pub format: Format,
    /// `PuTTY` writes it in the open, the others do not.
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    OpenSsh,
    Pem,
    Putty,
}

/// Why a private key says nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    CutOff,
    Damaged,
    Unknown,
    Ssh1,
    Headless,
}

impl Unreadable {
    pub fn reason(self) -> &'static str {
        match self {
            Self::CutOff => "the private key is cut off",
            Self::Damaged => "the private key is damaged",
            Self::Unknown => "the private key is of a kind that SSH does not use",
            Self::Headless => "the private key misses its first line",
            Self::Ssh1 => "the private key is for version 1 of SSH, which is gone",
        }
    }
}

/// Reads a private key, or gives `None` for a file that is none.
pub fn parse<'a>(file: &'a [u8]) -> Option<Result<Private, Unreadable>> {
    if file.starts_with(PUTTY) {
        return Some(putty(file));
    }
    if file.starts_with(SSH1) {
        return Some(Err(Unreadable::Ssh1));
    }
    let lines = || {
        let lines = file.split(|byte| *byte == b'\n');
        lines.map(<[u8]>::trim_ascii_end)
    };
    let label = |line: &'a [u8], mark: &[u8]| {
        let label = line.strip_prefix(mark)?.strip_suffix(b"-----")?;
        label.ends_with(b"PRIVATE KEY").then_some(label)
    };
    let mut rest = lines();
    if let Some(label) = rest.by_ref().find_map(|line| label(line, b"-----BEGIN ")) {
        return Some(armored(label, rest));
    }
    let is_headless = |line: &'a [u8]| {
        line.trim_ascii_start().starts_with(MAGIC_IN_BASE64) || label(line, b"-----END ").is_some()
    };
    lines()
        .any(is_headless)
        .then_some(Err(Unreadable::Headless))
}

fn armored<'a>(label: &[u8], lines: impl Iterator<Item = &'a [u8]>) -> Result<Private, Unreadable> {
    let mut body = Vec::new();
    let mut is_encrypted = label == b"ENCRYPTED PRIVATE KEY";
    let mut is_complete = false;
    for line in lines {
        if line.starts_with(b"-----END ") {
            is_complete = true;
            break;
        }
        if line.contains(&b':') {
            is_encrypted |= line.starts_with(b"Proc-Type:") && line.ends_with(b"ENCRYPTED");
        } else {
            body.extend(line.iter().filter(|byte| !byte.is_ascii_whitespace()));
        }
    }
    if !is_complete {
        return Err(Unreadable::CutOff);
    }
    let body = base64(&body).ok_or(Unreadable::Damaged)?;
    if label == b"OPENSSH PRIVATE KEY" {
        return openssh(&body);
    }
    let read = match label {
        _ if is_encrypted => return Ok(pem(None, true)),
        b"RSA PRIVATE KEY" => der::rsa,
        b"DSA PRIVATE KEY" => der::dsa,
        b"EC PRIVATE KEY" => der::elliptic,
        b"PRIVATE KEY" => der::pkcs8,
        _ => return Err(Unreadable::Unknown),
    };
    match read(&body).ok_or(Unreadable::Damaged)? {
        Public::Blob(blob) => {
            let key = parse_blob(&blob).ok_or(Unreadable::Damaged)?;
            Ok(pem(Some(key), false))
        }
        Public::Absent => Ok(pem(None, false)),
        Public::Foreign => Err(Unreadable::Unknown),
    }
}

fn pem(key: Option<Parsed>, has_passphrase: bool) -> Private {
    Private {
        key,
        has_passphrase,
        format: Format::Pem,
        comment: None,
    }
}

fn openssh(body: &[u8]) -> Result<Private, Unreadable> {
    let mut reader = Reader(body.strip_prefix(MAGIC).ok_or(Unreadable::Damaged)?);
    let mut read = || {
        let cipher = reader.string()?;
        let _kdf = reader.string()?;
        let _options = reader.string()?;
        let keys = reader.u32()?;
        let public = reader.string()?;
        let _private = reader.string()?;
        Some((cipher, keys, public))
    };
    let (cipher, keys, public) = read().ok_or(Unreadable::CutOff)?;
    if keys != 1 {
        return Err(Unreadable::Damaged);
    }
    Ok(Private {
        key: Some(parse_blob(public).ok_or(Unreadable::Damaged)?),
        has_passphrase: cipher != b"none",
        format: Format::OpenSsh,
        comment: None,
    })
}

fn putty(file: &[u8]) -> Result<Private, Unreadable> {
    let mut lines = file
        .split(|byte| *byte == b'\n')
        .map(<[u8]>::trim_ascii_end);
    lines.next();
    let mut value = |name: &[u8]| {
        let line = lines.next()?;
        line.strip_prefix(name)?.strip_prefix(b": ").or(Some(b""))
    };
    let encryption = value(b"Encryption").ok_or(Unreadable::Damaged)?;
    let comment = value(b"Comment").ok_or(Unreadable::Damaged)?;
    let count = value(b"Public-Lines").ok_or(Unreadable::Damaged)?;
    let count = std::str::from_utf8(count)
        .ok()
        .and_then(|count| count.parse().ok())
        .ok_or(Unreadable::Damaged)?;
    let body: Vec<u8> = lines.take(count).flatten().copied().collect();
    let key = base64(&body).and_then(|blob| parse_blob(&blob));
    Ok(Private {
        key: Some(key.ok_or(Unreadable::Damaged)?),
        has_passphrase: encryption != b"none",
        format: Format::Putty,
        comment: Some(String::from_utf8_lossy(comment).into_owned()),
    })
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use proptest::prelude::*;

    use super::*;
    use crate::public::tests::ed25519;
    use crate::wire::put;

    fn openssh_file(cipher: &str, keys: u32) -> Vec<u8> {
        let line = ed25519(1);
        let public = base64(line.split(' ').nth(1).unwrap().as_bytes()).unwrap();
        let mut body = MAGIC.to_vec();
        for field in [cipher, "none", ""] {
            put(&mut body, field.as_bytes());
        }
        body.extend(keys.to_be_bytes());
        put(&mut body, &public);
        put(&mut body, b"stepped over");
        armor("OPENSSH", &body)
    }

    fn armor(kind: &str, body: &[u8]) -> Vec<u8> {
        let (begin, end) = ("-----BEGIN", "-----END");
        let body = STANDARD.encode(body);
        format!("{begin} {kind} PRIVATE KEY-----\n{body}\n{end} {kind} PRIVATE KEY-----\n")
            .into_bytes()
    }

    #[test]
    fn the_cipher_tells_whether_there_is_a_passphrase() {
        for (cipher, expected) in [("none", false), ("aes256-ctr", true)] {
            let key = parse(&openssh_file(cipher, 1)).unwrap().unwrap();
            assert_eq!(key.has_passphrase, expected);
            assert_eq!(key.key.unwrap().key.title(), "ed25519");
        }
    }

    #[test]
    fn says_what_is_wrong_with_a_file() {
        let whole = openssh_file("none", 1);
        let end = whole.len() - 40;
        for (file, expected) in [
            (whole[..end].to_vec(), Unreadable::CutOff),
            (openssh_file("none", 2), Unreadable::Damaged),
            (armor("OPENSSH", b"other"), Unreadable::Damaged),
            (armor("OPENSSH", MAGIC), Unreadable::CutOff),
            (armor("RSA", b"other"), Unreadable::Damaged),
            (armor("ANY", b"other"), Unreadable::Unknown),
            ([SSH1, b"\n"].concat(), Unreadable::Ssh1),
            (whole[36..].to_vec(), Unreadable::Headless),
            (whole[36..end].to_vec(), Unreadable::Headless),
            (armor("RSA", b"other")[32..].to_vec(), Unreadable::Headless),
            ([PUTTY, b"3: ssh-rsa\n"].concat(), Unreadable::Damaged),
        ] {
            assert_eq!(parse(&file), Some(Err(expected)));
            assert!(expected.reason().starts_with("the private key"));
        }
        assert_eq!(parse(b"Host web1\n"), None);
        assert_eq!(parse(b""), None);
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_without_a_crash(bytes: Vec<u8>, text: String) {
            _ = parse(&bytes);
            for kind in ["OPENSSH", "RSA", "DSA", "EC"] {
                _ = parse(&armor(kind, &bytes));
            }
            _ = parse(&armor("OPENSSH", &[MAGIC, &bytes].concat()));
            _ = parse(&[PUTTY, text.as_bytes()].concat());
        }
    }
}
