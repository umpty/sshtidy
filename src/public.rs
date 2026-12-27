//! Public keys and certificates, as they are in `.pub` files, in
//! `authorized_keys` and at the front of private keys.

use std::fmt;

use base64::Engine;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD_NO_PAD};
use jiff::Timestamp;
use sha2::{Digest, Sha256};

use crate::wire::{Reader, bits, put};

const LONGEST_KIND: usize = 64;
const CERTIFICATE_OF_A_USER: u32 = 1;

/// Base64 with or without `=` at the end.
const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

pub fn base64(text: &[u8]) -> Option<Vec<u8>> {
    LENIENT.decode(text).ok()
}

/// The SHA-256 of a public key. Two keys are the same key when it is equal.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    fn of(blob: &[u8]) -> Self {
        Self(Sha256::digest(blob).into())
    }

    /// Reads `SHA256:...`.
    pub fn parse(text: &[u8]) -> Option<Self> {
        let digest = base64(text.strip_prefix(b"SHA256:")?)?;
        digest.try_into().ok().map(Self)
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SHA256:{}", STANDARD_NO_PAD.encode(self.0))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// The name that SSH gives to this kind of key, such as `ssh-ed25519`.
    pub kind: String,
    /// The size, where the kind does not fix it already.
    pub bits: Option<u32>,
    pub fingerprint: Fingerprint,
}

impl PublicKey {
    /// A short name with the size, such as `rsa 3072`.
    pub fn title(&self) -> String {
        let name = self.kind.trim_end_matches("@openssh.com");
        let short = match name {
            "ssh-rsa" => "rsa",
            "ssh-dss" => "dsa",
            "ssh-ed25519" => "ed25519",
            "sk-ssh-ed25519" => "ed25519-sk",
            _ if name.starts_with("sk-ecdsa-") => "ecdsa-sk",
            _ if name.starts_with("ecdsa-") => "ecdsa",
            _ => name.trim_start_matches("ssh-"),
        };
        match self.bits {
            Some(bits) => format!("{short} {bits}"),
            None => short.to_owned(),
        }
    }

    pub fn is_rsa(&self) -> bool {
        self.kind == "ssh-rsa"
    }

    pub fn is_dsa(&self) -> bool {
        self.kind == "ssh-dss"
    }
}

/// What an authority says about a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub id: String,
    pub principals: Vec<String>,
    /// The last second in which it is valid. `None` is forever.
    pub until: Option<Timestamp>,
    pub authority: Fingerprint,
}

/// A public key, with a certificate when the text held one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub key: PublicKey,
    pub certificate: Option<Certificate>,
}

/// The kinds with a known number of fields after the name. A new kind has a
/// fingerprint all the same.
fn fields(kind: &str) -> Option<usize> {
    Some(match kind.trim_end_matches("@openssh.com") {
        "ssh-rsa"
        | "sk-ssh-ed25519"
        | "ecdsa-sha2-nistp256"
        | "ecdsa-sha2-nistp384"
        | "ecdsa-sha2-nistp521" => 2,
        "ssh-dss" => 4,
        "ssh-ed25519" | "ssh-mldsa44-ed25519" | "ssh-mldsa87-p384" => 1,
        "sk-ecdsa-sha2-nistp256" => 3,
        _ => return None,
    })
}

/// The kind of the key in a certificate, by the kind of the certificate.
fn certified(kind: &str) -> Option<String> {
    if let Some(plain) = kind.strip_suffix("-cert-v01@openssh.com") {
        let suffix = if plain.starts_with("sk-") {
            "@openssh.com"
        } else {
            ""
        };
        return Some(format!("{plain}{suffix}"));
    }
    kind.strip_suffix("-cert").map(str::to_owned)
}

/// Reads the binary form of a public key or certificate.
pub fn parse_blob(blob: &[u8]) -> Option<Parsed> {
    let mut reader = Reader(blob);
    let kind = kind(reader.string()?)?;
    if let Some(plain) = certified(kind) {
        return parse_certificate(&plain, reader);
    }
    if let Some(expected) = fields(kind) {
        for _ in 0..expected {
            reader.string()?;
        }
        if !reader.is_empty() {
            return None;
        }
    }
    let key = plain(kind, blob)?;
    Some(Parsed {
        key,
        certificate: None,
    })
}

fn kind(name: &[u8]) -> Option<&str> {
    let is_name = (1..=LONGEST_KIND).contains(&name.len()) && name.iter().all(u8::is_ascii_graphic);
    std::str::from_utf8(name).ok().filter(|_| is_name)
}

fn plain(kind: &str, blob: &[u8]) -> Option<PublicKey> {
    let mut reader = Reader(blob);
    reader.string()?;
    let bits = match kind {
        "ssh-rsa" => {
            reader.string()?;
            Some(bits(reader.string()?))
        }
        "ssh-dss" => Some(bits(reader.string()?)),
        _ if kind.contains("-nistp") => {
            let curve = kind.trim_end_matches("@openssh.com").rsplit("nistp").next();
            curve.and_then(|size| size.parse().ok())
        }
        "ssh-ed25519" if reader.string()?.len() != 32 => return None,
        _ => None,
    };
    if bits == Some(0) {
        return None;
    }
    Some(PublicKey {
        kind: kind.to_owned(),
        bits,
        fingerprint: Fingerprint::of(blob),
    })
}

fn parse_certificate(kind: &str, mut reader: Reader<'_>) -> Option<Parsed> {
    let mut blob = Vec::new();
    put(&mut blob, kind.as_bytes());
    let _nonce = reader.string()?;
    for _ in 0..fields(kind)? {
        put(&mut blob, reader.string()?);
    }
    let _serial = reader.u64()?;
    let role = reader.u32()?;
    let id = String::from_utf8_lossy(reader.string()?).into_owned();
    let mut names = Reader(reader.string()?);
    let mut principals = Vec::new();
    while !names.is_empty() {
        principals.push(String::from_utf8_lossy(names.string()?).into_owned());
    }
    let _from = reader.u64()?;
    let until = reader.u64()?;
    for _ in ["critical options", "extensions", "reserved"] {
        reader.string()?;
    }
    let authority = Fingerprint::of(reader.string()?);
    let _signature = reader.string()?;
    if role != CERTIFICATE_OF_A_USER || !reader.is_empty() {
        return None;
    }
    Some(Parsed {
        key: plain(kind, &blob)?,
        certificate: Some(Certificate {
            id,
            principals,
            until: i64::try_from(until)
                .ok()
                .and_then(|second| Timestamp::from_second(second).ok()),
            authority,
        }),
    })
}

/// Reads `<kind> <base64> [comment]`. The kind before the key has to be the one
/// inside of it, as sshd wants it.
pub fn parse_line(line: &[u8]) -> Option<(Parsed, String)> {
    let line = line.trim_ascii();
    let (name, rest) = split(line)?;
    let name = kind(name)?;
    let (encoded, comment) = split(rest).unwrap_or((rest, b""));
    let blob = base64(encoded)?;
    (Reader(&blob).string()? == name.as_bytes()).then_some(())?;
    Some((
        parse_blob(&blob)?,
        String::from_utf8_lossy(comment).into_owned(),
    ))
}

/// Splits at the first space or tab, and leaves out all that follow it.
fn split(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = text.iter().position(|byte| matches!(byte, b' ' | b'\t'))?;
    Some((&text[..end], text[end..].trim_ascii_start()))
}

#[cfg(test)]
pub(crate) mod tests {
    use base64::engine::general_purpose::STANDARD;
    use proptest::prelude::*;

    use super::*;

    /// A line with a made-up key.
    pub(crate) fn line(kind: &str, fields: &[&[u8]]) -> String {
        let mut blob = Vec::new();
        put(&mut blob, kind.as_bytes());
        for field in fields {
            put(&mut blob, field);
        }
        format!("{kind} {}", STANDARD.encode(blob))
    }

    pub(crate) fn ed25519(number: u8) -> String {
        line("ssh-ed25519", &[&[number; 32]])
    }

    fn title(line: &str) -> Option<String> {
        parse_line(line.as_bytes()).map(|(parsed, _)| parsed.key.title())
    }

    #[test]
    fn names_kind_and_size() {
        let number = |bytes: usize| [&[0][..], &vec![0xff; bytes][..]].concat();
        for (line, expected) in [
            (line("ssh-rsa", &[&[3], &number(128)]), "rsa 1024"),
            (
                line("ssh-dss", &[&number(128), &[1], &[1], &[1]]),
                "dsa 1024",
            ),
            (ed25519(1), "ed25519"),
            (
                line("ecdsa-sha2-nistp521", &[b"nistp521", &[4]]),
                "ecdsa 521",
            ),
            (
                line("sk-ssh-ed25519@openssh.com", &[&[1; 32], b"ssh:"]),
                "ed25519-sk",
            ),
            (
                line(
                    "sk-ecdsa-sha2-nistp256@openssh.com",
                    &[b"nistp256", &[4], b"ssh:"],
                ),
                "ecdsa-sk 256",
            ),
            (line("ssh-mldsa44-ed25519", &[&[1; 9]]), "mldsa44-ed25519"),
            (line("ssh-future", &[&[1; 9], &[2]]), "future"),
        ] {
            assert_eq!(title(&line).as_deref(), Some(expected));
        }
    }

    #[test]
    fn refuses_what_is_no_key() {
        let encoded = ed25519(1);
        let encoded = encoded.split(' ').nth(1).unwrap();
        for wrong in [
            String::new(),
            "ssh-ed25519".into(),
            "ssh-ed25519 !!!".into(),
            format!("ssh-rsa {encoded}"),
            line("ssh-ed25519", &[&[1; 31]]),
            line("ssh-ed25519", &[&[1; 32], &[1]]),
            line("ssh-rsa", &[&[3], &[]]),
            line("ssh-rsa", &[&[3]]),
        ] {
            assert_eq!(title(&wrong), None, "{wrong}");
        }
    }

    #[test]
    fn keeps_the_comment_with_its_spaces() {
        let line = format!("{}  two  words \r\n", ed25519(1));
        assert_eq!(parse_line(line.as_bytes()).unwrap().1, "two  words");
    }

    #[test]
    fn reads_a_fingerprint_that_it_wrote() {
        let fingerprint = Fingerprint::of(b"key");
        let text = fingerprint.to_string();
        assert_eq!(Fingerprint::parse(text.as_bytes()), Some(fingerprint));
        assert_eq!(Fingerprint::parse(b"SHA256:short"), None);
        assert_eq!(Fingerprint::parse(b"MD5:00"), None);
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_without_a_crash(bytes: Vec<u8>, kind in "(ssh|ecdsa)-[a-z0-9-]{1,30}") {
            _ = parse_blob(&bytes);
            _ = parse_line(&bytes);
            let mut blob = Vec::new();
            put(&mut blob, kind.as_bytes());
            blob.extend(&bytes);
            _ = parse_blob(&blob);
            let mut blob = Vec::new();
            put(&mut blob, b"ssh-ed25519-cert-v01@openssh.com");
            blob.extend(&bytes);
            _ = parse_blob(&blob);
        }
    }
}
