//! Finds the public part of a private key in the older formats, which are
//! written in DER.

use crate::wire::{bits, put};

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OBJECT: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
const FIRST_OPTION: u8 = 0xa0;
const SECOND_OPTION: u8 = 0xa1;

const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const DSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01];
const ELLIPTIC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];

const PRIME_256: &[u8] = &[
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];
const PRIME_384: &[u8] = &[
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
];

const PRIME_521: [u8; 66] = {
    let mut prime = [0xff; 66];
    prime[0] = 1;
    prime
};

/// What the file says about the public key.
#[derive(Debug, PartialEq, Eq)]
pub enum Public {
    /// The public key as SSH writes it.
    Blob(Vec<u8>),
    /// The file has only the private part.
    Absent,
    /// A kind of key that SSH does not use.
    Foreign,
}

struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let (&tag, rest) = self.0.split_first()?;
        let (&first, mut rest) = rest.split_first()?;
        let length = if first < 0x80 {
            usize::from(first)
        } else {
            let (size, after) = rest.split_at_checked(usize::from(first & 0x7f))?;
            if !(1..=4).contains(&size.len()) {
                return None;
            }
            rest = after;
            size.iter()
                .fold(0, |length, byte| length << 8 | usize::from(*byte))
        };
        let (content, rest) = rest.split_at_checked(length)?;
        self.0 = rest;
        Some((tag, content))
    }

    fn take(&mut self, expected: u8) -> Option<&'a [u8]> {
        self.next()
            .filter(|(tag, _)| *tag == expected)
            .map(|(_, content)| content)
    }

    /// The content of the value with this tag, when it is still to come.
    fn find(&mut self, wanted: u8) -> Option<&'a [u8]> {
        while let Some((tag, content)) = self.next() {
            if tag == wanted {
                return Some(content);
            }
        }
        None
    }
}

/// `BEGIN RSA PRIVATE KEY`.
pub fn rsa(der: &[u8]) -> Option<Public> {
    let mut fields = Der(Der(der).take(SEQUENCE)?);
    fields.take(INTEGER)?;
    let modulus = fields.take(INTEGER)?;
    let exponent = fields.take(INTEGER)?;
    (bits(modulus) > 0).then(|| blob("ssh-rsa", &[exponent, modulus]))
}

/// `BEGIN DSA PRIVATE KEY`.
pub fn dsa(der: &[u8]) -> Option<Public> {
    let mut fields = Der(Der(der).take(SEQUENCE)?);
    fields.take(INTEGER)?;
    let mut numbers = Vec::new();
    for _ in ["p", "q", "g", "y"] {
        numbers.push(fields.take(INTEGER)?);
    }
    Some(blob("ssh-dss", &numbers))
}

/// `BEGIN EC PRIVATE KEY`.
pub fn elliptic(der: &[u8]) -> Option<Public> {
    elliptic_on(der, None)
}

/// The names of a curve that SSH uses. It is written as its number or, by the
/// `ssh-keygen` of macOS, as the prime and all else that defines it.
fn named(curve: &[u8]) -> Option<(&'static str, &'static str)> {
    let (tag, content) = Der(curve).next()?;
    let prime = if tag == SEQUENCE {
        let mut defined = Der(content);
        defined.take(INTEGER)?;
        let mut field = Der(defined.take(SEQUENCE)?);
        field.take(OBJECT)?;
        Some(field.take(INTEGER)?)
    } else {
        None
    };
    let is_curve = |number: &[u8], known: &[u8]| match prime {
        Some(prime) => prime.strip_prefix(&[0]).unwrap_or(prime) == known,
        None => tag == OBJECT && content == number,
    };
    if is_curve(P256, PRIME_256) {
        Some(("ecdsa-sha2-nistp256", "nistp256"))
    } else if is_curve(P384, PRIME_384) {
        Some(("ecdsa-sha2-nistp384", "nistp384"))
    } else if is_curve(P521, &PRIME_521) {
        Some(("ecdsa-sha2-nistp521", "nistp521"))
    } else {
        None
    }
}

/// `curve` is the one that was named outside of the key.
fn elliptic_on(der: &[u8], curve: Option<&[u8]>) -> Option<Public> {
    let mut fields = Der(Der(der).take(SEQUENCE)?);
    fields.take(INTEGER)?;
    fields.take(OCTET_STRING)?;
    let mut options = Der(fields.0);
    let curve = options.find(FIRST_OPTION).or(curve)?;
    let Some((kind, name)) = named(curve) else {
        return Some(Public::Foreign);
    };
    let Some(public) = fields.find(SECOND_OPTION) else {
        return Some(Public::Absent);
    };
    let point = Der(public).take(BIT_STRING)?.strip_prefix(&[0])?;
    Some(blob(kind, &[name.as_bytes(), point]))
}

/// `BEGIN PRIVATE KEY`, for every kind.
pub fn pkcs8(der: &[u8]) -> Option<Public> {
    let mut fields = Der(Der(der).take(SEQUENCE)?);
    fields.take(INTEGER)?;
    let mut algorithm = Der(fields.take(SEQUENCE)?);
    let content = fields.take(OCTET_STRING)?;
    match algorithm.take(OBJECT)? {
        RSA => rsa(content),
        ELLIPTIC => elliptic_on(content, Some(algorithm.0)),
        DSA | ED25519 => Some(Public::Absent),
        _ => Some(Public::Foreign),
    }
}

fn blob(kind: &str, fields: &[&[u8]]) -> Public {
    let mut blob = Vec::new();
    put(&mut blob, kind.as_bytes());
    for field in fields {
        put(&mut blob, field);
    }
    Public::Blob(blob)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_length_beyond_the_end_is_refused() {
        for wrong in [
            &[SEQUENCE][..],
            &[SEQUENCE, 5, 0],
            &[SEQUENCE, 0x84, 255, 255, 255, 255],
            &[SEQUENCE, 0x80],
            &[SEQUENCE, 0x85, 0, 0, 0, 0, 1, 0],
        ] {
            assert_eq!(rsa(wrong), None);
        }
    }

    #[test]
    fn a_curve_that_ssh_does_not_use_is_foreign() {
        let curve = [OBJECT, 5, 0x2b, 0x81, 0x04, 0x00, 0x0a];
        assert_eq!(named(&curve), None);
        assert_eq!(named(&[]), None);
        let inner = [
            &[INTEGER, 1, 1, OCTET_STRING, 1, 9, FIRST_OPTION, 7][..],
            &curve,
        ]
        .concat();
        let der = [&[SEQUENCE, 15][..], &inner].concat();
        assert_eq!(elliptic(&der), Some(Public::Foreign));
    }

    #[test]
    fn an_elliptic_key_may_leave_its_public_part_out() {
        let mut inner = vec![
            INTEGER,
            1,
            1,
            OCTET_STRING,
            1,
            9,
            FIRST_OPTION,
            10,
            OBJECT,
            8,
        ];
        inner.extend(P256);
        let mut der = vec![SEQUENCE, u8::try_from(inner.len()).unwrap()];
        der.extend(&inner);
        assert_eq!(elliptic(&der), Some(Public::Absent));
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_without_a_crash(bytes: Vec<u8>, length: u8) {
            let mut der = vec![SEQUENCE, length, INTEGER, 1, 0];
            der.extend(bytes);
            _ = (rsa(&der), dsa(&der), elliptic(&der), pkcs8(&der));
        }
    }
}
