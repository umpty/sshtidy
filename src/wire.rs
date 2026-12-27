//! Reads the binary form in which SSH writes numbers and strings.

/// Takes values from the front of a slice. `None` means that it ended too soon.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn bytes(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(taken)
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.bytes(4)?.try_into().ok().map(u32::from_be_bytes)
    }

    pub fn u64(&mut self) -> Option<u64> {
        self.bytes(8)?.try_into().ok().map(u64::from_be_bytes)
    }

    pub fn string(&mut self) -> Option<&'a [u8]> {
        let length = self.u32()?;
        self.bytes(usize::try_from(length).ok()?)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Appends a string with its length.
///
/// Every caller passes a part of a file of at most 16 MiB, so the length fits.
pub fn put(out: &mut Vec<u8>, string: &[u8]) {
    let length = u32::try_from(string.len()).unwrap_or(u32::MAX);
    out.extend(length.to_be_bytes());
    out.extend(string);
}

/// How many bits a positive number has.
pub fn bits(number: &[u8]) -> u32 {
    let zeros = number.iter().take_while(|byte| **byte == 0).count();
    let number = &number[zeros..];
    let bits = number.len() * 8
        - number
            .first()
            .map_or(0, |byte| byte.leading_zeros() as usize);
    u32::try_from(bits).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_only_what_is_there() {
        let mut bytes = Vec::new();
        put(&mut bytes, b"key");
        let mut reader = Reader(&bytes);
        assert_eq!(reader.string(), Some(&b"key"[..]));
        assert!(reader.is_empty());
        assert_eq!(Reader(&bytes[..6]).string(), None);
        assert_eq!(Reader(&[255; 6]).string(), None);
        assert_eq!(Reader(&[0; 3]).u32(), None);
    }

    #[test]
    fn counts_bits_without_leading_zeros() {
        for (number, expected) in [
            (&[][..], 0),
            (&[0, 0], 0),
            (&[1], 1),
            (&[0, 0x80, 0], 16),
            (&[3, 0], 10),
        ] {
            assert_eq!(bits(number), expected);
        }
    }
}
