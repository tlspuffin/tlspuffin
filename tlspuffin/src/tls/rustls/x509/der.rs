//! DER, as much as the X.509 terms need (X.690 §8, §10): a tag of one byte, a definite length in
//! its minimal form, a content. Writing always gives the minimal form; reading refuses any other
//! (a long form for a length below 128, a leading zero byte, an indefinite length, a tag of more
//! than one byte), so that what reads encodes back to the same bytes.

use puffin::codec::Reader;

/// The tags the X.509 terms name (X.690 §8.1.2, X.680 §8.6).
pub mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const NULL: u8 = 0x05;
    pub const OID: u8 = 0x06;
    pub const UTF8_STRING: u8 = 0x0c;
    pub const PRINTABLE_STRING: u8 = 0x13;
    pub const TELETEX_STRING: u8 = 0x14;
    pub const IA5_STRING: u8 = 0x16;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const UNIVERSAL_STRING: u8 = 0x1c;
    pub const BMP_STRING: u8 = 0x1e;
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;
    /// `[n]` of a constructed (EXPLICIT, or IMPLICIT of a constructed type) element
    #[must_use]
    pub const fn context_constructed(n: u8) -> u8 {
        0xa0 | n
    }
    /// `[n]` of a primitive IMPLICIT element
    #[must_use]
    pub const fn context_primitive(n: u8) -> u8 {
        0x80 | n
    }
}

/// Appends the element of tag `tag` and content `content` to `out`.
pub fn write(tag: u8, content: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    write_length(content.len(), out);
    out.extend_from_slice(content);
}

/// The element of tag `tag` and content `content`.
#[must_use]
pub fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    write(tag, content, &mut out);
    out
}

fn write_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

/// The tag and the content of the element at the start of `der`, and what follows it; `None` if
/// it is not a DER element.
#[must_use]
pub fn split(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, header, len) = header(der)?;
    let end = header.checked_add(len)?;
    let content = der.get(header..end)?;
    Some((tag, content, &der[end..]))
}

/// (tag, length of the header, length of the content) of the element at the start of `der`.
fn header(der: &[u8]) -> Option<(u8, usize, usize)> {
    let tag = *der.first()?;
    if tag & 0x1f == 0x1f {
        // a tag number above 30 (X.690 §8.1.2.4): never in X.509 terms
        return None;
    }
    let first = *der.get(1)?;
    if first < 0x80 {
        return Some((tag, 2, usize::from(first)));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 {
        // indefinite (BER) or longer than any certificate
        return None;
    }
    let bytes = der.get(2..2 + count)?;
    if bytes[0] == 0 {
        return None;
    }
    let len = bytes.iter().fold(0usize, |n, b| (n << 8) | usize::from(*b));
    if len < 0x80 {
        return None;
    }
    Some((tag, 2 + count, len))
}

/// Takes the next element from `r`: its tag and content.
pub fn read<'a>(r: &'a mut Reader) -> Option<(u8, &'a [u8])> {
    let (_, header, len) = header(r.peek(r.left().min(6))?)?;
    let bytes = r.take(header.checked_add(len)?)?;
    Some((bytes[0], &bytes[header..]))
}

/// Takes the next element from `r` (all of its bytes); `None` if it is not a DER element.
pub fn read_whole<'a>(r: &'a mut Reader) -> Option<&'a [u8]> {
    let (_, header, len) = header(r.peek(r.left().min(6))?)?;
    r.take(header.checked_add(len)?)
}

/// The tag of the next element of `r`, if any is left.
#[must_use]
pub fn peek_tag(r: &Reader) -> Option<u8> {
    r.peek(1).map(|b| b[0])
}

/// The elements of `content` (the content of a SEQUENCE or a SET), each whole; `None` if one is
/// not a DER element.
#[must_use]
pub fn elements(mut content: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = vec![];
    while !content.is_empty() {
        let (_, header, len) = header(content)?;
        let end = header.checked_add(len)?;
        out.push(content.get(..end)?);
        content = &content[end..];
    }
    Some(out)
}

/// The content of an OBJECT IDENTIFIER of arcs `arcs` (X.690 §8.19): the first two in one
/// subidentifier, each in base 128.
#[must_use]
pub fn oid(arcs: &[u64]) -> Vec<u8> {
    let mut out = vec![];
    let mut push = |mut value: u64| {
        let mut digits = vec![(value & 0x7f) as u8];
        value >>= 7;
        while value > 0 {
            digits.push(0x80 | (value & 0x7f) as u8);
            value >>= 7;
        }
        out.extend(digits.iter().rev());
    };
    match arcs {
        [] => {}
        [first] => push(first * 40),
        [first, second, rest @ ..] => {
            push(first * 40 + second);
            for arc in rest {
                push(*arc);
            }
        }
    }
    out
}

/// The content of the INTEGER `value` (X.690 §8.3: two's complement, minimal).
#[must_use]
pub fn integer(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(7);
    let mut out = bytes[skip..].to_vec();
    if out[0] & 0x80 != 0 {
        out.insert(0, 0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_are_minimal() {
        assert_eq!(element(0x04, &[]), [0x04, 0x00]);
        assert_eq!(element(0x04, &[7; 0x7f])[..2], [0x04, 0x7f]);
        assert_eq!(element(0x04, &[7; 0x80])[..3], [0x04, 0x81, 0x80]);
        assert_eq!(element(0x04, &[7; 0x1234])[..4], [0x04, 0x82, 0x12, 0x34]);
        for len in [0, 1, 0x7f, 0x80, 0xff, 0x100, 0x1234, 0x10000] {
            let der = element(0x30, &vec![0; len]);
            assert_eq!(
                split(&der).map(|(t, c, r)| (t, c.len(), r.len())),
                Some((0x30, len, 0))
            );
        }
        // not DER: long form of a short length, leading zero, indefinite, high tag number
        assert!(split(&[0x04, 0x81, 0x05, 0, 0, 0, 0, 0]).is_none());
        assert!(split(&[0x04, 0x82, 0x00, 0x80]).is_none());
        assert!(split(&[0x30, 0x80, 0, 0]).is_none());
        assert!(split(&[0x1f, 0x22, 0x00]).is_none());
        assert!(split(&[0x04, 0x05, 0]).is_none());
    }

    /// X.690 §8.19.5 and RFC 5280's OIDs
    #[test]
    fn oids_and_integers() {
        assert_eq!(oid(&[2, 5, 29, 19]), [0x55, 0x1d, 0x13]);
        assert_eq!(
            oid(&[1, 2, 840, 113549, 1, 1, 11]),
            [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]
        );
        assert_eq!(oid(&[2, 999, 3]), [0x88, 0x37, 0x03]);
        assert_eq!(integer(0), [0]);
        assert_eq!(integer(127), [0x7f]);
        assert_eq!(integer(128), [0, 0x80]);
        assert_eq!(integer(256), [1, 0]);
        assert_eq!(
            integer(u64::MAX),
            [0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
    }
}
