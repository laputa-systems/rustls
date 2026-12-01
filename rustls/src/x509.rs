// Additional x509/asn1 functions to those provided in webpki/ring.

use alloc::vec::Vec;

/// Prepend stuff to `bytes` to put it in a DER SEQUENCE.
pub(crate) fn wrap_in_sequence(bytes: &[u8]) -> Vec<u8> {
    asn1_wrap(DER_SEQUENCE_TAG, bytes, &[])
}

/// Prepend stuff to `bytes` to put it in a DER BIT STRING.
pub(crate) fn wrap_in_bit_string(bytes: &[u8]) -> Vec<u8> {
    asn1_wrap(DER_BIT_STRING_TAG, &[0u8], bytes)
}

fn asn1_wrap(tag: u8, bytes_a: &[u8], bytes_b: &[u8]) -> Vec<u8> {
    let len = bytes_a.len() + bytes_b.len();

    if len <= 0x7f {
        // Short form
        let mut ret = Vec::with_capacity(2 + len);
        ret.push(tag);
        ret.push(len as u8);
        ret.extend_from_slice(bytes_a);
        ret.extend_from_slice(bytes_b);
        ret
    } else {
        // Long form
        let size = len.to_be_bytes();
        let leading_zero_bytes = size
            .iter()
            .position(|&x| x != 0)
            .unwrap_or(size.len());
        assert!(leading_zero_bytes < size.len());
        let encoded_bytes = size.len() - leading_zero_bytes;

        let mut ret = Vec::with_capacity(2 + encoded_bytes + len);
        ret.push(tag);

        ret.push(0x80 + encoded_bytes as u8);
        ret.extend_from_slice(&size[leading_zero_bytes..]);

        ret.extend_from_slice(bytes_a);
        ret.extend_from_slice(bytes_b);
        ret
    }
}

const DER_SEQUENCE_TAG: u8 = 0x30;
const DER_BIT_STRING_TAG: u8 = 0x03;

/// Returns the `SubjectPublicKeyInfo` element of a DER certificate, tag and
/// length included.
///
/// RFC 5280: `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
/// signatureValue }` and `TBSCertificate ::= SEQUENCE { version [0] OPTIONAL,
/// serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo,
/// ... }`.
///
/// Returns `None` for anything that does not have that shape.
pub(crate) fn subject_public_key_info(certificate: &[u8]) -> Option<&[u8]> {
    let certificate = der_content(certificate, DER_SEQUENCE_TAG)?;
    let tbs = der_content(certificate, DER_SEQUENCE_TAG)?;

    // version is an optional [0] EXPLICIT element.
    let tbs = match tbs.first() {
        Some(0xa0) => der_skip(tbs)?,
        _ => tbs,
    };

    // serialNumber, signature, issuer, validity and subject.
    let mut rest = tbs;
    for _ in 0..5 {
        rest = der_skip(rest)?;
    }

    der_element(rest, DER_SEQUENCE_TAG).map(|(spki, _)| spki)
}

fn der_element(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    if *bytes.first()? != tag {
        return None;
    }

    let (header_len, content_len) = der_header(bytes)?;
    let total_len = header_len.checked_add(content_len)?;
    Some((bytes.get(..total_len)?, bytes.get(total_len..)?))
}

fn der_content(bytes: &[u8], tag: u8) -> Option<&[u8]> {
    if *bytes.first()? != tag {
        return None;
    }

    let (header_len, content_len) = der_header(bytes)?;
    bytes.get(header_len..header_len.checked_add(content_len)?)
}

fn der_skip(bytes: &[u8]) -> Option<&[u8]> {
    let (header_len, content_len) = der_header(bytes)?;
    bytes.get(header_len.checked_add(content_len)?..)
}

fn der_header(bytes: &[u8]) -> Option<(usize, usize)> {
    let tag = *bytes.first()?;
    if tag & 0x1f == 0x1f {
        // High-tag-number form; X.509 uses single-octet tags.
        return None;
    }

    let first = *bytes.get(1)?;
    if first & 0x80 == 0 {
        return Some((2, usize::from(first)));
    }

    let length_octets = usize::from(first & 0x7f);
    if length_octets == 0 || length_octets > 4 {
        // Indefinite length is not DER.
        return None;
    }

    let mut length = 0usize;
    for octet in bytes.get(2..2 + length_octets)? {
        length = length.checked_mul(256)?.checked_add(usize::from(*octet))?;
    }

    Some((2 + length_octets, length))
}

#[cfg(test)]
mod tests {
    use std::vec;

    use super::*;

    #[test]
    fn test_empty() {
        assert_eq!(vec![0x30, 0x00], wrap_in_sequence(&[]));
    }

    #[test]
    fn test_small() {
        assert_eq!(
            vec![0x30, 0x04, 0x00, 0x11, 0x22, 0x33],
            wrap_in_sequence(&[0x00, 0x11, 0x22, 0x33])
        );
    }

    #[test]
    fn test_medium() {
        let mut val = Vec::new();
        val.resize(255, 0x12);
        assert_eq!(
            vec![0x30, 0x81, 0xff, 0x12, 0x12, 0x12],
            wrap_in_sequence(&val)[..6]
        );
    }

    #[test]
    fn test_large() {
        let mut val = Vec::new();
        val.resize(4660, 0x12);
        wrap_in_sequence(&val);
        assert_eq!(
            vec![0x30, 0x82, 0x12, 0x34, 0x12, 0x12],
            wrap_in_sequence(&val)[..6]
        );
    }

    #[test]
    fn test_huge() {
        let mut val = Vec::new();
        val.resize(0xffff, 0x12);
        let result = wrap_in_sequence(&val);
        assert_eq!(vec![0x30, 0x82, 0xff, 0xff, 0x12, 0x12], result[..6]);
        assert_eq!(result.len(), 0xffff + 4);
    }

    #[test]
    fn test_gigantic() {
        let mut val = Vec::new();
        val.resize(0x100000, 0x12);
        let result = wrap_in_sequence(&val);
        assert_eq!(vec![0x30, 0x83, 0x10, 0x00, 0x00, 0x12, 0x12], result[..7]);
        assert_eq!(result.len(), 0x100000 + 5);
    }

    #[test]
    fn test_ludicrous() {
        let mut val = Vec::new();
        val.resize(0x1000000, 0x12);
        let result = wrap_in_sequence(&val);
        assert_eq!(
            vec![0x30, 0x84, 0x01, 0x00, 0x00, 0x00, 0x12, 0x12],
            result[..8]
        );
        assert_eq!(result.len(), 0x1000000 + 6);
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        assert!(body.len() < 0x80);
        let mut out = vec![tag, body.len() as u8];
        out.extend_from_slice(body);
        out
    }

    fn certificate(spki: &[u8], version: Option<&[u8]>) -> Vec<u8> {
        let mut tbs = Vec::new();
        if let Some(version) = version {
            tbs.extend_from_slice(&tlv(0xa0, version));
        }
        for field in [
            tlv(0x02, &[0x01]),
            tlv(0x30, &[]),
            tlv(0x30, &[]),
            tlv(0x30, &[]),
            tlv(0x30, &[]),
        ] {
            tbs.extend_from_slice(&field);
        }
        tbs.extend_from_slice(spki);

        let mut certificate = tlv(0x30, &tbs);
        certificate.extend_from_slice(&tlv(0x30, &[]));
        certificate.extend_from_slice(&tlv(0x03, &[0x00]));
        tlv(0x30, &certificate)
    }

    #[test]
    fn subject_public_key_info_is_extracted() {
        let spki = tlv(0x30, &[0x30, 0x00, 0x03, 0x01, 0x00]);

        for version in [None, Some(&tlv(0x02, &[0x02])[..])] {
            let certificate = certificate(&spki, version);
            assert_eq!(subject_public_key_info(&certificate), Some(&spki[..]));
        }

        let certificate = certificate(&spki, None);
        assert_eq!(subject_public_key_info(&certificate[..2]), None);
        assert_eq!(subject_public_key_info(&certificate[2..]), None);
        assert_eq!(subject_public_key_info(&[0x31, 0x00]), None);
    }

    #[test]
    fn test_wrap_in_bit_string() {
        // The BIT STRING encoding starts with a single octet on
        // the front saying how many bits to disregard from the
        // last octet. So this zero means "no bits" unused, which
        // is correct because our input is an string of octets.
        //
        // So if we encode &[0x55u8] with this function, we should get:
        //
        // 0x03    0x02    0x00                0x55
        // ^ tag   ^ len   ^ no unused bits    ^ value
        assert_eq!(wrap_in_bit_string(&[0x55u8]), vec![0x03, 0x02, 0x00, 0x55]);
    }
}
