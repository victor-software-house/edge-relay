//! Mock test helper that reads a signing request key.

use rcgen::{PKCS_ECDSA_P256_SHA256, PublicKeyAlgorithm, PublicKeyData};
use rustls_pki_types::CertificateSigningRequestDer;
use rustls_pki_types::pem::PemObject as _;

/// Public key bytes read from a signing request for test certs.
pub struct CsrPublicKey(Vec<u8>);

impl PublicKeyData for CsrPublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
        PKCS_ECDSA_P256_SHA256.key_algorithm()
    }
}

/// Reads the public key bytes from a PEM signing request.
pub fn parse_csr_pubkey(csr_pem: &[u8]) -> CsrPublicKey {
    let der = CertificateSigningRequestDer::from_pem_slice(csr_pem).expect("parse csr pem");
    let (_, outer_seq) = read_tlv(der.as_ref(), 0x30).expect("outer csr sequence");
    let (_, req_info) = read_tlv(outer_seq, 0x30).expect("certification request info");
    let (rest, _) = read_tlv(req_info, 0x02).expect("csr version");
    let (rest, _) = read_tlv(rest, 0x30).expect("csr subject");
    let (_, spki) = read_tlv(rest, 0x30).expect("csr subject public key info");
    let (rest, _) = read_tlv(spki, 0x30).expect("csr spki algorithm");
    let (_, bit_string) = read_tlv(rest, 0x03).expect("csr subject public key bits");
    let (&unused_bits, key_bytes) = bit_string.split_first().expect("non-empty bit string");
    assert_eq!(unused_bits, 0, "unexpected unused bits in csr public key");
    CsrPublicKey(key_bytes.to_vec())
}

fn read_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    let (&tag, after_tag) = input.split_first()?;
    if tag != expected_tag {
        return None;
    }
    let (&first_len, after_first) = after_tag.split_first()?;
    let (len, rest) = if first_len < 0x80 {
        (usize::from(first_len), after_first)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > size_of::<usize>() || after_first.len() < count {
            return None;
        }
        let mut len = 0usize;
        for byte in &after_first[..count] {
            len = (len << 8) | usize::from(*byte);
        }
        (len, &after_first[count..])
    };
    if rest.len() < len {
        return None;
    }
    let (value, tail) = rest.split_at(len);
    Some((tail, value))
}
