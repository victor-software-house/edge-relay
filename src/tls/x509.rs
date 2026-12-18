//! Small X.509 parser that reads cert serial numbers and expiry times.

use std::fmt::Write as _;
use std::mem;
use std::str::{self, FromStr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject as _;

use crate::error::CertificateParseError;

/// Serial number and expiry parsed from a binary X.509 leaf cert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafMetadata {
    /// Hex serial number without a leading sign byte.
    pub serial_hex: String,
    /// Certificate `notAfter` timestamp as UTC seconds since the Unix epoch.
    pub not_after_unix: u64,
}

impl LeafMetadata {
    /// Returns `notAfter` as a `SystemTime`.
    #[must_use]
    pub fn not_after_time(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.not_after_unix)
    }
}

/// Parses PEM certs from `pem_bytes` and returns the binary cert list.
///
/// # Errors
///
/// Returns an error if the PEM payload is malformed or contains no
/// certificates.
pub fn parse_pem_chain(
    pem_bytes: &[u8],
) -> Result<Vec<CertificateDer<'static>>, CertificateParseError> {
    let mut chain = Vec::new();
    for entry in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert = entry.map_err(CertificateParseError::InvalidPem)?;
        chain.push(cert);
    }
    if chain.is_empty() {
        return Err(CertificateParseError::MissingPemCertificate);
    }
    Ok(chain)
}

/// Extracts the hex serial and `notAfter` time from a binary leaf cert.
///
/// # Errors
///
/// Returns an error if the binary data is truncated, has unexpected tags, or
/// has an invalid validity string.
pub fn parse_leaf_metadata(der: &[u8]) -> Result<LeafMetadata, CertificateParseError> {
    let cert_seq = read_tag(der, 0x30, "certificate")?;
    let (tbs_bytes, _) = read_tlv(cert_seq.content, "tbsCertificate")?;
    let tbs = read_tag(tbs_bytes, 0x30, "tbsCertificate")?;

    let mut rest = tbs.content;
    if rest.first().copied() == Some(0xa0) {
        let (_, next) = read_tlv(rest, "version")?;
        rest = next;
    }

    let (serial_tlv, rest) = read_tlv(rest, "serialNumber")?;
    let serial = read_tag(serial_tlv, 0x02, "serialNumber")?;
    let serial_hex = format_serial_hex(serial.content);

    let (_, rest) = read_tlv(rest, "signature")?;
    let (_, rest) = read_tlv(rest, "issuer")?;
    let (validity_tlv, _) = read_tlv(rest, "validity")?;
    let validity = read_tag(validity_tlv, 0x30, "validity")?;
    let (_, not_after_tlv) = read_tlv(validity.content, "notBefore")?;
    let (not_after_node, _) = read_tlv(not_after_tlv, "notAfter")?;
    let not_after_unix = parse_asn1_time(not_after_node)?;

    Ok(LeafMetadata {
        serial_hex,
        not_after_unix,
    })
}

struct DerNode<'a> {
    tag: u8,
    content: &'a [u8],
}

fn read_tag<'a>(
    input: &'a [u8],
    expected_tag: u8,
    field: &'static str,
) -> Result<DerNode<'a>, CertificateParseError> {
    let (tlv, _) = read_tlv(input, field)?;
    let node = parse_node(tlv, field)?;
    if node.tag != expected_tag {
        return Err(CertificateParseError::MalformedDer { field });
    }
    Ok(node)
}

fn read_tlv<'a>(
    input: &'a [u8],
    field: &'static str,
) -> Result<(&'a [u8], &'a [u8]), CertificateParseError> {
    if input.len() < 2 {
        return Err(CertificateParseError::MalformedDer { field });
    }
    let (len, header_len) = read_length(&input[1..], field)?;
    let total = 1usize
        .checked_add(header_len)
        .and_then(|offset| offset.checked_add(len))
        .ok_or(CertificateParseError::MalformedDer { field })?;
    if input.len() < total {
        return Err(CertificateParseError::MalformedDer { field });
    }
    Ok((&input[..total], &input[total..]))
}

fn parse_node<'a>(
    input: &'a [u8],
    field: &'static str,
) -> Result<DerNode<'a>, CertificateParseError> {
    if input.len() < 2 {
        return Err(CertificateParseError::MalformedDer { field });
    }
    let tag = input[0];
    let (len, header_len) = read_length(&input[1..], field)?;
    let start = 1usize
        .checked_add(header_len)
        .ok_or(CertificateParseError::MalformedDer { field })?;
    let end = start
        .checked_add(len)
        .ok_or(CertificateParseError::MalformedDer { field })?;
    if input.len() < end {
        return Err(CertificateParseError::MalformedDer { field });
    }
    Ok(DerNode {
        tag,
        content: &input[start..end],
    })
}

fn read_length(input: &[u8], field: &'static str) -> Result<(usize, usize), CertificateParseError> {
    let first = *input
        .first()
        .ok_or(CertificateParseError::MalformedDer { field })?;
    if first < 0x80 {
        return Ok((usize::from(first), 1));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > mem::size_of::<usize>() || input.len() <= count {
        return Err(CertificateParseError::MalformedDer { field });
    }
    let mut len = 0usize;
    for byte in &input[1..=count] {
        len = (len << 8) | usize::from(*byte);
    }
    Ok((len, 1 + count))
}

fn format_serial_hex(bytes: &[u8]) -> String {
    let trimmed = if bytes.len() > 1 && bytes[0] == 0x00 { &bytes[1..] } else { bytes };
    let mut out = String::with_capacity(trimmed.len() * 2);
    for byte in trimmed {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn parse_asn1_time(tlv: &[u8]) -> Result<u64, CertificateParseError> {
    let node = parse_node(tlv, "notAfter")?;
    let Ok(raw) = str::from_utf8(node.content) else {
        return Err(CertificateParseError::MalformedDer { field: "notAfter" });
    };
    match node.tag {
        0x17 => parse_utc_time(raw),
        0x18 => parse_generalized_time(raw),
        _ => Err(CertificateParseError::MalformedDer { field: "notAfter" }),
    }
}

fn parse_utc_time(raw: &str) -> Result<u64, CertificateParseError> {
    if raw.len() != 13 || !raw.ends_with('Z') {
        return Err(CertificateParseError::InvalidValidity {
            raw: raw.to_owned(),
        });
    }
    let yy: i64 = parse_digits(&raw[0..2], raw)?;
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    let month: u32 = parse_digits(&raw[2..4], raw)?;
    let day: u32 = parse_digits(&raw[4..6], raw)?;
    let hour: u64 = parse_digits(&raw[6..8], raw)?;
    let minute: u64 = parse_digits(&raw[8..10], raw)?;
    let second: u64 = parse_digits(&raw[10..12], raw)?;
    civil_to_unix(year, month, day, hour, minute, second, raw)
}

fn parse_generalized_time(raw: &str) -> Result<u64, CertificateParseError> {
    if raw.len() != 15 || !raw.ends_with('Z') {
        return Err(CertificateParseError::InvalidValidity {
            raw: raw.to_owned(),
        });
    }
    let year: i64 = parse_digits(&raw[0..4], raw)?;
    let month: u32 = parse_digits(&raw[4..6], raw)?;
    let day: u32 = parse_digits(&raw[6..8], raw)?;
    let hour: u64 = parse_digits(&raw[8..10], raw)?;
    let minute: u64 = parse_digits(&raw[10..12], raw)?;
    let second: u64 = parse_digits(&raw[12..14], raw)?;
    civil_to_unix(year, month, day, hour, minute, second, raw)
}

fn parse_digits<T: FromStr>(slice: &str, raw: &str) -> Result<T, CertificateParseError> {
    if !slice.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(CertificateParseError::InvalidValidity {
            raw: raw.to_owned(),
        });
    }
    let Ok(parsed) = slice.parse::<T>() else {
        return Err(CertificateParseError::InvalidValidity {
            raw: raw.to_owned(),
        });
    };
    Ok(parsed)
}

fn civil_to_unix(
    year: i64,
    month: u32,
    day: u32,
    hour: u64,
    minute: u64,
    second: u64,
    raw: &str,
) -> Result<u64, CertificateParseError> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour >= 24
        || minute >= 60
        || second >= 60
    {
        return Err(CertificateParseError::InvalidValidity {
            raw: raw.to_owned(),
        });
    }
    let adj_year = year - i64::from(month <= 2);
    let era = adj_year.div_euclid(400);
    let yoe = adj_year.rem_euclid(400);
    let adj_month = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * adj_month + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days
        .checked_mul(86_400)
        .and_then(|base| u64::try_from(base).ok())
        .and_then(|base| base.checked_add(hour * 3600 + minute * 60 + second))
        .ok_or_else(|| CertificateParseError::InvalidValidity {
            raw: raw.to_owned(),
        })?;
    Ok(secs)
}
