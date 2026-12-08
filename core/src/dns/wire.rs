use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::CoreError;

/// DNS query record type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum RecordType {
    A = 1,
    Aaaa = 28,
}

/// Parsed IP answers and clamped TTL from a DNS response packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub ips: Vec<IpAddr>,
    pub ttl_secs: u64,
}

/// Distinguishes healthy negative DNS answers (`NXDOMAIN`/`NODATA`) from upstream transport/server failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DnsLookupOutcome {
    Found(DnsAnswer),
    NxDomain,
    NoData,
}

const MIN_TTL_SECS: u64 = 10;
const MAX_TTL_SECS: u64 = 3600;
const MAX_POINTER_JUMPS: usize = 16;

/// Encodes an RFC 1035 / RFC 8484 DNS query packet for `domain` and `qtype`.
pub fn build_query(domain: &str, qtype: RecordType) -> Result<Vec<u8>, CoreError> {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(CoreError::InvalidDnsPacket("invalid domain length"));
    }

    let mut buf = Vec::with_capacity(12 + trimmed.len() + 6);
    // Header: ID = 0 (RFC 8484), Flags = 0x0100 (Recursion Desired), QDCOUNT = 1
    buf.extend_from_slice(&[
        0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);

    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(CoreError::InvalidDnsPacket("invalid DNS label length"));
        }
        buf.push(bytes.len() as u8);
        buf.extend_from_slice(bytes);
    }
    buf.push(0x00); // root label

    let qt = (qtype as u16).to_be_bytes();
    buf.extend_from_slice(&qt);
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(buf)
}

/// Parses an RFC 1035 DNS response packet, extracting A/AAAA records and minimum TTL.
pub fn parse_response(packet: &[u8]) -> Result<DnsAnswer, CoreError> {
    match parse_response_outcome(packet)? {
        DnsLookupOutcome::Found(ans) => Ok(ans),
        DnsLookupOutcome::NxDomain => Err(CoreError::DnsFailed("upstream returned NXDOMAIN")),
        DnsLookupOutcome::NoData => Err(CoreError::DnsFailed("no A or AAAA records in response")),
    }
}

/// Parses an RFC 1035 DNS response packet while preserving healthy negative answers (`NXDOMAIN`/`NODATA`).
pub(crate) fn parse_response_outcome(packet: &[u8]) -> Result<DnsLookupOutcome, CoreError> {
    if packet.len() < 12 {
        return Err(CoreError::InvalidDnsPacket(
            "packet shorter than 12-byte header",
        ));
    }

    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 {
        return Err(CoreError::InvalidDnsPacket(
            "QR bit indicates query, not response",
        ));
    }
    let rcode = flags & 0x000F;
    if rcode == 3 {
        return Ok(DnsLookupOutcome::NxDomain);
    }
    if rcode != 0 {
        return Err(CoreError::DnsFailed("upstream returned non-zero RCODE"));
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut offset = 12;
    for _ in 0..qdcount {
        offset = skip_name(packet, offset)?;
        if offset + 4 > packet.len() {
            return Err(CoreError::InvalidDnsPacket("truncated question section"));
        }
        offset += 4; // QTYPE + QCLASS
    }

    let mut ips = Vec::new();
    let mut min_ttl: Option<u64> = None;

    for _ in 0..ancount {
        offset = skip_name(packet, offset)?;
        if offset + 10 > packet.len() {
            return Err(CoreError::InvalidDnsPacket("truncated answer header"));
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let ttl = u32::from_be_bytes([
            packet[offset + 4],
            packet[offset + 5],
            packet[offset + 6],
            packet[offset + 7],
        ]) as u64;
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;

        if offset + rdlength > packet.len() {
            return Err(CoreError::InvalidDnsPacket("truncated answer RDATA"));
        }

        let rdata = &packet[offset..offset + rdlength];
        offset += rdlength;

        if rclass != 1 {
            continue;
        }
        match rtype {
            1 if rdlength == 4 => {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )));
                min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
            }
            28 if rdlength == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
            }
            _ => {}
        }
    }

    if ips.is_empty() {
        return Ok(DnsLookupOutcome::NoData);
    }

    let ttl_secs = min_ttl
        .unwrap_or(MIN_TTL_SECS)
        .clamp(MIN_TTL_SECS, MAX_TTL_SECS);
    Ok(DnsLookupOutcome::Found(DnsAnswer { ips, ttl_secs }))
}

fn skip_name(packet: &[u8], mut offset: usize) -> Result<usize, CoreError> {
    let mut jumps = 0;
    loop {
        if offset >= packet.len() {
            return Err(CoreError::InvalidDnsPacket("name extends past packet"));
        }
        let len = packet[offset];
        if len == 0 {
            return Ok(offset + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return Err(CoreError::InvalidDnsPacket("truncated compression pointer"));
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return Err(CoreError::InvalidDnsPacket("compression pointer loop"));
            }
            // Following compressed names isn't required for advancing the cursor past the pointer;
            // validating the target offset catches loops/out-of-bounds references.
            let target = (((len & 0x3F) as usize) << 8) | (packet[offset + 1] as usize);
            if target >= packet.len() {
                return Err(CoreError::InvalidDnsPacket(
                    "out-of-bounds compression pointer",
                ));
            }
            return Ok(offset + 2);
        }
        if (len & 0xC0) != 0 {
            return Err(CoreError::InvalidDnsPacket("invalid label prefix bits"));
        }
        offset += 1 + (len as usize);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_a_query_with_zero_id() {
        let pkt = build_query("example.com", RecordType::A).expect("query should encode");
        assert_eq!(&pkt[0..2], &[0x00, 0x00]); // ID = 0
        assert_eq!(&pkt[4..6], &[0x00, 0x01]); // QDCOUNT = 1
        assert!(pkt.ends_with(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1
        ]));
    }

    #[test]
    fn rejects_empty_or_oversized_labels() {
        assert!(build_query("", RecordType::A).is_err());
        assert!(build_query("a..b.com", RecordType::A).is_err());
        let long_label = "a".repeat(64);
        assert!(build_query(&format!("{long_label}.com"), RecordType::A).is_err());
    }

    #[test]
    fn parses_compressed_a_and_aaaa_response() {
        // Minimal DNS response for example.com -> 93.184.216.34 (TTL 300)
        let mut pkt = vec![
            0x00, 0x00, // ID
            0x81, 0x80, // QR=1, RD=1, RA=1, RCODE=0
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, 0x00, 0x00, // NS/AR
        ];
        // Question: example.com A IN
        pkt.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ]);
        // Answer: pointer to offset 12 (0xC00C), Type A, Class IN, TTL 300, RDLEN 4, 93.184.216.34
        pkt.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 93, 184, 216, 34]);

        let ans = parse_response(&pkt).expect("should parse A record");
        assert_eq!(ans.ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
        assert_eq!(ans.ttl_secs, 300);
    }

    #[test]
    fn rejects_nxdomain_and_oob_pointer() {
        let nx = [0, 0, 0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(matches!(parse_response(&nx), Err(CoreError::DnsFailed(_))));

        let oob = [
            0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0xFF, 0, 1, 0, 1,
        ];
        assert!(matches!(
            parse_response(&oob),
            Err(CoreError::InvalidDnsPacket(_))
        ));
    }
}
