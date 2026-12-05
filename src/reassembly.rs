use crate::parser::{LinkType, ParseError};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_DATAGRAM_BYTES: usize = 65_535;
pub const FRAGMENT_TIMEOUT_MS: u64 = 30_000;
pub const MAX_INFLIGHT_DATAGRAMS: usize = 512;
pub const MAX_INFLIGHT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct FragmentStats {
    pub reassembled_datagrams: u64,
    pub timed_out_fragments: u64,
    pub dropped_fragments: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FragmentKey {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub id: u32,
    pub protocol: u8,
}

#[derive(Debug)]
pub enum FragmentAction {
    PassThrough,
    Pending,
    Reassembled {
        src_ip: IpAddr,
        dst_ip: IpAddr,
        ttl: Option<u8>,
        protocol: u8,
        payload: Vec<u8>,
    },
    OverlapAlert {
        src_ip: IpAddr,
        detail: String,
    },
    Dropped,
}

struct FragmentSlice {
    key: FragmentKey,
    ttl: Option<u8>,
    offset: usize,
    more_fragments: bool,
    payload: Vec<u8>,
}

struct InFlightDatagram {
    created_ms: u64,
    ttl: Option<u8>,
    total_len: Option<usize>,
    ranges: Vec<(usize, usize)>,
    buffer: Vec<u8>,
    fragment_count: u64,
}

pub struct FragmentReassembler {
    max_datagrams: usize,
    max_bytes: usize,
    timeout_ms: u64,
    in_flight: HashMap<FragmentKey, InFlightDatagram>,
    order: VecDeque<FragmentKey>,
    current_bytes: usize,
    stats: FragmentStats,
}

impl Default for FragmentReassembler {
    fn default() -> Self {
        Self::new(
            MAX_INFLIGHT_DATAGRAMS,
            MAX_INFLIGHT_BYTES,
            FRAGMENT_TIMEOUT_MS,
        )
    }
}

impl FragmentReassembler {
    pub fn new(max_datagrams: usize, max_bytes: usize, timeout_ms: u64) -> Self {
        Self {
            max_datagrams,
            max_bytes,
            timeout_ms,
            in_flight: HashMap::new(),
            order: VecDeque::new(),
            current_bytes: 0,
            stats: FragmentStats::default(),
        }
    }

    pub fn stats(&self) -> FragmentStats {
        self.stats
    }

    pub fn in_flight_len(&self) -> usize {
        self.in_flight.len()
    }

    pub fn current_bytes(&self) -> usize {
        self.current_bytes
    }

    pub fn expire(&mut self, now_ms: u64) {
        while let Some(front_key) = self.order.front().copied() {
            let expired = self
                .in_flight
                .get(&front_key)
                .is_some_and(|entry| now_ms.saturating_sub(entry.created_ms) > self.timeout_ms);
            if !expired {
                if !self.in_flight.contains_key(&front_key) {
                    self.order.pop_front();
                    continue;
                }
                break;
            }
            self.order.pop_front();
            if let Some(removed) = self.in_flight.remove(&front_key) {
                self.current_bytes = self.current_bytes.saturating_sub(removed.buffer.len());
                self.stats.timed_out_fragments += removed.fragment_count;
            }
        }
    }

    pub fn process(
        &mut self,
        timestamp_ms: u64,
        link: LinkType,
        data: &[u8],
    ) -> Result<FragmentAction, ParseError> {
        self.expire(timestamp_ms);

        let Some(ip_slice) = extract_ip_slice(link, data)? else {
            return Ok(FragmentAction::PassThrough);
        };
        let Some(frag) = parse_fragment(ip_slice)? else {
            return Ok(FragmentAction::PassThrough);
        };

        let Some(end) = frag.offset.checked_add(frag.payload.len()) else {
            self.stats.dropped_fragments += 1;
            return Ok(FragmentAction::Dropped);
        };
        if end > MAX_DATAGRAM_BYTES || (frag.more_fragments && frag.payload.is_empty()) {
            self.stats.dropped_fragments += 1;
            return Ok(FragmentAction::Dropped);
        }

        if let Some(existing) = self.in_flight.get(&frag.key) {
            if has_overlap(existing, frag.offset, end, frag.more_fragments) {
                if let Some(removed) = self.in_flight.remove(&frag.key) {
                    self.current_bytes = self.current_bytes.saturating_sub(removed.buffer.len());
                    self.stats.dropped_fragments += removed.fragment_count + 1;
                } else {
                    self.stats.dropped_fragments += 1;
                }
                return Ok(FragmentAction::OverlapAlert {
                    src_ip: frag.key.src,
                    detail: format!(
                        "overlapping IP fragments (id={}, offset={})",
                        frag.key.id, frag.offset
                    ),
                });
            }
        } else {
            self.evict_for_new(end);
            self.in_flight.insert(
                frag.key,
                InFlightDatagram {
                    created_ms: timestamp_ms,
                    ttl: frag.ttl,
                    total_len: None,
                    ranges: Vec::new(),
                    buffer: Vec::new(),
                    fragment_count: 0,
                },
            );
            self.order.push_back(frag.key);
        }

        let growth = {
            let entry = self.in_flight.get(&frag.key).unwrap();
            end.saturating_sub(entry.buffer.len())
        };
        if self.current_bytes + growth > self.max_bytes {
            self.evict_oldest_except(Some(frag.key), growth);
        }
        if self.current_bytes + growth > self.max_bytes {
            if let Some(removed) = self.in_flight.remove(&frag.key) {
                self.current_bytes = self.current_bytes.saturating_sub(removed.buffer.len());
                self.stats.dropped_fragments += removed.fragment_count + 1;
            } else {
                self.stats.dropped_fragments += 1;
            }
            return Ok(FragmentAction::Dropped);
        }

        let complete = {
            let entry = self.in_flight.get_mut(&frag.key).unwrap();
            if entry.buffer.len() < end {
                let old_len = entry.buffer.len();
                entry.buffer.resize(end, 0);
                self.current_bytes += end - old_len;
            }
            entry.buffer[frag.offset..end].copy_from_slice(&frag.payload);
            insert_range(&mut entry.ranges, frag.offset, end);
            entry.fragment_count += 1;
            if !frag.more_fragments {
                entry.total_len = Some(end);
            }
            is_complete(entry)
        };

        if complete {
            let removed = self.in_flight.remove(&frag.key).unwrap();
            self.current_bytes = self.current_bytes.saturating_sub(removed.buffer.len());
            self.stats.reassembled_datagrams += 1;
            let len = removed.total_len.unwrap_or(removed.buffer.len());
            let mut payload = removed.buffer;
            payload.truncate(len);
            return Ok(FragmentAction::Reassembled {
                src_ip: frag.key.src,
                dst_ip: frag.key.dst,
                ttl: removed.ttl,
                protocol: frag.key.protocol,
                payload,
            });
        }

        Ok(FragmentAction::Pending)
    }

    fn evict_for_new(&mut self, needed_bytes: usize) {
        while self.in_flight.len() >= self.max_datagrams
            || self.current_bytes + needed_bytes > self.max_bytes
        {
            if !self.evict_one(None) {
                break;
            }
        }
    }

    fn evict_oldest_except(&mut self, keep: Option<FragmentKey>, needed_growth: usize) {
        while self.current_bytes + needed_growth > self.max_bytes {
            if !self.evict_one(keep) {
                break;
            }
        }
    }

    fn evict_one(&mut self, skip: Option<FragmentKey>) -> bool {
        let mut skipped = Vec::new();
        let mut evicted = false;
        while let Some(front) = self.order.pop_front() {
            if Some(front) == skip {
                skipped.push(front);
                continue;
            }
            if let Some(removed) = self.in_flight.remove(&front) {
                self.current_bytes = self.current_bytes.saturating_sub(removed.buffer.len());
                self.stats.dropped_fragments += removed.fragment_count;
                evicted = true;
                break;
            }
        }
        for key in skipped.into_iter().rev() {
            self.order.push_front(key);
        }
        evicted
    }
}

fn has_overlap(
    existing: &InFlightDatagram,
    offset: usize,
    end: usize,
    more_fragments: bool,
) -> bool {
    if existing
        .ranges
        .iter()
        .any(|&(r_start, r_end)| offset < r_end && end > r_start)
    {
        return true;
    }
    if let Some(total) = existing.total_len {
        if end > total {
            return true;
        }
    }
    !more_fragments && existing.ranges.iter().any(|&(_, r_end)| r_end > end)
}

fn insert_range(ranges: &mut Vec<(usize, usize)>, start: usize, end: usize) {
    ranges.push((start, end));
    ranges.sort_unstable_by_key(|&(s, _)| s);
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges.drain(..) {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    *ranges = merged;
}

fn is_complete(entry: &InFlightDatagram) -> bool {
    let Some(total) = entry.total_len else {
        return false;
    };
    entry.ranges.len() == 1 && entry.ranges[0] == (0, total)
}

pub fn extract_ip_slice(link: LinkType, data: &[u8]) -> Result<Option<&[u8]>, ParseError> {
    match link {
        LinkType::Ethernet => {
            if data.len() < 14 {
                return Err(ParseError::Malformed("ethernet header"));
            }
            let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
            let mut offset = 14usize;
            while ethertype == 0x8100 || ethertype == 0x88A8 {
                if data.len() < offset + 4 {
                    return Err(ParseError::Malformed("vlan header"));
                }
                ethertype = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
                offset += 4;
            }
            if ethertype == 0x0800 || ethertype == 0x86DD {
                Ok(Some(&data[offset..]))
            } else {
                Ok(None)
            }
        }
        LinkType::Null => {
            let ip = data
                .get(4..)
                .ok_or(ParseError::Malformed("loopback header"))?;
            Ok(Some(ip))
        }
        LinkType::RawIp => Ok(Some(data)),
        LinkType::LinuxSll => {
            if data.len() < 16 {
                return Err(ParseError::Malformed("linux sll header"));
            }
            let proto = u16::from_be_bytes([data[14], data[15]]);
            if proto == 0x0800 || proto == 0x86DD {
                Ok(Some(&data[16..]))
            } else {
                Ok(None)
            }
        }
        LinkType::Unsupported(id) => Err(ParseError::UnsupportedLink(id)),
    }
}

fn parse_fragment(ip: &[u8]) -> Result<Option<FragmentSlice>, ParseError> {
    let version = ip.first().map(|b| b >> 4).unwrap_or(0);
    match version {
        4 => parse_ipv4_fragment(ip),
        6 => parse_ipv6_fragment(ip),
        _ => Ok(None),
    }
}

fn parse_ipv4_fragment(ip: &[u8]) -> Result<Option<FragmentSlice>, ParseError> {
    if ip.len() < 20 {
        return Err(ParseError::Malformed("ipv4 header"));
    }
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip.len() < ihl {
        return Err(ParseError::Malformed("ipv4 ihl"));
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if total_len < ihl || total_len > ip.len() {
        return Err(ParseError::Malformed("ipv4 total length"));
    }
    let flags_frag = u16::from_be_bytes([ip[6], ip[7]]);
    let more_fragments = (flags_frag & 0x2000) != 0;
    let offset = ((flags_frag & 0x1FFF) as usize) * 8;
    if !more_fragments && offset == 0 {
        return Ok(None);
    }

    let id = u16::from_be_bytes([ip[4], ip[5]]) as u32;
    let ttl = ip[8];
    let protocol = ip[9];
    let src = IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]));

    Ok(Some(FragmentSlice {
        key: FragmentKey {
            src,
            dst,
            id,
            protocol,
        },
        ttl: Some(ttl),
        offset,
        more_fragments,
        payload: ip[ihl..total_len].to_vec(),
    }))
}

fn parse_ipv6_fragment(ip: &[u8]) -> Result<Option<FragmentSlice>, ParseError> {
    if ip.len() < 40 {
        return Err(ParseError::Malformed("ipv6 header"));
    }
    let payload_len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    if 40 + payload_len > ip.len() {
        return Err(ParseError::Malformed("ipv6 payload length"));
    }
    let mut next_header = ip[6];
    let hop_limit = ip[7];
    let src = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&ip[8..24]).unwrap()));
    let dst = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&ip[24..40]).unwrap()));

    let mut pos = 40usize;
    let end = 40 + payload_len;

    for _ in 0..8 {
        match next_header {
            44 => {
                if pos + 8 > end {
                    return Err(ParseError::Malformed("ipv6 fragment header"));
                }
                let inner_proto = ip[pos];
                let off_flags = u16::from_be_bytes([ip[pos + 2], ip[pos + 3]]);
                let offset = (off_flags & 0xFFF8) as usize;
                let more_fragments = (off_flags & 0x0001) != 0;
                let id = u32::from_be_bytes([ip[pos + 4], ip[pos + 5], ip[pos + 6], ip[pos + 7]]);
                let payload = ip[pos + 8..end].to_vec();
                return Ok(Some(FragmentSlice {
                    key: FragmentKey {
                        src,
                        dst,
                        id,
                        protocol: inner_proto,
                    },
                    ttl: Some(hop_limit),
                    offset,
                    more_fragments,
                    payload,
                }));
            }
            0 | 43 | 60 => {
                if pos + 2 > end {
                    return Err(ParseError::Malformed("ipv6 ext header"));
                }
                let hdr_len = (ip[pos + 1] as usize + 1) * 8;
                if pos + hdr_len > end {
                    return Err(ParseError::Malformed("ipv6 ext header length"));
                }
                next_header = ip[pos];
                pos += hdr_len;
            }
            _ => return Ok(None),
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_frag_frame(
        id: u16,
        offset_bytes: usize,
        mf: bool,
        proto: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::with_capacity(14 + 20 + payload.len());
        frame.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 5, 4, 3, 2, 1, 0x08, 0x00]);
        let total_len = (20 + payload.len()) as u16;
        let flags_frag = ((offset_bytes / 8) as u16) | if mf { 0x2000 } else { 0 };
        frame.push(0x45);
        frame.push(0);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&id.to_be_bytes());
        frame.extend_from_slice(&flags_frag.to_be_bytes());
        frame.push(64);
        frame.push(proto);
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&[10, 0, 0, 1]);
        frame.extend_from_slice(&[10, 0, 0, 2]);
        frame.extend_from_slice(payload);
        frame
    }

    fn ipv6_frag_frame(
        id: u32,
        offset_bytes: usize,
        mf: bool,
        inner_proto: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::with_capacity(14 + 40 + 8 + payload.len());
        frame.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 5, 4, 3, 2, 1, 0x86, 0xDD]);
        let payload_len = (8 + payload.len()) as u16;
        frame.extend_from_slice(&[0x60, 0, 0, 0]);
        frame.extend_from_slice(&payload_len.to_be_bytes());
        frame.push(44);
        frame.push(64);
        frame.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let off_flags = ((offset_bytes as u16) & 0xFFF8) | if mf { 1 } else { 0 };
        frame.push(inner_proto);
        frame.push(0);
        frame.extend_from_slice(&off_flags.to_be_bytes());
        frame.extend_from_slice(&id.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn reassembles_ipv4_in_order_and_out_of_order() {
        let mut r = FragmentReassembler::default();
        let f1 = ipv4_frag_frame(100, 0, true, 17, b"01234567");
        let f2 = ipv4_frag_frame(100, 8, false, 17, b"89abcdef");

        assert!(matches!(
            r.process(1_000, LinkType::Ethernet, &f1).unwrap(),
            FragmentAction::Pending
        ));
        match r.process(1_001, LinkType::Ethernet, &f2).unwrap() {
            FragmentAction::Reassembled { payload, .. } => assert_eq!(payload, b"0123456789abcdef"),
            other => panic!("unexpected {:?}", other),
        }

        let o1 = ipv4_frag_frame(101, 8, false, 17, b"world!");
        let o2 = ipv4_frag_frame(101, 0, true, 17, b"hello___");
        assert!(matches!(
            r.process(2_000, LinkType::Ethernet, &o1).unwrap(),
            FragmentAction::Pending
        ));
        match r.process(2_001, LinkType::Ethernet, &o2).unwrap() {
            FragmentAction::Reassembled { payload, .. } => assert_eq!(payload, b"hello___world!"),
            other => panic!("unexpected {:?}", other),
        }
        assert_eq!(r.stats().reassembled_datagrams, 2);
    }

    #[test]
    fn expires_incomplete_fragments_after_timeout() {
        let mut r = FragmentReassembler::default();
        let f1 = ipv4_frag_frame(200, 0, true, 17, b"12345678");
        r.process(1_000, LinkType::Ethernet, &f1).unwrap();
        assert_eq!(r.in_flight_len(), 1);

        r.expire(31_001);
        assert_eq!(r.in_flight_len(), 0);
        assert_eq!(r.stats().timed_out_fragments, 1);
    }

    #[test]
    fn detects_overlapping_fragments_teardrop() {
        let mut r = FragmentReassembler::default();
        let f1 = ipv4_frag_frame(300, 0, true, 17, b"0123456789abcdef");
        let f2 = ipv4_frag_frame(300, 8, false, 17, b"overlap");
        r.process(1_000, LinkType::Ethernet, &f1).unwrap();

        match r.process(1_001, LinkType::Ethernet, &f2).unwrap() {
            FragmentAction::OverlapAlert { detail, .. } => {
                assert!(detail.contains("overlapping IP fragments"));
            }
            other => panic!("expected OverlapAlert, got {:?}", other),
        }
        assert_eq!(r.stats().dropped_fragments, 2);
        assert_eq!(r.in_flight_len(), 0);
    }

    #[test]
    fn enforces_caps_under_flood_of_unique_ids() {
        let mut r = FragmentReassembler::new(8, 256, 30_000);
        for id in 0..50u16 {
            let f = ipv4_frag_frame(id, 0, true, 17, b"12345678");
            r.process(1_000 + id as u64, LinkType::Ethernet, &f)
                .unwrap();
        }
        assert!(r.in_flight_len() <= 8);
        assert!(r.current_bytes() <= 256);
        assert!(r.stats().dropped_fragments >= 42);
    }

    #[test]
    fn reassembles_ipv6_fragment_header() {
        let mut r = FragmentReassembler::default();
        let f2 = ipv6_frag_frame(0xAABBCCDD, 8, false, 17, b"tail");
        let f1 = ipv6_frag_frame(0xAABBCCDD, 0, true, 17, b"head____");

        assert!(matches!(
            r.process(1_000, LinkType::Ethernet, &f2).unwrap(),
            FragmentAction::Pending
        ));
        match r.process(1_001, LinkType::Ethernet, &f1).unwrap() {
            FragmentAction::Reassembled {
                protocol, payload, ..
            } => {
                assert_eq!(protocol, 17);
                assert_eq!(payload, b"head____tail");
            }
            other => panic!("unexpected {:?}", other),
        }
    }
}
