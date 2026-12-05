use etherparse::{
    Icmpv4Slice, Icmpv6Slice, InternetSlice, SlicedPacket, TcpSlice, TransportSlice, UdpSlice,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_TLS_BUFFER_BYTES: usize = 4096;
const MAX_INSPECTOR_FLOWS: usize = 512;
const INSPECTOR_TIMEOUT_MS: u64 = 30_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DomainSource {
    Dns,
    Sni,
    Http,
}

impl DomainSource {
    pub fn as_str(self) -> &'static str {
        match self {
            DomainSource::Dns => "DNS",
            DomainSource::Sni => "SNI",
            DomainSource::Http => "HTTP",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Protocol {
    Tcp,
    Udp,
    Dns,
    Icmp,
    Other,
}

impl Protocol {
    pub const ALL: [Protocol; 5] = [
        Protocol::Tcp,
        Protocol::Udp,
        Protocol::Dns,
        Protocol::Icmp,
        Protocol::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::Dns => "DNS",
            Protocol::Icmp => "ICMP",
            Protocol::Other => "OTHER",
        }
    }

    pub fn index(self) -> usize {
        match self {
            Protocol::Tcp => 0,
            Protocol::Udp => 1,
            Protocol::Dns => 2,
            Protocol::Icmp => 3,
            Protocol::Other => 4,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
}

impl fmt::Display for TcpFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut written = false;
        for (name, set) in [
            ("SYN", self.syn),
            ("ACK", self.ack),
            ("FIN", self.fin),
            ("RST", self.rst),
        ] {
            if set {
                if written {
                    f.write_str("+")?;
                }
                f.write_str(name)?;
                written = true;
            }
        }
        if !written {
            f.write_str("-")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PacketEvent {
    pub timestamp_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub protocol: Protocol,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<TcpFlags>,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub dns_query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_host: Option<String>,
    pub length: u32,
    pub ttl: Option<u8>,
}

impl PacketEvent {
    pub fn timestamp(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(self.timestamp_ms)
    }

    pub fn time_secs(&self) -> f64 {
        self.timestamp_ms as f64 / 1000.0
    }

    pub fn domain(&self) -> Option<(&str, DomainSource)> {
        if let Some(q) = &self.dns_query {
            Some((q.as_str(), DomainSource::Dns))
        } else if let Some(sni) = &self.tls_sni {
            Some((sni.as_str(), DomainSource::Sni))
        } else if let Some(host) = &self.http_host {
            Some((host.as_str(), DomainSource::Http))
        } else {
            None
        }
    }

    pub fn endpoint(&self) -> String {
        let src = match self.src_port {
            Some(port) => format!("{}:{}", self.src_ip, port),
            None => self.src_ip.to_string(),
        };
        let dst = match self.dst_port {
            Some(port) => format!("{}:{}", self.dst_ip, port),
            None => self.dst_ip.to_string(),
        };
        format!("{} -> {}", src, dst)
    }
    pub fn detail(&self) -> String {
        if let Some(query) = &self.dns_query {
            return format!("Q: {}", query);
        }
        if let Some(sni) = &self.tls_sni {
            return format!("SNI: {}", sni);
        }
        if let Some(host) = &self.http_host {
            return format!("Host: {}", host);
        }
        if let Some(flags) = self.tcp_flags {
            return format!("[{}]", flags);
        }
        if let Some(kind) = self.icmp_type {
            return format!("ICMP type {} code {}", kind, self.icmp_code.unwrap_or(0));
        }
        String::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkType {
    Ethernet,
    Null,
    RawIp,
    LinuxSll,
    Unsupported(u32),
}

impl LinkType {
    pub fn from_pcap(value: u32) -> Self {
        match value {
            0 => LinkType::Null,
            1 => LinkType::Ethernet,
            101 | 228 | 229 => LinkType::RawIp,
            113 | 276 => LinkType::LinuxSll,
            other => LinkType::Unsupported(other),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RawPacket {
    pub timestamp: SystemTime,
    pub link: LinkType,
    pub data: Vec<u8>,
    pub original_len: u32,
}

impl RawPacket {
    pub fn new(timestamp: SystemTime, link: LinkType, data: Vec<u8>, original_len: u32) -> Self {
        Self {
            timestamp,
            link,
            data,
            original_len,
        }
    }

    pub fn timestamp_ms(&self) -> u64 {
        self.timestamp
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }
}

#[derive(Debug)]
pub enum ParseError {
    UnsupportedLink(u32),
    MissingIp,
    Malformed(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::UnsupportedLink(id) => write!(f, "unsupported pcap link type {}", id),
            ParseError::MissingIp => f.write_str("packet has no IPv4/IPv6 header"),
            ParseError::Malformed(reason) => write!(f, "malformed packet: {}", reason),
        }
    }
}

impl std::error::Error for ParseError {}

pub fn parse(raw: &RawPacket) -> Result<PacketEvent, ParseError> {
    parse_with_inspector(raw, None)
}

pub fn parse_with_inspector(
    raw: &RawPacket,
    inspector: Option<&mut TcpStreamInspector>,
) -> Result<PacketEvent, ParseError> {
    let sliced = match raw.link {
        LinkType::Ethernet => SlicedPacket::from_ethernet(&raw.data),
        LinkType::Null => {
            let ip = raw
                .data
                .get(4..)
                .ok_or(ParseError::Malformed("loopback header"))?;
            match ip.first() {
                Some(version) if version >> 4 == 4 || version >> 4 == 6 => {}
                _ => return Err(ParseError::Malformed("loopback address family")),
            }
            SlicedPacket::from_ip(ip)
        }
        LinkType::RawIp => SlicedPacket::from_ip(&raw.data),
        LinkType::LinuxSll => SlicedPacket::from_linux_sll(&raw.data),
        LinkType::Unsupported(id) => return Err(ParseError::UnsupportedLink(id)),
    }
    .map_err(|_| ParseError::Malformed("header slice error"))?;

    let (src_ip, dst_ip, ttl) = match sliced.net {
        Some(InternetSlice::Ipv4(v4)) => {
            let header = v4.header();
            (
                IpAddr::V4(header.source_addr()),
                IpAddr::V4(header.destination_addr()),
                Some(header.ttl()),
            )
        }
        Some(InternetSlice::Ipv6(v6)) => {
            let header = v6.header();
            (
                IpAddr::V6(header.source_addr()),
                IpAddr::V6(header.destination_addr()),
                Some(header.hop_limit()),
            )
        }
        _ => return Err(ParseError::MissingIp),
    };

    let timestamp_ms = raw.timestamp_ms();
    let mut event = PacketEvent {
        timestamp_ms,
        timestamp: None,
        protocol: Protocol::Other,
        src_ip,
        dst_ip,
        src_port: None,
        dst_port: None,
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        dns_query: None,
        tls_sni: None,
        http_host: None,
        length: raw.original_len,
        ttl,
    };

    if let Some(transport) = sliced.transport {
        apply_transport_slice(transport, &mut event, inspector);
    }

    let _ = &sliced.link_exts;
    Ok(event)
}

pub fn parse_l4_payload(
    timestamp_ms: u64,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    ttl: Option<u8>,
    ip_protocol: u8,
    payload: &[u8],
    length: u32,
) -> Result<PacketEvent, ParseError> {
    parse_l4_payload_with_inspector(
        timestamp_ms,
        src_ip,
        dst_ip,
        ttl,
        ip_protocol,
        payload,
        length,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn parse_l4_payload_with_inspector(
    timestamp_ms: u64,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    ttl: Option<u8>,
    ip_protocol: u8,
    payload: &[u8],
    length: u32,
    inspector: Option<&mut TcpStreamInspector>,
) -> Result<PacketEvent, ParseError> {
    let mut event = PacketEvent {
        timestamp_ms,
        timestamp: None,
        protocol: Protocol::Other,
        src_ip,
        dst_ip,
        src_port: None,
        dst_port: None,
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        dns_query: None,
        tls_sni: None,
        http_host: None,
        length,
        ttl,
    };

    let transport = match ip_protocol {
        6 => TcpSlice::from_slice(payload)
            .map(TransportSlice::Tcp)
            .map_err(|_| ParseError::Malformed("reassembled tcp"))?,
        17 => UdpSlice::from_slice(payload)
            .map(TransportSlice::Udp)
            .map_err(|_| ParseError::Malformed("reassembled udp"))?,
        1 => Icmpv4Slice::from_slice(payload)
            .map(TransportSlice::Icmpv4)
            .map_err(|_| ParseError::Malformed("reassembled icmpv4"))?,
        58 => Icmpv6Slice::from_slice(payload)
            .map(TransportSlice::Icmpv6)
            .map_err(|_| ParseError::Malformed("reassembled icmpv6"))?,
        _ => return Ok(event),
    };

    apply_transport_slice(transport, &mut event, inspector);
    Ok(event)
}

fn apply_transport_slice(
    transport: TransportSlice<'_>,
    event: &mut PacketEvent,
    inspector: Option<&mut TcpStreamInspector>,
) {
    match transport {
        TransportSlice::Tcp(tcp) => {
            let src_port = tcp.source_port();
            let dst_port = tcp.destination_port();
            event.src_port = Some(src_port);
            event.dst_port = Some(dst_port);
            let flags = TcpFlags {
                syn: tcp.syn(),
                ack: tcp.ack(),
                fin: tcp.fin(),
                rst: tcp.rst(),
            };
            event.tcp_flags = Some(flags);
            let payload = tcp.payload();
            if is_dns_port(src_port, dst_port) {
                event.protocol = Protocol::Dns;
                if let Some(dns) = tcp_dns_payload(payload) {
                    event.dns_query = parse_dns_query(&dns);
                }
            } else {
                event.protocol = Protocol::Tcp;
                if let Some(insp) = inspector {
                    let (sni, host) = insp.inspect(
                        event.timestamp_ms,
                        event.src_ip,
                        src_port,
                        event.dst_ip,
                        dst_port,
                        flags,
                        payload,
                    );
                    event.tls_sni = sni;
                    event.http_host = host;
                } else {
                    event.tls_sni = parse_tls_sni(payload);
                    if event.tls_sni.is_none() {
                        event.http_host = parse_http_host(payload);
                    }
                }
            }
        }
        TransportSlice::Udp(udp) => {
            event.src_port = Some(udp.source_port());
            event.dst_port = Some(udp.destination_port());
            event.protocol = Protocol::Udp;
            if is_dns_port(udp.source_port(), udp.destination_port()) {
                event.protocol = Protocol::Dns;
                event.dns_query = parse_dns_query(udp.payload());
            }
        }
        TransportSlice::Icmpv4(icmp) => {
            event.protocol = Protocol::Icmp;
            event.icmp_type = Some(icmp.type_u8());
            event.icmp_code = Some(icmp.code_u8());
        }
        TransportSlice::Icmpv6(icmp) => {
            event.protocol = Protocol::Icmp;
            event.icmp_type = Some(icmp.type_u8());
            event.icmp_code = Some(icmp.code_u8());
        }
        TransportSlice::Igmp(_) => {}
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct TcpFlowKey {
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

struct FlowBuffer {
    created_ms: u64,
    data: Vec<u8>,
}

pub struct TcpStreamInspector {
    flows: HashMap<TcpFlowKey, FlowBuffer>,
    order: VecDeque<TcpFlowKey>,
    max_flows: usize,
    max_buffer_bytes: usize,
    timeout_ms: u64,
}

impl Default for TcpStreamInspector {
    fn default() -> Self {
        Self::new(
            MAX_INSPECTOR_FLOWS,
            MAX_TLS_BUFFER_BYTES,
            INSPECTOR_TIMEOUT_MS,
        )
    }
}

impl TcpStreamInspector {
    pub fn new(max_flows: usize, max_buffer_bytes: usize, timeout_ms: u64) -> Self {
        Self {
            flows: HashMap::new(),
            order: VecDeque::new(),
            max_flows,
            max_buffer_bytes,
            timeout_ms,
        }
    }

    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    fn remove_flow(&mut self, key: TcpFlowKey) {
        self.flows.remove(&key);
        self.order.retain(|queued| *queued != key);
    }

    pub fn expire(&mut self, now_ms: u64) {
        while let Some(front) = self.order.front().copied() {
            let Some(entry) = self.flows.get(&front) else {
                self.order.pop_front();
                continue;
            };
            if now_ms.saturating_sub(entry.created_ms) > self.timeout_ms {
                self.order.pop_front();
                self.flows.remove(&front);
            } else {
                break;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn inspect(
        &mut self,
        timestamp_ms: u64,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        flags: TcpFlags,
        payload: &[u8],
    ) -> (Option<String>, Option<String>) {
        self.expire(timestamp_ms);
        let key = TcpFlowKey {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        };

        if flags.fin || flags.rst {
            self.remove_flow(key);
            return (None, None);
        }

        if payload.is_empty() {
            return (None, None);
        }

        if let Some(buf) = self.flows.get_mut(&key) {
            let remaining = self.max_buffer_bytes.saturating_sub(buf.data.len());
            let take = payload.len().min(remaining);
            buf.data.extend_from_slice(&payload[..take]);
            let sni = parse_tls_sni(&buf.data);
            let host = if sni.is_none() {
                parse_http_host(&buf.data)
            } else {
                None
            };
            if sni.is_some() || host.is_some() || buf.data.len() >= self.max_buffer_bytes {
                self.remove_flow(key);
            }
            return (sni, host);
        }

        if let Some(sni) = parse_tls_sni(payload) {
            return (Some(sni), None);
        }
        if let Some(host) = parse_http_host(payload) {
            return (None, Some(host));
        }

        if looks_like_partial_tls_or_http(payload) && payload.len() < self.max_buffer_bytes {
            while self.flows.len() >= self.max_flows {
                let Some(old) = self.order.pop_front() else {
                    break;
                };
                self.flows.remove(&old);
            }
            self.flows.insert(
                key,
                FlowBuffer {
                    created_ms: timestamp_ms,
                    data: payload.to_vec(),
                },
            );
            self.order.push_back(key);
        }

        (None, None)
    }
}

fn looks_like_partial_tls_or_http(payload: &[u8]) -> bool {
    if payload.first() == Some(&0x16)
        && (payload.len() == 1 || payload.get(1) == Some(&0x03))
    {
        return true;
    }
    const METHODS: [&[u8]; 9] = [
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
    ];
    !payload.is_empty()
        && METHODS
            .iter()
            .any(|method| method.starts_with(payload) || payload.starts_with(method))
}

pub fn parse_tls_sni(payload: &[u8]) -> Option<String> {
    if payload.len() < 5 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let record = payload.get(5..5usize.checked_add(record_len)?)?;
    if record.len() < 4 || record[0] != 0x01 {
        return None;
    }
    let hs_len = ((record[1] as usize) << 16) | ((record[2] as usize) << 8) | (record[3] as usize);
    let ch = record.get(4..4usize.checked_add(hs_len)?)?;

    let mut pos = 34usize;
    let session_id_len = *ch.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(session_id_len)?;

    let cipher_len = u16::from_be_bytes([*ch.get(pos)?, *ch.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?.checked_add(cipher_len)?;

    let comp_len = *ch.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;

    let ext_total_len = u16::from_be_bytes([*ch.get(pos)?, *ch.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?;
    let ext_end = pos.checked_add(ext_total_len)?;
    let exts = ch.get(pos..ext_end)?;

    let mut epos = 0usize;
    while epos + 4 <= exts.len() {
        let ext_type = u16::from_be_bytes([exts[epos], exts[epos + 1]]);
        let ext_len = u16::from_be_bytes([exts[epos + 2], exts[epos + 3]]) as usize;
        epos += 4;
        let ext_data = exts.get(epos..epos.checked_add(ext_len)?)?;
        if ext_type == 0x0000 {
            return parse_sni_extension(ext_data);
        }
        epos += ext_len;
    }
    None
}

fn parse_sni_extension(ext_data: &[u8]) -> Option<String> {
    if ext_data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
    let list = ext_data.get(2..2usize.checked_add(list_len)?)?;
    let mut pos = 0usize;
    while pos + 3 <= list.len() {
        let name_type = list[pos];
        let name_len = u16::from_be_bytes([list[pos + 1], list[pos + 2]]) as usize;
        pos += 3;
        let name_bytes = list.get(pos..pos.checked_add(name_len)?)?;
        if name_type == 0x00 {
            let name = std::str::from_utf8(name_bytes).ok()?;
            if !name.is_empty() && name.len() <= 253 && !name.chars().any(char::is_whitespace) {
                return Some(name.to_ascii_lowercase());
            }
            return None;
        }
        pos += name_len;
    }
    None
}

pub fn parse_http_host(payload: &[u8]) -> Option<String> {
    if !looks_like_partial_tls_or_http(payload) || payload.starts_with(&[0x16, 0x03]) {
        return None;
    }
    let text = std::str::from_utf8(payload).ok()?;
    let mut lines = text.split('\n');
    let request_line = lines.next()?.trim_end_matches('\r');
    if !request_line.contains(" HTTP/1.") {
        return None;
    }
    for line in lines.take(64) {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                let raw = value.trim();
                if raw.is_empty() {
                    return None;
                }
                let host = if raw.starts_with('[') {
                    raw.to_ascii_lowercase()
                } else {
                    raw.split(':').next().unwrap_or(raw).to_ascii_lowercase()
                };
                if !host.is_empty() && host.len() <= 253 {
                    return Some(host);
                }
                return None;
            }
        }
    }
    None
}

fn is_dns_port(src: u16, dst: u16) -> bool {
    src == 53 || dst == 53
}

fn tcp_dns_payload(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    payload.get(2..2 + len).map(|slice| slice.to_vec())
}

fn parse_dns_query(payload: &[u8]) -> Option<String> {
    if payload.len() < 12 || u16::from_be_bytes([payload[4], payload[5]]) == 0 {
        return None;
    }

    let mut pos = 12usize;
    let mut name = String::new();
    let mut pointers = 0usize;

    loop {
        let label_len = *payload.get(pos)? as usize;
        if label_len & 0xC0 == 0xC0 {
            let next = *payload.get(pos + 1)? as usize;
            let pointer = ((label_len & 0x3F) << 8) | next;
            if pointer < 12 || pointer >= pos || pointers >= 16 {
                return None;
            }
            pos = pointer;
            pointers += 1;
            continue;
        }
        pos += 1;
        if label_len == 0 {
            break;
        }
        if label_len > 63 || pos + label_len > payload.len() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        let label = std::str::from_utf8(&payload[pos..pos + label_len]).ok()?;
        if name.len() + label.len() > 253 {
            return None;
        }
        name.push_str(label);
        pos += label_len;
    }

    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

pub fn format_clock(timestamp_ms: u64) -> String {
    let secs = timestamp_ms / 1000;
    let millis = timestamp_ms % 1000;
    let day_secs = secs % 86_400;
    let hours = day_secs / 3600;
    let minutes = (day_secs % 3600) / 60;
    let seconds = day_secs % 60;
    format!("{:02}:{:02}:{:02}.{:03}", hours, minutes, seconds, millis)
}

pub fn format_hms(timestamp_ms: u64) -> String {
    format_clock(timestamp_ms)
        .split('.')
        .next()
        .unwrap_or("00:00:00")
        .to_string()
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} B", bytes)
    } else {
        format!("{:.1} {}", value, UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;
    use std::net::Ipv4Addr;

    fn eth_ip_udp(protocol: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .udp(51000, 53)
            .write(&mut frame, payload)
            .unwrap();
        frame[23] = protocol;
        frame
    }

    #[test]
    fn parses_dns_query_name() {
        let mut dns = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["github", "com"] {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.extend_from_slice(&[0, 0, 1, 0, 1]);

        let frame = eth_ip_udp(17, &dns);
        let raw = RawPacket::new(
            UNIX_EPOCH + Duration::from_secs(1),
            LinkType::Ethernet,
            frame,
            64,
        );
        let event = parse(&raw).unwrap();

        assert_eq!(event.protocol, Protocol::Dns);
        assert_eq!(event.dns_query.as_deref(), Some("github.com"));
        assert_eq!(event.src_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(event.ttl, Some(64));
    }

    #[test]
    fn parses_tcp_flags() {
        let mut frame = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .tcp(51000, 443, 0, 65535)
            .write(&mut frame, &[])
            .unwrap();
        frame[47] = 0x02;

        let raw = RawPacket::new(UNIX_EPOCH, LinkType::Ethernet, frame, 60);
        let event = parse(&raw).unwrap();

        assert_eq!(event.protocol, Protocol::Tcp);
        assert_eq!(event.tcp_flags.unwrap().to_string(), "SYN");
        assert_eq!(event.src_port, Some(51000));
        assert_eq!(event.dst_port, Some(443));
    }

    #[test]
    fn parses_raw_ip_link_type() {
        let mut frame = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([192, 168, 1, 1], [8, 8, 8, 8], 128)
            .udp(1000, 53)
            .write(&mut frame, &[0; 12])
            .unwrap();

        let raw = RawPacket::new(
            UNIX_EPOCH,
            LinkType::RawIp,
            frame[14..].to_vec(),
            frame.len() as u32,
        );
        let event = parse(&raw).unwrap();
        assert_eq!(event.protocol, Protocol::Dns);
        assert_eq!(event.dst_ip, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn maps_pcap_link_types() {
        assert_eq!(LinkType::from_pcap(0), LinkType::Null);
        assert_eq!(LinkType::from_pcap(1), LinkType::Ethernet);
    }
    #[test]
    fn parses_null_loopback_link_type() {
        let mut frame = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([127, 0, 0, 1], [127, 0, 0, 2], 64)
            .udp(51000, 53)
            .write(&mut frame, &[0; 12])
            .unwrap();

        let mut loopback = vec![2, 0, 0, 0];
        loopback.extend_from_slice(&frame[14..]);
        let raw = RawPacket::new(UNIX_EPOCH, LinkType::Null, loopback, frame.len() as u32);
        let event = parse(&raw).unwrap();

        assert_eq!(event.protocol, Protocol::Dns);
        assert_eq!(event.src_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    #[test]
    fn rejects_truncated_frame() {
        let raw = RawPacket::new(UNIX_EPOCH, LinkType::Ethernet, vec![0; 8], 8);
        assert!(parse(&raw).is_err());
    }

    fn tls_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let entry_len = 3 + sni_bytes.len();
        let list_len = entry_len;
        let ext_data_len = 2 + list_len;
        let ext_len = 4 + ext_data_len;

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]);
        ch.extend_from_slice(&[0xAA; 32]);
        ch.push(0);
        ch.extend_from_slice(&2u16.to_be_bytes());
        ch.extend_from_slice(&[0x13, 0x01]);
        ch.push(1);
        ch.push(0);
        ch.extend_from_slice(&(ext_len as u16).to_be_bytes());
        ch.extend_from_slice(&0u16.to_be_bytes());
        ch.extend_from_slice(&(ext_data_len as u16).to_be_bytes());
        ch.extend_from_slice(&(list_len as u16).to_be_bytes());
        ch.push(0);
        ch.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        ch.extend_from_slice(sni_bytes);

        let hs_len = ch.len();
        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&((4 + hs_len) as u16).to_be_bytes());
        record.push(0x01);
        record.push(((hs_len >> 16) & 0xFF) as u8);
        record.push(((hs_len >> 8) & 0xFF) as u8);
        record.push((hs_len & 0xFF) as u8);
        record.extend_from_slice(&ch);
        record
    }

    #[test]
    fn extracts_tls_sni_on_any_tcp_port_and_across_segments() {
        let hello = tls_client_hello("api.Example.COM");
        assert_eq!(parse_tls_sni(&hello).as_deref(), Some("api.example.com"));

        let split = hello.len() / 2;
        let mut frame1 = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .tcp(52000, 8443, 1, 65535)
            .write(&mut frame1, &hello[..split])
            .unwrap();
        let mut frame2 = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .tcp(52000, 8443, 1 + split as u32, 65535)
            .write(&mut frame2, &hello[split..])
            .unwrap();

        let mut inspector = TcpStreamInspector::default();
        let ev1 = parse_with_inspector(
            &RawPacket::new(
                UNIX_EPOCH + Duration::from_secs(1),
                LinkType::Ethernet,
                frame1,
                80,
            ),
            Some(&mut inspector),
        )
        .unwrap();
        assert_eq!(ev1.tls_sni, None);
        assert_eq!(inspector.active_flows(), 1);

        let ev2 = parse_with_inspector(
            &RawPacket::new(
                UNIX_EPOCH + Duration::from_secs(2),
                LinkType::Ethernet,
                frame2,
                80,
            ),
            Some(&mut inspector),
        )
        .unwrap();
        assert_eq!(ev2.tls_sni.as_deref(), Some("api.example.com"));
        assert_eq!(inspector.active_flows(), 0);
    }

    #[test]
    fn extracts_http_host_header() {
        let req = b"GET /index.html HTTP/1.1\r\nHost: Docs.Rs:8080\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(parse_http_host(req).as_deref(), Some("docs.rs"));
    }

    #[test]
    fn buffers_single_byte_tls_prefix_and_removes_completed_flow_state() {
        let hello = tls_client_hello("example.com");
        let mut inspector = TcpStreamInspector::default();
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        for offset in 0..100u16 {
            let src_port = 50_000 + offset;
            let (first_sni, first_host) = inspector.inspect(
                1_000,
                src,
                src_port,
                dst,
                8443,
                TcpFlags::default(),
                &hello[..1],
            );
            assert_eq!(first_sni, None);
            assert_eq!(first_host, None);

            let (sni, host) = inspector.inspect(
                1_001,
                src,
                src_port,
                dst,
                8443,
                TcpFlags::default(),
                &hello[1..],
            );
            assert_eq!(sni.as_deref(), Some("example.com"));
            assert_eq!(host, None);
        }

        assert_eq!(inspector.active_flows(), 0);
        assert!(inspector.order.is_empty());
    }

    #[test]
    fn malformed_tls_and_http_never_panic() {
        let mut cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![0x16],
            vec![0x16, 0x03, 0x01, 0xFF, 0xFF],
            vec![0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0xFF, 0xFF, 0xFF],
            vec![0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00],
            b"GET / HTTP/1.1\r\nHost: \r\n\r\n".to_vec(),
            b"GET /\xff\xfe HTTP/1.1\r\nHost: bad\r\n".to_vec(),
            b"POST /api\r\nHost: no-http-version\r\n\r\n".to_vec(),
        ];
        let full = tls_client_hello("example.org");
        for cut in 0..full.len() {
            cases.push(full[..cut].to_vec());
        }
        let mut mutated = full.clone();
        for i in 0..mutated.len() {
            mutated[i] ^= 0xFF;
            cases.push(mutated.clone());
            mutated[i] ^= 0xFF;
        }
        for case in &cases {
            let _ = parse_tls_sni(case);
            let _ = parse_http_host(case);
        }
    }
}
