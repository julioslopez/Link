use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use ipnet::IpNet;
use plc_bridge_proto::MIN_ETHERNET_HEADER_LEN;

use crate::LocalNetworkConfig;

/// PROFINET RT / DCP EtherType (`0x8892`).
pub const ETHERTYPE_PROFINET: u16 = 0x8892;
/// Link Layer Discovery Protocol EtherType (`0x88CC`).
pub const ETHERTYPE_LLDP: u16 = 0x88CC;
/// Address Resolution Protocol EtherType (`0x0806`).
pub const ETHERTYPE_ARP: u16 = 0x0806;
/// IPv4 EtherType (`0x0800`).
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// IPv6 EtherType (`0x86DD`).
pub const ETHERTYPE_IPV6: u16 = 0x86DD;
/// 802.1Q VLAN tag EtherType (`0x8100`).
pub const ETHERTYPE_VLAN: u16 = 0x8100;

/// S7comm / S7comm Plus / ISO-on-TCP default port (`102`).
pub const PORT_S7COMM: u16 = 102;
/// Windows NetBIOS noise ports (`137-139`) that MUST be dropped (Section 4.1).
pub const NETBIOS_PORT_RANGE: std::ops::RangeInclusive<u16> = 137..=139;
/// SSDP discovery noise port (`1900`) that MUST be dropped (Section 4.1).
pub const PORT_SSDP: u16 = 1900;
/// mDNS noise port (`5353`) that MUST be dropped (Section 4.1).
pub const PORT_MDNS: u16 = 5353;
/// ICMPv6 Router Solicitation type (`133`) that MUST be dropped (Section 4.1).
pub const ICMPV6_TYPE_ROUTER_SOLICITATION: u8 = 133;

const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const IPV6_NEXT_HEADER_ICMPV6: u8 = 58;

/// Evaluation result for a captured raw Ethernet frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L2FilterDecision {
    /// Forward raw Ethernet frame over `MsgType::L2Frame`.
    ForwardL2,
    /// Intercept for Hybrid TCP proxy (`MsgType::TcpOpen`/`TcpData`), e.g. S7comm port 102.
    InterceptTcpProxy { dst_ip: Ipv4Addr, dst_port: u16 },
    /// Drop frame due to policy or broadcast-storm noise filter.
    Drop(DropReason),
}

/// Specific reason why an Ethernet frame was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    FrameTooShort,
    DisallowedEtherType(u16),
    WindowsNoisePort(u16),
    Ipv6RouterSolicitation,
    DisallowedIpProtocol(u8),
    DisallowedTcpPort(u16),
    DisallowedSubnet,
    MalformedPacket,
}

/// Compiled L2/L3 filtering policy derived from a station's [`LocalNetworkConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L2FilterRules {
    pub allowed_ethertypes: BTreeSet<u16>,
    pub allowed_tcp_ports: BTreeSet<u16>,
    pub allowed_subnets: Vec<IpNet>,
    pub hybrid_tcp_proxy_ports: BTreeSet<u16>,
}

impl L2FilterRules {
    /// Builds filter rules from a station's `local_network` configuration.
    ///
    /// By default, port `102` (S7comm / S7comm Plus) is marked for Hybrid TCP proxy mode
    /// whenever it is present in `allowed_tcp_ports` (Section 4.1).
    pub fn from_network_config(cfg: &LocalNetworkConfig) -> Self {
        let allowed_ethertypes: BTreeSet<u16> = cfg
            .allowed_ethertypes
            .iter()
            .map(|et| et.as_u16())
            .collect();
        let allowed_tcp_ports: BTreeSet<u16> = cfg.allowed_tcp_ports.iter().copied().collect();

        let mut hybrid_tcp_proxy_ports = BTreeSet::new();
        if allowed_tcp_ports.contains(&PORT_S7COMM) {
            hybrid_tcp_proxy_ports.insert(PORT_S7COMM);
        }

        Self {
            allowed_ethertypes,
            allowed_tcp_ports,
            allowed_subnets: cfg.allowed_subnets.clone(),
            hybrid_tcp_proxy_ports,
        }
    }

    /// Generates the libpcap/Npcap BPF filter expression for the physical NIC handle
    /// following Section 4.1:
    ///
    /// `ether proto 0x8892 or ether proto 0x88cc or arp or (ip and (tcp port 102 or tcp port 4840 or tcp port 80 or tcp port 443))`
    pub fn build_bpf_filter(&self, ordered_ethertypes: &[u16], ordered_tcp_ports: &[u16]) -> String {
        let mut clauses = Vec::new();
        let mut include_ipv4 = false;

        for &et in ordered_ethertypes {
            match et {
                ETHERTYPE_ARP => clauses.push("arp".to_string()),
                ETHERTYPE_IPV4 => include_ipv4 = true,
                other => clauses.push(format!("ether proto 0x{other:04x}")),
            }
        }

        if include_ipv4 {
            if ordered_tcp_ports.is_empty() {
                clauses.push("ip".to_string());
            } else {
                let port_expr = ordered_tcp_ports
                    .iter()
                    .map(|p| format!("tcp port {p}"))
                    .collect::<Vec<_>>()
                    .join(" or ");
                clauses.push(format!("(ip and ({port_expr}))"));
            }
        }

        clauses.join(" or ")
    }

    /// Convenience helper generating the BPF expression directly from a [`LocalNetworkConfig`].
    pub fn bpf_filter_for_config(cfg: &LocalNetworkConfig) -> String {
        let rules = Self::from_network_config(cfg);
        let ethertypes: Vec<u16> = cfg.allowed_ethertypes.iter().map(|e| e.as_u16()).collect();
        rules.build_bpf_filter(&ethertypes, &cfg.allowed_tcp_ports)
    }

    /// Evaluates a raw Ethernet II frame in user-space as defense-in-depth alongside BPF.
    pub fn evaluate_frame(&self, raw_frame: &[u8]) -> L2FilterDecision {
        if raw_frame.len() < MIN_ETHERNET_HEADER_LEN {
            return L2FilterDecision::Drop(DropReason::FrameTooShort);
        }

        let (ethertype, payload_offset) = match u16::from_be_bytes([raw_frame[12], raw_frame[13]]) {
            ETHERTYPE_VLAN => {
                if raw_frame.len() < MIN_ETHERNET_HEADER_LEN + 4 {
                    return L2FilterDecision::Drop(DropReason::FrameTooShort);
                }
                (u16::from_be_bytes([raw_frame[16], raw_frame[17]]), 18)
            }
            et => (et, MIN_ETHERNET_HEADER_LEN),
        };

        // Explicitly block IPv6 Router Solicitations even if IPv6 were ever enabled.
        if ethertype == ETHERTYPE_IPV6 && is_ipv6_router_solicitation(&raw_frame[payload_offset..]) {
            return L2FilterDecision::Drop(DropReason::Ipv6RouterSolicitation);
        }

        if !self.allowed_ethertypes.contains(&ethertype) {
            return L2FilterDecision::Drop(DropReason::DisallowedEtherType(ethertype));
        }

        match ethertype {
            ETHERTYPE_PROFINET | ETHERTYPE_LLDP | ETHERTYPE_ARP => L2FilterDecision::ForwardL2,
            ETHERTYPE_IPV4 => self.evaluate_ipv4(&raw_frame[payload_offset..]),
            _ => L2FilterDecision::ForwardL2,
        }
    }

    fn evaluate_ipv4(&self, ipv4_packet: &[u8]) -> L2FilterDecision {
        if ipv4_packet.len() < 20 {
            return L2FilterDecision::Drop(DropReason::MalformedPacket);
        }

        let version = ipv4_packet[0] >> 4;
        let ihl_bytes = usize::from(ipv4_packet[0] & 0x0F) * 4;
        if version != 4 || ihl_bytes < 20 || ipv4_packet.len() < ihl_bytes {
            return L2FilterDecision::Drop(DropReason::MalformedPacket);
        }

        let protocol = ipv4_packet[9];
        let src_ip = Ipv4Addr::new(
            ipv4_packet[12],
            ipv4_packet[13],
            ipv4_packet[14],
            ipv4_packet[15],
        );
        let dst_ip = Ipv4Addr::new(
            ipv4_packet[16],
            ipv4_packet[17],
            ipv4_packet[18],
            ipv4_packet[19],
        );

        let l4 = &ipv4_packet[ihl_bytes..];
        if l4.len() < 4 {
            return L2FilterDecision::Drop(DropReason::MalformedPacket);
        }

        let src_port = u16::from_be_bytes([l4[0], l4[1]]);
        let dst_port = u16::from_be_bytes([l4[2], l4[3]]);

        // Drop mandatory Windows broadcast/multicast noise ports (NetBIOS 137-139, SSDP 1900, mDNS 5353).
        if let Some(noise_port) = find_windows_noise_port(src_port, dst_port) {
            return L2FilterDecision::Drop(DropReason::WindowsNoisePort(noise_port));
        }

        if protocol != IP_PROTO_TCP {
            // Non-TCP IPv4 (including UDP outside noise ports) is dropped by the industrial policy.
            return L2FilterDecision::Drop(DropReason::DisallowedIpProtocol(protocol));
        }

        if !self.is_ip_allowed(src_ip) && !self.is_ip_allowed(dst_ip) {
            return L2FilterDecision::Drop(DropReason::DisallowedSubnet);
        }

        let matched_port = if self.allowed_tcp_ports.contains(&dst_port) {
            Some(dst_port)
        } else if self.allowed_tcp_ports.contains(&src_port) {
            Some(src_port)
        } else {
            None
        };

        let Some(port) = matched_port else {
            return L2FilterDecision::Drop(DropReason::DisallowedTcpPort(dst_port));
        };

        if self.hybrid_tcp_proxy_ports.contains(&port) {
            L2FilterDecision::InterceptTcpProxy {
                dst_ip,
                dst_port: port,
            }
        } else {
            L2FilterDecision::ForwardL2
        }
    }

    /// Checks whether an IPv4 address belongs to one of `allowed_subnets` (if configured).
    pub fn is_ip_allowed(&self, ip: Ipv4Addr) -> bool {
        if self.allowed_subnets.is_empty() {
            return true;
        }
        let addr = std::net::IpAddr::V4(ip);
        self.allowed_subnets.iter().any(|net| net.contains(&addr))
    }

    /// Checks whether a TCP target (`ip`, `port`) is permitted by the station's policy.
    pub fn is_tcp_target_allowed(&self, ip: Ipv4Addr, port: u16) -> bool {
        if find_windows_noise_port(port, port).is_some() {
            return false;
        }
        self.allowed_tcp_ports.contains(&port) && self.is_ip_allowed(ip)
    }
}

fn find_windows_noise_port(src_port: u16, dst_port: u16) -> Option<u16> {
    for port in [src_port, dst_port] {
        if NETBIOS_PORT_RANGE.contains(&port) || port == PORT_SSDP || port == PORT_MDNS {
            return Some(port);
        }
    }
    None
}

fn is_ipv6_router_solicitation(ipv6_packet: &[u8]) -> bool {
    // IPv6 fixed header is 40 bytes; next_header is byte 6; ICMPv6 type is byte 40.
    ipv6_packet.len() >= 41
        && (ipv6_packet[0] >> 4) == 6
        && ipv6_packet[6] == IPV6_NEXT_HEADER_ICMPV6
        && ipv6_packet[40] == ICMPV6_TYPE_ROUTER_SOLICITATION
}

/// Helper kept for documentation parity with UDP noise filtering.
#[allow(dead_code)]
const _UDP_PROTO: u8 = IP_PROTO_UDP;
