use std::net::Ipv4Addr;

pub(super) const CLAUSE: &str = "(icmp.Type == 8 and icmp.Code == 0)";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Echo {
    Public,
    Internal,
    Other,
}

/// Only requests start shared flows. Replies and quoted ICMP errors keep
/// their existing flow handling. Later fragments use the first verdict.
pub(super) fn classify(packet: &[u8], destination: Ipv4Addr, automatic: bool) -> Echo {
    if packet.len() < 28
        || packet[0] >> 4 != 4
        || packet[9] != 1
        || gamepath_engine::ipv4_fragments::is_later_fragment(packet)
    {
        return Echo::Other;
    }
    let header = usize::from(packet[0] & 15) * 4;
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if header < 20
        || total < header + 8
        || total > packet.len()
        || packet[header..header + 2] != [8, 0]
    {
        return Echo::Other;
    }
    if gamepath_engine::icmp_echo::is_link_probe(
        destination,
        packet[6] & 0x40 != 0,
        &packet[header + 8..total],
    ) {
        return Echo::Internal;
    }
    if !automatic
        || !crate::netutil::is_globally_routable_ipv4(destination)
        || matches!(destination.octets()[0], 0 | 240..=255)
    {
        return Echo::Other;
    }
    Echo::Public
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::icmp::icmp_echo_packet;

    fn request(to: Ipv4Addr) -> Vec<u8> {
        icmp_echo_packet(Ipv4Addr::new(192, 168, 1, 7), to, 1, 53, false)
    }

    #[test]
    fn public_echo_covers_options_and_first_fragments_only() {
        let to = gamepath_engine::BENCHMARK_TARGET;
        let mut p = request(to);
        assert_eq!(classify(&p, to, true), Echo::Public);
        for n in 0..p.len() {
            assert_eq!(classify(&p[..n], to, true), Echo::Other);
        }
        p.splice(20..20, [1; 4]);
        p[0] = 0x46;
        let len = p.len() as u16;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert_eq!(classify(&p, to, true), Echo::Public);
        p[7] = 1;
        assert_eq!(classify(&p, to, true), Echo::Other);
    }

    #[test]
    fn disabled_leaves_public_echo_to_normal_rule_selection() {
        let to = gamepath_engine::BENCHMARK_TARGET;
        assert_eq!(classify(&request(to), to, false), Echo::Other);
    }

    #[test]
    fn local_traffic_and_other_icmp_are_not_shared() {
        for ip in [
            "0.0.0.1",
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            let to = ip.parse().unwrap();
            assert_eq!(classify(&request(to), to, true), Echo::Other);
        }
        let to = gamepath_engine::BENCHMARK_TARGET;
        for (protocol, kind, code) in [
            (6, 8, 0),
            (17, 8, 0),
            (1, 8, 1),
            (1, 0, 0),
            (1, 3, 4),
            (1, 11, 0),
        ] {
            let mut p = request(to);
            p[9] = protocol;
            p[20] = kind;
            p[21] = code;
            assert_eq!(classify(&p, to, true), Echo::Other);
        }
    }
}
