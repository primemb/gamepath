use std::net::Ipv4Addr;

/// Public IPv4 address used to measure end-to-end reachability through a
/// tunnel, both as the direct-session ICMP probe target and as the benchmark
/// server reported to the UI.
///
/// It only ever receives echo requests, so the requirement is simply that it
/// answers them from everywhere a user might connect from. Cloudflare's
/// 1.1.1.1 does not meet that: several national filters blackhole or hijack it
/// outright, which made a perfectly healthy tunnel measure as silent.
pub const BENCHMARK_TARGET: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

pub mod adapter;
pub mod auth;
pub mod direct_list;
pub mod dns;
pub mod dns_cache;
pub mod dns_policy;
pub mod fec;
pub mod fragment_router;
pub mod icmp;
pub mod icmp_echo;
pub mod ipv4_fragments;
pub mod l2tp;
pub mod log;
pub mod mtu;
/// Native replacements for the `Net*` PowerShell cmdlets. Windows-only, and
/// the relay builds this crate on Linux, so the whole module is gated.
#[cfg(windows)]
pub mod netconfig;
#[cfg(feature = "openvpn")]
pub mod openvpn;
pub mod packet_diagnostics;
pub mod path_mtu;
pub mod path_policy;
pub mod policy;
pub mod protocol;
pub mod relay_path;
pub mod replay;
pub mod role;
pub mod rtt;
pub mod scheduler;
pub mod socket_wait;
pub mod socks5;
pub mod tcp_mss;
pub mod thread_priority;
pub mod timer;
pub mod transport;
/// SOCKS5 as the VPN's single hop. Needs the user-space stack, so it is only
/// in builds that carry one.
#[cfg(all(windows, feature = "socks-server"))]
pub mod tun2socks;
pub mod uplink;
pub mod userspace_wireguard;
pub mod vpn_adapter;
pub mod wfp;
pub mod wireguard_runtime;
