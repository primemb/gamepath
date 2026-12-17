//! A VPN adapter can send a real, source-bound Windows echo. Keep those
//! waits off the forwarding loop and bound the whole engine's concurrency.

use super::packet::{build_echo_reply, parse_ipv4};
use super::stack::Shared;
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

const MAX_PENDING: usize = 32;
static PENDING: Mutex<Vec<(Ipv4Addr, Ipv4Addr)>> = Mutex::new(Vec::new());

// The reissued echo already leaves through this adapter. Capturing it a
// second time would recursively open more requests until all slots filled.
pub fn is_exit_echo(source: Ipv4Addr, destination: Ipv4Addr) -> bool {
    PENDING.lock().unwrap().contains(&(source, destination))
}

struct Claim(Ipv4Addr, Ipv4Addr);

impl Claim {
    fn take(source: Ipv4Addr, destination: Ipv4Addr) -> Option<Self> {
        let mut pending = PENDING.lock().unwrap();
        if pending.len() >= MAX_PENDING || source.is_unspecified() {
            return None;
        }
        pending.push((source, destination));
        Some(Self(source, destination))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut pending = PENDING.lock().unwrap();
        if let Some(i) = pending.iter().position(|pair| *pair == (self.0, self.1)) {
            pending.swap_remove(i);
        }
    }
}

pub(super) fn forward(
    source: Ipv4Addr,
    packet: Vec<u8>,
    outbound: mpsc::SyncSender<Vec<u8>>,
    shared: Arc<Shared>,
) -> bool {
    let Some(ip) = parse_ipv4(&packet) else {
        return false;
    };
    let Some(claim) = Claim::take(source, ip.destination) else {
        return false;
    };
    std::thread::Builder::new()
        .name("gamepath-adapter-echo".into())
        .spawn(move || {
            let _claim = claim;
            if shared.stop.load(Ordering::Acquire) {
                return;
            }
            let ip = parse_ipv4(&packet).unwrap();
            let data = &ip.payload[8..];
            let answer = crate::icmp_echo::send_data(
                ip.destination,
                Some(source),
                data,
                packet[8],
                packet[6] & 0x40 != 0,
                Duration::from_millis(1500),
            )
            .flatten();
            if answer.is_some_and(|reply| {
                reply.succeeded() && usize::from(reply.data_size) == data.len()
            }) && !shared.stop.load(Ordering::Acquire)
                && outbound.try_send(build_echo_reply(&ip)).is_err()
            {
                shared.counters.dropped.fetch_add(1, Ordering::Relaxed);
            }
        })
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_echoes_keep_the_same_adapter_excluded_until_both_finish() {
        let source = Ipv4Addr::new(10, 123, 1, 2);
        let to = crate::BENCHMARK_TARGET;
        let first = Claim::take(source, to).unwrap();
        let second = Claim::take(source, to).unwrap();
        drop(first);
        assert!(is_exit_echo(source, to));
        assert!(!is_exit_echo(source, Ipv4Addr::LOCALHOST));
        assert!(!is_exit_echo(Ipv4Addr::LOCALHOST, to));
        drop(second);
        assert!(!is_exit_echo(source, to));
        assert!(Claim::take(Ipv4Addr::UNSPECIFIED, to).is_none());
    }
}
