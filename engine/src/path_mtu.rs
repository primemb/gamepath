//! The largest packet that reaches a tunnel endpoint unfragmented.
//!
//! The interface MTU only describes the first hop. A PPPoE or mobile uplink
//! behind the router commonly carries 1492 bytes or less while Windows still
//! reports 1500, and every full-size tunnel packet then fragments on the way
//! out, or vanishes where fragments are filtered. This measures the path the
//! way Windscribe's `PacketSizeController` does: echo requests that may not be
//! fragmented, narrowed until one gets through.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// Nothing below this is worth knowing: the tunnel never goes under it.
const FLOOR: u16 = crate::mtu::MIN_TUNNEL_MTU;
/// Close enough: a few bytes of headroom cost nothing measurable.
const PRECISION: u16 = 8;
/// IPv4 and ICMP headers around the echoed payload.
const ECHO_HEADERS: u16 = 28;
const FIRST_ECHO_TIMEOUT: Duration = Duration::from_millis(800);
const MIN_ECHO_TIMEOUT: Duration = Duration::from_millis(150);
const RETRY_DELAY: Duration = Duration::from_millis(100);

/// The path MTU to `destination`, at most `link_mtu`, or `None` when it could
/// not be established inside `budget` (an endpoint that ignores echo requests
/// is the common case).
pub fn measure(destination: Ipv4Addr, link_mtu: u16, budget: Duration) -> Option<u16> {
    let deadline = Instant::now() + budget;
    let mut timeout = FIRST_ECHO_TIMEOUT;
    retry_unknown(deadline, || {
        search(link_mtu, |size| {
            let remaining = deadline.checked_duration_since(Instant::now())?;
            if remaining.is_zero() {
                return None;
            }
            let answered = echo(destination, size, timeout.min(remaining))?;
            if let Some(round_trip) = answered {
                timeout = (round_trip * 3).clamp(MIN_ECHO_TIMEOUT, FIRST_ECHO_TIMEOUT);
            }
            Some(answered.is_some())
        })
    })
}

fn retry_unknown(deadline: Instant, mut attempt: impl FnMut() -> Option<u16>) -> Option<u16> {
    loop {
        if let Some(mtu) = attempt() {
            return Some(mtu);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining <= RETRY_DELAY {
            return None;
        }
        std::thread::sleep(RETRY_DELAY);
    }
}

/// `fits(size)` says whether a `size`-byte packet got through, or `None` to
/// give up. Full size is tried first because it is almost always the answer.
fn search(link_mtu: u16, mut fits: impl FnMut(u16) -> Option<bool>) -> Option<u16> {
    if link_mtu <= FLOOR || fits(link_mtu)? {
        return Some(link_mtu);
    }
    // Nothing at the floor either means echo is filtered, not that the path
    // carries nothing: the answer is unknown, not small.
    if !fits(FLOOR)? {
        return None;
    }
    let (mut fitting, mut too_big) = (FLOOR, link_mtu);
    while too_big - fitting > PRECISION {
        let middle = fitting + (too_big - fitting) / 2;
        let Some(answered) = fits(middle) else {
            // A confirmed fitting packet is safer than discarding the entire
            // measurement when the startup deadline expires mid-search.
            return Some(fitting);
        };
        if answered {
            fitting = middle;
        } else {
            too_big = middle;
        }
    }
    Some(fitting)
}

/// One echo of a `size`-byte packet with Don't Fragment set: `Some(Some(rtt))`
/// when it came back whole, `Some(None)` when it did not.
fn echo(destination: Ipv4Addr, size: u16, timeout: Duration) -> Option<Option<Duration>> {
    let payload = size.checked_sub(ECHO_HEADERS)?;
    let reply = crate::icmp_echo::send(destination, None, payload, true, timeout)?;
    Some(
        reply
            .filter(|reply| reply.succeeded() && reply.data_size == payload)
            .map(|reply| reply.round_trip),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn a_loopback_echo_reads_the_windows_reply() {
        assert!(
            echo(Ipv4Addr::LOCALHOST, 1500, Duration::from_secs(1))
                .flatten()
                .is_some()
        );
    }

    fn path(real: u16) -> impl FnMut(u16) -> Option<bool> {
        move |size| Some(size <= real)
    }

    #[test]
    fn a_clean_path_costs_one_echo() {
        let mut echoes = 0;
        let result = search(1500, |size| {
            echoes += 1;
            Some(size <= 1500)
        });
        assert_eq!((result, echoes), (Some(1500), 1));
    }

    #[test]
    fn a_pppoe_uplink_behind_the_router_is_found() {
        let found = search(1500, path(1492)).unwrap();
        assert!((1492 - PRECISION..=1492).contains(&found), "{found}");
    }

    #[test]
    fn a_narrow_mobile_path_is_found_within_a_few_echoes() {
        let mut echoes = 0;
        let mut real = path(1380);
        let found = search(1500, |size| {
            echoes += 1;
            real(size)
        })
        .unwrap();
        assert!((1380 - PRECISION..=1380).contains(&found), "{found}");
        assert!(echoes <= 7, "{echoes} echoes");
    }

    #[test]
    fn an_endpoint_that_ignores_echoes_is_unknown_not_small() {
        assert_eq!(search(1500, |_| Some(false)), None);
    }

    #[test]
    fn running_out_of_time_keeps_the_last_confirmed_size() {
        let mut echoes = 0;
        let result = search(1500, |size| {
            echoes += 1;
            (echoes < 4).then_some(size <= 1400)
        });
        assert_eq!(result, Some(1390));
    }

    #[test]
    fn a_transient_unknown_result_is_retried() {
        let mut attempts = 0;
        let result = retry_unknown(Instant::now() + Duration::from_secs(1), || {
            attempts += 1;
            (attempts == 2).then_some(1424)
        });
        assert_eq!(result, Some(1424));
        assert_eq!(attempts, 2);
    }

    #[test]
    fn a_link_already_at_the_floor_is_not_probed() {
        assert_eq!(search(FLOOR, |_| panic!("probed")), Some(FLOOR));
    }
}
