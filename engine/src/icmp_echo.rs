//! ICMP echo through the IP Helper API, shared by the uplink monitor and the
//! path MTU search.
//!
//! The echo functions keep their `IO_STATUS_BLOCK` inside the caller's reply
//! buffer, and Microsoft documents neither when the kernel is finished with it
//! nor whether `IcmpCloseHandle` waits for that. Both callers used to pass a
//! buffer that died with the call, one of them on the stack. The engine then
//! crashed repeatedly, game and VPN role alike, jumping to a system-DLL return
//! address whose low 32 bits had been replaced by zero: the shape of a late
//! `STATUS_SUCCESS` written over a saved return address. So reply buffers and
//! handles here are never freed: each is taken from a pool, used by one echo at
//! a time and returned, and a completion that lands late writes into memory
//! the engine still owns. The pool only grows to the number of echoes ever in
//! flight at once.

use std::net::Ipv4Addr;
use std::time::Duration;

/// Room past the echoed payload for the reply header, an ICMP error and the
/// `IO_STATUS_BLOCK`, which IcmpSendEcho's documentation asks for.
#[cfg(windows)]
const REPLY_OVERHEAD: usize = 128;
const IP_SUCCESS: u32 = 0;

/// The parts of `ICMP_ECHO_REPLY` that sit at the same offsets in its 32- and
/// 64-bit layouts, so the reply reads correctly whichever Windows returns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EchoReply {
    pub status: u32,
    pub round_trip: Duration,
    pub data_size: u16,
}

impl EchoReply {
    pub fn succeeded(&self) -> bool {
        self.status == IP_SUCCESS
    }

    fn parse(reply: &[u8]) -> Option<Self> {
        let word = |offset: usize| -> Option<u32> {
            Some(u32::from_le_bytes(
                reply.get(offset..offset + 4)?.try_into().ok()?,
            ))
        };
        Some(Self {
            status: word(4)?,
            round_trip: Duration::from_millis(u64::from(word(8)?)),
            data_size: u16::from_le_bytes(reply.get(12..14)?.try_into().ok()?),
        })
    }
}

/// One echo of `payload_size` bytes. `None` when no echo could be sent at all,
/// `Some(None)` when nothing came back within `timeout`.
#[cfg(windows)]
pub fn send(
    destination: Ipv4Addr,
    source: Option<Ipv4Addr>,
    payload_size: u16,
    dont_fragment: bool,
    timeout: Duration,
) -> Option<Option<EchoReply>> {
    let mut prober = pool::take(usize::from(payload_size) + REPLY_OVERHEAD)?;
    let replies = prober.echo(destination, source, payload_size, dont_fragment, timeout);
    let reply = (replies > 0)
        .then(|| EchoReply::parse(prober.reply))
        .flatten();
    pool::give_back(prober);
    Some(reply)
}

#[cfg(not(windows))]
pub fn send(
    _destination: Ipv4Addr,
    _source: Option<Ipv4Addr>,
    _payload_size: u16,
    _dont_fragment: bool,
    _timeout: Duration,
) -> Option<Option<EchoReply>> {
    None
}

#[cfg(windows)]
mod pool {
    use std::net::Ipv4Addr;
    use std::sync::Mutex;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    #[cfg(target_pointer_width = "32")]
    use windows_sys::Win32::NetworkManagement::IpHelper::IP_OPTION_INFORMATION as WireOptions;
    #[cfg(target_pointer_width = "64")]
    use windows_sys::Win32::NetworkManagement::IpHelper::IP_OPTION_INFORMATION32 as WireOptions;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        IP_FLAG_DF, IcmpCreateFile, IcmpSendEcho, IcmpSendEcho2Ex,
    };

    /// An ICMP handle and the reply buffer it writes into. Neither is ever
    /// released; see the module documentation.
    pub(super) struct Prober {
        handle: HANDLE,
        pub(super) reply: &'static mut [u8],
    }

    static IDLE: Mutex<Vec<Prober>> = Mutex::new(Vec::new());

    pub(super) fn take(reply_size: usize) -> Option<Prober> {
        let idle = IDLE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop();
        let mut prober = match idle {
            Some(prober) => prober,
            None => {
                let handle = unsafe { IcmpCreateFile() };
                if handle == INVALID_HANDLE_VALUE {
                    return None;
                }
                Prober {
                    handle,
                    reply: Box::leak(Vec::new().into_boxed_slice()),
                }
            }
        };
        if prober.reply.len() < reply_size {
            // The smaller buffer stays leaked rather than freed, for the same
            // reason the buffers exist at all.
            prober.reply = Box::leak(vec![0_u8; reply_size.max(256)].into_boxed_slice());
        }
        Some(prober)
    }

    pub(super) fn give_back(prober: Prober) {
        IDLE.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(prober);
    }

    impl Prober {
        /// The number of replies, as the echo functions return it.
        pub(super) fn echo(
            &mut self,
            destination: Ipv4Addr,
            source: Option<Ipv4Addr>,
            payload_size: u16,
            dont_fragment: bool,
            timeout: Duration,
        ) -> u32 {
            let request = vec![0x61_u8; usize::from(payload_size)];
            // On 64-bit Windows the options are read in their 32-bit layout.
            let options = WireOptions {
                Ttl: 128,
                Tos: 0,
                Flags: IP_FLAG_DF as u8,
                OptionsSize: 0,
                OptionsData: std::ptr::null_mut(),
            };
            let options = if dont_fragment {
                (&options as *const WireOptions).cast()
            } else {
                std::ptr::null()
            };
            // Addresses go on the wire in network byte order, which on a
            // little-endian host means the octets in the order they are written.
            let destination = u32::from_le_bytes(destination.octets());
            let timeout = u32::try_from(timeout.as_millis())
                .unwrap_or(u32::MAX)
                .max(1);
            self.reply.fill(0);
            unsafe {
                match source {
                    // Pinned to the physical adapter, so the echo leaves by it
                    // without a route of its own.
                    Some(source) => IcmpSendEcho2Ex(
                        self.handle,
                        0,
                        None,
                        std::ptr::null(),
                        u32::from_le_bytes(source.octets()),
                        destination,
                        request.as_ptr().cast(),
                        payload_size,
                        options,
                        self.reply.as_mut_ptr().cast(),
                        self.reply.len() as u32,
                        timeout,
                    ),
                    None => IcmpSendEcho(
                        self.handle,
                        destination,
                        request.as_ptr().cast(),
                        payload_size,
                        options,
                        self.reply.as_mut_ptr().cast(),
                        self.reply.len() as u32,
                        timeout,
                    ),
                }
            }
        }
    }

    // The handle is a kernel object usable from any thread, and the buffer is
    // owned by whichever caller took the prober.
    unsafe impl Send for Prober {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_is_read_from_the_offsets_both_layouts_share() {
        let mut reply = vec![0_u8; 64];
        reply[4..8].copy_from_slice(&11010_u32.to_le_bytes());
        reply[8..12].copy_from_slice(&42_u32.to_le_bytes());
        reply[12..14].copy_from_slice(&1372_u16.to_le_bytes());
        let parsed = EchoReply::parse(&reply).unwrap();
        assert_eq!(parsed.status, 11010);
        assert_eq!(parsed.round_trip, Duration::from_millis(42));
        assert_eq!(parsed.data_size, 1372);
        assert!(!parsed.succeeded());
    }

    #[test]
    fn a_truncated_reply_is_not_read() {
        assert_eq!(EchoReply::parse(&[0; 13]), None);
    }

    #[cfg(windows)]
    #[test]
    fn loopback_echoes_reuse_pooled_probers_from_many_threads() {
        let threads: Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(|| {
                    for size in [32, 1400, 32] {
                        let reply = send(
                            Ipv4Addr::LOCALHOST,
                            None,
                            size,
                            true,
                            Duration::from_secs(1),
                        )
                        .flatten()
                        .expect("loopback answers");
                        assert!(reply.succeeded());
                        assert_eq!(reply.data_size, size);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let pinned = send(
            Ipv4Addr::LOCALHOST,
            Some(Ipv4Addr::LOCALHOST),
            32,
            false,
            Duration::from_secs(1),
        );
        assert!(pinned.flatten().is_some_and(|reply| reply.succeeded()));
    }
}
