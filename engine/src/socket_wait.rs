//! Bounded waits for socket reads.
//!
//! Never bound a blocking Winsock read with `SO_RCVTIMEO`. When that timeout
//! expires just as data arrives, mswsock's `WSPRecv` cancels the receive, finds
//! it still pending and returns `WSA_IO_PENDING` (997), leaving the request in
//! the kernel with its `IO_STATUS_BLOCK` in `WSPRecv`'s own, now dead, stack
//! frame. Completing later, it writes `STATUS_SUCCESS` and the byte count over
//! whatever that stack holds by then, and the datagram is lost. Route workers
//! bound thousands of reads a second, so this was the engine's recurring
//! access violation: crash dumps show `recv` failing with 997 and the stack slot
//! beside it holding a zeroed low half and a WireGuard datagram's length.
//! Microsoft documents a timed-out blocking receive as leaving the socket "in
//! an indeterminate state".
//!
//! `WSAPoll` hands its timeout to AFD, which ends the poll itself, and waits for
//! that without a timeout of its own, so nothing is left in flight. The read
//! that follows finds the data already queued and completes at once. Each
//! socket here has a single reader, so the data cannot vanish in between.

use std::io::{self, Read};
use std::net::{TcpStream, UdpSocket};
use std::time::Duration;

/// Receives one datagram, waiting at most `timeout`. An expired wait is
/// `ErrorKind::TimedOut`, as a socket read timeout would have reported it.
pub fn recv_within(socket: &UdpSocket, buffer: &mut [u8], timeout: Duration) -> io::Result<usize> {
    #[cfg(windows)]
    {
        if !wait_readable(socket, timeout)? {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
    #[cfg(not(windows))]
    socket.set_read_timeout(Some(crate::transport::socket_read_timeout(timeout)))?;
    socket.recv(buffer)
}

/// Reads from a stream, waiting at most `timeout`. An expired wait is
/// `ErrorKind::TimedOut`.
pub fn read_within(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    timeout: Duration,
) -> io::Result<usize> {
    #[cfg(windows)]
    {
        if !wait_readable(stream, timeout)? {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
    #[cfg(not(windows))]
    stream.set_read_timeout(Some(crate::transport::socket_read_timeout(timeout)))?;
    stream.read(buffer)
}

/// Waits at most `timeout` for something to read: data, or an error the next
/// read reports. `Ok(false)` when the wait expired.
#[cfg(windows)]
fn wait_readable<S: std::os::windows::io::AsRawSocket>(
    socket: &S,
    timeout: Duration,
) -> io::Result<bool> {
    use windows_sys::Win32::Networking::WinSock::{
        POLLRDNORM, SOCKET, SOCKET_ERROR, WSAPOLLFD, WSAPoll,
    };

    let mut entry = WSAPOLLFD {
        fd: socket.as_raw_socket() as SOCKET,
        events: POLLRDNORM,
        revents: 0,
    };
    // SAFETY: one valid WSAPOLLFD for the duration of the call, on a socket
    // the caller keeps open.
    match unsafe { WSAPoll(&mut entry, 1, poll_timeout_ms(timeout)) } {
        SOCKET_ERROR => Err(io::Error::last_os_error()),
        0 => Ok(false),
        _ => Ok(true),
    }
}

/// Whole milliseconds, rounded up so a sub-millisecond wait does not become a
/// zero-timeout poll that spins, and at least the platform's shortest wait.
#[cfg(any(windows, test))]
fn poll_timeout_ms(timeout: Duration) -> i32 {
    let rounded = timeout.as_nanos().div_ceil(1_000_000);
    i32::try_from(rounded).unwrap_or(i32::MAX).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::time::Instant;

    #[test]
    fn waits_round_up_to_whole_milliseconds() {
        assert_eq!(poll_timeout_ms(Duration::ZERO), 1);
        assert_eq!(poll_timeout_ms(Duration::from_micros(200)), 1);
        assert_eq!(poll_timeout_ms(Duration::from_micros(1500)), 2);
        assert_eq!(poll_timeout_ms(Duration::from_millis(400)), 400);
        assert_eq!(poll_timeout_ms(Duration::from_secs(u64::MAX)), i32::MAX);
    }

    #[test]
    fn an_empty_socket_times_out_and_a_queued_datagram_is_read() {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        receiver.connect(sender.local_addr().unwrap()).unwrap();
        let mut buffer = [0_u8; 64];

        let started = Instant::now();
        let expired = recv_within(&receiver, &mut buffer, Duration::from_millis(30)).unwrap_err();
        assert_eq!(expired.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(25));

        sender.send(b"datagram").unwrap();
        let length = recv_within(&receiver, &mut buffer, Duration::from_secs(2)).unwrap();
        assert_eq!(&buffer[..length], b"datagram");
    }

    #[test]
    fn a_stream_read_waits_for_data_and_reports_an_idle_wait() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let mut buffer = [0_u8; 16];

        let expired = read_within(&mut server, &mut buffer, Duration::from_millis(20)).unwrap_err();
        assert_eq!(expired.kind(), io::ErrorKind::TimedOut);

        client.write_all(b"frame").unwrap();
        let length = read_within(&mut server, &mut buffer, Duration::from_secs(2)).unwrap();
        assert_eq!(&buffer[..length], b"frame");
    }
}
