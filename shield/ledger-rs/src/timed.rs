//! A TCP stream with a time limit for a whole exchange.
//!
//! A socket's own timeout starts again with every byte, so a peer that sends
//! one byte now and then holds its connection (and the thread serving it)
//! for as long as it likes. [`Timed`] gives each read and write only the
//! time left until one deadline.

use std::io::{Error, ErrorKind, Read, Result, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

pub(crate) struct Timed {
    tcp: TcpStream,
    /// None: only the socket's timeouts apply
    until: Option<Instant>,
}

impl Timed {
    /// Everything read and written from now on must be done within `total`.
    pub fn new(tcp: TcpStream, total: Duration) -> Timed {
        let mut t = Timed { tcp, until: None };
        t.restart(total);
        t
    }

    /// A new deadline: `total` from now.
    pub fn restart(&mut self, total: Duration) {
        self.until = Some(Instant::now() + total);
    }

    /// No deadline any more: each single read or write may take `each`.
    #[cfg(feature = "net")]
    pub fn idle(&mut self, each: Duration) -> Result<()> {
        self.until = None;
        self.tcp.set_read_timeout(Some(each))?;
        self.tcp.set_write_timeout(Some(each))
    }

    /// No deadline any more, and none for reads: the peer sends when it
    /// has something; each single write may take `each`.
    #[cfg(feature = "net")]
    pub fn waiting_for_reads(&mut self, each: Duration) -> Result<()> {
        self.until = None;
        self.tcp.set_read_timeout(None)?;
        self.tcp.set_write_timeout(Some(each))
    }

    fn left(&self) -> Result<Option<Duration>> {
        let Some(until) = self.until else {
            return Ok(None);
        };
        match until.saturating_duration_since(Instant::now()) {
            Duration::ZERO => Err(Error::new(ErrorKind::TimedOut, "timed out")),
            d => Ok(Some(d)),
        }
    }
}

impl Read for Timed {
    fn read(&mut self, b: &mut [u8]) -> Result<usize> {
        if let Some(d) = self.left()? {
            self.tcp.set_read_timeout(Some(d))?;
        }
        self.tcp.read(b)
    }
}

impl Write for Timed {
    fn write(&mut self, b: &[u8]) -> Result<usize> {
        if let Some(d) = self.left()? {
            self.tcp.set_write_timeout(Some(d))?;
        }
        self.tcp.write(b)
    }

    fn flush(&mut self) -> Result<()> {
        self.tcp.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (a, l.accept().unwrap().0)
    }

    fn timed_out(e: &Error) -> bool {
        matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
    }

    #[test]
    fn a_dripping_peer_runs_out_of_time() {
        let (mut peer, tcp) = pair();
        std::thread::spawn(move || {
            while peer.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let t = Instant::now();
        let mut s = Timed::new(tcp, Duration::from_millis(300));
        let e = std::io::copy(&mut s, &mut std::io::sink()).unwrap_err();
        assert!(timed_out(&e), "{e}");
        let took = t.elapsed();
        assert!(took >= Duration::from_millis(290) && took < Duration::from_secs(3));
        // a new deadline lets it go on
        s.restart(Duration::from_secs(5));
        assert_eq!(s.read(&mut [0]).unwrap(), 1);
    }

    #[test]
    fn a_peer_that_does_not_read_runs_out_of_time() {
        let (_peer, tcp) = pair();
        let t = Instant::now();
        let mut s = Timed::new(tcp, Duration::from_millis(300));
        let e = loop {
            if let Err(e) = s.write_all(&[0; 1 << 16]) {
                break e;
            }
        };
        assert!(timed_out(&e), "{e}");
        assert!(t.elapsed() < Duration::from_secs(3));
    }

    #[cfg(feature = "net")]
    #[test]
    fn idle_lifts_the_deadline() {
        let (mut peer, tcp) = pair();
        let mut s = Timed::new(tcp, Duration::from_millis(50));
        s.idle(Duration::from_millis(400)).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        peer.write_all(b"x").unwrap();
        assert_eq!(s.read(&mut [0]).unwrap(), 1);
        assert!(timed_out(&s.read(&mut [0]).unwrap_err()));
    }
}
