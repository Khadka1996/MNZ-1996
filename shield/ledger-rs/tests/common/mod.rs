//! Test helpers shared by the network tests: TCP proxies that stand for a
//! distant or failing network.
#![allow(dead_code)] // each test file uses some of them

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

/// A TCP proxy to `to` that holds every byte for `delay` in each direction
/// (a round trip of twice that). With `cut_after`, its first connection is
/// cut once that many bytes from the client have passed.
pub fn proxy(to: SocketAddr, delay: Duration, cut_after: Option<usize>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut cut = cut_after;
        for c in l.incoming().flatten() {
            let Ok(s) = TcpStream::connect(to) else {
                continue;
            };
            // a network forwards each packet; the proxy must not hold any
            let _ = (c.set_nodelay(true), s.set_nodelay(true));
            let both = [c.try_clone().unwrap(), s.try_clone().unwrap()];
            relay(
                c.try_clone().unwrap(),
                s.try_clone().unwrap(),
                delay,
                cut.take(),
                both,
            );
            let both = [c.try_clone().unwrap(), s.try_clone().unwrap()];
            relay(s, c, delay, None, both);
        }
    });
    addr
}

/// Copy `from` to `to`, each chunk `delay` after it was read; after `cut`
/// bytes, shut both sockets of the connection.
fn relay(
    mut from: TcpStream,
    mut to: TcpStream,
    delay: Duration,
    cut: Option<usize>,
    both: [TcpStream; 2],
) {
    let (tx, rx) = mpsc::channel::<(Instant, Vec<u8>)>();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 16 * 1024];
        let mut passed = 0;
        while let Ok(n) = from.read(&mut buf) {
            let n = cut.map_or(n, |c| n.min(c - passed));
            if n == 0
                || tx
                    .send((Instant::now() + delay, buf[..n].to_vec()))
                    .is_err()
            {
                break;
            }
            passed += n;
            if cut == Some(passed) {
                std::thread::sleep(delay + Duration::from_millis(50));
                for s in &both {
                    let _ = s.shutdown(Shutdown::Both);
                }
                return;
            }
        }
    });
    std::thread::spawn(move || {
        for (due, bytes) in rx {
            std::thread::sleep(due.saturating_duration_since(Instant::now()));
            if to.write_all(&bytes).is_err() {
                return;
            }
        }
        let _ = to.shutdown(Shutdown::Write);
    });
}

/// A proxy to `to` that can be switched off: it then cuts what is open
/// and drops new connections at once.
pub struct Switch {
    pub addr: SocketAddr,
    on: Arc<AtomicBool>,
    open: Arc<Mutex<Vec<TcpStream>>>,
}

impl Switch {
    pub fn set(&self, on: bool) {
        self.on.store(on, Ordering::SeqCst);
        if !on {
            for s in self.open.lock().unwrap().drain(..) {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }
}

pub fn switch(to: SocketAddr, on: bool) -> Switch {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let sw = Switch {
        addr: l.local_addr().unwrap(),
        on: Arc::new(AtomicBool::new(on)),
        open: Arc::default(),
    };
    let (on, open) = (sw.on.clone(), sw.open.clone());
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            if !on.load(Ordering::SeqCst) {
                drop(c);
                continue;
            }
            let Ok(s) = TcpStream::connect(to) else {
                continue;
            };
            let _ = (c.set_nodelay(true), s.set_nodelay(true));
            let mut o = open.lock().unwrap();
            o.extend([c.try_clone().unwrap(), s.try_clone().unwrap()]);
            let both = || [c.try_clone().unwrap(), s.try_clone().unwrap()];
            relay(
                c.try_clone().unwrap(),
                s.try_clone().unwrap(),
                Duration::ZERO,
                None,
                both(),
            );
            relay(
                s.try_clone().unwrap(),
                c.try_clone().unwrap(),
                Duration::ZERO,
                None,
                both(),
            );
        }
    });
    sw
}
