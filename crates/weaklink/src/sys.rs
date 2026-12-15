//! Batched UDP syscalls (Linux): `sendmmsg` / `recvmmsg`.
//!
//! A plain `sendto` costs one user->kernel transition per packet. At
//! 1200-byte packets, 1 Gbit/s is ~100,000 packets/s, so the syscall
//! overhead dominates. `sendmmsg` hands the kernel up to N packets in one
//! call, and `recvmmsg` fetches up to N. Same work in the kernel, far
//! fewer transitions.
//!
//! Other platforms fall back to one call per packet.

use std::io;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

/// Most packets moved per syscall.
pub const BATCH: usize = 32;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::mem::{size_of, zeroed};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::{AsRawFd, RawFd};
    use tokio::io::Interest;

    fn to_raw(addr: &SocketAddr, st: &mut libc::sockaddr_storage) -> libc::socklen_t {
        match addr {
            SocketAddr::V4(a) => {
                let sin = st as *mut _ as *mut libc::sockaddr_in;
                unsafe {
                    (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                    (*sin).sin_port = a.port().to_be();
                    (*sin).sin_addr.s_addr = u32::from(*a.ip()).to_be();
                }
                size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(a) => {
                let sin6 = st as *mut _ as *mut libc::sockaddr_in6;
                unsafe {
                    (*sin6).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                    (*sin6).sin6_port = a.port().to_be();
                    (*sin6).sin6_addr.s6_addr = a.ip().octets();
                    (*sin6).sin6_flowinfo = a.flowinfo();
                    (*sin6).sin6_scope_id = a.scope_id();
                }
                size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        }
    }

    fn from_raw(st: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match st.ss_family as libc::c_int {
            libc::AF_INET => {
                let sin = unsafe { &*(st as *const _ as *const libc::sockaddr_in) };
                Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
                    u16::from_be(sin.sin_port),
                )))
            }
            libc::AF_INET6 => {
                let sin6 = unsafe { &*(st as *const _ as *const libc::sockaddr_in6) };
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                    u16::from_be(sin6.sin6_port),
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    /// Send as many of `pkts` as the socket takes. Returns how many went.
    pub fn try_send(sock: &UdpSocket, pkts: &[(Vec<u8>, SocketAddr)]) -> io::Result<usize> {
        sock.try_io(Interest::WRITABLE, || send_raw(sock.as_raw_fd(), pkts))
    }

    pub fn try_recv(
        sock: &UdpSocket,
        bufs: &mut [Vec<u8>],
        meta: &mut Vec<(usize, SocketAddr)>,
    ) -> io::Result<usize> {
        sock.try_io(Interest::READABLE, || {
            recv_raw(sock.as_raw_fd(), bufs, meta)
        })
    }

    /// `sendmmsg` on a raw non-blocking fd.
    pub fn send_raw(fd: RawFd, pkts: &[(Vec<u8>, SocketAddr)]) -> io::Result<usize> {
        let n = pkts.len().min(BATCH);
        let mut addrs: [libc::sockaddr_storage; BATCH] = unsafe { zeroed() };
        let mut iovs: [libc::iovec; BATCH] = unsafe { zeroed() };
        let mut msgs: [libc::mmsghdr; BATCH] = unsafe { zeroed() };
        for i in 0..n {
            let len = to_raw(&pkts[i].1, &mut addrs[i]);
            iovs[i].iov_base = pkts[i].0.as_ptr() as *mut libc::c_void;
            iovs[i].iov_len = pkts[i].0.len();
            msgs[i].msg_hdr.msg_name = &mut addrs[i] as *mut _ as *mut libc::c_void;
            msgs[i].msg_hdr.msg_namelen = len;
            msgs[i].msg_hdr.msg_iov = &mut iovs[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
        let r = unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), n as u32, 0) };
        if r < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(r as usize)
        }
    }

    /// `recvmmsg` on a raw non-blocking fd: up to `bufs.len()` datagrams;
    /// fills `meta` with (length, source) for each.
    pub fn recv_raw(
        fd: RawFd,
        bufs: &mut [Vec<u8>],
        meta: &mut Vec<(usize, SocketAddr)>,
    ) -> io::Result<usize> {
        let n = bufs.len().min(BATCH);
        let mut addrs: [libc::sockaddr_storage; BATCH] = unsafe { zeroed() };
        let mut iovs: [libc::iovec; BATCH] = unsafe { zeroed() };
        let mut msgs: [libc::mmsghdr; BATCH] = unsafe { zeroed() };
        for i in 0..n {
            iovs[i].iov_base = bufs[i].as_mut_ptr() as *mut libc::c_void;
            iovs[i].iov_len = bufs[i].len();
            msgs[i].msg_hdr.msg_name = &mut addrs[i] as *mut _ as *mut libc::c_void;
            msgs[i].msg_hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msgs[i].msg_hdr.msg_iov = &mut iovs[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
        let r = unsafe { libc::recvmmsg(fd, msgs.as_mut_ptr(), n as u32, 0, std::ptr::null_mut()) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        let got = r as usize;
        meta.clear();
        for i in 0..got {
            if let Some(a) = from_raw(&addrs[i]) {
                meta.push((msgs[i].msg_len as usize, a));
            }
        }
        Ok(got)
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub fn try_send(sock: &UdpSocket, pkts: &[(Vec<u8>, SocketAddr)]) -> io::Result<usize> {
        let mut n = 0;
        for (p, a) in pkts.iter().take(BATCH) {
            match sock.try_send_to(p, *a) {
                Ok(_) => n += 1,
                Err(e) if n == 0 => return Err(e),
                Err(_) => break,
            }
        }
        Ok(n)
    }

    pub fn try_recv(
        sock: &UdpSocket,
        bufs: &mut [Vec<u8>],
        meta: &mut Vec<(usize, SocketAddr)>,
    ) -> io::Result<usize> {
        meta.clear();
        for b in bufs.iter_mut().take(BATCH) {
            match sock.try_recv_from(b) {
                Ok((n, a)) => meta.push((n, a)),
                Err(e) if meta.is_empty() => return Err(e),
                Err(_) => break,
            }
        }
        Ok(meta.len())
    }
}

#[cfg(target_os = "linux")]
pub use imp::{recv_raw, send_raw};

/// `WEAKLINK_NO_BATCH=1` turns batching off (one packet per syscall),
/// so you can measure what batching buys on your machine.
pub fn batching_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("WEAKLINK_NO_BATCH").is_none())
}

pub fn try_send(sock: &UdpSocket, pkts: &[(Vec<u8>, SocketAddr)]) -> io::Result<usize> {
    if batching_enabled() {
        imp::try_send(sock, pkts)
    } else {
        let (p, a) = &pkts[0];
        sock.try_send_to(p, *a).map(|_| 1)
    }
}

pub fn try_recv(
    sock: &UdpSocket,
    bufs: &mut [Vec<u8>],
    meta: &mut Vec<(usize, SocketAddr)>,
) -> io::Result<usize> {
    if batching_enabled() {
        imp::try_recv(sock, bufs, meta)
    } else {
        meta.clear();
        let (n, a) = sock.try_recv_from(&mut bufs[0])?;
        meta.push((n, a));
        Ok(1)
    }
}

/// Send every packet, waiting for socket space when the kernel buffer is full.
pub async fn send_all(sock: &UdpSocket, mut pkts: &[(Vec<u8>, SocketAddr)]) {
    while !pkts.is_empty() {
        match try_send(sock, pkts) {
            Ok(n) => pkts = &pkts[n.max(1)..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if sock.writable().await.is_err() {
                    return;
                }
            }
            // Any other error (e.g. ICMP unreachable reported on a later
            // send): drop this packet; loss recovery will cope.
            Err(_) => pkts = &pkts[1..],
        }
    }
}
