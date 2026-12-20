//! Local socket authentication using kernel-provided credentials.
#![allow(unsafe_code)]
use std::io;
use std::os::unix::net::UnixStream;

/// Effective user ID of this process.
pub fn current_euid() -> u32 {
    // SAFETY: geteuid has no arguments or preconditions.
    unsafe { libc::geteuid() }
}

/// Return the UID authenticated by the kernel for this connected socket.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let size = size_of::<libc::ucred>() as libc::socklen_t;
    let mut len = size;
    // SAFETY: the stream keeps the fd live and len describes exactly the
    // writable ucred object passed to getsockopt.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len != size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid peer credentials",
        ));
    }
    Ok(cred.uid)
}

/// Return the UID authenticated by the kernel for this connected socket.
#[cfg(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: the borrowed stream owns the fd and both output pointers
    // refer to distinct, writable uid_t and gid_t values.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

/// Reject sockets where peer identity cannot be verified.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
pub fn peer_uid(_: &UnixStream) -> io::Result<u32> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Reject connections from other users or platforms without peer credentials.
pub fn verify_peer_same_user(stream: &UnixStream) -> io::Result<()> {
    if peer_uid(stream)? != current_euid() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[test]
fn authenticates_both_ends() {
    let (a, b) = UnixStream::pair().unwrap();
    for stream in [a, b] {
        assert_eq!(peer_uid(&stream).unwrap(), current_euid());
        verify_peer_same_user(&stream).unwrap();
    }
}
