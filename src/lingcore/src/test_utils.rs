// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Small helpers shared by integration tests.

use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};

/// Returns both ends of a pipe and the count of bytes it takes.
pub(crate) fn pipe() -> (File, File, usize) {
    let mut fds = [0; 2];
    // SAFETY: `fds` is a valid array of two descriptors.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: both descriptors were returned by `pipe2` and are now owned.
    let (reader, writer) = unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
    // The kernel rounds the size up to a page.
    // SAFETY: `fcntl` takes a descriptor, a command and a size.
    let size = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, 4096) };
    assert!(size >= 4096, "pipe size {size}");
    (reader, writer, size as usize)
}
