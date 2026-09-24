// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Console output a vCPU writes without waiting on a reader. `Backlog` is
//! the sink given to the machine, and the writer thread of `Output` writes
//! kept bytes to any `Write`.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::{Arc, Condvar, Mutex};

use log::warn;

/// Bytes kept until the writer takes them. Past this count the oldest bytes
/// are dropped.
const BACKLOG: usize = 64 << 10;

/// Bytes the writer takes for one write. Pipe takes a write up to this
/// size only once it has room for all of it, so a chunk the writer waits
/// on is not written yet.
const CHUNK: usize = libc::PIPE_BUF;

/// Console sink of a guest, given to the machine. Write is kept for the
/// writer thread of `Output`, so a vCPU does not wait. Once the output ended,
/// a write is dropped.
pub struct Backlog(Arc<Inner>);

/// Host end of a backlog. Writer thread `console` writes kept bytes to the
/// `sink` given to `new`, and only that thread waits on it. Drop logs the
/// count of bytes dropped.
pub struct Output {
    inner: Arc<Inner>,
}

/// State shared by an output, its backlogs and its writer.
struct Inner {
    state: Mutex<State>,
    /// Signalled once bytes are kept or the output ended.
    ready: Condvar,
}

/// Bytes kept, and the count of bytes dropped.
struct State {
    /// Bytes the writer did not take yet, oldest first.
    bytes: VecDeque<u8>,
    /// Number of bytes the writer took and did not write yet.
    taken: u64,
    /// Number of bytes dropped, past `BACKLOG` or once the output ended.
    dropped: u64,
    /// Error the sink failed with, logged on drop.
    failed: Option<io::Error>,
    /// Set once the sink failed or the output was dropped. Bytes are
    /// dropped then.
    ended: bool,
}

impl Write for Backlog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let inner = &self.0;
        let mut state = inner.state.lock().unwrap();
        if state.ended {
            state.dropped += buf.len() as u64;
            return Ok(buf.len());
        }
        // Past `BACKLOG` the oldest bytes are dropped.
        let was_empty = state.bytes.is_empty();
        state.bytes.extend(buf);
        let over = state.bytes.len().saturating_sub(BACKLOG);
        state.bytes.drain(..over);
        state.dropped += over as u64;
        if was_empty {
            inner.ready.notify_one();
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Output {
    /// Create an output writing the console of a guest to `sink`. Writer
    /// thread takes kept bytes and waits on `sink` in place of a vCPU. A sink
    /// such as `io::stdout()` stays locked while the writer waits on it.
    pub fn new<W: Write + Send + 'static>(sink: W) -> io::Result<Self> {
        let state = State {
            bytes: VecDeque::new(),
            taken: 0,
            dropped: 0,
            failed: None,
            ended: false,
        };
        let inner = Arc::new(Inner {
            state: Mutex::new(state),
            ready: Condvar::new(),
        });
        let writer = Arc::clone(&inner);
        std::thread::Builder::new()
            .name("console".to_string())
            .spawn(move || write_kept(&writer, sink))?;
        Ok(Output { inner })
    }

    /// Returns a sink keeping bytes for this output, to give the machine.
    /// Sink of a dropped output writes nothing, so the caller keeps the
    /// output while the machine runs.
    pub fn backlog(&self) -> Backlog {
        Backlog(Arc::clone(&self.inner))
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        // Kept bytes and bytes given to a backlog later are dropped. Chunk the
        // writer took is counted with them, but the writer is not waited for
        // and may still write it.
        let mut state = self.inner.state.lock().unwrap();
        state.dropped += state.bytes.len() as u64 + state.taken;
        state.bytes.clear();
        state.ended = true;
        let failed = state.failed.take();
        let dropped = state.dropped;
        // A vCPU writing the backlog does not wait on the lines below.
        drop(state);
        self.inner.ready.notify_one();
        if let Some(err) = failed {
            warn!("console output dropped, write failed: {err}");
        }
        if dropped > 0 {
            warn!("{dropped} bytes of console output dropped");
        }
    }
}

/// Write bytes kept in `inner` to `sink` until the output ends.
fn write_kept(inner: &Inner, mut sink: impl Write) {
    let mut chunk = Vec::with_capacity(CHUNK);
    let mut state = inner.state.lock().unwrap();
    loop {
        while state.bytes.is_empty() && !state.ended {
            state = inner.ready.wait(state).unwrap();
        }
        if state.ended {
            return;
        }
        let (front, _) = state.bytes.as_slices();
        let count = front.len().min(CHUNK);
        chunk.extend_from_slice(&front[..count]);
        state.bytes.drain(..count);
        state.taken = count as u64;
        drop(state);
        // Lock is free while the sink is written, so only this thread waits
        // on a full sink.
        let written = write_chunk(&mut sink, &chunk);
        state = inner.state.lock().unwrap();
        state.taken = 0;
        if let Err(err) = written {
            state.dropped += count as u64;
            // Sink marked `O_NONBLOCK` refuses a chunk while it is full.
            if err.kind() == io::ErrorKind::WouldBlock {
                chunk.clear();
                continue;
            }
            state.failed = Some(err);
            state.ended = true;
            return;
        }
        chunk.clear();
    }
}

/// Write `bytes` to `sink` and flush it.
fn write_chunk(sink: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    sink.write_all(bytes)?;
    sink.flush()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::time::{Duration, Instant};

    use crate::devices::backlog::*;

    /// Returns both ends of a pipe and the count of bytes it takes.
    pub(crate) fn pipe() -> (File, File, usize) {
        let mut fds = [0; 2];
        // SAFETY: `fds` is a valid array of two descriptors.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: both descriptors were just opened and have no other owner.
        let (reader, writer) = unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
        // The kernel rounds the size up to a page.
        // SAFETY: `fcntl` takes a descriptor, a command and a size.
        let size = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, 4096) };
        assert!(size >= 4096, "pipe size {size}");
        (reader, writer, size as usize)
    }

    /// Returns `true` if `fd` is readable at once.
    fn readable(fd: RawFd) -> bool {
        let mut polled = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `polled` is one valid pollfd.
        unsafe { libc::poll(&mut polled, 1, 0) == 1 }
    }

    /// Read `count` bytes from `reader`, waiting up to 10 s for them.
    fn take(reader: &mut File, count: usize) -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut taken = Vec::new();
        let mut chunk = [0u8; 4096];
        while taken.len() < count {
            assert!(Instant::now() < deadline, "only {} bytes came", taken.len());
            if readable(reader.as_raw_fd()) {
                let read = reader.read(&mut chunk).expect("read the pipe");
                taken.extend_from_slice(&chunk[..read]);
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        taken
    }

    /// Wait up to 10 s until `done` is true for the state of `output`.
    fn wait_until(output: &Output, done: impl Fn(&State) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done(&output.inner.state.lock().unwrap()) {
            assert!(Instant::now() < deadline, "state not reached in 10 s");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn test_written_by_thread() {
        // Writer flushes a buffered sink after each chunk.
        let (mut reader, writer, _) = pipe();
        let output = Output::new(io::BufWriter::new(writer)).expect("output");
        output.backlog().write_all(b"boot").expect("write");
        assert_eq!(take(&mut reader, 4), b"boot");
    }

    #[test]
    fn test_oldest_dropped_past_backlog() {
        // Writer waits on a full pipe with one byte taken, so backlog keeps
        // the newest `BACKLOG` bytes behind it.
        let (mut reader, writer, size) = pipe();
        let output = Output::new(writer).expect("output");
        let mut backlog = output.backlog();
        backlog.write_all(&vec![1u8; size]).expect("write");
        wait_until(&output, |state| state.bytes.is_empty() && state.taken == 0);
        backlog.write_all(b"a").expect("write");
        wait_until(&output, |state| state.taken == 1);
        let bytes: Vec<u8> = (0..BACKLOG + 10).map(|at| at as u8).collect();
        backlog.write_all(&bytes).expect("write");
        let dropped = output.inner.state.lock().unwrap().dropped;
        assert_eq!(dropped, 10);
        let taken = take(&mut reader, size + 1 + BACKLOG);
        assert_eq!(&taken[..size], &vec![1u8; size][..]);
        assert_eq!(taken[size], b'a');
        assert_eq!(&taken[size + 1..], &bytes[10..]);
    }

    #[test]
    fn test_closed_reader_drops_output() {
        // The guest runs on, and its later output is counted as dropped.
        let (reader, writer, _) = pipe();
        drop(reader);
        let output = Output::new(writer).expect("output");
        let mut backlog = output.backlog();
        backlog.write_all(b"lost").expect("write");
        wait_until(&output, |state| state.ended);
        backlog.write_all(b"too").expect("write");
        let failed = output.inner.state.lock().unwrap().failed.is_some();
        assert!(failed, "failure not kept for the log");
        let dropped = output.inner.state.lock().unwrap().dropped;
        assert_eq!(dropped, 7);
    }

    #[test]
    fn test_nonblocking_sink_drops_refused_chunk() {
        // A full sink marked `O_NONBLOCK` refuses a chunk. Chunk is dropped,
        // and later output is written.
        let (mut reader, writer, size) = pipe();
        // SAFETY: `writer` is open, and F_SETFL needs no pointer argument.
        let set = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        assert_eq!(set, 0);
        let output = Output::new(writer).expect("output");
        let mut backlog = output.backlog();
        backlog.write_all(&vec![1u8; size + 1]).expect("write");
        wait_until(&output, |state| state.dropped == 1);
        take(&mut reader, size);
        backlog.write_all(b"tail").expect("write");
        assert_eq!(take(&mut reader, 4), b"tail");
    }

    #[test]
    fn test_kept_bytes_dropped_with_output() {
        // Bytes taken, kept and given later are counted as dropped.
        let (_reader, writer, size) = pipe();
        let output = Output::new(writer).expect("output");
        let inner = Arc::clone(&output.inner);
        let mut backlog = output.backlog();
        backlog.write_all(&vec![1u8; size + 5]).expect("write");
        wait_until(&output, |state| state.taken == 5);
        backlog.write_all(b"kept").expect("write");
        drop(output);
        backlog.write_all(b"late").expect("write");
        assert_eq!(inner.state.lock().unwrap().dropped, 13);
    }
}
