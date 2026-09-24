// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Console output a vCPU writes without waiting on a reader. `Backlog` is
//! the sink given to the machine, and the writer thread of `Output` writes
//! kept bytes to any direct `Write`.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use log::warn;

/// Bytes kept until the writer takes them. Past this count the oldest bytes
/// are dropped.
const BACKLOG: usize = 64 << 10;

/// Bytes the writer takes for one write. Pipe takes a write up to this
/// size only once it has room for all of it, so a chunk the writer waits
/// on is not written yet.
const CHUNK: usize = libc::PIPE_BUF;

/// Longest a normal shutdown waits for the writer to drain the backlog.
const DRAIN_WITHIN: Duration = Duration::from_secs(1);

/// Console sink of a guest, given to the machine. Write is kept for the
/// writer thread of `Output`, so a vCPU does not wait. Once the output ended,
/// a write is dropped.
pub struct Backlog(Arc<Inner>);

/// Host end of a backlog. Writer thread `console` writes kept bytes to the
/// `sink` given to `new`, and only that thread waits on it. Drop logs a
/// best-effort count of bytes dropped.
pub struct Output {
    inner: Arc<Inner>,
    /// Close callback called once on shutdown, if present.
    close: Option<Box<dyn FnOnce() + Send + Sync + 'static>>,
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
    /// Set once the sink failed or the output was shut down. Bytes are
    /// dropped then.
    ended: bool,
    /// Set while shutdown drains the backlog before ending output.
    draining: bool,
    /// Set once the writer has returned.
    finished: bool,
}

impl Write for Backlog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let inner = &self.0;
        let mut state = inner.state.lock().unwrap();
        if state.ended || state.draining {
            state.dropped += buf.len() as u64;
            return Ok(buf.len());
        }
        // Past `BACKLOG` the oldest bytes are dropped. Copy only the suffix
        // which fits, so a large write does not allocate for the whole input.
        let was_empty = state.bytes.is_empty();
        let over = (state.bytes.len() + buf.len()).saturating_sub(BACKLOG);
        let old = over.min(state.bytes.len());
        state.bytes.drain(..old);
        state.bytes.extend(&buf[over - old..]);
        state.dropped += over as u64;
        if was_empty {
            inner.ready.notify_one();
        }
        Ok(buf.len())
    }

    /// Return immediately without waiting for the writer or the sink.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Output {
    /// Create an output writing the console of a guest to `sink`. `Output`
    /// owns the backlog, so `sink` must not add another buffer. A sink such as
    /// `io::stdout()` holds a shared lock while the writer waits on it.
    pub fn new<W: Write + Send + 'static>(sink: W) -> io::Result<Self> {
        Self::new_inner(sink, None)
    }

    /// Create an output whose `close` is called once on shutdown. `close`
    /// should wake a blocked writer without joining it. Use this for a sink
    /// needing an explicit close or wake to release its writer.
    pub fn new_with_close<W, C>(sink: W, close: C) -> io::Result<Self>
    where
        W: Write + Send + 'static,
        C: FnOnce() + Send + Sync + 'static,
    {
        Self::new_inner(sink, Some(Box::new(close)))
    }

    fn new_inner<W: Write + Send + 'static>(
        sink: W,
        close: Option<Box<dyn FnOnce() + Send + Sync + 'static>>,
    ) -> io::Result<Self> {
        let state = State {
            bytes: VecDeque::new(),
            taken: 0,
            dropped: 0,
            failed: None,
            ended: false,
            draining: false,
            finished: false,
        };
        let inner = Arc::new(Inner {
            state: Mutex::new(state),
            ready: Condvar::new(),
        });
        let writer = Arc::clone(&inner);
        std::thread::Builder::new()
            .name("console".to_string())
            .spawn(move || write_kept(&writer, sink))?;
        Ok(Output { inner, close })
    }

    /// Drain output for up to `DRAIN_WITHIN`, then close the sink if it has
    /// a close callback. `shutdown` does not join the writer after the
    /// deadline. Calling it again has no additional effect.
    pub fn shutdown(&mut self) {
        self.shutdown_with_timeout(DRAIN_WITHIN);
    }

    /// Drain output for up to `within`, then drop what remains and close the
    /// sink if it has a close callback. A zero duration is the forced stop
    /// path. The writer may still write its current chunk after a timeout.
    pub fn shutdown_with_timeout(&mut self, within: Duration) {
        let deadline = Instant::now().checked_add(within);
        let mut state = self.inner.state.lock().unwrap();
        let report = !state.ended || state.failed.is_some();
        if !state.ended {
            state.draining = true;
            drop(state);
            self.inner.ready.notify_one();
            state = self.inner.state.lock().unwrap();
            while !state.finished {
                match deadline {
                    Some(at) => {
                        let left = at.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            break;
                        }
                        let (next, _) = self.inner.ready.wait_timeout(state, left).unwrap();
                        state = next;
                    }
                    None => {
                        state = self.inner.ready.wait(state).unwrap();
                    }
                }
            }
            if !state.finished {
                state.dropped += state.bytes.len() as u64 + state.taken;
                state.bytes.clear();
            }
            state.ended = true;
        } else if state.finished {
            state.dropped += state.bytes.len() as u64 + state.taken;
            state.bytes.clear();
            state.taken = 0;
        }
        let failed = state.failed.take();
        let dropped = state.dropped;
        // A vCPU writing the backlog does not wait on the lines below.
        drop(state);
        self.inner.ready.notify_one();
        if let Some(close) = self.close.take() {
            close();
        }
        if report {
            if let Some(err) = failed {
                warn!("console output dropped, write failed: {err}");
            }
            if dropped > 0 {
                warn!("{dropped} bytes of console output dropped");
            }
        }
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
        self.shutdown();
    }
}

/// Write bytes kept in `inner` to `sink` until the output ends.
fn write_kept(inner: &Inner, mut sink: impl Write) {
    let mut chunk = Vec::with_capacity(CHUNK);
    let mut state = inner.state.lock().unwrap();
    loop {
        while state.bytes.is_empty() && !state.ended && !state.draining {
            state = inner.ready.wait(state).unwrap();
        }
        if state.ended || (state.draining && state.bytes.is_empty()) {
            break;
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
        if state.ended {
            break;
        }
        if let Err((written, err)) = written {
            state.dropped += (count - written) as u64;
            // Sink marked `O_NONBLOCK` refuses a chunk while it is full.
            if err.kind() == io::ErrorKind::WouldBlock {
                chunk.clear();
                continue;
            }
            state.dropped += state.bytes.len() as u64;
            state.bytes.clear();
            state.failed = Some(err);
            state.ended = true;
            break;
        }
        chunk.clear();
    }
    drop(state);
    let mut state = inner.state.lock().unwrap();
    state.finished = true;
    drop(state);
    inner.ready.notify_one();
}

/// Write `bytes` to `sink` and flush it, tracking the prefix actually written.
fn write_chunk(sink: &mut impl Write, bytes: &[u8]) -> Result<usize, (usize, io::Error)> {
    let mut written = 0;
    while written < bytes.len() {
        match sink.write(&bytes[written..]) {
            Ok(0) => return Err((written, io::ErrorKind::WriteZero.into())),
            Ok(count) => written += count,
            Err(err) => return Err((written, err)),
        }
    }
    match sink.flush() {
        Ok(()) => Ok(written),
        Err(err) => Err((written, err)),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::{AsRawFd, RawFd};
    use std::time::{Duration, Instant};

    use crate::devices::backlog::*;

    /// Returns both ends of a pipe and the count of bytes it takes.
    pub(crate) fn pipe() -> (File, File, usize) {
        crate::test_utils::pipe()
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
        // Writer flushes a direct sink after writing the bytes.
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct FlushSink(Arc<AtomicUsize>, File);

        impl Write for FlushSink {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.1.write(buf)
            }

            fn flush(&mut self) -> io::Result<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                self.1.flush()
            }
        }

        let flushes = Arc::new(AtomicUsize::new(0));
        let (mut reader, writer, _) = pipe();
        let output = Output::new(FlushSink(Arc::clone(&flushes), writer)).expect("output");
        output.backlog().write_all(b"boot").expect("write");
        wait_until(&output, |_| flushes.load(Ordering::SeqCst) == 1);
        assert_eq!(take(&mut reader, 4), b"boot");
        assert_eq!(flushes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_large_write_keeps_suffix_and_capacity() {
        // A large write keeps its suffix without growing the backlog past it.
        use std::sync::mpsc;

        struct HoldSink(mpsc::Receiver<()>);

        impl Write for HoldSink {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                let _ = self.0.recv();
                Ok(0)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let (_reader, _writer, _) = pipe();
        let (_release_tx, release_rx) = mpsc::channel();
        let mut output = Output::new(HoldSink(release_rx)).expect("output");
        output
            .backlog()
            .write_all(b"x")
            .expect("write the sentinel");
        wait_until(&output, |state| state.taken == 1);
        let mut bytes = vec![0u8; 4 * BACKLOG];
        bytes.push(1);
        output.backlog().write_all(&bytes).expect("write");
        let state = output.inner.state.lock().unwrap();
        assert_eq!(state.bytes.len(), BACKLOG);
        assert!(state.bytes.capacity() <= BACKLOG + CHUNK);
        assert_eq!(state.dropped, (3 * BACKLOG + 1) as u64);
        assert_eq!(state.bytes.front(), Some(&0));
        assert_eq!(state.bytes.back(), Some(&1));
        drop(state);
        output.shutdown_with_timeout(Duration::ZERO);
        let _ = _release_tx.send(());
    }

    #[test]
    fn test_shutdown_drains_writable_file() {
        // Normal shutdown writes the last line to a writable regular file.
        let at = std::env::temp_dir().join(format!("lc-output-drain-{}", std::process::id()));
        let output = Output::new(File::create(&at).expect("create output file")).expect("output");
        output.backlog().write_all(b"done\n").expect("write");
        drop(output);
        let text = std::fs::read_to_string(&at).expect("read output file");
        std::fs::remove_file(&at).expect("remove output file");
        assert_eq!(text, "done\n");
    }

    #[test]
    fn test_shutdown_counts_unwritten_after_failure() {
        // A permanent failure also drops and counts the remaining queue.
        struct FailSink;

        impl Write for FailSink {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut output = Output::new(FailSink).expect("output");
        output
            .backlog()
            .write_all(&vec![1u8; 16 * 1024])
            .expect("write");
        wait_until(&output, |state| state.ended);
        output.shutdown();
        assert_eq!(output.inner.state.lock().unwrap().dropped, 16 * 1024);
    }

    #[test]
    fn test_drain_failure_counts_unwritten() {
        // A permanent error during drain also counts the remaining queue.
        use std::sync::mpsc;

        struct GateSink {
            started: mpsc::Sender<()>,
            release: mpsc::Receiver<()>,
        }

        impl Write for GateSink {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.started.send(()).unwrap();
                self.release.recv().unwrap();
                Err(io::ErrorKind::BrokenPipe.into())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let mut output = Output::new(GateSink {
            started: started_tx,
            release: release_rx,
        })
        .expect("output");
        output
            .backlog()
            .write_all(&vec![1u8; 16 * 1024])
            .expect("write");
        started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let inner = Arc::clone(&output.inner);
        let waiter = std::thread::spawn(move || output.shutdown());
        let deadline = Instant::now() + Duration::from_secs(1);
        while !inner.state.lock().unwrap().draining {
            assert!(Instant::now() < deadline, "shutdown did not start draining");
            std::thread::sleep(Duration::from_millis(1));
        }
        release_tx.send(()).unwrap();
        waiter.join().expect("join shutdown");
        let state = inner.state.lock().unwrap();
        assert_eq!(state.dropped, 16 * 1024);
        assert!(state.bytes.is_empty());
    }

    #[test]
    fn test_shutdown_with_max_duration() {
        // A duration overflow leaves no deadline and does not panic.
        let mut output = Output::new(io::sink()).expect("output");
        output.shutdown_with_timeout(Duration::MAX);
        assert!(output.inner.state.lock().unwrap().finished);
    }

    #[test]
    fn test_partial_write_counts_unwritten() {
        // Only the unwritten suffix of a failed chunk is counted as dropped.
        struct PartialSink(usize);

        impl Write for PartialSink {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    self.0 = 4;
                    Ok(4)
                } else {
                    Err(io::ErrorKind::BrokenPipe.into())
                }
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut output = Output::new(PartialSink(0)).expect("output");
        output.backlog().write_all(b"0123456789").expect("write");
        wait_until(&output, |state| state.ended);
        output.shutdown();
        assert_eq!(output.inner.state.lock().unwrap().dropped, 6);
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
    fn test_shutdown_wakes_writer_once() {
        // Close wakes a blocked writer, and later shutdowns do not close again.
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;

        struct Sink {
            started: mpsc::Sender<()>,
            release: mpsc::Receiver<()>,
            dropped: mpsc::Sender<()>,
        }

        impl Write for Sink {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.started.send(()).unwrap();
                let _ = self.release.recv();
                Ok(0)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl Drop for Sink {
            fn drop(&mut self) {
                let _ = self.dropped.send(());
            }
        }

        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (dropped_tx, dropped_rx) = mpsc::channel();
        let closes = Arc::new(AtomicUsize::new(0));
        let closed = Arc::clone(&closes);
        let sink = Sink {
            started: started_tx,
            release: release_rx,
            dropped: dropped_tx,
        };
        let mut output = Output::new_with_close(sink, move || {
            closed.fetch_add(1, Ordering::SeqCst);
            let _ = release_tx.send(());
        })
        .expect("output");
        output.backlog().write_all(b"block").expect("write");
        started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        output.shutdown_with_timeout(Duration::ZERO);
        assert_eq!(closes.load(Ordering::SeqCst), 1);
        let dropped = output.inner.state.lock().unwrap().dropped;
        output.shutdown();
        assert_eq!(output.inner.state.lock().unwrap().dropped, dropped);
        dropped_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let inner = Arc::clone(&output.inner);
        drop(output);
        assert!(inner.state.lock().unwrap().failed.is_none());
        assert_eq!(inner.state.lock().unwrap().dropped, dropped);
        assert_eq!(closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_shutdown_after_sink_failure() {
        // Shutdown after EPIPE still calls close and consumes the error once.
        use std::sync::atomic::{AtomicUsize, Ordering};

        let closes = Arc::new(AtomicUsize::new(0));
        let closed = Arc::clone(&closes);
        let (reader, writer, _) = pipe();
        drop(reader);
        let mut output = Output::new_with_close(writer, move || {
            closed.fetch_add(1, Ordering::SeqCst);
        })
        .expect("output");
        output.backlog().write_all(b"lost").expect("write");
        wait_until(&output, |state| state.ended);
        output.shutdown();
        assert_eq!(closes.load(Ordering::SeqCst), 1);
        assert!(output.inner.state.lock().unwrap().failed.is_none());
        output.shutdown();
        assert_eq!(closes.load(Ordering::SeqCst), 1);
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
