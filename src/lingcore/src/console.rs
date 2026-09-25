// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Console output a vCPU writes without waiting on a reader. `Backlog` is
//! the sink given to the machine, and the writer thread of `Output` writes
//! kept bytes to any direct `Write`.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use log::warn;

/// Bytes kept until the writer takes them. Past this count the oldest bytes
/// are dropped.
const BACKLOG: usize = 64 << 10;

/// Bytes the writer takes for one write. Pipe takes a write up to one page
/// only once it has room for all of it, so a chunk the writer waits on is
/// not written yet.
const CHUNK: usize = 4096;

/// Longest drop waits for the writer to drain kept bytes.
const DRAIN_WITHIN: Duration = Duration::from_secs(1);

/// Longest drop waits for a writer to return after its wake callback ran.
const WAKE_WITHIN: Duration = Duration::from_millis(100);

/// Diagnostics waiting for the shared `console-log` thread.
const DIAG_QUEUED: usize = 64;

static DIAG: OnceLock<Arc<Diagnostics>> = OnceLock::new();

/// Bounded queue of console diagnostics, so neither a console writer stuck
/// in `write` nor a blocking global logger holds up `Output` drop.
struct Diagnostics {
    state: Mutex<DiagState>,
    ready: Condvar,
    drained: Condvar,
}

struct DiagState {
    lines: VecDeque<String>,
    writing: bool,
    started: bool,
}

/// Console sink of a guest, given to the machine. Write is kept for the
/// writer thread of `Output`, so a vCPU does not wait. Once the output ended,
/// a write is dropped.
pub struct Backlog(Arc<Inner>);

/// Host end of a backlog. Writer thread `console` writes kept bytes to `sink`,
/// and only that thread waits on it. Drop drains kept bytes for up to
/// `DRAIN_WITHIN` and logs a best-effort count of bytes dropped.
pub struct Output {
    inner: Arc<Inner>,
    /// Wakes a writer blocked in `sink`, called once if drain times out.
    wake: Option<Box<dyn FnOnce() + Send + Sync + 'static>>,
}

/// State shared by an output, its backlogs and its writer.
struct Inner {
    state: Mutex<State>,
    /// Signalled to the writer once bytes are kept, drain starts or the
    /// output ended.
    ready: Condvar,
    /// Signalled once the writer has returned, for a shutdown waiting on it.
    finished: Condvar,
}

/// Bytes kept, and the count of bytes dropped.
struct State {
    /// Bytes the writer did not take yet, oldest first.
    bytes: VecDeque<u8>,
    /// Number of bytes the writer took and did not write yet.
    taken: u64,
    /// Number of bytes dropped, past `BACKLOG` or once the output ended.
    dropped: u64,
    /// Count of dropped bytes already handed to `warn_later`.
    reported: u64,
    /// Error the sink failed with, reported when the output shuts down.
    failed: Option<io::Error>,
    /// Set once the sink failed or the output was shut down. Bytes are
    /// dropped then.
    ended: bool,
    /// Set while drop drains kept bytes before ending output.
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
    ///
    /// Without a wake callback, a writer blocked in `sink` stays parked past
    /// drop until the sink takes bytes or fails. Use `new_with_wake` when a
    /// dropped output must release the writer and its sink descriptor.
    pub fn new<W: Write + Send + 'static>(sink: W) -> io::Result<Self> {
        Self::new_inner(sink, None)
    }

    /// Create an output calling `wake` once if drop times out waiting for
    /// `sink`. `wake` must unblock an in-flight write to `sink` without
    /// joining the writer, such as shutting down a socket or closing the read
    /// end of a pipe, so the writer returns and drops `sink`.
    pub fn new_with_wake<W, F>(sink: W, wake: F) -> io::Result<Self>
    where
        W: Write + Send + 'static,
        F: FnOnce() + Send + Sync + 'static,
    {
        Self::new_inner(sink, Some(Box::new(wake)))
    }

    fn new_inner<W: Write + Send + 'static>(
        sink: W,
        wake: Option<Box<dyn FnOnce() + Send + Sync + 'static>>,
    ) -> io::Result<Self> {
        let state = State {
            bytes: VecDeque::new(),
            taken: 0,
            dropped: 0,
            reported: 0,
            failed: None,
            ended: false,
            draining: false,
            finished: false,
        };
        let inner = Arc::new(Inner {
            state: Mutex::new(state),
            ready: Condvar::new(),
            finished: Condvar::new(),
        });
        let writer = Arc::clone(&inner);
        std::thread::Builder::new()
            .name("console".to_string())
            .spawn(move || write_kept(&writer, sink))?;
        Ok(Output { inner, wake })
    }

    /// Returns a sink keeping bytes for this output, to give the machine.
    /// A dropped output drops later writes, so the caller keeps the output
    /// while the machine runs.
    pub fn backlog(&self) -> Backlog {
        Backlog(Arc::clone(&self.inner))
    }

    /// Drain kept bytes for up to `within`, then drop what remains without
    /// joining a writer still waiting on the sink.
    fn shutdown(&mut self, within: Duration) {
        let deadline = Instant::now().checked_add(within);
        let mut state = self.inner.state.lock().unwrap();
        let mut expired = false;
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
                            expired = true;
                            break;
                        }
                        let (next, _) = self.inner.finished.wait_timeout(state, left).unwrap();
                        state = next;
                    }
                    None => {
                        state = self.inner.finished.wait(state).unwrap();
                    }
                }
            }
            if !state.finished {
                expired = true;
                state.dropped += state.bytes.len() as u64 + state.taken;
                state.bytes.clear();
            }
            state.ended = true;
        }
        // Wake only after an actual drain timeout, not after a sink failure.
        let wake = if expired { self.wake.take() } else { None };
        let failed = state.failed.take();
        let dropped = state.dropped - state.reported;
        state.reported = state.dropped;
        // A vCPU writing the backlog does not wait on the wake below.
        drop(state);
        self.inner.ready.notify_one();
        if let Some(wake) = wake {
            wake();
            // The woken writer drops `sink` before reporting `finished`.
            let state = self.inner.state.lock().unwrap();
            if !state.finished {
                let _ = self
                    .inner
                    .finished
                    .wait_timeout_while(state, WAKE_WITHIN, |s| !s.finished)
                    .unwrap();
            }
        }
        // Report the final count here, even while the console writer is
        // still waiting on a full sink.
        if let Some(err) = failed {
            warn_later(format!("console output dropped, write failed: {err}"));
        }
        if dropped > 0 {
            warn_later(format!("{dropped} bytes of console output dropped"));
        }
        // `console-log` writes under `no_wait` and never parks on a sink;
        // wait briefly so the warning reaches the logger before return.
        drain_diagnostics(WAKE_WITHIN);
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        self.shutdown(DRAIN_WITHIN);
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
        let written = write_chunk(inner, &mut sink, &chunk);
        state = inner.state.lock().unwrap();
        if state.ended {
            state.taken = 0;
            break;
        }
        if let Err(err) = written {
            state.dropped += state.taken;
            state.taken = 0;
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
    // Release the sink before `finished` wakes a shutdown waiting on it.
    drop(sink);
    let mut state = inner.state.lock().unwrap();
    state.finished = true;
    drop(state);
    inner.finished.notify_all();
}

/// Hand `line` to the shared `console-log` thread calling `warn!`.
fn warn_later(line: String) {
    let diag = DIAG.get_or_init(|| {
        let diag = Arc::new(Diagnostics {
            state: Mutex::new(DiagState {
                lines: VecDeque::new(),
                writing: false,
                started: false,
            }),
            ready: Condvar::new(),
            drained: Condvar::new(),
        });
        let writer = Arc::clone(&diag);
        if std::thread::Builder::new()
            .name("console-log".to_string())
            .spawn(move || writer.report())
            .is_ok()
        {
            diag.state.lock().unwrap().started = true;
        }
        diag
    });
    let mut state = diag.state.lock().unwrap();
    if state.started && state.lines.len() < DIAG_QUEUED {
        state.lines.push_back(line);
        drop(state);
        diag.ready.notify_one();
    }
}

/// Wait up to `within` for queued console diagnostics to reach the log sink.
fn drain_diagnostics(within: Duration) {
    if let Some(diag) = DIAG.get() {
        diag.drain(within);
    }
}

impl Diagnostics {
    fn report(&self) {
        loop {
            let line = {
                let mut state = self.state.lock().unwrap();
                while state.lines.is_empty() {
                    state = self.ready.wait(state).unwrap();
                }
                let line = state.lines.pop_front().unwrap();
                state.writing = true;
                line
            };
            // Log under `no_wait`, so a full old stderr neither parks this
            // thread nor holds the stderr lock against the next VM.
            let _no_wait = crate::logging::no_wait();
            warn!("{line}");
            let mut state = self.state.lock().unwrap();
            state.writing = false;
            if state.lines.is_empty() {
                self.drained.notify_all();
            }
        }
    }

    /// Wait up to `within` until accepted diagnostics were passed to `warn!`.
    fn drain(&self, within: Duration) {
        let deadline = Instant::now().checked_add(within);
        let mut state = self.state.lock().unwrap();
        while state.writing || !state.lines.is_empty() {
            match deadline {
                Some(at) => {
                    let left = at.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    let (next, _) = self.drained.wait_timeout(state, left).unwrap();
                    state = next;
                }
                None => {
                    state = self.drained.wait(state).unwrap();
                }
            }
        }
    }
}

/// Write `bytes` to `sink` and flush it, reducing `taken` as each write lands.
fn write_chunk(inner: &Inner, sink: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let mut written = 0;
    while written < bytes.len() {
        match sink.write(&bytes[written..]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => {
                written += count;
                inner.state.lock().unwrap().taken -= count as u64;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    loop {
        match sink.flush() {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests {
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::{AsRawFd, RawFd};
    use std::time::{Duration, Instant};

    use crate::console::*;
    use crate::test_utils::pipe;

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
    fn test_interrupted_write_retries() {
        // An interrupted write is retried from the current offset.
        use std::sync::mpsc;

        struct InterruptedSink {
            calls: usize,
            taken: Vec<u8>,
            sent: mpsc::Sender<usize>,
        }

        impl Write for InterruptedSink {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.calls == 1 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.taken.extend_from_slice(buf);
                let _ = self.sent.send(self.calls);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let (sent_tx, sent_rx) = mpsc::channel();
        let sink = InterruptedSink {
            calls: 0,
            taken: Vec::new(),
            sent: sent_tx,
        };
        let mut output = Output::new(sink).expect("output");
        output.backlog().write_all(b"hello").expect("write");
        assert_eq!(sent_rx.recv_timeout(Duration::from_secs(1)), Ok(2));
        assert!(!output.inner.state.lock().unwrap().ended);
        output.shutdown(Duration::MAX);
        let state = output.inner.state.lock().unwrap();
        assert!(state.finished);
        assert_eq!(state.dropped, 0);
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

        let (release_tx, release_rx) = mpsc::channel();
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
        output.shutdown(Duration::ZERO);
        let _ = release_tx.send(());
    }

    #[test]
    fn test_drop_drains_writable_file() {
        // Dropping the output writes the last line to a writable file.
        let at = std::env::temp_dir().join(format!("lc-output-drain-{}", std::process::id()));
        let output = Output::new(File::create(&at).expect("create output file")).expect("output");
        output.backlog().write_all(b"done\n").expect("write");
        drop(output);
        let text = std::fs::read_to_string(&at).expect("read output file");
        std::fs::remove_file(&at).expect("remove output file");
        assert_eq!(text, "done\n");
    }

    #[test]
    fn test_shutdown_with_max_duration() {
        // A duration overflow leaves no deadline and does not panic.
        let mut output = Output::new(io::sink()).expect("output");
        output.shutdown(Duration::MAX);
        assert!(output.inner.state.lock().unwrap().finished);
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
        assert_eq!(output.inner.state.lock().unwrap().dropped, 7);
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
        let mut output = Output::new(writer).expect("output");
        let inner = Arc::clone(&output.inner);
        let mut backlog = output.backlog();
        backlog.write_all(&vec![1u8; size + 5]).expect("write");
        wait_until(&output, |state| state.taken == 5);
        backlog.write_all(b"kept").expect("write");
        output.shutdown(Duration::ZERO);
        backlog.write_all(b"late").expect("write");
        assert!(inner.state.lock().unwrap().dropped > 0);
    }

    #[test]
    fn test_wake_skipped_after_sink_failure() {
        // A sink which already failed sets `ended` before a slow drop runs;
        // shutdown in that window did not time out and must not call wake.
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct SlowFailSink(Duration);

        impl Write for SlowFailSink {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl Drop for SlowFailSink {
            fn drop(&mut self) {
                std::thread::sleep(self.0);
            }
        }

        let wakes = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&wakes);
        let mut output =
            Output::new_with_wake(SlowFailSink(Duration::from_millis(100)), move || {
                counted.fetch_add(1, Ordering::SeqCst);
            })
            .expect("output");
        output.backlog().write_all(b"x").expect("write");
        wait_until(&output, |state| state.ended && !state.finished);
        output.shutdown(Duration::ZERO);
        assert_eq!(wakes.load(Ordering::SeqCst), 0);
        wait_until(&output, |state| state.finished);
    }

    #[test]
    fn test_repeated_full_outputs_reclaim_writers() {
        // Repeatedly dropping outputs stuck on full pipes with a wake callback
        // reclaims each writer thread and sink descriptor.
        use std::sync::mpsc;

        struct NotifyDrop(File, mpsc::Sender<()>);

        impl Write for NotifyDrop {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.write(buf)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl Drop for NotifyDrop {
            fn drop(&mut self) {
                let _ = self.1.send(());
            }
        }

        for _ in 0..8 {
            let (reader, writer, _) = pipe();
            let (dropped_tx, dropped_rx) = mpsc::channel();
            let sink = NotifyDrop(writer, dropped_tx);
            let mut output = Output::new_with_wake(sink, move || drop(reader)).expect("output");
            output
                .backlog()
                .write_all(&vec![1u8; 16 * 1024])
                .expect("write");
            wait_until(&output, |state| state.taken > 0);
            output.shutdown(Duration::ZERO);
            dropped_rx.try_recv().expect("sink descriptor closed");
            assert!(output.inner.state.lock().unwrap().finished);
            let deadline = Instant::now() + Duration::from_secs(1);
            while Arc::strong_count(&output.inner) != 1 {
                assert!(Instant::now() < deadline, "writer thread still alive");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
